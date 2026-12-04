"""Telegram bot handlers, target profile syncing, and anti-impersonation enforcement."""

from __future__ import annotations

import html
import logging
import time
from datetime import UTC, datetime
from typing import Any

from telegram import Bot, ChatMember, ChatMemberUpdated, Update, User
from telegram.constants import ChatMemberStatus, ChatType, ParseMode
from telegram.error import TelegramError
from telegram.ext import (
    Application,
    ChatMemberHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from fathibot.config import BotConfig
from fathibot.detector import (
    ReferencePhoto,
    evaluate_impersonation,
    load_reference_photos,
    normalize_name,
)
from fathibot.storage import IncidentStore, JoinIncident

logger = logging.getLogger(__name__)


def build_full_name(user: User) -> str:
    """Combine Telegram first_name and last_name cleanly."""
    parts = [p.strip() for p in (user.first_name or "", user.last_name or "") if p and p.strip()]
    return " ".join(parts)


def is_member_present(member: ChatMember) -> bool:
    """Return True if ChatMember state represents an active member in the chat."""
    if member.status in {
        ChatMemberStatus.MEMBER,
        ChatMemberStatus.ADMINISTRATOR,
        ChatMemberStatus.OWNER,
    }:
        return True
    if member.status == ChatMemberStatus.RESTRICTED:
        return bool(getattr(member, "is_member", False))
    return False


def is_join_transition(update: ChatMemberUpdated) -> bool:
    """Return True when a ChatMemberUpdated represents a user joining the chat."""
    return (not is_member_present(update.old_chat_member)) and is_member_present(
        update.new_chat_member
    )


class AntiImpersonationService:
    """Stateful service coordinating detection, syncing, enforcement, and logging."""

    def __init__(self, config: BotConfig, store: IncidentStore) -> None:
        self.config = config
        self.store = store
        self.synced_names: list[str] = []
        self.reference_photos: list[ReferencePhoto] = []
        self._recent_joins: dict[tuple[int, int], float] = {}
        self.reload_reference_photos()

    @property
    def effective_target_names(self) -> list[str]:
        seen: set[str] = set()
        merged: list[str] = []
        for name in [*self.config.target_names, *self.synced_names]:
            cleaned = name.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                merged.append(cleaned)
        return merged

    @property
    def effective_whitelist(self) -> set[int]:
        return self.config.all_whitelisted_ids | self.store.get_whitelist()

    def reload_reference_photos(self) -> None:
        self.reference_photos = load_reference_photos(self.config.reference_photos_dir)
        logger.info("Loaded %d reference photo(s)", len(self.reference_photos))

    def _is_duplicate_join(self, chat_id: int, user_id: int, ttl_seconds: float = 30.0) -> bool:
        now = time.monotonic()
        expired = [k for k, ts in self._recent_joins.items() if now - ts > ttl_seconds]
        for key in expired:
            del self._recent_joins[key]

        key = (chat_id, user_id)
        if key in self._recent_joins:
            return True
        self._recent_joins[key] = now
        return False

    async def sync_target_profiles(self, bot: Bot) -> tuple[list[str], int]:
        """Fetch latest display names and profile photos for all TARGET_USER_IDS."""
        new_names: list[str] = []
        downloaded_photos = 0

        for target_id in self.config.target_user_ids:
            try:
                chat_info = await bot.get_chat(target_id)
                parts = [
                    p.strip()
                    for p in (chat_info.first_name or "", chat_info.last_name or "")
                    if p and p.strip()
                ]
                full_name = " ".join(parts)
                if full_name:
                    new_names.append(full_name)
                if (
                    chat_info.username
                    and chat_info.username.lower() not in self.config.target_usernames
                ):
                    self.config.target_usernames.append(chat_info.username.lower())
            except TelegramError as exc:
                logger.warning("Failed to fetch target user %s info: %s", target_id, exc)

            try:
                photos = await bot.get_user_profile_photos(target_id, limit=5)
                prefix = f"auto_{target_id}_"
                for existing in self.config.reference_photos_dir.glob(f"{prefix}*.jpg"):
                    existing.unlink(missing_ok=True)

                for idx, sizes in enumerate(photos.photos):
                    if not sizes:
                        continue
                    tg_file = await bot.get_file(sizes[-1].file_id)
                    buf = bytearray()
                    await tg_file.download_as_bytearray(buf)
                    out_path = self.config.reference_photos_dir / f"{prefix}{idx}.jpg"
                    out_path.write_bytes(bytes(buf))
                    downloaded_photos += 1
            except TelegramError as exc:
                logger.warning("Failed to fetch target user %s photos: %s", target_id, exc)

        if new_names:
            self.synced_names = new_names

        self.reload_reference_photos()
        logger.info(
            "Target sync complete: names=%s, synced_photos=%d, total_ref_photos=%d",
            self.effective_target_names,
            downloaded_photos,
            len(self.reference_photos),
        )
        return self.effective_target_names, len(self.reference_photos)

    async def _download_user_photos(self, bot: Bot, user_id: int, limit: int = 3) -> list[bytes]:
        raw_photos: list[bytes] = []
        try:
            photos = await bot.get_user_profile_photos(user_id, limit=limit)
        except TelegramError as exc:
            logger.debug("Could not fetch profile photos for user %s: %s", user_id, exc)
            return raw_photos

        for sizes in photos.photos:
            if not sizes:
                continue
            try:
                tg_file = await bot.get_file(sizes[-1].file_id)
                buf = bytearray()
                await tg_file.download_as_bytearray(buf)
                raw_photos.append(bytes(buf))
            except TelegramError as exc:
                logger.debug("Could not download photo for user %s: %s", user_id, exc)
        return raw_photos

    async def _fetch_user_bio(self, bot: Bot, user_id: int) -> str | None:
        try:
            chat_info = await bot.get_chat(user_id)
            return chat_info.bio
        except TelegramError:
            return None

    async def process_join(
        self,
        bot: Bot,
        chat_id: int,
        chat_title: str,
        user: User,
        join_message_id: int | None = None,
    ) -> None:
        """Evaluate a newly joined user and enforce removal + logging if impersonator."""
        if user.is_bot or user.id == bot.id:
            return

        if self.config.allowed_group_ids and chat_id not in self.config.allowed_group_ids:
            return

        if user.id in self.effective_whitelist:
            logger.debug("Skipping whitelisted user %s in chat %s", user.id, chat_id)
            return

        if self._is_duplicate_join(chat_id, user.id):
            return

        target_names = self.effective_target_names
        if not target_names and not self.reference_photos:
            logger.warning("No target names or reference photos configured; skipping check.")
            return

        full_name = build_full_name(user)
        candidate_photos = await self._download_user_photos(bot, user.id, limit=3)
        bio = await self._fetch_user_bio(bot, user.id)

        result = evaluate_impersonation(
            candidate_name=full_name,
            candidate_photos=candidate_photos,
            target_names=target_names,
            reference_photos=self.reference_photos,
            name_threshold=self.config.name_similarity_threshold,
            photo_max_distance=self.config.photo_hash_max_distance,
            match_mode=self.config.match_mode,
        )

        saved_photo_path: str | None = None
        action_taken = "allowed"

        if result.is_impersonator:
            if candidate_photos:
                saved_path = self.store.save_scammer_photo(user.id, candidate_photos[0])
                saved_photo_path = str(saved_path)

            action_taken = await self._enforce_removal(
                bot=bot,
                chat_id=chat_id,
                user=user,
                full_name=full_name,
                join_message_id=join_message_id,
                name_score=result.name_result.score,
                photo_distance=result.photo_result.distance,
            )

        incident = JoinIncident(
            timestamp_utc=datetime.now(UTC).isoformat(),
            chat_id=chat_id,
            chat_title=chat_title,
            user_id=user.id,
            username=user.username,
            first_name=user.first_name or "",
            last_name=user.last_name or "",
            full_name=full_name,
            normalized_name=normalize_name(full_name),
            bio=bio,
            name_score=result.name_result.score,
            name_matched=result.name_result.matched,
            matched_target_name=result.name_result.matched_target,
            photo_distance=result.photo_result.distance,
            photo_matched=result.photo_result.matched,
            matched_photo_name=result.photo_result.matched_reference,
            is_impersonator=result.is_impersonator,
            action_taken=action_taken,
            saved_photo_path=saved_photo_path,
        )
        self.store.record_event(incident)

        if result.is_impersonator:
            logger.warning(
                "IMPERSONATOR DETECTED & %s | chat=%s (%s) | user=%s (@%s) | "
                "name='%s' (score=%.2f) | photo_dist=%s",
                action_taken.upper(),
                chat_title,
                chat_id,
                user.id,
                user.username or "-",
                full_name,
                result.name_result.score,
                result.photo_result.distance,
            )
            await self._notify_admin_log_chat(bot, incident)
        else:
            logger.info(
                "Join allowed | chat=%s | user=%s | name='%s' (score=%.2f) | photo_dist=%s",
                chat_id,
                user.id,
                full_name,
                result.name_result.score,
                result.photo_result.distance,
            )

    async def _enforce_removal(
        self,
        bot: Bot,
        chat_id: int,
        user: User,
        full_name: str,
        join_message_id: int | None,
        name_score: float,
        photo_distance: int | None,
    ) -> str:
        """Ban/kick the impersonator, optionally delete join message, and post group alert."""
        action = self.config.remove_action
        try:
            await bot.ban_chat_member(chat_id=chat_id, user_id=user.id)
            if action == "kick":
                await bot.unban_chat_member(
                    chat_id=chat_id,
                    user_id=user.id,
                    only_if_banned=True,
                )
        except TelegramError as exc:
            logger.error("Failed to %s user %s in chat %s: %s", action, user.id, chat_id, exc)
            return f"failed_{action}: {exc}"

        if self.config.delete_join_message and join_message_id is not None:
            try:
                await bot.delete_message(chat_id=chat_id, message_id=join_message_id)
            except TelegramError as exc:
                logger.debug("Could not delete join message %s: %s", join_message_id, exc)

        if self.config.announce_in_group:
            username_display = f"@{user.username}" if user.username else "ندارد"
            try:
                alert_text = self.config.group_alert_message.format(
                    user_id=user.id,
                    full_name=full_name or "بدون نام",
                    username=username_display,
                    name_score=f"{name_score:.0%}",
                    photo_distance=photo_distance if photo_distance is not None else "-",
                )
            except (KeyError, ValueError):
                alert_text = self.config.group_alert_message
            try:
                await bot.send_message(chat_id=chat_id, text=alert_text)
            except TelegramError as exc:
                logger.error("Failed to send group alert in chat %s: %s", chat_id, exc)

        return action

    async def _notify_admin_log_chat(self, bot: Bot, incident: JoinIncident) -> None:
        if self.config.log_chat_id is None:
            return

        username_str = f"@{incident.username}" if incident.username else "ندارد"
        bio_str = incident.bio if incident.bio else "ندارد"
        caption = (
            "🚨 <b>گزارش شکار اکانت جعلی (کلاهبردار)</b>\n\n"
            f"🏷 <b>گروه:</b> {html.escape(incident.chat_title)} (<code>{incident.chat_id}</code>)\n"
            f"👤 <b>نام:</b> {html.escape(incident.full_name)}\n"
            f"🆔 <b>آیدی عددی:</b> <code>{incident.user_id}</code>\n"
            f"🔗 <b>یوزرنیم:</b> {html.escape(username_str)}\n"
            f"📝 <b>بیو:</b> {html.escape(bio_str)}\n"
            f"📊 <b>شباهت اسم:</b> {incident.name_score:.0%} "
            f"(هدف: {html.escape(incident.matched_target_name or '-')})\n"
            f"🖼 <b>فاصله هش عکس:</b> {incident.photo_distance} "
            f"(مرجع: {html.escape(incident.matched_photo_name or '-')})\n"
            f"⚡ <b>اقدام:</b> <code>{html.escape(incident.action_taken)}</code>\n"
            f"🕒 <b>زمان (UTC):</b> <code>{html.escape(incident.timestamp_utc)}</code>"
        )

        try:
            if incident.saved_photo_path:
                with open(incident.saved_photo_path, "rb") as photo_fh:
                    await bot.send_photo(
                        chat_id=self.config.log_chat_id,
                        photo=photo_fh,
                        caption=caption,
                        parse_mode=ParseMode.HTML,
                    )
            else:
                await bot.send_message(
                    chat_id=self.config.log_chat_id,
                    text=caption,
                    parse_mode=ParseMode.HTML,
                )
        except TelegramError as exc:
            logger.error("Failed to send incident report to LOG_CHAT_ID: %s", exc)


def _is_admin(config: BotConfig, user: User | None) -> bool:
    return user is not None and user.id in config.admin_user_ids


def register_handlers(
    application: Application[Any, Any, Any, Any, Any, Any],
    service: AntiImpersonationService,
) -> None:
    """Register all Telegram update handlers and scheduled jobs."""

    async def on_chat_member(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        cmu = update.chat_member
        if cmu is None or cmu.chat.type not in {ChatType.GROUP, ChatType.SUPERGROUP}:
            return
        if not is_join_transition(cmu):
            return
        await service.process_join(
            bot=context.bot,
            chat_id=cmu.chat.id,
            chat_title=cmu.chat.title or str(cmu.chat.id),
            user=cmu.new_chat_member.user,
        )

    async def on_new_members_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        chat = update.effective_chat
        if msg is None or chat is None or not msg.new_chat_members:
            return
        if chat.type not in {ChatType.GROUP, ChatType.SUPERGROUP}:
            return
        for member in msg.new_chat_members:
            await service.process_join(
                bot=context.bot,
                chat_id=chat.id,
                chat_title=chat.title or str(chat.id),
                user=member,
                join_message_id=msg.message_id,
            )

    async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        user = update.effective_user
        if msg is None or user is None:
            return
        if not _is_admin(service.config, user):
            await msg.reply_text("این ربات مخصوص محافظت از گروه است.")
            return

        await msg.reply_text(
            "🛡 ربات ضد-جعل فعال است.\n\n"
            "دستورات مدیریت:\n"
            "/status - وضعیت فعلی و آمار\n"
            "/sync - همگام‌سازی خودکار اسم و عکس پروفایل مدیر\n"
            "/logs - مشاهده آخرین کلاهبردارهای شناسایی‌شده\n"
            "/whitelist <user_id> - افزودن کاربر به لیست سفید\n"
            "/unwhitelist <user_id> - حذف کاربر از لیست سفید\n"
            "/unban <user_id> - رفع بن کاربر در گروه فعلی\n"
            "/id - نمایش آیدی عددی شما و چت\n\n"
            "💡 برای افزودن دستی عکس مرجع، یک عکس با کپشن /addphoto در پیوی ربات بفرستید."
        )

    async def cmd_id(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        user = update.effective_user
        chat = update.effective_chat
        if msg is None or user is None or chat is None:
            return
        await msg.reply_text(
            f"👤 Your User ID: `{user.id}`\n💬 Chat ID: `{chat.id}`",
            parse_mode=ParseMode.MARKDOWN,
        )

    async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return

        stats = service.store.get_stats()
        names = ", ".join(service.effective_target_names) or "تنظیم نشده"
        await msg.reply_text(
            f"🛡 <b>وضعیت ربات</b>\n"
            f"• نام‌های محافظت‌شده: {html.escape(names)}\n"
            f"• تعداد عکس مرجع: {len(service.reference_photos)}\n"
            f"• حالت تطبیق: <code>{service.config.match_mode}</code>\n"
            f"• آستانه شباهت اسم: <code>{service.config.name_similarity_threshold:.0%}</code>\n"
            f"• حداکثر فاصله هش عکس: <code>{service.config.photo_hash_max_distance}</code>\n"
            f"• نوع برخورد: <code>{service.config.remove_action}</code>\n"
            f"• کل ورودی‌های بررسی‌شده: {stats['total_checks']}\n"
            f"• کل کلاهبردارهای حذف‌شده: {stats['total_impersonators']}",
            parse_mode=ParseMode.HTML,
        )

    async def cmd_sync(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return
        names, photo_count = await service.sync_target_profiles(context.bot)
        await msg.reply_text(
            f"✅ همگام‌سازی انجام شد.\n"
            f"نام‌های فعال: {', '.join(names) or '-'}\n"
            f"تعداد عکس‌های مرجع: {photo_count}"
        )

    async def cmd_logs(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return

        limit = 5
        if context.args and context.args[0].isdigit():
            limit = max(1, min(20, int(context.args[0])))

        rows = service.store.get_recent_incidents(limit=limit, only_impersonators=True)
        if not rows:
            await msg.reply_text("📭 هنوز هیچ اکانت جعلی ثبت نشده است.")
            return

        lines = ["📋 <b>آخرین کلاهبردارهای شناسایی‌شده:</b>\n"]
        for row in rows:
            username = f"@{row['username']}" if row["username"] else "-"
            lines.append(
                f"• <b>{html.escape(row['full_name'])}</b> "
                f"(<code>{row['user_id']}</code> | {html.escape(username)})\n"
                f"  گروه: {html.escape(row['chat_title'])} | شباهت اسم: {row['name_score']:.0%} | "
                f"فاصله عکس: {row['photo_distance']} | "
                f"اقدام: <code>{html.escape(row['action_taken'])}</code>\n"
                f"  زمان: <code>{html.escape(row['timestamp_utc'])}</code>"
            )
        await msg.reply_text("\n".join(lines), parse_mode=ParseMode.HTML)

    async def cmd_whitelist(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return
        if not context.args:
            await msg.reply_text("استفاده: /whitelist <user_id>")
            return
        try:
            uid = int(context.args[0])
        except ValueError:
            await msg.reply_text("❌ آیدی باید عددی باشد.")
            return
        service.store.add_whitelist(uid)
        await msg.reply_text(
            f"✅ کاربر `{uid}` به لیست سفید اضافه شد.", parse_mode=ParseMode.MARKDOWN
        )

    async def cmd_unwhitelist(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return
        if not context.args:
            await msg.reply_text("استفاده: /unwhitelist <user_id>")
            return
        try:
            uid = int(context.args[0])
        except ValueError:
            await msg.reply_text("❌ آیدی باید عددی باشد.")
            return
        service.store.remove_whitelist(uid)
        await msg.reply_text(f"🗑 کاربر `{uid}` از لیست سفید حذف شد.", parse_mode=ParseMode.MARKDOWN)

    async def cmd_unban(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        chat = update.effective_chat
        if msg is None or chat is None or not _is_admin(service.config, update.effective_user):
            return
        if not context.args:
            await msg.reply_text("استفاده در گروه: /unban <user_id>")
            return
        try:
            uid = int(context.args[0])
        except ValueError:
            await msg.reply_text("❌ آیدی باید عددی باشد.")
            return
        try:
            await context.bot.unban_chat_member(chat_id=chat.id, user_id=uid, only_if_banned=True)
            await msg.reply_text(
                f"✅ کاربر `{uid}` در این چت آن‌بن شد.", parse_mode=ParseMode.MARKDOWN
            )
        except TelegramError as exc:
            await msg.reply_text(f"❌ خطا در آن‌بن: {exc}")

    async def on_addphoto(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not msg.photo or not _is_admin(service.config, update.effective_user):
            return
        caption = (msg.caption or "").strip().lower()
        if not caption.startswith("/addphoto"):
            return

        tg_file = await context.bot.get_file(msg.photo[-1].file_id)
        buf = bytearray()
        await tg_file.download_as_bytearray(buf)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        dest = service.config.reference_photos_dir / f"manual_{stamp}.jpg"
        dest.write_bytes(bytes(buf))
        service.reload_reference_photos()
        await msg.reply_text(
            f"✅ عکس مرجع ذخیره شد ({dest.name}). "
            f"تعداد کل عکس‌های مرجع: {len(service.reference_photos)}"
        )

    application.add_handler(ChatMemberHandler(on_chat_member, ChatMemberHandler.CHAT_MEMBER))
    application.add_handler(
        MessageHandler(filters.StatusUpdate.NEW_CHAT_MEMBERS, on_new_members_message)
    )
    application.add_handler(CommandHandler(["start", "help"], cmd_start))
    application.add_handler(CommandHandler("id", cmd_id))
    application.add_handler(CommandHandler("status", cmd_status))
    application.add_handler(CommandHandler("sync", cmd_sync))
    application.add_handler(CommandHandler("logs", cmd_logs))
    application.add_handler(CommandHandler("whitelist", cmd_whitelist))
    application.add_handler(CommandHandler("unwhitelist", cmd_unwhitelist))
    application.add_handler(CommandHandler("unban", cmd_unban))
    application.add_handler(MessageHandler(filters.PHOTO & filters.ChatType.PRIVATE, on_addphoto))
