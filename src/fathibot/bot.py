"""Telegram bot handlers, target profile syncing, and anti-impersonation enforcement."""

from __future__ import annotations

import asyncio
import html
import logging
import re
import time
from collections import OrderedDict
from dataclasses import dataclass, fields, replace
from datetime import UTC, datetime
from typing import Any, Literal

from telegram import (
    Bot,
    ChatFullInfo,
    ChatMember,
    ChatMemberUpdated,
    LinkPreviewOptions,
    MessageEntity,
    ReplyParameters,
    Update,
    User,
)
from telegram.constants import ChatMemberStatus, ParseMode
from telegram.error import BadRequest, TelegramError
from telegram.ext import (
    Application,
    ChatMemberHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from fathibot.config import DEFAULT_ALERT_MESSAGE, BotConfig, GroupSettings, pre_ban_alert_template
from fathibot.detector import (
    DetectionResult,
    ReferencePhoto,
    evaluate_impersonation,
    load_reference_photos,
    normalize_name,
)
from fathibot.management import GROUP_TYPES, register_management_handlers
from fathibot.storage import IncidentStore, JoinIncident

logger = logging.getLogger(__name__)
GROUP_SETTING_FIELDS = {field.name for field in fields(GroupSettings)}
RECENT_ACTIVITY_SECONDS = 30


def build_full_name(user: User | ChatFullInfo) -> str:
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


@dataclass(slots=True)
class RecentJoin:
    timestamp: float
    event_time: datetime | None
    member_update_id: int | None
    message_id: int | None
    delete_join_message: bool = False

    def matches(
        self, event_time: datetime | None, member_update_id: int | None, message_id: int | None
    ) -> bool:
        if member_update_id is not None and self.member_update_id is not None:
            return self.member_update_id == member_update_id
        if message_id is not None and self.message_id is not None:
            return self.message_id == message_id
        return self.event_time == event_time


class AntiImpersonationService:
    """Stateful service coordinating detection, syncing, enforcement, and logging."""

    def __init__(self, config: BotConfig, store: IncidentStore) -> None:
        self.config = config
        self.store = store
        self.synced_names: dict[int, str] = {}
        self.reference_photos: list[ReferencePhoto] = []
        self._recent_joins: dict[tuple[int, int], RecentJoin] = {}
        self._recent_bans: dict[tuple[int, int], float] = {}
        self._photo_cache: OrderedDict[str, bytes] = OrderedDict()
        self._sync_lock = asyncio.Lock()
        self.reload_reference_photos()

    @property
    def effective_target_names(self) -> list[str]:
        names = [*self.config.target_names, *self.synced_names.values()]
        names.extend(self.store.get_protected_names())
        return list(dict.fromkeys(name.strip() for name in names if name.strip()))

    def target_names_for(self, chat_id: int) -> list[str]:
        names = self.effective_target_names + self.store.get_protected_names(chat_id)
        return list(dict.fromkeys(names))

    def group_settings(self, chat_id: int) -> GroupSettings:
        overrides = {
            key: value
            for key, value in self.store.get_group_overrides(chat_id).items()
            if key in GROUP_SETTING_FIELDS
        }
        return replace(self.config.group_defaults(chat_id), **overrides)

    def known_group_ids(self) -> set[int]:
        return self.config.allowed_group_ids | self.store.get_group_ids()

    @property
    def effective_whitelist(self) -> set[int]:
        return self.config.all_whitelisted_ids | self.store.get_whitelist()

    def reload_reference_photos(self) -> None:
        self.reference_photos = load_reference_photos(self.config.reference_photos_dir)
        logger.info("Loaded %d reference photo(s)", len(self.reference_photos))

    def _prune_recent_activity(self) -> float:
        now = time.monotonic()
        cutoff = now - RECENT_ACTIVITY_SECONDS
        expired = [
            key for key, join in self._recent_joins.items() if join.timestamp < cutoff
        ]
        for key in expired:
            del self._recent_joins[key]
        self._recent_bans = {
            key: timestamp for key, timestamp in self._recent_bans.items() if timestamp >= cutoff
        }
        return now

    async def _get_target_profile(
        self, bot: Bot, target_id: int, chat_ids: list[int]
    ) -> User | ChatFullInfo | None:
        try:
            return await bot.get_chat(target_id)
        except TelegramError:
            # The private chat may be unknown to Telegram until the user starts the bot.
            for chat_id in chat_ids:
                try:
                    member = await bot.get_chat_member(chat_id, target_id)
                except TelegramError:
                    continue
                if is_member_present(member):
                    return member.user
        logger.warning("Could not read the display name for protected user %s", target_id)
        return None

    async def sync_target_profiles(
        self, bot: Bot, chat_id: int | None = None
    ) -> tuple[list[str], int]:
        """Fetch latest display names and profile photos for all TARGET_USER_IDS."""
        group_ids = sorted(
            group_id
            for group_id in self.known_group_ids()
            if self.group_settings(group_id).enabled
        )
        if chat_id is not None:
            group_ids = [chat_id, *(gid for gid in group_ids if gid != chat_id)]
        async with self._sync_lock:
            for target_id in sorted(self.config.target_user_ids):
                profile = await self._get_target_profile(bot, target_id, group_ids)
                if profile is not None:
                    full_name = build_full_name(profile)
                    if full_name:
                        self.synced_names[target_id] = full_name
                    username = (profile.username or "").lower()
                    if username and username not in self.config.target_usernames:
                        self.config.target_usernames.append(username)
                await self._sync_reference_photos(bot, target_id)

            self.reload_reference_photos()
            logger.info(
                "Target sync complete: names=%s, total_ref_photos=%d",
                self.effective_target_names,
                len(self.reference_photos),
            )
            return self.effective_target_names, len(self.reference_photos)

    async def _sync_reference_photos(self, bot: Bot, target_id: int) -> None:
        try:
            photos = await bot.get_user_profile_photos(target_id, limit=5)
            downloaded = [
                await self._download_photo(bot, sizes[-1].file_id)
                for sizes in photos.photos
                if sizes
            ]
        except TelegramError as exc:
            logger.warning("Failed to fetch target user %s photos: %s", target_id, exc)
            return

        prefix = f"auto_{target_id}_"
        directory = self.config.reference_photos_dir
        existing = set(directory.glob(f"{prefix}*.jpg"))
        for idx, raw_bytes in enumerate(downloaded):
            path = directory / f"{prefix}{idx}.jpg"
            path.write_bytes(raw_bytes)
            existing.discard(path)
        for path in existing:
            path.unlink(missing_ok=True)
        if not downloaded:
            logger.warning("Telegram returned no visible profile photos for target %s", target_id)

    async def _download_photo(self, bot: Bot, file_id: str) -> bytes:
        # Re-read the user's current photo list on each check. Only file content is cached.
        if file_id in self._photo_cache:
            self._photo_cache.move_to_end(file_id)
            return self._photo_cache[file_id]
        tg_file = await bot.get_file(file_id)
        buf = bytearray()
        await tg_file.download_as_bytearray(buf)
        content = bytes(buf)
        if len(content) <= 256 * 1024:
            self._photo_cache[file_id] = content
            if len(self._photo_cache) > 64:
                self._photo_cache.popitem(last=False)
        return content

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
                raw_photos.append(await self._download_photo(bot, sizes[-1].file_id))
            except TelegramError as exc:
                logger.debug("Could not download photo for user %s: %s", user_id, exc)
        return raw_photos

    async def evaluate_user(
        self, bot: Bot, user: User, settings: GroupSettings, target_names: list[str]
    ) -> tuple[DetectionResult, list[bytes]]:
        candidate_photos = await self._download_user_photos(bot, user.id)
        result = evaluate_impersonation(
            candidate_name=build_full_name(user),
            candidate_photos=candidate_photos,
            target_names=target_names,
            reference_photos=self.reference_photos,
            name_threshold=settings.name_similarity_threshold,
            photo_max_distance=settings.photo_hash_max_distance,
            match_mode="or",
        )
        return result, candidate_photos

    async def _fetch_user_bio(self, bot: Bot, user_id: int) -> str | None:
        try:
            chat_info = await bot.get_chat(user_id)
            return chat_info.bio
        except TelegramError:
            return None

    def _monitoring_settings(self, chat_id: int, user: User) -> GroupSettings | None:
        if user.is_bot or user.id in self.effective_whitelist:
            return None
        settings = self.group_settings(chat_id)
        return settings if settings.enabled else None

    async def process_join(
        self,
        bot: Bot,
        chat_id: int,
        chat_title: str,
        user: User,
        join_message_id: int | None = None,
        *,
        event_time: datetime | None = None,
        member_update_id: int | None = None,
    ) -> None:
        """Evaluate a newly joined user and enforce removal + logging if impersonator."""
        settings = self._monitoring_settings(chat_id, user)
        if settings is None:
            return

        now = self._prune_recent_activity()
        join_key = (chat_id, user.id)
        recent_join = self._recent_joins.get(join_key)
        if recent_join is not None and recent_join.matches(
            event_time, member_update_id, join_message_id
        ):
            if member_update_id is not None:
                recent_join.member_update_id = member_update_id
            if join_message_id is not None:
                recent_join.message_id = join_message_id
            if recent_join.delete_join_message and join_message_id is not None:
                await self._delete_join_message(bot, chat_id, join_message_id)
                recent_join.delete_join_message = False
            return

        recent_join = RecentJoin(now, event_time, member_update_id, join_message_id)
        self._recent_joins[join_key] = recent_join
        self._recent_bans.pop(join_key, None)
        banned = await self._process_activity(bot, chat_id, chat_title, user, settings, "join")
        if banned and settings.delete_join_message:
            if join_message_id is None:
                recent_join.delete_join_message = True
            else:
                await self._delete_join_message(bot, chat_id, join_message_id)

    async def process_message(
        self,
        bot: Bot,
        chat_id: int,
        chat_title: str,
        user: User,
        thread_id: int | None = None,
        *,
        message_id: int | None = None,
    ) -> None:
        """Check the sender of a new message in a monitored group."""
        settings = self._monitoring_settings(chat_id, user)
        if settings is None:
            return
        self._prune_recent_activity()
        if (chat_id, user.id) not in self._recent_bans:
            await self._process_activity(
                bot,
                chat_id,
                chat_title,
                user,
                settings,
                "message",
                thread_id=thread_id,
                reply_to_message_id=message_id,
            )

    async def _process_activity(
        self,
        bot: Bot,
        chat_id: int,
        chat_title: str,
        user: User,
        settings: GroupSettings,
        source: Literal["join", "message"],
        *,
        thread_id: int | None = None,
        reply_to_message_id: int | None = None,
    ) -> bool:
        target_names = self.target_names_for(chat_id)
        if not target_names and not self.reference_photos:
            if source == "join":
                logger.warning("Join skipped | chat=%s | no protected names or photos", chat_id)
            return False

        full_name = build_full_name(user)
        result, candidate_photos = await self.evaluate_user(bot, user, settings, target_names)
        if source == "message" and not result.is_impersonator:
            return False

        saved_photo_path: str | None = None
        action_taken = "allowed"

        if result.is_impersonator:
            action_taken = await self._warn_and_ban(
                bot=bot,
                chat_id=chat_id,
                user=user,
                full_name=full_name,
                alert_template=settings.group_alert_message,
                result=result,
                thread_id=thread_id,
                reply_to_message_id=reply_to_message_id,
            )
            if action_taken == "ban":
                self._recent_bans[chat_id, user.id] = time.monotonic()
            if candidate_photos:
                try:
                    saved_path = self.store.save_scammer_photo(user.id, candidate_photos[0])
                    saved_photo_path = str(saved_path)
                except OSError:
                    logger.exception("Could not save profile photo for user %s", user.id)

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
            bio=await self._fetch_user_bio(bot, user.id),
            name_score=result.name_result.score,
            name_matched=result.name_result.matched,
            matched_target_name=result.name_result.matched_target,
            photo_distance=result.photo_result.distance,
            photo_matched=result.photo_result.matched,
            matched_photo_name=result.photo_result.matched_reference,
            is_impersonator=result.is_impersonator,
            action_taken=action_taken,
            saved_photo_path=saved_photo_path,
            source=source,
        )
        self.store.record_event(incident)

        if result.is_impersonator:
            logger.warning(
                "Impersonator detected | action=%s | source=%s | chat=%s (%s) | user=%s (@%s) | "
                "name='%s' (score=%.2f) | photo_dist=%s",
                action_taken.upper(),
                source,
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
                "Join allowed | chat=%s | user=%s | name='%s' (score=%.2f) | "
                "photo_dist=%s | visible_photos=%s | reference_photos=%s",
                chat_id,
                user.id,
                full_name,
                result.name_result.score,
                result.photo_result.distance,
                len(candidate_photos),
                len(self.reference_photos),
            )
        return action_taken == "ban"

    async def unban_user(self, bot: Bot, chat_id: int, user_id: int) -> None:
        await bot.unban_chat_member(chat_id=chat_id, user_id=user_id, only_if_banned=True)
        self._recent_bans.pop((chat_id, user_id), None)

    @staticmethod
    async def _delete_join_message(bot: Bot, chat_id: int, message_id: int) -> None:
        try:
            await bot.delete_message(chat_id=chat_id, message_id=message_id)
        except TelegramError as exc:
            logger.debug("Could not delete join message %s: %s", message_id, exc)

    @staticmethod
    async def _send_group_alert(
        bot: Bot,
        chat_id: int,
        user: User,
        alert_text: str,
        thread_id: int | None,
        reply_to_message_id: int | None,
    ) -> None:
        user_id = str(user.id)
        id_match = re.search(rf"(?<!\w){user_id}(?!\w)", alert_text)
        if id_match is None:
            alert_text += f"\n🆔 آیدی عددی: {user_id}"
            id_offset = len(alert_text) - len(user_id)
        else:
            id_offset = id_match.start()

        if user.username:
            handle = f"@{user.username}"
            if not re.search(rf"{re.escape(handle)}(?!\w)", alert_text, re.IGNORECASE):
                alert_text += f"\n🔗 یوزرنیم: {handle}"
            entity = MessageEntity(
                MessageEntity.TEXT_LINK,
                id_offset,
                len(user_id),
                url=f"https://t.me/{user.username}?profile",
            )
        else:
            entity = MessageEntity(MessageEntity.TEXT_MENTION, id_offset, len(user_id), user=user)

        entities = MessageEntity.adjust_message_entities_to_utf_16(alert_text, [entity])
        reply = (
            ReplyParameters(message_id=reply_to_message_id, allow_sending_without_reply=True)
            if reply_to_message_id is not None
            else None
        )
        preview = LinkPreviewOptions(is_disabled=True)
        try:
            await bot.send_message(
                chat_id=chat_id,
                text=alert_text,
                entities=entities,
                link_preview_options=preview,
                message_thread_id=thread_id,
                reply_parameters=reply,
            )
        except BadRequest as exc:
            # Telegram may reject mentions of users with restricted privacy.
            logger.info("Retrying group alert without a profile link in chat %s: %s", chat_id, exc)
            await bot.send_message(
                chat_id=chat_id,
                text=alert_text,
                link_preview_options=preview,
                message_thread_id=thread_id,
                reply_parameters=reply,
            )

    async def _warn_and_ban(
        self,
        bot: Bot,
        chat_id: int,
        user: User,
        full_name: str,
        alert_template: str,
        result: DetectionResult,
        thread_id: int | None,
        reply_to_message_id: int | None,
    ) -> str:
        """Post the warning before attempting the permanent ban."""
        distance = result.photo_result.distance
        placeholders = {
            "user_id": user.id,
            "full_name": full_name or "بدون نام",
            "username": f"@{user.username}" if user.username else "ندارد",
            "name_score": f"{result.name_result.score:.0%}",
            "photo_distance": distance if distance is not None else "-",
        }
        try:
            alert_text = pre_ban_alert_template(alert_template).format(**placeholders)
        except (AttributeError, IndexError, KeyError, ValueError):
            alert_text = DEFAULT_ALERT_MESSAGE.format(**placeholders)
        try:
            await self._send_group_alert(
                bot, chat_id, user, alert_text, thread_id, reply_to_message_id
            )
        except TelegramError as exc:
            logger.error("Failed to send group alert in chat %s: %s", chat_id, exc)

        try:
            await bot.ban_chat_member(chat_id=chat_id, user_id=user.id)
        except TelegramError as exc:
            logger.error("Failed to ban user %s in chat %s: %s", user.id, chat_id, exc)
            return f"failed_ban: {exc}"
        return "ban"

    async def _notify_admin_log_chat(self, bot: Bot, incident: JoinIncident) -> None:
        if self.config.log_chat_id is None:
            return

        username_str = f"@{incident.username}" if incident.username else "ندارد"
        bio_str = incident.bio if incident.bio else "ندارد"
        source = "پیام" if incident.source == "message" else "ورود"
        caption = (
            "🚨 <b>گزارش شکار اکانت جعلی (کلاهبردار)</b>\n\n"
            f"🏷 <b>گروه:</b> {html.escape(incident.chat_title)} (<code>{incident.chat_id}</code>)\n"
            f"🔎 <b>زمان بررسی:</b> هنگام {source}\n"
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
        if cmu is None or cmu.chat.type not in GROUP_TYPES:
            return
        if not is_join_transition(cmu):
            return
        await service.process_join(
            bot=context.bot,
            chat_id=cmu.chat.id,
            chat_title=cmu.chat.title or str(cmu.chat.id),
            user=cmu.new_chat_member.user,
            event_time=cmu.date,
            member_update_id=update.update_id,
        )

    async def on_new_members_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        chat = update.effective_chat
        if msg is None or chat is None or not msg.new_chat_members:
            return
        if chat.type not in GROUP_TYPES:
            return
        for member in msg.new_chat_members:
            await service.process_join(
                bot=context.bot,
                chat_id=chat.id,
                chat_title=chat.title or str(chat.id),
                user=member,
                join_message_id=msg.message_id,
                event_time=msg.date,
            )

    async def on_group_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.message
        if msg is None or msg.from_user is None:
            return
        await service.process_message(
            bot=context.bot,
            chat_id=msg.chat.id,
            chat_title=msg.chat.title or str(msg.chat.id),
            user=msg.from_user,
            thread_id=msg.message_thread_id if msg.is_topic_message else None,
            message_id=msg.message_id,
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
            "/status - وضعیت پایش، دسترسی‌ها و مراجع تشخیص\n"
            "/groups - گروه‌های ثبت‌شده\n"
            "/group - راهنمای فعال‌سازی و تنظیم هر گروه\n"
            "/addname، /delname، /names - مدیریت نام‌های محافظت‌شده\n"
            "/variants <نام> - نمایش نمونه‌های مشابه\n"
            "/check <user_id> - بررسی آزمایشی حساب در گروه\n"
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

    async def cmd_sync(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None or not _is_admin(service.config, update.effective_user):
            return
        chat = update.effective_chat
        group_id = chat.id if chat and chat.type in GROUP_TYPES else None
        names, photo_count = await service.sync_target_profiles(context.bot, chat_id=group_id)
        await msg.reply_text(
            f"همگام‌سازی انجام شد.\n"
            f"تعداد نام‌های مشترک: {len(names)} · /names\n"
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
            source = "پیام" if row["source"] == "message" else "ورود"
            lines.append(
                f"• <b>{html.escape(row['full_name'])}</b> "
                f"(<code>{row['user_id']}</code> | {html.escape(username)})\n"
                f"  گروه: {html.escape(row['chat_title'])} | هنگام {source} | "
                f"شباهت اسم: {row['name_score']:.0%} | "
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
            await service.unban_user(context.bot, chat.id, uid)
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
    register_management_handlers(application, service)
    application.add_handler(CommandHandler("sync", cmd_sync))
    application.add_handler(CommandHandler("logs", cmd_logs))
    application.add_handler(CommandHandler("whitelist", cmd_whitelist))
    application.add_handler(CommandHandler("unwhitelist", cmd_unwhitelist))
    application.add_handler(CommandHandler("unban", cmd_unban))
    application.add_handler(MessageHandler(filters.PHOTO & filters.ChatType.PRIVATE, on_addphoto))
    application.add_handler(
        MessageHandler(
            filters.UpdateType.MESSAGE
            & filters.ChatType.GROUPS
            & ~filters.StatusUpdate.ALL
            & ~filters.SenderChat.ALL,
            on_group_message,
        ),
        group=1,
    )
