"""Telegram commands for managing group settings and protected names."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from string import Formatter
from typing import TYPE_CHECKING, Any

from telegram import Bot, Message, Update
from telegram.constants import ChatMemberStatus, ChatType
from telegram.error import TelegramError
from telegram.ext import Application, CommandHandler, ContextTypes, filters

from fathibot.config import MATCH_MODES
from fathibot.detector import compute_name_similarity, generate_name_variants, normalize_name

if TYPE_CHECKING:
    from fathibot.bot import AntiImpersonationService

GROUP_TYPES = {ChatType.GROUP, ChatType.SUPERGROUP}
GROUP_USAGE = (
    "در گروه آیدی لازم نیست. در پیوی آیدی گروه را از /id بردارید.\n\n"
    "/group [group_id] on|off\n"
    "/group [group_id] set match_mode and|or|name\n"
    "/group [group_id] set name_similarity_threshold 0.85\n"
    "/group [group_id] set photo_hash_max_distance 10\n"
    "/group [group_id] set remove_action ban|kick\n"
    "/group [group_id] set announce_in_group on|off\n"
    "/group [group_id] set delete_join_message on|off\n"
    "/group [group_id] set group_alert_message <متن با \\n برای خط جدید>\n"
    "/group [group_id] reset <setting>\n"
    "برای برگرداندن وضعیت پایش به .env از reset enabled استفاده کنید."
)
NAME_USAGE = (
    "/addname [group_id] <نام>\n"
    "/delname [group_id] <نام>\n"
    "/names [group_id]\n"
    "/variants [group_id] <نام>\n\n"
    "بدون آیدی، نام در گروه برای همان گروه و در پیوی برای همهٔ گروه‌ها ثبت می‌شود.\n"
    "نام باید دارای حرف یا عدد باشد و حداکثر ۱۲۹ نویسه داشته باشد."
)
GROUP_KEYS = {
    "match_mode", "name_similarity_threshold", "photo_hash_max_distance",
    "remove_action", "announce_in_group", "delete_join_message", "group_alert_message",
}
ALERT_FIELDS = {"user_id", "full_name", "username", "name_score", "photo_distance"}


def _scope(update: Update, args: list[str] | None) -> tuple[int, list[str]]:
    chat = update.effective_chat
    tokens = args or []
    if tokens and tokens[0].startswith("-") and tokens[0][1:].isdecimal():
        chat_id = int(tokens[0])
        if not -(2**52) < chat_id < 0:
            raise ValueError("آیدی عددی گروه معتبر نیست.")
        return chat_id, tokens[1:]
    return (chat.id if chat and chat.type in GROUP_TYPES else 0), tokens


def _setting_value(key: str, raw: str) -> str | int | float | bool:
    value = raw.lower()
    if key == "match_mode" and value in MATCH_MODES:
        return value
    if key == "remove_action" and value in {"ban", "kick"}:
        return value
    if key in {"announce_in_group", "delete_join_message"} and value in {"on", "off"}:
        return value == "on"
    if key == "name_similarity_threshold" and 0 <= float(value) <= 1:
        return float(value)
    if key == "photo_hash_max_distance" and 0 <= int(value) <= 64:
        return int(value)
    if key == "group_alert_message" and 0 < len(raw) <= 1000:
        template = raw.replace("\\n", "\n")
        for _, field, spec, conversion in Formatter().parse(template):
            if field is not None and (field not in ALERT_FIELDS or spec or conversion):
                raise ValueError
        return template
    raise ValueError


async def _reply_lines(msg: Message, lines: list[str]) -> None:
    batch = ""
    for line in lines:
        if batch and len(batch) + len(line) > 1800:
            await msg.reply_text(batch)
            batch = ""
        batch = f"{batch}\n{line}" if batch else line
    if batch:
        await msg.reply_text(batch)


async def _group_permissions(bot: Bot, chat_id: int) -> list[str]:
    try:
        member = await bot.get_chat_member(chat_id, bot.id)
    except TelegramError:
        return [
            "تلگرام وضعیت ربات را در این گروه نشان نداد. آیدی و عضویت ربات را بررسی کنید."
        ]
    if member.status != ChatMemberStatus.ADMINISTRATOR:
        return ["ربات در این گروه دسترسی ادمین ندارد."]
    restrict = "دارد" if getattr(member, "can_restrict_members", False) else "ندارد"
    delete = "دارد" if getattr(member, "can_delete_messages", False) else "ندارد"
    return [f"دسترسی بن کاربر: {restrict}", f"دسترسی حذف پیام: {delete}"]


def register_management_handlers(
    application: Application[Any, Any, Any, Any, Any, Any],
    service: AntiImpersonationService,
) -> None:
    async def cmd_group(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        chat = update.effective_chat
        if msg is None or chat is None:
            return
        try:
            chat_id, args = _scope(update, context.args)
        except ValueError as exc:
            await msg.reply_text(str(exc))
            return
        if not chat_id or not args:
            await msg.reply_text(GROUP_USAGE)
            return

        match args:
            case ["on"] | ["off"]:
                enabled = args == ["on"]
                if enabled and chat_id != chat.id:
                    try:
                        target = await context.bot.get_chat(chat_id)
                    except TelegramError:
                        await msg.reply_text(
                            "تلگرام گروه را در دسترس ربات قرار نداد. آیدی را بررسی کنید."
                        )
                        return
                    if target.type not in GROUP_TYPES:
                        await msg.reply_text("این آیدی متعلق به گروه یا سوپرگروه نیست.")
                        return
                service.store.set_group_override(chat_id, "enabled", enabled)
                state = "فعال شد" if enabled else "متوقف شد"
                lines = [f"پایش گروه {chat_id} {state}."]
                if enabled:
                    lines.extend(await _group_permissions(context.bot, chat_id))
                await _reply_lines(msg, lines)
            case ["reset", key] if key in GROUP_KEYS or key == "enabled":
                service.store.reset_group_override(chat_id, key)
                await msg.reply_text(f"تنظیم {key} در گروه {chat_id} از .env خوانده می‌شود.")
            case ["set", key, *values] if key in GROUP_KEYS and values:
                try:
                    value = _setting_value(key, " ".join(values))
                except ValueError:
                    await msg.reply_text(f"مقدار {key} معتبر نیست. راهنما در /group")
                    return
                service.store.set_group_override(chat_id, key, value)
                await msg.reply_text(f"تنظیم {key} برای گروه {chat_id} ذخیره شد.")
            case _:
                await msg.reply_text(GROUP_USAGE)

    async def cmd_groups(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None:
            return
        lines = ["گروه‌های ثبت‌شده یا تنظیم‌شده در .env"]
        for chat_id in sorted(service.known_group_ids()):
            state = "فعال" if service.group_settings(chat_id).enabled else "غیرفعال"
            lines.append(f"{chat_id} · {state}")
        if not service.config.allowed_group_ids:
            lines.append("پایش گروه‌های دیگر طبق پیش‌فرض .env فعال است.")
        await _reply_lines(msg, lines)

    async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None:
            return
        try:
            chat_id, args = _scope(update, context.args)
        except ValueError as exc:
            await msg.reply_text(str(exc))
            return
        if args:
            await msg.reply_text("/status [group_id]")
            return
        settings = service.group_settings(chat_id)
        photo_count = len(service.reference_photos)
        names = service.target_names_for(chat_id) if chat_id else service.effective_target_names
        heading = f"وضعیت گروه {chat_id}" if chat_id else "پیش‌فرض‌های ربات"
        lines = [
            heading,
            f"نام‌های محافظت‌شده: {len(names)} · /names",
            f"عکس‌های مرجع: {photo_count}",
            f"حالت تشخیص: {settings.match_mode}",
            f"آستانه شباهت نام: {settings.name_similarity_threshold:.0%}",
            f"حداکثر فاصله هش عکس: {settings.photo_hash_max_distance}",
            f"اقدام: {settings.remove_action}",
            f"هشدار گروه: {'روشن' if settings.announce_in_group else 'خاموش'}",
            f"حذف پیام ورود: {'روشن' if settings.delete_join_message else 'خاموش'}",
        ]
        if chat_id:
            lines.insert(1, f"پایش: {'فعال' if settings.enabled else 'غیرفعال'}")
            lines.extend(await _group_permissions(context.bot, chat_id))
        if not names and settings.match_mode in {"and", "name"}:
            lines.append("نام مرجع موجود نیست. از /addname یا /sync استفاده کنید.")
        if not photo_count and settings.match_mode == "and":
            lines.append("برای حالت and عکس مرجع لازم است. از /sync یا /addphoto استفاده کنید.")
        stats = service.store.get_stats(chat_id or None)
        lines.append(
            f"کل ورودهای بررسی‌شده: {stats['total_checks']} · "
            f"کل موارد مشکوک: {stats['total_impersonators']}"
        )
        await _reply_lines(msg, lines)

    async def cmd_names(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        if msg is None:
            return
        try:
            chat_id, args = _scope(update, context.args)
        except ValueError as exc:
            await msg.reply_text(str(exc))
            return
        if args:
            await msg.reply_text(NAME_USAGE)
            return
        names = service.effective_target_names
        lines = ["نام‌های مشترک", *(names or ["هنوز نامی ثبت نشده است."])]
        if chat_id:
            lines.extend([f"نام‌های گروه {chat_id}", *service.store.get_protected_names(chat_id)])
        await _reply_lines(msg, lines)

    def name_command(
        operation: str,
    ) -> Callable[[Update, ContextTypes.DEFAULT_TYPE], Awaitable[None]]:
        async def handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
            msg = update.effective_message
            if msg is None:
                return
            try:
                chat_id, args = _scope(update, context.args)
            except ValueError as exc:
                await msg.reply_text(str(exc))
                return
            name = " ".join(args)
            normalized = normalize_name(name)
            if not normalized or len(name) > 129:
                await msg.reply_text(NAME_USAGE)
                return
            scope = f"گروه {chat_id}" if chat_id else "همهٔ گروه‌ها"

            if operation == "delname":
                removed = service.store.remove_protected_name(chat_id, normalized)
                status = "حذف شد" if removed else "در فهرست دستی پیدا نشد"
                await msg.reply_text(f"نام «{name}» برای {scope} {status}.")
                return
            if operation == "addname":
                added = service.store.add_protected_name(chat_id, normalized, name)
                if not added:
                    await msg.reply_text(f"نام «{name}» قبلاً برای {scope} ثبت شده است.")
                    return
                heading = f"نام «{name}» برای {scope} ثبت شد."
            else:
                heading = f"نمونه‌های شبیه «{name}»"

            threshold = service.group_settings(chat_id).name_similarity_threshold
            lines = [heading, f"آستانهٔ شباهت نام: {threshold:.0%}"]
            for variant in generate_name_variants(name):
                score = compute_name_similarity(variant, name)
                lines.append(f"{'✓' if score >= threshold else '·'} {score:.1%} · {variant}")
            await _reply_lines(msg, lines)

        return handler

    async def cmd_check(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        msg = update.effective_message
        chat = update.effective_chat
        if msg is None or chat is None:
            return
        args = context.args or []
        reply = msg.reply_to_message
        usage = "در گروه به پیام حساب پاسخ دهید و /check بزنید یا از /check <user_id> استفاده کنید."
        if chat.type not in GROUP_TYPES or len(args) > 1:
            await msg.reply_text(usage)
            return
        if args:
            try:
                user_id = int(args[0])
                if not 0 < user_id < 2**52:
                    raise ValueError
            except ValueError:
                await msg.reply_text("آیدی عددی حساب معتبر نیست.")
                return
            try:
                member = await context.bot.get_chat_member(chat.id, user_id)
            except TelegramError:
                await msg.reply_text("تلگرام اطلاعات این حساب را در گروه به ربات نداد.")
                return
            user = member.user
        elif reply and reply.from_user and not reply.sender_chat:
            user = reply.from_user
        else:
            await msg.reply_text(usage)
            return

        settings = service.group_settings(chat.id)
        result, photos = await service.evaluate_user(
            context.bot, user, settings, service.target_names_for(chat.id)
        )
        if not settings.enabled:
            outcome = "پایش گروه خاموش است."
        elif user.is_bot or user.id in service.effective_whitelist:
            outcome = "این حساب از بررسی خودکار ورود معاف است."
        elif result.is_impersonator:
            outcome = (
                f"طبق تنظیم فعلی در زمان ورود برای اقدام {settings.remove_action} انتخاب می‌شود."
            )
        else:
            outcome = "طبق تنظیم فعلی تطبیق کافی برای حذف وجود ندارد."
        name = result.name_result
        photo = result.photo_result
        await msg.reply_text(
            f"بررسی آزمایشی حساب {user.id} · حالت {settings.match_mode}\n"
            f"نام: {name.score:.0%} · مرجع: {name.matched_target or 'ندارد'} · "
            f"{'مطابق' if name.matched else 'زیر آستانه'}\n"
            f"عکس‌های قابل خواندن: {len(photos)} · عکس‌های مرجع: {len(service.reference_photos)}\n"
            f"فاصله هش عکس: {photo.distance if photo.distance is not None else 'ناموجود'} · "
            f"{'مطابق' if photo.matched else 'بدون تطبیق'}\n"
            f"{outcome}"
        )

    admin = (
        filters.User(user_id=service.config.admin_user_ids)
        & ~filters.SenderChat.ALL
        & (filters.ChatType.PRIVATE | filters.ChatType.GROUPS)
    )
    for command, handler in [
        ("group", cmd_group),
        ("groups", cmd_groups),
        ("status", cmd_status),
        ("names", cmd_names),
        ("addname", name_command("addname")),
        ("delname", name_command("delname")),
        ("variants", name_command("variants")),
        ("check", cmd_check),
    ]:
        application.add_handler(CommandHandler(command, handler, filters=admin))
