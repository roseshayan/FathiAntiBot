"""Telegram command and join-update regressions with a simulated Bot API."""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from telegram import Update, User
from telegram.ext import Application, ExtBot

from fathibot.bot import AntiImpersonationService, register_handlers
from fathibot.config import BotConfig
from fathibot.storage import IncidentStore

ADMIN = {"id": 555, "first_name": "Admin", "is_bot": False}
CANDIDATE = {"id": 777, "first_name": "Аli Example Support", "is_bot": False}
PRIVATE = {"id": ADMIN["id"], "type": "private"}
GROUP = {"id": -10022, "type": "supergroup", "title": "Test group"}
OTHER_GROUP = {"id": -10011, "type": "supergroup", "title": "Other group"}


async def test_group_settings_and_names_through_telegram(tmp_path: Path) -> None:
    config = BotConfig(
        bot_token="123:test",
        admin_user_ids={ADMIN["id"]},
        allowed_group_ids={OTHER_GROUP["id"]},
        data_dir=tmp_path / "data",
        logs_dir=tmp_path / "logs",
    )
    config.ensure_directories()
    store = IncidentStore(config.db_path, config.jsonl_log_path, config.scammer_photos_dir)
    store.set_group_override(GROUP["id"], "match_mode", "and")
    store.set_group_override(GROUP["id"], "announce_in_group", False)
    store.set_group_override(GROUP["id"], "remove_action", "kick")
    service = AntiImpersonationService(config, store)
    bot = MagicMock(spec=ExtBot)
    bot.id = 123
    bot.username = "test_bot"
    bot.defaults = None
    bot.get_chat.return_value = SimpleNamespace(type="supergroup", bio=None)
    bot.get_chat_member.return_value = SimpleNamespace(
        status="administrator",
        can_restrict_members=True,
        can_delete_messages=True,
        user=User(**CANDIDATE),
    )
    bot.get_user_profile_photos.return_value = SimpleNamespace(photos=[])
    app = Application.builder().bot(bot).updater(None).job_queue(None).build()
    register_handlers(app, service)

    next_id = 0

    async def dispatch(chat: dict, user: dict, **message_fields: object) -> None:
        nonlocal next_id
        next_id += 1
        payload = {
            "message_id": next_id, "date": 1700000000, "chat": chat, "from": user,
            **message_fields,
        }
        await app.process_update(
            Update.de_json({"update_id": next_id, "message": payload}, bot)
        )

    async def command(text: str, chat: dict = PRIVATE, user: dict = ADMIN) -> str:
        bot.send_message.reset_mock()
        await dispatch(
            chat, user, text=text,
            entities=[{"type": "bot_command", "offset": 0, "length": len(text.split()[0])}],
        )
        return (
            bot.send_message.await_args.kwargs["text"] if bot.send_message.await_count else ""
        )

    async with app:
        assert not service.group_settings(GROUP["id"]).enabled
        assert await command("/group on", GROUP, CANDIDATE) == ""
        assert not service.group_settings(GROUP["id"]).enabled

        assert "دسترسی بن کاربر: دارد" in await command("/group -10022 on")
        await command("/group set delete_join_message on", GROUP)
        assert "معتبر نیست" in await command("/group set name_similarity_threshold nan", GROUP)

        preview = await command("/addname -10022 Ali Example")
        assert "✓" in preview and "Ali Example Support" in preview
        assert "قبلاً" in await command("/addname Аli Example", GROUP)
        await command("/addname Shared Name")
        assert "Shared Name" in await command("/names", OTHER_GROUP)
        assert "Ali Example" not in await command("/names", OTHER_GROUP)
        assert "عکس‌های مرجع: 0" in await command("/status", GROUP)
        assert "پایش: فعال" in await command("/status -10022")
        assert "تطبیق نام کافی است" in await command("/check 777", GROUP)
        bot.ban_chat_member.assert_not_awaited()

        bot.send_message.reset_mock()
        # The membership update reaches the bot before Telegram's join message.
        await app.process_update(
            Update.de_json(
                {
                    "update_id": 100,
                    "chat_member": {
                        "chat": GROUP, "from": CANDIDATE, "date": 1700000000,
                        "old_chat_member": {"status": "left", "user": CANDIDATE},
                        "new_chat_member": {"status": "member", "user": CANDIDATE},
                    },
                },
                bot,
            )
        )
        await dispatch(GROUP, CANDIDATE, new_chat_members=[CANDIDATE])
        bot.ban_chat_member.assert_awaited_once_with(chat_id=GROUP["id"], user_id=CANDIDATE["id"])
        bot.send_message.assert_awaited_once()
        bot.unban_chat_member.assert_not_awaited()
        bot.delete_message.assert_awaited_once_with(chat_id=GROUP["id"], message_id=next_id)
        await dispatch(OTHER_GROUP, CANDIDATE, new_chat_members=[CANDIDATE])
        assert bot.ban_chat_member.await_count == 1
        # A second join message for the same user is a new arrival even within the dedup window.
        await dispatch(GROUP, CANDIDATE, new_chat_members=[CANDIDATE])
        assert bot.ban_chat_member.await_count == 2

        await command("/group -10011 off")
        assert not service.group_settings(OTHER_GROUP["id"]).enabled
        await command("/group reset enabled", OTHER_GROUP)
        assert service.group_settings(OTHER_GROUP["id"]).enabled
        assert "/groups" in await command("/help")

    restarted_store = IncidentStore(
        config.db_path, config.jsonl_log_path, config.scammer_photos_dir
    )
    restarted = AntiImpersonationService(config, restarted_store)
    assert restarted.group_settings(GROUP["id"]).enabled
    assert restarted.group_settings(GROUP["id"]).delete_join_message
    assert restarted.target_names_for(GROUP["id"]) == ["Shared Name", "Ali Example"]
    assert restarted.target_names_for(OTHER_GROUP["id"]) == ["Shared Name"]
    assert restarted_store.get_stats(chat_id=GROUP["id"])["total_impersonators"] == 2
