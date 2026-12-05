"""Tests for AntiImpersonationService join enforcement, alerts, and deduplication."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from PIL import Image, ImageDraw
from telegram import MessageEntity, Update, User
from telegram.error import BadRequest
from telegram.ext import Application, ExtBot

from fathibot.bot import AntiImpersonationService, register_handlers
from fathibot.config import BotConfig
from fathibot.storage import IncidentStore


def _make_avatar(color_bg: tuple[int, int, int]) -> bytes:
    img = Image.new("RGB", (128, 128), color_bg)
    draw = ImageDraw.Draw(img)
    draw.rectangle([20, 20, 108, 108], fill=(240, 210, 50))
    draw.line([0, 0, 128, 128], fill=(255, 255, 255), width=6)
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=92)
    return buf.getvalue()


async def test_process_join_bans_announces_and_logs(tmp_path: Path) -> None:
    config = BotConfig(
        bot_token="123:test",
        target_user_ids={111},
        admin_user_ids={111},
        log_chat_id=777,
        target_names=["علی فتحی"],
        data_dir=tmp_path / "data",
        logs_dir=tmp_path / "logs",
        group_alert_message=(
            "⚠️ هشدار امنیتی: یک اکانت جعلی/کلاهبردار با نام و عکس پروفایل مدیر "
            "وارد گروه شد و بلافاصله حذف گردید.\nنام: {full_name}"
        ),
    )
    config.ensure_directories()

    avatar_bytes = _make_avatar((30, 80, 190))
    (config.reference_photos_dir / "admin.jpg").write_bytes(avatar_bytes)

    store = IncidentStore(
        db_path=config.db_path,
        jsonl_path=config.jsonl_log_path,
        scammer_photos_dir=config.scammer_photos_dir,
    )
    service = AntiImpersonationService(config=config, store=store)

    # Mock Telegram Bot API
    bot = MagicMock()
    bot.id = 999999
    photo_size = SimpleNamespace(file_id="file_1")
    bot.get_user_profile_photos = AsyncMock(return_value=SimpleNamespace(photos=[[photo_size]]))

    async def fake_download(buf: bytearray) -> None:
        buf.extend(avatar_bytes)

    tg_file = SimpleNamespace(download_as_bytearray=AsyncMock(side_effect=fake_download))
    bot.get_file = AsyncMock(return_value=tg_file)
    bot.get_chat = AsyncMock(return_value=SimpleNamespace(bio="Fake Support"))
    bot.ban_chat_member = AsyncMock()
    bot.send_message = AsyncMock()
    bot.send_photo = AsyncMock()

    scammer = User(
        id=222333, first_name="علي", last_name="فتحي", is_bot=False, username="fake_fathi"
    )

    await service.process_join(
        bot=bot,
        chat_id=-100555,
        chat_title="My Group",
        user=scammer,
    )

    # Announce in the group before banning, then send the photo report to LOG_CHAT_ID.
    bot.ban_chat_member.assert_awaited_once_with(chat_id=-100555, user_id=222333)
    bot.send_message.assert_awaited_once()
    alert = bot.send_message.await_args.kwargs
    assert alert["chat_id"] == -100555
    assert "شناسایی شد" in alert["text"]
    assert "@fake_fathi" in alert["text"]
    (entity,) = alert["entities"]
    assert entity.type == MessageEntity.TEXT_LINK
    assert entity.url == "https://t.me/fake_fathi?profile"
    text = alert["text"].encode("utf-16-le")
    link_text = text[entity.offset * 2 : (entity.offset + entity.length) * 2]
    assert link_text.decode("utf-16-le") == "222333"
    assert [call[0] for call in bot.method_calls if call[0] in {
        "send_message", "ban_chat_member", "send_photo"
    }] == ["send_message", "ban_chat_member", "send_photo"]
    bot.send_photo.assert_awaited_once()
    assert bot.send_photo.await_args.kwargs["chat_id"] == 777

    # Duplicate join within TTL should be ignored
    await service.process_join(
        bot=bot,
        chat_id=-100555,
        chat_title="My Group",
        user=scammer,
    )
    assert bot.ban_chat_member.await_count == 1

    # Verify forensic SQLite record
    incidents = store.get_recent_incidents()
    assert len(incidents) == 1
    assert incidents[0]["user_id"] == 222333
    assert incidents[0]["action_taken"] == "ban"
    assert Path(incidents[0]["saved_photo_path"]).exists()


async def test_whitelisted_target_is_never_banned(tmp_path: Path) -> None:
    config = BotConfig(
        bot_token="123:test",
        target_user_ids={111},
        admin_user_ids={111},
        target_names=["علی فتحی"],
        data_dir=tmp_path / "data",
        logs_dir=tmp_path / "logs",
    )
    config.ensure_directories()
    store = IncidentStore(
        db_path=config.db_path,
        jsonl_path=config.jsonl_log_path,
        scammer_photos_dir=config.scammer_photos_dir,
    )
    service = AntiImpersonationService(config=config, store=store)

    bot = MagicMock()
    bot.id = 999999
    bot.ban_chat_member = AsyncMock()

    real_admin = User(id=111, first_name="علی", last_name="فتحی", is_bot=False)
    await service.process_join(bot=bot, chat_id=-100555, chat_title="My Group", user=real_admin)
    bot.ban_chat_member.assert_not_awaited()


async def test_sync_falls_back_to_group_and_keeps_photos_on_error(tmp_path: Path) -> None:
    config = BotConfig(
        bot_token="123:test",
        target_user_ids={111},
        allowed_group_ids={-100555},
        data_dir=tmp_path / "data",
        logs_dir=tmp_path / "logs",
    )
    config.ensure_directories()
    original = config.reference_photos_dir / "auto_111_0.jpg"
    original.write_bytes(_make_avatar((30, 80, 190)))
    store = IncidentStore(config.db_path, config.jsonl_log_path, config.scammer_photos_dir)
    service = AntiImpersonationService(config, store)
    user = User(id=111, first_name="علی", last_name="فتحی", is_bot=False)

    bot = MagicMock()
    bot.get_chat = AsyncMock(side_effect=BadRequest("Chat not found"))
    bot.get_chat_member = AsyncMock(return_value=SimpleNamespace(status="member", user=user))
    bot.get_user_profile_photos = AsyncMock(
        return_value=SimpleNamespace(photos=[[SimpleNamespace(file_id="photo")]])
    )
    bot.get_file = AsyncMock(side_effect=BadRequest("Temporary download failure"))
    names, count = await service.sync_target_profiles(bot)

    bot.get_chat_member.assert_awaited_once_with(-100555, 111)
    assert names == ["علی فتحی"]
    assert count == 1
    assert original.exists()


async def test_group_messages_use_either_match_and_see_new_profile_photos(tmp_path: Path) -> None:
    config = BotConfig(
        bot_token="123:test",
        target_user_ids={111},
        admin_user_ids={333},
        target_names=["Masoud Fathi"],
        allowed_group_ids={-100555},
        data_dir=tmp_path / "data",
        logs_dir=tmp_path / "logs",
    )
    config.ensure_directories()
    photo = _make_avatar((30, 80, 190))
    (config.reference_photos_dir / "auto_111_0.jpg").write_bytes(photo)
    store = IncidentStore(config.db_path, config.jsonl_log_path, config.scammer_photos_dir)
    service = AntiImpersonationService(config, store)
    bot = MagicMock(spec=ExtBot)
    bot.id = 123
    bot.username = "test_bot"
    bot.defaults = None
    bot.get_chat.return_value = SimpleNamespace(bio=None)
    bot.get_user_profile_photos.return_value = SimpleNamespace(photos=[])

    async def download(buf: bytearray) -> None:
        buf.extend(photo)

    bot.get_file.return_value = SimpleNamespace(download_as_bytearray=download)
    app = Application.builder().bot(bot).updater(None).job_queue(None).build()
    register_handlers(app, service)

    async def message(
        update_id: int, user_id: int, name: str, chat_id: int = -100555, **fields: object
    ) -> None:
        data = {
            "update_id": update_id,
            "message": {
                "message_id": update_id,
                "date": 1700000000,
                "chat": {"id": chat_id, "type": "supergroup", "title": "Test group"},
                "from": {"id": user_id, "first_name": name, "is_bot": False},
                "text": "Test message",
                **fields,
            },
        }
        await app.process_update(Update.de_json(data, bot))

    async with app:
        await message(1, 200, "Masoud F")
        bot.ban_chat_member.assert_not_awaited()

        # A new profile photo must be caught on the very next message.
        bot.get_user_profile_photos.return_value = SimpleNamespace(
            photos=[[SimpleNamespace(file_id="copied-photo")]]
        )
        # /check uses the same policy without acting on the account.
        bot.get_chat_member.return_value = SimpleNamespace(
            user=User(id=200, first_name="Masoud F", is_bot=False)
        )
        await message(
            2, 333, "Moderator", text="/check 200",
            entities=[{"type": "bot_command", "offset": 0, "length": 6}],
        )
        preview = bot.send_message.await_args.kwargs["text"]
        assert "نام: 80%" in preview and "تطبیق عکس کافی است" in preview
        bot.ban_chat_member.assert_not_awaited()
        bot.reset_mock()

        await message(3, 200, "Masoud F", is_topic_message=True, message_thread_id=42)
        await message(4, 200, "Masoud F")  # An update already queued before the ban.
        await message(5, 111, "Masoud Fathi")  # The protected account is exempt.
        await message(6, 202, "Masoud Fathi", chat_id=-100999)  # Monitoring is off here.
        assert bot.get_user_profile_photos.await_count == 1
        assert bot.ban_chat_member.await_count == 1
        alert = bot.send_message.await_args.kwargs
        assert alert["message_thread_id"] == 42
        assert alert["reply_parameters"].message_id == 3
        assert alert["reply_parameters"].allow_sending_without_reply
        (entity,) = alert["entities"]
        assert entity.type == MessageEntity.TEXT_MENTION
        assert entity.user.id == 200
        (photo_incident,) = store.get_recent_incidents()
        assert photo_incident["source"] == "message"
        assert photo_incident["name_score"] == 0.8
        assert photo_incident["name_matched"] == 0
        assert photo_incident["photo_distance"] == 0

        bot.get_user_profile_photos.return_value = SimpleNamespace(photos=[])
        bot.send_message.side_effect = [BadRequest("User privacy restricted"), None]
        await message(7, 201, "Masoud Fathi Support")
        assert not bot.send_message.await_args.kwargs.get("entities")
        assert "201" in bot.send_message.await_args.kwargs["text"]
        assert bot.send_message.await_args.kwargs["reply_parameters"].message_id == 7
        name_incident = store.get_recent_incidents()[0]
        assert name_incident["name_matched"] == 1
        assert name_incident["photo_matched"] == 0
        assert name_incident["action_taken"] == "ban"

    assert [call[0] for call in bot.method_calls if call[0] in {
        "send_message", "ban_chat_member"
    }] == ["send_message", "ban_chat_member", "send_message", "send_message", "ban_chat_member"]
