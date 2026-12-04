"""Tests for AntiImpersonationService join enforcement, alerts, and deduplication."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from PIL import Image, ImageDraw
from telegram import User
from telegram.error import BadRequest

from fathibot.bot import AntiImpersonationService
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
        announce_in_group=True,
        remove_action="ban",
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

    # Should ban immediately, announce in group, and send photo report to LOG_CHAT_ID
    bot.ban_chat_member.assert_awaited_once_with(chat_id=-100555, user_id=222333)
    bot.send_message.assert_awaited_once()
    assert bot.send_message.await_args.kwargs["chat_id"] == -100555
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
