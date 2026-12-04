"""Application entrypoint for FathiBotAnti."""

from __future__ import annotations

import argparse
import asyncio
import logging

from telegram import Update
from telegram.ext import Application, ApplicationBuilder

from fathibot.bot import AntiImpersonationService, register_handlers
from fathibot.config import BotConfig
from fathibot.storage import IncidentStore, setup_logging

logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="FathiBotAnti - Telegram anti-impersonation bot"
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to .env configuration file",
    )
    args = parser.parse_args()

    config = BotConfig.from_env(env_file=args.env_file)
    config.ensure_directories()
    setup_logging(config.app_log_path, config.log_level)

    store = IncidentStore(
        db_path=config.db_path,
        jsonl_path=config.jsonl_log_path,
        scammer_photos_dir=config.scammer_photos_dir,
    )
    service = AntiImpersonationService(config=config, store=store)

    async def periodic_sync_loop(application: Application) -> None:
        interval = config.sync_interval_minutes * 60
        while True:
            await asyncio.sleep(interval)
            try:
                await service.sync_target_profiles(application.bot)
            except Exception as exc:
                logger.exception("Periodic target sync failed: %s", exc)

    async def post_init(application: Application) -> None:
        if config.target_user_ids:
            await service.sync_target_profiles(application.bot)
        if config.sync_interval_minutes > 0 and config.target_user_ids:
            application.bot_data["sync_task"] = asyncio.create_task(periodic_sync_loop(application))

    async def post_shutdown(application: Application) -> None:
        task = application.bot_data.get("sync_task")
        if isinstance(task, asyncio.Task) and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    application = (
        ApplicationBuilder()
        .token(config.bot_token)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )
    register_handlers(application, service)

    logger.info(
        "Starting FathiBotAnti (mode=%s, action=%s, targets=%s)",
        config.match_mode,
        config.remove_action,
        sorted(config.target_user_ids),
    )
    application.run_polling(
        allowed_updates=[Update.MESSAGE, Update.CHAT_MEMBER],
        drop_pending_updates=False,
    )


if __name__ == "__main__":
    main()
