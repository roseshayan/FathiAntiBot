"""Configuration management for FathiBotAnti."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_ALERT_MESSAGE = (
    "⚠️ هشدار امنیتی: حسابی مشابه یکی از پروفایل‌های محافظت‌شده از گروه حذف شد.\n"
    "👤 نام: {full_name}\n"
    "🆔 آیدی عددی: {user_id}\n"
    "🚫 لطفاً به هیچ پیام خصوصی (PV) از طرف اکانت‌های مشابه اعتماد نکنید!"
)
MATCH_MODES = {"and", "or", "name"}


@dataclass(frozen=True, slots=True)
class GroupSettings:
    enabled: bool
    match_mode: str
    name_similarity_threshold: float
    photo_hash_max_distance: int
    remove_action: str
    delete_join_message: bool
    announce_in_group: bool
    group_alert_message: str


def _parse_int_set(raw: str | None) -> set[int]:
    if not raw:
        return set()
    result: set[int] = set()
    for part in raw.split(","):
        cleaned = part.strip()
        if cleaned:
            result.add(int(cleaned))
    return result


def _parse_str_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(slots=True)
class BotConfig:
    """Runtime settings loaded from environment variables."""

    bot_token: str
    target_user_ids: set[int] = field(default_factory=set)
    admin_user_ids: set[int] = field(default_factory=set)
    whitelist_user_ids: set[int] = field(default_factory=set)
    allowed_group_ids: set[int] = field(default_factory=set)
    log_chat_id: int | None = None

    target_names: list[str] = field(default_factory=list)
    target_usernames: list[str] = field(default_factory=list)
    name_similarity_threshold: float = 0.85
    photo_hash_max_distance: int = 10
    match_mode: str = "and"

    remove_action: str = "ban"
    delete_join_message: bool = False
    announce_in_group: bool = True
    group_alert_message: str = DEFAULT_ALERT_MESSAGE

    data_dir: Path = field(default_factory=lambda: Path("data"))
    logs_dir: Path = field(default_factory=lambda: Path("logs"))
    log_level: str = "INFO"
    sync_interval_minutes: int = 60

    @property
    def reference_photos_dir(self) -> Path:
        return self.data_dir / "reference_photos"

    @property
    def scammer_photos_dir(self) -> Path:
        return self.logs_dir / "scammer_photos"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "incidents.db"

    @property
    def jsonl_log_path(self) -> Path:
        return self.logs_dir / "incidents.jsonl"

    @property
    def app_log_path(self) -> Path:
        return self.logs_dir / "bot.log"

    @property
    def all_whitelisted_ids(self) -> set[int]:
        return self.target_user_ids | self.admin_user_ids | self.whitelist_user_ids

    def group_defaults(self, chat_id: int) -> GroupSettings:
        return GroupSettings(
            enabled=not self.allowed_group_ids or chat_id in self.allowed_group_ids,
            match_mode=self.match_mode,
            name_similarity_threshold=self.name_similarity_threshold,
            photo_hash_max_distance=self.photo_hash_max_distance,
            remove_action=self.remove_action,
            delete_join_message=self.delete_join_message,
            announce_in_group=self.announce_in_group,
            group_alert_message=self.group_alert_message,
        )

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.reference_photos_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.scammer_photos_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> BotConfig:
        if env_file is not None:
            load_dotenv(dotenv_path=env_file, override=False)
        else:
            load_dotenv(override=False)

        bot_token = os.getenv("BOT_TOKEN", "").strip()
        if not bot_token:
            raise ValueError("BOT_TOKEN environment variable is required.")

        target_user_ids = _parse_int_set(os.getenv("TARGET_USER_IDS"))
        admin_user_ids = _parse_int_set(os.getenv("ADMIN_USER_IDS")) or set(target_user_ids)
        whitelist_user_ids = _parse_int_set(os.getenv("WHITELIST_USER_IDS"))
        allowed_group_ids = _parse_int_set(os.getenv("ALLOWED_GROUP_IDS"))

        raw_log_chat = os.getenv("LOG_CHAT_ID", "").strip()
        log_chat_id = int(raw_log_chat) if raw_log_chat else None

        match_mode = os.getenv("MATCH_MODE", "and").strip().lower()
        if match_mode not in MATCH_MODES:
            raise ValueError("MATCH_MODE must be 'and', 'or', or 'name'.")

        remove_action = os.getenv("REMOVE_ACTION", "ban").strip().lower()
        if remove_action not in {"ban", "kick"}:
            raise ValueError("REMOVE_ACTION must be 'ban' or 'kick'.")

        raw_alert = os.getenv("GROUP_ALERT_MESSAGE", "").strip()
        group_alert_message = raw_alert.replace("\\n", "\n") if raw_alert else DEFAULT_ALERT_MESSAGE

        return cls(
            bot_token=bot_token,
            target_user_ids=target_user_ids,
            admin_user_ids=admin_user_ids,
            whitelist_user_ids=whitelist_user_ids,
            allowed_group_ids=allowed_group_ids,
            log_chat_id=log_chat_id,
            target_names=_parse_str_list(os.getenv("TARGET_NAMES")),
            target_usernames=[
                u.lstrip("@").lower() for u in _parse_str_list(os.getenv("TARGET_USERNAMES"))
            ],
            name_similarity_threshold=float(os.getenv("NAME_SIMILARITY_THRESHOLD", "0.85")),
            photo_hash_max_distance=int(os.getenv("PHOTO_HASH_MAX_DISTANCE", "10")),
            match_mode=match_mode,
            remove_action=remove_action,
            delete_join_message=_parse_bool(os.getenv("DELETE_JOIN_MESSAGE"), False),
            announce_in_group=_parse_bool(os.getenv("ANNOUNCE_IN_GROUP"), True),
            group_alert_message=group_alert_message,
            data_dir=Path(os.getenv("DATA_DIR", "data")),
            logs_dir=Path(os.getenv("LOGS_DIR", "logs")),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
            sync_interval_minutes=int(os.getenv("SYNC_INTERVAL_MINUTES", "60")),
        )
