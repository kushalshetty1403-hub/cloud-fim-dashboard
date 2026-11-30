"""Configuration loader for the Cloud File Integrity Monitoring System."""

from dataclasses import dataclass
import os
from pathlib import Path
from dotenv import load_dotenv


class ConfigError(ValueError):
    """Raised when required environment configuration is missing or invalid."""


@dataclass(frozen=True)
class Settings:
    """Application configuration loaded from environment variables."""

    minio_endpoint: str
    access_key: str
    secret_key: str
    bucket_name: str
    scan_interval_minutes: int
    db_path: str


def load_config(env_path: str | Path | None = None) -> Settings:
    """Load and validate configuration from a .env file and environment variables.

    Args:
        env_path: Optional explicit path to a .env file. When omitted, searches
            from the current working directory upwards.

    Returns:
        A validated Settings instance.

    Raises:
        ConfigError: If required credentials or settings are missing or invalid.
    """
    load_dotenv(dotenv_path=env_path, override=False)

    minio_endpoint = os.getenv("MINIO_ENDPOINT", "").strip()
    access_key = os.getenv("ACCESS_KEY", "").strip()
    secret_key = os.getenv("SECRET_KEY", "").strip()
    bucket_name = os.getenv("BUCKET_NAME", "").strip()
    interval_raw = os.getenv("SCAN_INTERVAL_MINUTES", "5").strip()
    db_path = os.getenv("DB_PATH", "integrity.db").strip() or "integrity.db"

    missing = [
        name
        for name, val in [
            ("MINIO_ENDPOINT", minio_endpoint),
            ("ACCESS_KEY", access_key),
            ("SECRET_KEY", secret_key),
            ("BUCKET_NAME", bucket_name),
        ]
        if not val
    ]
    if missing:
        raise ConfigError(
            f"Missing required configuration variable(s): {', '.join(missing)}. "
            "Copy .env.example to .env and fill in your MinIO settings."
        )

    try:
        scan_interval_minutes = int(interval_raw)
    except ValueError as exc:
        raise ConfigError(
            f"SCAN_INTERVAL_MINUTES must be an integer, got '{interval_raw}'."
        ) from exc

    if scan_interval_minutes < 1:
        raise ConfigError("SCAN_INTERVAL_MINUTES must be at least 1.")

    return Settings(
        minio_endpoint=minio_endpoint,
        access_key=access_key,
        secret_key=secret_key,
        bucket_name=bucket_name,
        scan_interval_minutes=scan_interval_minutes,
        db_path=db_path,
    )
