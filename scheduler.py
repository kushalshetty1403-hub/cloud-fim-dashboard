"""Standalone APScheduler daemon for periodic cloud integrity scans.

Run alongside the Streamlit dashboard in a separate terminal:
    python scheduler.py
"""

import argparse
from datetime import datetime, timezone
import logging
import sys
import threading

from apscheduler.schedulers.blocking import BlockingScheduler

from config import ConfigError, load_config
from db import init_db
from integrity import run_scan
from storage import S3StorageClient, StorageError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("cloud-fim-scheduler")

_scan_lock = threading.Lock()


def execute_scheduled_scan(storage: S3StorageClient, db_path: str) -> None:
    """Run one scheduled integrity scan under a thread lock."""
    if not _scan_lock.acquire(blocking=False):
        logger.warning("Previous scheduled scan still running; skipping tick.")
        return

    try:
        summary = run_scan(storage, db_path, trigger="scheduled")
        logger.info(
            "Scan #%d completed | unchanged=%d added=%d modified=%d deleted=%d",
            summary.scan_id,
            summary.unchanged_count,
            summary.added_count,
            summary.modified_count,
            summary.deleted_count,
        )
    except StorageError as exc:
        logger.error("Scheduled scan failed due to storage error: %s", exc)
    except Exception:
        logger.exception("Unexpected error during scheduled scan.")
    finally:
        _scan_lock.release()


def main() -> int:
    """Start the blocking APScheduler loop using SCAN_INTERVAL_MINUTES from .env."""
    parser = argparse.ArgumentParser(
        description="Periodic Cloud File Integrity Monitor scheduler."
    )
    parser.add_argument(
        "--run-now",
        action="store_true",
        help="Trigger one scheduled scan immediately on startup before waiting.",
    )
    args = parser.parse_args()

    try:
        settings = load_config()
    except ConfigError as exc:
        logger.error("Configuration error: %s", exc)
        return 1

    init_db(settings.db_path)
    storage = S3StorageClient(settings)

    if args.run_now:
        execute_scheduled_scan(storage, settings.db_path)

    scheduler = BlockingScheduler(timezone=timezone.utc)
    scheduler.add_job(
        execute_scheduled_scan,
        trigger="interval",
        minutes=settings.scan_interval_minutes,
        args=[storage, settings.db_path],
        id="integrity_scan_job",
        max_instances=1,
        coalesce=True,
        next_run_time=None if not args.run_now else datetime.now(timezone.utc),
    )

    logger.info(
        "Scheduler started: scanning bucket '%s' every %d minute(s). Press Ctrl+C to stop.",
        settings.bucket_name,
        settings.scan_interval_minutes,
    )
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        logger.info("Scheduler stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
