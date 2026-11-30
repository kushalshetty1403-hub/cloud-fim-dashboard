"""Automated unit and integration tests for the Cloud File Integrity Monitor."""

from io import BytesIO
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import boto3
from botocore.stub import Stubber

from config import ConfigError, Settings, load_config
from db import (
    get_change_events,
    get_monitored_files_overview,
    get_registered_files,
    get_scan_runs,
    init_db,
)
from hashing import compute_sha256, compute_sha256_stream, truncate_hash
from integrity import register_files, run_scan
from scheduler import execute_scheduled_scan
from storage import S3StorageClient, StorageObject


class InMemoryStorage:
    """In-memory stand-in implementing the S3StorageClient interface for scan tests."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}

    def upload_bytes(self, key: str, data: bytes) -> None:
        self.objects[key] = data

    def delete_object(self, key: str) -> None:
        self.objects.pop(key, None)

    def list_objects(self, prefix: str = "") -> list[StorageObject]:
        return [
            StorageObject(key=k, size_bytes=len(v))
            for k, v in sorted(self.objects.items())
            if k.startswith(prefix)
        ]

    def download_bytes(self, object_key: str) -> bytes:
        return self.objects[object_key]


class TestConfigAndHashing(unittest.TestCase):
    """Verify .env validation and SHA-256 helper functions."""

    def test_compute_sha256_and_stream_match(self) -> None:
        payload = b"cloud-integrity-monitoring-payload"
        direct = compute_sha256(payload)
        streamed, size = compute_sha256_stream(BytesIO(payload), chunk_size=8)
        self.assertEqual(direct, streamed)
        self.assertEqual(size, len(payload))
        self.assertEqual(len(direct), 64)

    def test_truncate_hash(self) -> None:
        self.assertEqual(truncate_hash(None), "—")
        self.assertEqual(truncate_hash("abcdef1234567890", 8), "abcdef12...")

    def test_load_config_valid_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = Path(tmpdir) / ".env"
            env_file.write_text(
                "MINIO_ENDPOINT=http://localhost:9000\n"
                "ACCESS_KEY=testuser\n"
                "SECRET_KEY=testpass123\n"
                "BUCKET_NAME=test-bucket\n"
                "SCAN_INTERVAL_MINUTES=3\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=True):
                settings = load_config(env_file)
                self.assertEqual(settings.bucket_name, "test-bucket")
                self.assertEqual(settings.scan_interval_minutes, 3)

            with patch.dict(os.environ, {}, clear=True):
                empty_env = Path(tmpdir) / ".empty.env"
                empty_env.write_text("", encoding="utf-8")
                with self.assertRaises(ConfigError):
                    load_config(empty_env)


class TestBoto3StorageWrapper(unittest.TestCase):
    """Verify S3StorageClient delegates properly to boto3 using botocore Stubber."""

    def test_list_and_download_via_stubber(self) -> None:
        settings = Settings(
            minio_endpoint="http://localhost:9000",
            access_key="key",
            secret_key="secret",
            bucket_name="demo-bucket",
            scan_interval_minutes=5,
            db_path=":memory:",
        )
        raw_client = boto3.client(
            "s3",
            endpoint_url=settings.minio_endpoint,
            aws_access_key_id=settings.access_key,
            aws_secret_access_key=settings.secret_key,
        )
        stubber = Stubber(raw_client)
        stubber.add_response(
            "list_objects_v2",
            {
                "IsTruncated": False,
                "Contents": [
                    {"Key": "doc.txt", "Size": 5, "ETag": '"abc"'},
                    {"Key": "folder/", "Size": 0},
                ],
            },
            {"Bucket": "demo-bucket", "Prefix": ""},
        )
        stubber.add_response(
            "get_object",
            {"Body": BytesIO(b"hello")},
            {"Bucket": "demo-bucket", "Key": "doc.txt"},
        )

        with stubber:
            wrapper = S3StorageClient(settings, client=raw_client)
            objs = wrapper.list_objects()
            self.assertEqual(len(objs), 1)
            self.assertEqual(objs[0].key, "doc.txt")
            self.assertEqual(wrapper.download_bytes("doc.txt"), b"hello")


class TestIntegrityEndToEnd(unittest.TestCase):
    """Verify baseline registration, attack detection, alerts, and scheduler."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "test_integrity.db")
        init_db(self.db_path)
        self.storage = InMemoryStorage()

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_schema_columns_match_specification(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertTrue(
                {"registered_files", "scan_runs", "change_events"}.issubset(tables)
            )
        finally:
            conn.close()

    def test_full_demo_workflow_and_baseline_immutability(self) -> None:
        # 1. Seed 3 files
        self.storage.upload_bytes("financial_report_q3.csv", b"Engineering,120000\n")
        self.storage.upload_bytes("app_config.json", b'{"tls": true}\n')
        self.storage.upload_bytes("security_policy.txt", b"Policy v1\n")

        # 2. Register baselines
        reg = register_files(self.storage, self.db_path)  # type: ignore[arg-type]
        self.assertEqual(
            reg.newly_registered,
            ["app_config.json", "financial_report_q3.csv", "security_policy.txt"],
        )
        original_baseline = compute_sha256(b"Engineering,120000\n")

        # 3. Scan #1 -> all 3 unchanged, zero alerts
        scan1 = run_scan(self.storage, self.db_path, trigger="manual")  # type: ignore[arg-type]
        self.assertEqual(scan1.unchanged_count, 3)
        self.assertEqual(scan1.added_count, 0)
        self.assertEqual(scan1.modified_count, 0)
        self.assertEqual(scan1.deleted_count, 0)
        self.assertEqual(len(get_change_events(self.db_path)), 0)

        # 4. Simulate attack: modify A, delete B, add C, keep D unchanged
        self.storage.upload_bytes("financial_report_q3.csv", b"Engineering,999999\n")
        self.storage.delete_object("app_config.json")
        self.storage.upload_bytes("backdoor_payload.sh", b"#!/bin/sh\necho pwn\n")

        # 5. Scan #2 -> 1 MODIFIED, 1 DELETED, 1 ADDED, 1 UNCHANGED
        scan2 = run_scan(self.storage, self.db_path, trigger="manual")  # type: ignore[arg-type]
        self.assertEqual(scan2.modified_count, 1)
        self.assertEqual(scan2.deleted_count, 1)
        self.assertEqual(scan2.added_count, 1)
        self.assertEqual(scan2.unchanged_count, 1)

        events = get_change_events(self.db_path, scan_id=scan2.scan_id)
        by_key = {ev["object_key"]: ev for ev in events}
        self.assertEqual(by_key["financial_report_q3.csv"]["change_type"], "MODIFIED")
        self.assertEqual(by_key["financial_report_q3.csv"]["severity"], "HIGH")
        self.assertEqual(
            by_key["financial_report_q3.csv"]["old_hash"], original_baseline
        )
        self.assertEqual(
            by_key["financial_report_q3.csv"]["new_hash"],
            compute_sha256(b"Engineering,999999\n"),
        )
        self.assertEqual(by_key["app_config.json"]["change_type"], "DELETED")
        self.assertEqual(by_key["app_config.json"]["severity"], "HIGH")
        self.assertEqual(by_key["backdoor_payload.sh"]["change_type"], "ADDED")
        self.assertEqual(by_key["backdoor_payload.sh"]["severity"], "MEDIUM")

        # Baseline must NEVER be overwritten on change or re-registration
        register_again = register_files(
            self.storage, self.db_path, object_keys=["financial_report_q3.csv"]  # type: ignore[arg-type]
        )
        self.assertEqual(register_again.newly_registered, [])
        reg_rows = {
            r["object_key"]: r for r in get_registered_files(self.db_path)
        }
        self.assertEqual(
            reg_rows["financial_report_q3.csv"]["sha256_baseline"], original_baseline
        )

        # 6. Scheduled scan writes trigger='scheduled'
        execute_scheduled_scan(self.storage, self.db_path)  # type: ignore[arg-type]
        runs = get_scan_runs(self.db_path)
        self.assertEqual(len(runs), 3)
        self.assertEqual(runs[0]["trigger"], "scheduled")
        self.assertEqual(runs[1]["trigger"], "manual")

        # 7. Restore modified file -> next scan marks it UNCHANGED while keeping history
        self.storage.upload_bytes("financial_report_q3.csv", b"Engineering,120000\n")
        run_scan(self.storage, self.db_path, trigger="manual")  # type: ignore[arg-type]
        overview, added_items = get_monitored_files_overview(self.db_path)
        overview_map = {r["object_key"]: r for r in overview}
        self.assertEqual(
            overview_map["financial_report_q3.csv"]["current_status"], "UNCHANGED"
        )
        self.assertEqual(len(added_items), 1)
        self.assertEqual(
            len(get_change_events(self.db_path, object_key="financial_report_q3.csv")),
            2,
        )


class TestStreamlitDashboard(unittest.TestCase):
    """Verify all 4 Streamlit dashboard pages render without runtime errors."""

    def test_all_four_pages_render_with_sqlite_data(self) -> None:
        from streamlit.testing.v1 import AppTest

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "ui_test.db")
            init_db(db_path)
            mem = InMemoryStorage()
            mem.upload_bytes("financial_report_q3.csv", b"row1\n")
            mem.upload_bytes("app_config.json", b"{}\n")
            register_files(mem, db_path)  # type: ignore[arg-type]
            run_scan(mem, db_path, trigger="manual")  # type: ignore[arg-type]

            mem.upload_bytes("financial_report_q3.csv", b"tampered\n")
            mem.delete_object("app_config.json")
            mem.upload_bytes("rogue.sh", b"echo hi\n")
            run_scan(mem, db_path, trigger="manual")  # type: ignore[arg-type]

            env = {
                "HOME": tmpdir,
                "USERPROFILE": tmpdir,
                "MINIO_ENDPOINT": "http://localhost:9000",
                "ACCESS_KEY": "minioadmin",
                "SECRET_KEY": "minioadmin123",
                "BUCKET_NAME": "monitored-files",
                "SCAN_INTERVAL_MINUTES": "5",
                "DB_PATH": db_path,
            }
            app_path = str(Path(__file__).resolve().parent.parent / "app.py")
            with patch.dict(os.environ, env, clear=True):
                at = AppTest.from_file(app_path)
                at.run(timeout=20)
                self.assertFalse(at.exception, f"Initial run raised: {at.exception}")
                for page_name in ["Alerts", "Scan History", "File Detail", "Monitored Files"]:
                    at.sidebar.radio[0].set_value(page_name)
                    at.run(timeout=20)
                    self.assertFalse(
                        at.exception,
                        f"Page '{page_name}' raised exception: {at.exception}",
                    )


if __name__ == "__main__":
    unittest.main()
