"""Core file integrity monitoring logic: baseline registration, scanning, and alerts."""

from dataclasses import dataclass

from db import (
    ChangeEventRecord,
    get_registered_file_keys,
    get_registered_files,
    init_db,
    record_scan_result,
    register_file,
    utc_now_iso,
)
from hashing import compute_sha256
from storage import S3StorageClient


# Alert severity mapping for each integrity classification
SEVERITY_MAP: dict[str, str] = {
    "MODIFIED": "HIGH",
    "DELETED": "HIGH",
    "ADDED": "MEDIUM",
    "UNCHANGED": "INFO",
}


@dataclass(frozen=True)
class RegistrationSummary:
    """Result returned after registering baseline files."""

    newly_registered: list[str]
    already_registered: list[str]


@dataclass(frozen=True)
class ScanSummary:
    """Result returned after completing an integrity scan."""

    scan_id: int
    started_at: str
    finished_at: str
    trigger: str
    added_count: int
    modified_count: int
    deleted_count: int
    unchanged_count: int
    events: list[ChangeEventRecord]


def register_files(
    storage: S3StorageClient,
    db_path: str,
    object_keys: list[str] | None = None,
) -> RegistrationSummary:
    """Register selected (or all) bucket objects with a trusted SHA-256 baseline.

    Existing baselines are preserved and never overwritten.

    Args:
        storage: Configured S3/MinIO storage wrapper.
        db_path: Path to the SQLite database file.
        object_keys: Optional subset of keys to register. When None, registers all
            currently present objects in the bucket.

    Returns:
        RegistrationSummary listing newly registered and already registered keys.
    """
    init_db(db_path)
    bucket_objects = {obj.key: obj for obj in storage.list_objects()}
    existing_keys = get_registered_file_keys(db_path)

    target_keys = (
        sorted(set(object_keys)) if object_keys is not None else sorted(bucket_objects)
    )

    newly_registered: list[str] = []
    already_registered: list[str] = []

    for key in target_keys:
        if key in existing_keys:
            already_registered.append(key)
            continue
        if key not in bucket_objects:
            continue

        payload = storage.download_bytes(key)
        baseline_hash = compute_sha256(payload)
        inserted = register_file(
            db_path=db_path,
            object_key=key,
            sha256_baseline=baseline_hash,
            size_bytes=len(payload),
        )
        if inserted:
            newly_registered.append(key)
        else:
            already_registered.append(key)

    return RegistrationSummary(
        newly_registered=newly_registered,
        already_registered=already_registered,
    )


def run_scan(
    storage: S3StorageClient,
    db_path: str,
    trigger: str = "manual",
) -> ScanSummary:
    """Compare live bucket objects against trusted SHA-256 baselines and log results.

    Classification rules:
        1. Registered file missing from bucket -> DELETED (HIGH)
        2. Registered file present, SHA-256 != baseline -> MODIFIED (HIGH)
        3. Registered file present, SHA-256 == baseline -> UNCHANGED (no alert row)
        4. Bucket object not in baseline registry -> ADDED (MEDIUM)

    Args:
        storage: Configured S3/MinIO storage wrapper.
        db_path: Path to the SQLite database file.
        trigger: Either 'manual' or 'scheduled'.

    Returns:
        ScanSummary with counts, timestamps, scan_id, and generated alerts.
    """
    if trigger not in {"manual", "scheduled"}:
        raise ValueError(f"trigger must be 'manual' or 'scheduled', got '{trigger}'")

    init_db(db_path)
    started_at = utc_now_iso()

    # Snapshot current objects in the cloud bucket
    live_objects = {obj.key: obj for obj in storage.list_objects()}
    registered_records = get_registered_files(db_path, active_only=True)
    registered_keys = {row["object_key"] for row in registered_records}

    added_count = 0
    modified_count = 0
    deleted_count = 0
    unchanged_count = 0
    events: list[ChangeEventRecord] = []

    # Step 1: Verify every registered file against its trusted SHA-256 baseline
    for record in registered_records:
        key = record["object_key"]
        baseline_hash = record["sha256_baseline"]

        if key not in live_objects:
            # Object is no longer in the bucket -> classify as DELETED
            deleted_count += 1
            events.append(
                ChangeEventRecord(
                    object_key=key,
                    change_type="DELETED",
                    severity=SEVERITY_MAP["DELETED"],
                    old_hash=baseline_hash,
                    new_hash=None,
                    detected_at=utc_now_iso(),
                )
            )
            continue

        current_bytes = storage.download_bytes(key)
        current_hash = compute_sha256(current_bytes)

        if current_hash == baseline_hash:
            # Byte-for-byte match with trusted baseline -> UNCHANGED (no alert raised)
            unchanged_count += 1
        else:
            # Cryptographic digest mismatch -> classify as MODIFIED
            modified_count += 1
            events.append(
                ChangeEventRecord(
                    object_key=key,
                    change_type="MODIFIED",
                    severity=SEVERITY_MAP["MODIFIED"],
                    old_hash=baseline_hash,
                    new_hash=current_hash,
                    detected_at=utc_now_iso(),
                )
            )

    # Step 2: Flag any unregistered object present in the bucket as ADDED
    for key in sorted(live_objects):
        if key in registered_keys:
            continue

        added_bytes = storage.download_bytes(key)
        added_hash = compute_sha256(added_bytes)
        added_count += 1
        events.append(
            ChangeEventRecord(
                object_key=key,
                change_type="ADDED",
                severity=SEVERITY_MAP["ADDED"],
                old_hash=None,
                new_hash=added_hash,
                detected_at=utc_now_iso(),
            )
        )

    finished_at = utc_now_iso()

    scan_id = record_scan_result(
        db_path=db_path,
        started_at=started_at,
        finished_at=finished_at,
        added_count=added_count,
        modified_count=modified_count,
        deleted_count=deleted_count,
        unchanged_count=unchanged_count,
        trigger=trigger,
        events=events,
    )

    return ScanSummary(
        scan_id=scan_id,
        started_at=started_at,
        finished_at=finished_at,
        trigger=trigger,
        added_count=added_count,
        modified_count=modified_count,
        deleted_count=deleted_count,
        unchanged_count=unchanged_count,
        events=events,
    )
