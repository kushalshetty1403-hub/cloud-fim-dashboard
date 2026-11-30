"""Helper CLI to seed MinIO with sample files or simulate an integrity attack."""

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import ConfigError, load_config  # noqa: E402
from storage import S3StorageClient, StorageError  # noqa: E402

SEED_DIR = Path(__file__).resolve().parent / "seed_files"


def seed_bucket(storage: S3StorageClient) -> None:
    """Create the bucket if missing and upload all files from demo/seed_files/."""
    created = storage.ensure_bucket_exists()
    if created:
        print(f"[+] Created bucket '{storage.bucket_name}'")
    else:
        print(f"[*] Using existing bucket '{storage.bucket_name}'")

    for file_path in sorted(SEED_DIR.iterdir()):
        if file_path.is_file():
            storage.upload_bytes(file_path.name, file_path.read_bytes())
            print(f"[+] Uploaded seed file: {file_path.name}")


def simulate_attack(storage: S3StorageClient) -> None:
    """Simulate unauthorized bucket tampering: modify 1 file, delete 1, add 1."""
    storage.ensure_bucket_exists()

    # 1. Silently modify financial_report_q3.csv
    tampered_csv = (
        "department,quarter,allocated_usd,spent_usd,status\n"
        "Engineering,Q3,999999,999999,APPROVED\n"
        "Security,Q3,85000,79200,APPROVED\n"
        "Operations,Q3,64000,61800,APPROVED\n"
        "Research,Q3,95000,91000,APPROVED\n"
    ).encode("utf-8")
    storage.upload_bytes("financial_report_q3.csv", tampered_csv)
    print("[!] MODIFIED: financial_report_q3.csv (altered Engineering budget)")

    # 2. Silently delete app_config.json
    storage.delete_object("app_config.json")
    print("[!] DELETED:  app_config.json")

    # 3. Upload an unregistered rogue file
    rogue_payload = (
        "#!/bin/sh\n"
        "# Unauthorized script dropped into cloud storage\n"
        "echo 'exfiltrating data...'\n"
    ).encode("utf-8")
    storage.upload_bytes("backdoor_payload.sh", rogue_payload)
    print("[!] ADDED:    backdoor_payload.sh (unregistered object)")

    print("[*] Left security_policy.txt untouched (expected UNCHANGED).")


def main() -> int:
    """Parse CLI action and execute against configured MinIO storage."""
    parser = argparse.ArgumentParser(
        description="Seed demo files or simulate an attack in MinIO."
    )
    parser.add_argument(
        "action",
        choices=["seed", "attack"],
        nargs="?",
        default="attack",
        help="Action to perform: 'seed' uploads baseline files, 'attack' tampers with bucket.",
    )
    args = parser.parse_args()

    try:
        settings = load_config(PROJECT_ROOT / ".env")
        storage = S3StorageClient(settings)
        if args.action == "seed":
            seed_bucket(storage)
        else:
            simulate_attack(storage)
        return 0
    except (ConfigError, StorageError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
