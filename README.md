# Cloud File Integrity Monitoring System

A lightweight **Cloud File Integrity Monitoring (FIM)** system that detects silent tampering, unauthorized deletions, and rogue file uploads in S3-compatible object storage (MinIO) using cryptographic **SHA-256** baselines, **SQLite** append-only audit logs, **APScheduler** periodic scans, and a **Streamlit** dashboard.

---

## Architecture

```
+-----------------------+       boto3 (S3 API)       +------------------------+
|  MinIO / S3 Bucket    | <------------------------> |      storage.py        |
| (monitored-files)     |                            |  (S3StorageClient)     |
+-----------------------+                            +-----------+------------+
                                                                 |
                                                                 v
+-----------------------+     runs periodically      +------------------------+
|     scheduler.py      | -------------------------> |     integrity.py       |
|  (APScheduler job)    |                            |  register_files()      |
+-----------------------+                            |  run_scan() + alerts   |
                                                     +-----------+------------+
                                                                 |
+-----------------------+     manual Scan Now /      +-----------v------------+
|       app.py          |     reads audit history    |        db.py           |
| (Streamlit Dashboard) | <------------------------> |   SQLite (WAL mode)    |
+-----------------------+                            |  - registered_files    |
                                                     |  - scan_runs           |
                                                     |  - change_events       |
                                                     +------------------------+
```

---

## How Detection Works

1. **Trusted Baseline Registration (`M2`)**: When you click **Register Files**, each object is downloaded from MinIO and hashed with **SHA-256** (`hashlib.sha256`). That digest is saved in `registered_files.sha256_baseline` and is **never overwritten** automatically.
2. **Integrity Scan (`M3`)**: On demand (**Scan Now**) or on schedule (`scheduler.py`), the monitor lists all live objects in the bucket and compares them against the baseline registry:
   - Registered file missing from bucket -> **`DELETED`** (`HIGH` severity)
   - Registered file present, `current_sha256 != baseline_sha256` -> **`MODIFIED`** (`HIGH` severity, records old + new hash)
   - Registered file present, `current_sha256 == baseline_sha256` -> **`UNCHANGED`** (`INFO`, no alert raised)
   - Bucket object not in baseline registry -> **`ADDED`** (`MEDIUM` severity)
3. **Append-Only Audit Trail (`M7`)**: Every scan inserts a row into `scan_runs` (`trigger='manual'` or `'scheduled'`), and every `ADDED`, `MODIFIED`, or `DELETED` event appends a timestamped alert row to `change_events`.

---

## Project Structure

```text
cloud-integrity-monitor/
├── app.py                  # Streamlit dashboard (4 pages + sidebar controls)
├── scheduler.py            # Optional standalone APScheduler daemon
├── config.py               # Loads .env settings safely
├── storage.py              # Swappable boto3/MinIO wrapper
├── hashing.py              # SHA-256 computation & formatting helpers
├── db.py                   # SQLite schema & append-only audit queries
├── integrity.py            # Baseline registration, scan & alert classification
├── requirements.txt        # Pinned Python dependencies
├── docker-compose.yml      # Local MinIO service
├── .env.example            # Environment template
├── README.md
├── demo/
│   ├── seed_files/         # 3 sample files (CSV, JSON, TXT)
│   ├── demo_helper.py      # Cross-platform seed/attack CLI
│   └── simulate_attack.sh  # Bash wrapper for seed/attack demo
└── tests/
    └── test_integrity.py   # Automated unit & integration test suite
```

---

## Quickstart Setup (< 5 minutes)

### 1. Configure Environment

```bash
cd cloud-integrity-monitor
cp .env.example .env
```

Default `.env` values match `docker-compose.yml` out of the box:

```env
MINIO_ENDPOINT=http://localhost:9000
ACCESS_KEY=minioadmin
SECRET_KEY=minioadmin123
BUCKET_NAME=monitored-files
SCAN_INTERVAL_MINUTES=5
DB_PATH=integrity.db
```

### 2. Start Local MinIO

Using Docker Compose:

```bash
docker compose up -d
```

- MinIO S3 API: `http://localhost:9000`
- MinIO Web Console: `http://localhost:9001` (login with `ACCESS_KEY` / `SECRET_KEY`)

> **No Docker?** You can also run the standalone `minio` binary:
> `MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin123 minio server ./minio-data --console-address ":9001"`

### 3. Install Python Dependencies

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

---

## Running the System

### Start the Streamlit Dashboard

```bash
streamlit run app.py
```

Open `http://localhost:8501` in your browser.

### Start the Periodic Scheduler (Optional Separate Process)

To run automated scans every `SCAN_INTERVAL_MINUTES` alongside Streamlit, open a second terminal in the same `.venv`:

```bash
python scheduler.py
```

SQLite is configured with `WAL` mode and a 30-second lock timeout so `app.py` and `scheduler.py` safely share `integrity.db` without race conditions. Use `python scheduler.py --run-now` to trigger an immediate scheduled scan on startup.

---

## End-to-End Demo Walkthrough

1. **Start MinIO & Upload Seed Files**:
   ```bash
   docker compose up -d
   # Linux/macOS/Git Bash:
   ./demo/simulate_attack.sh seed
   # Or Windows PowerShell:
   python demo/demo_helper.py seed
   ```
   This creates the `monitored-files` bucket and uploads 3 files:
   - `financial_report_q3.csv`
   - `app_config.json`
   - `security_policy.txt`

2. **Register Trusted Baselines**:
   - Open the Streamlit dashboard (`streamlit run app.py`).
   - Click **Register Files** in the sidebar.
   - All 3 files appear on **Monitored Files** with status `UNCHANGED` (Scan #1 recorded).

3. **Simulate an Attack**:
   ```bash
   # Linux/macOS/Git Bash:
   ./demo/simulate_attack.sh
   # Or Windows PowerShell:
   python demo/demo_helper.py attack
   ```
   This silently:
   - **Modifies** `financial_report_q3.csv`
   - **Deletes** `app_config.json`
   - **Adds** an unregistered `backdoor_payload.sh`
   - Leaves `security_policy.txt` untouched

4. **Run Integrity Scan**:
   - Click **Scan Now** in the Streamlit sidebar.

5. **Inspect the 4 Dashboard Pages**:
   - **Monitored Files**: `financial_report_q3.csv` -> `MODIFIED`, `app_config.json` -> `DELETED`, `security_policy.txt` -> `UNCHANGED`, plus `backdoor_payload.sh` listed under unregistered objects.
   - **Alerts**: 3 severity-coded alerts — `1 MODIFIED (HIGH)`, `1 DELETED (HIGH)`, `1 ADDED (MEDIUM)`. Filterable by change type and severity.
   - **Scan History**: 2 runs (`#1` with `3` unchanged, `#2` with `1 added, 1 modified, 1 deleted, 1 unchanged`) and duration metrics.
   - **File Detail**: Select `financial_report_q3.csv` to view the full 64-char baseline SHA-256 vs tampered SHA-256 and its chronological alert timeline.

---

## Running Automated Tests

Run the unit & integration test suite (uses an in-memory S3 mock + `botocore.stub.Stubber` so no running MinIO container is required):

```bash
python -m unittest discover -s tests -v
```

---

## Screenshots (Placeholders)

- `[Screenshot 1: Monitored Files Overview after Registration]`
- `[Screenshot 2: Alerts Feed showing HIGH & MEDIUM Severity Incidents]`
- `[Screenshot 3: Scan History Table & Change Chart]`
- `[Screenshot 4: File Detail Baseline vs Current SHA-256 Comparison]`
