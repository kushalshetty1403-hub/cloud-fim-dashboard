"""Streamlit dashboard for the Cloud File Integrity Monitoring System."""

from datetime import datetime
import streamlit as st

from config import ConfigError, Settings, load_config
from db import (
    get_change_events,
    get_monitored_files_overview,
    get_scan_runs,
    init_db,
)
from hashing import truncate_hash
from integrity import register_files, run_scan
from storage import S3StorageClient, StorageError

STATUS_BADGES = {
    "UNCHANGED": "🟢 UNCHANGED",
    "MODIFIED": "🔴 MODIFIED",
    "DELETED": "🔴 DELETED",
    "ADDED": "🟠 ADDED",
    "PENDING": "⏳ PENDING",
}

SEVERITY_COLORS = {
    "HIGH": ("#fde8e8", "#b91c1c"),
    "MEDIUM": ("#fef3c7", "#b45309"),
    "INFO": ("#dbeafe", "#1d4ed8"),
}


def compute_duration_seconds(started_at: str, finished_at: str) -> str:
    """Format scan duration in seconds from ISO-8601 UTC timestamps."""
    try:
        start_dt = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
        return f"{(end_dt - start_dt).total_seconds():.3f}s"
    except ValueError:
        return "—"


def render_sidebar(settings: Settings, storage: S3StorageClient) -> str:
    """Render navigation, configuration summary, and action buttons."""
    st.sidebar.title("🛡️ Cloud FIM")
    page = st.sidebar.radio(
        "Navigation", ["Monitored Files", "Alerts", "Scan History", "File Detail"]
    )

    st.sidebar.divider()
    st.sidebar.subheader("Actions")

    if st.sidebar.button("📥 Register Files", use_container_width=True):
        try:
            reg = register_files(storage, settings.db_path)
            if reg.newly_registered:
                run_scan(storage, settings.db_path, trigger="manual")
                st.sidebar.success(
                    f"Registered {len(reg.newly_registered)} file(s) and verified baseline."
                )
            elif reg.already_registered:
                st.sidebar.info(
                    f"All {len(reg.already_registered)} bucket file(s) already have baselines."
                )
            else:
                st.sidebar.warning("Bucket is empty. Upload seed files first.")
        except StorageError as exc:
            st.sidebar.error(str(exc))

    if st.sidebar.button("🔍 Scan Now", type="primary", use_container_width=True):
        try:
            summary = run_scan(storage, settings.db_path, trigger="manual")
            st.sidebar.success(
                f"Scan #{summary.scan_id}: {summary.unchanged_count} unchanged, "
                f"{summary.modified_count} modified, {summary.deleted_count} deleted, "
                f"{summary.added_count} added."
            )
        except StorageError as exc:
            st.sidebar.error(str(exc))

    st.sidebar.divider()
    st.sidebar.subheader("Configuration")
    connected, status_msg = storage.check_connection()
    (st.sidebar.success if connected else st.sidebar.error)(status_msg)
    st.sidebar.markdown(
        f"- **Endpoint:** `{settings.minio_endpoint}`\n"
        f"- **Bucket:** `{settings.bucket_name}`\n"
        f"- **Scan Interval:** `{settings.scan_interval_minutes} min`\n"
        f"- **Database:** `{settings.db_path}`"
    )
    return page


def render_monitored_files_page(db_path: str) -> None:
    """Page 1: Display registered baseline files, statuses, and newly added objects."""
    st.header("Monitored Files")
    monitored_rows, latest_added = get_monitored_files_overview(db_path)

    counts = {s: sum(1 for r in monitored_rows if r["current_status"] == s)
              for s in ("UNCHANGED", "MODIFIED", "DELETED")}
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Registered", len(monitored_rows))
    c2.metric("Unchanged", counts["UNCHANGED"])
    c3.metric("Modified", counts["MODIFIED"])
    c4.metric("Deleted", counts["DELETED"])
    c5.metric("Unregistered (ADDED)", len(latest_added))

    if not monitored_rows:
        st.info("No baseline files registered yet. Click **Register Files** in the sidebar.")
    else:
        rows = [{
            "Object Key": r["object_key"],
            "Baseline Hash": truncate_hash(r["sha256_baseline"]),
            "Size (bytes)": r["size_bytes"],
            "Current Status": STATUS_BADGES.get(r["current_status"], r["current_status"]),
            "Last Checked (UTC)": r["last_checked"] or "Never",
        } for r in monitored_rows]
        st.dataframe(rows, width="stretch", hide_index=True)

    if latest_added:
        st.subheader("Unregistered Objects Detected (ADDED)")
        st.warning("These objects exist in the bucket without a trusted baseline:")
        added_rows = [{
            "Object Key": ev["object_key"],
            "Detected Hash": truncate_hash(ev["new_hash"]),
            "Severity": ev["severity"],
            "Detected At (UTC)": ev["detected_at"],
        } for ev in latest_added]
        st.dataframe(added_rows, width="stretch", hide_index=True)


def render_alerts_page(db_path: str) -> None:
    """Page 2: Render timestamped, severity-coded, filterable alert feed."""
    st.header("Integrity Alerts")
    col1, col2 = st.columns(2)
    change_filter = col1.selectbox("Filter by Change Type", ["ALL", "MODIFIED", "DELETED", "ADDED"])
    severity_filter = col2.selectbox("Filter by Severity", ["ALL", "HIGH", "MEDIUM", "INFO"])

    events = get_change_events(db_path, change_type=change_filter, limit=500)
    if severity_filter != "ALL":
        events = [ev for ev in events if ev["severity"] == severity_filter]

    if not events:
        st.success("No matching alerts recorded.")
        return

    for ev in events:
        bg, fg = SEVERITY_COLORS.get(ev["severity"], ("#f3f4f6", "#111827"))
        st.markdown(
            f"""<div style="background:{bg}; border-left:5px solid {fg}; padding:10px 14px;
                        border-radius:6px; margin-bottom:10px; color:#111827;">
                <strong style="color:{fg};">[{ev['severity']}] {ev['change_type']}</strong>
                &nbsp;—&nbsp; <code>{ev['object_key']}</code>
                <span style="float:right; font-size:0.85em;">Scan #{ev['scan_id']} | {ev['detected_at']}</span><br/>
                <span style="font-size:0.85em;">
                    Old Hash: <code>{truncate_hash(ev['old_hash'], 16)}</code> &nbsp;|&nbsp;
                    New Hash: <code>{truncate_hash(ev['new_hash'], 16)}</code>
                </span></div>""",
            unsafe_allow_html=True,
        )


def render_scan_history_page(db_path: str) -> None:
    """Page 3: Show every manual/scheduled scan run with counts and duration."""
    st.header("Scan History")
    runs = get_scan_runs(db_path, limit=200)
    if not runs:
        st.info("No scans have been executed yet. Click **Scan Now** in the sidebar.")
        return

    rows = [{
        "Scan ID": r["id"],
        "Trigger": r["trigger"],
        "Started (UTC)": r["started_at"],
        "Duration": compute_duration_seconds(r["started_at"], r["finished_at"]),
        "Added": r["added_count"],
        "Modified": r["modified_count"],
        "Deleted": r["deleted_count"],
        "Unchanged": r["unchanged_count"],
    } for r in runs]
    st.dataframe(rows, width="stretch", hide_index=True)

    recent = list(reversed(runs[:20]))
    st.subheader("Change Counts (Recent Scans)")
    st.bar_chart({
        "Scan": [f"#{r['id']}" for r in recent],
        "Added": [r["added_count"] for r in recent],
        "Modified": [r["modified_count"] for r in recent],
        "Deleted": [r["deleted_count"] for r in recent],
    }, x="Scan")


def render_file_detail_page(db_path: str) -> None:
    """Page 4: Compare baseline vs current hash and show full alert timeline for a file."""
    st.header("File Detail & Audit Timeline")
    monitored_rows, latest_added = get_monitored_files_overview(db_path)
    all_events = get_change_events(db_path, limit=500)

    known_keys = sorted(
        {r["object_key"] for r in monitored_rows}
        | {ev["object_key"] for ev in all_events}
        | {ev["object_key"] for ev in latest_added}
    )
    if not known_keys:
        st.info("No files have been registered or scanned yet.")
        return

    selected_key = st.selectbox("Select Object Key", known_keys)
    reg_info = next((r for r in monitored_rows if r["object_key"] == selected_key), None)

    if reg_info:
        c1, c2, c3 = st.columns(3)
        c1.metric("Current Status", STATUS_BADGES.get(reg_info["current_status"], reg_info["current_status"]))
        c2.metric("Baseline Size", f"{reg_info['size_bytes']} B")
        c3.metric("Registered At", reg_info["registered_at"])
        st.subheader("SHA-256 Hash Comparison")
        st.code(
            f"Trusted Baseline : {reg_info['sha256_baseline']}\n"
            f"Latest Observed  : {reg_info['current_hash'] or 'N/A (not yet scanned or deleted)'}",
            language="text",
        )
    else:
        st.warning(f"'{selected_key}' is an unregistered object (no trusted baseline stored).")

    st.subheader("Alert Timeline")
    file_events = get_change_events(db_path, object_key=selected_key, limit=200)
    if not file_events:
        st.success("No integrity alerts recorded for this file.")
    else:
        timeline = [{
            "Detected At (UTC)": ev["detected_at"],
            "Scan ID": ev["scan_id"],
            "Change Type": ev["change_type"],
            "Severity": ev["severity"],
            "Old Hash": ev["old_hash"] or "—",
            "New Hash": ev["new_hash"] or "—",
        } for ev in file_events]
        st.dataframe(timeline, width="stretch", hide_index=True)


def main() -> None:
    """Configure Streamlit app, initialize DB, and dispatch active dashboard page."""
    st.set_page_config(page_title="Cloud File Integrity Monitor", page_icon="🛡️", layout="wide")
    try:
        settings = load_config()
    except ConfigError as exc:
        st.error(f"Configuration error: {exc}")
        st.stop()
        return

    init_db(settings.db_path)
    storage = S3StorageClient(settings)
    page = render_sidebar(settings, storage)

    pages = {
        "Monitored Files": render_monitored_files_page,
        "Alerts": render_alerts_page,
        "Scan History": render_scan_history_page,
        "File Detail": render_file_detail_page,
    }
    pages[page](settings.db_path)


if __name__ == "__main__":
    main()
