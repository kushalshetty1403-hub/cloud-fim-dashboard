#!/usr/bin/env bash
# Simulate unauthorized changes in MinIO for the Cloud File Integrity Monitor demo.
# Usage:
#   ./demo/simulate_attack.sh seed    # Create bucket & upload 3 seed files
#   ./demo/simulate_attack.sh         # Modify 1 file, delete 1 file, add 1 rogue file

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -x "${PROJECT_ROOT}/.venv/bin/python" ]]; then
  PYTHON_BIN="${PROJECT_ROOT}/.venv/bin/python"
elif [[ -x "${PROJECT_ROOT}/.venv/Scripts/python.exe" ]]; then
  PYTHON_BIN="${PROJECT_ROOT}/.venv/Scripts/python.exe"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
else
  PYTHON_BIN="python"
fi

ACTION="${1:-attack}"
exec "${PYTHON_BIN}" "${SCRIPT_DIR}/demo_helper.py" "${ACTION}"
