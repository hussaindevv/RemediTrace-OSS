#!/usr/bin/env bash
set -Eeuo pipefail

cd "$(dirname "$0")/../.."

echo "=================================="
echo " REMEDITRACE DEVELOPMENT CHECK"
echo "=================================="

if [[ ! -f .venv/bin/activate ]]; then
    echo "FAIL: Python virtual environment missing."
    exit 1
fi

source .venv/bin/activate

echo
echo "[1/5] Python environment"
python --version
python -m pip check

echo
echo "[2/5] Python compilation"
python -m compileall -q \
    security_evidence_reporter tests release_tools tools

echo
echo "[3/5] Regression tests"
python -m unittest discover -s tests -q

echo
echo "[4/5] Git whitespace validation"
git diff --check
git diff --cached --check
python tools/dev/check_staged.py

echo
echo "[5/5] Git status"
git status --short

echo
echo "=================================="
echo " AUTOMATED CHECKS PASSED"
echo "=================================="
echo "Note: This does not verify real"
echo "Linux distro compatibility,"
echo "security guarantees or packaging."
