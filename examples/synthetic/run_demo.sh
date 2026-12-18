#!/bin/bash
# Self-contained synthetic demonstration of xdf2a2l (no proprietary firmware).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Repo root = two levels up (script lives in <root>/examples/synthetic/).
ROOT="$(dirname "$(dirname "$HERE")")"
OUT_DIR="${1:-${TMPDIR:-/tmp}/xdf2a2l-synthetic-demo}"

# --- OUT_DIR safety guard (BEFORE path resolution / directory creation) -------
# mkdir -p would silently follow a symlinked OUT_DIR and write the demo outputs
# into whatever it points at. Reject a symlinked OUT_DIR up front, and refuse
# unsafe targets (/ or $HOME itself).
if [ -L "$OUT_DIR" ]; then
    echo "REFUSING: OUT_DIR '$OUT_DIR' is a symlink; pass a real directory" >&2
    exit 3
fi
case "$OUT_DIR" in
    ""|"/"|"$HOME"|"$HOME/") echo "REFUSING: unsafe OUT_DIR '$OUT_DIR'" >&2; exit 3;;
esac
mkdir -p "$OUT_DIR"

echo "==> [1/3] Converting synthetic XDF -> A2L"
# Pin PYTHONPATH to the repository tree so the demo works from any cwd,
# installed or not (a bare `python3 -m xdf2a2l` would otherwise fail with
# "No module named xdf2a2l" outside an installed context).
PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}" python3 -m xdf2a2l convert "$HERE/demo_ecu.xdf" \
    --bin "$HERE/demo_ecu.bin" \
    -o "$OUT_DIR/demo_ecu.a2l" \
    --report "$OUT_DIR/demo_ecu.report.txt"

echo ""
echo "==> [2/3] Running strict round-trip verification (XDF+BIN vs A2L+BIN)"
PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}" python3 -m xdf2a2l verify "$HERE/demo_ecu.xdf" "$OUT_DIR/demo_ecu.a2l" \
    --bin "$HERE/demo_ecu.bin"

echo ""
echo "==> [3/3] Outputs written to: $OUT_DIR"
ls -lh "$OUT_DIR/demo_ecu.a2l" "$OUT_DIR/demo_ecu.report.txt"
