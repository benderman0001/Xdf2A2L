#!/bin/bash
# Reproducible ISOLATED Ghidra import demo for xdf2a2l.
set -euo pipefail

here=$(dirname "$(realpath "$0")")
tool=$(dirname "$here")
gksim=$(cd "$tool/../.." && pwd)

PIN_SHA256=${PIN_SHA256:-078cd76e8e2c7cc8a531b607349f9a4fdd8350f6ed29ee60688122350949fe5c}
CANON_PROJECT_DIR=${CANON_PROJECT_DIR:-$HOME/OpenGK/ghidra/projects}
CANON_PROJECT=${CANON_PROJECT:-gklabs-re}
PROGRAM=${PROGRAM:-ca654021_G5N7TS0B_KR77035116_5WY1842B_0344642417-HMC04114612104359KR77037601B.bin}
XDF=${XDF:-$HOME/OpenGK/repos/opengk-simk/XDF/Delta-27/ca654021 2700.xdf}
BIN=${BIN:-$HOME/OpenGK/repos/opengk-simk/EEPROMS/GK-27/$PROGRAM}
ADDRESS_BASE=${ADDRESS_BASE:-0x80000}
PY=${PY:-$(command -v python3)}
WORKDIR=${1:-$gksim/scratch/ghidra-demo}

if [ -n "${JAVA_HOME:-}" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi
if [ -n "${GHIDRA_INSTALL_DIR:-}" ]; then
    export PATH="$GHIDRA_INSTALL_DIR/support:$PATH"
elif [ -d "/opt/ghidra/support" ]; then
    export GHIDRA_INSTALL_DIR="/opt/ghidra"
    export PATH="$GHIDRA_INSTALL_DIR/support:$PATH"
fi
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Duser.home=$HOME -XX:ActiveProcessorCount=2 -Xmx2000m}"

# --- WORKDIR symlink guard (BEFORE path resolution) ---------------------------
# realpath -m below silently resolves a symlinked WORKDIR, after which a
# post-resolution `-L` test can never fire. Reject a symlinked WORKDIR up
# front so every guard that follows evaluates a real, fully-resolved path.
# (Intermediate symlink components are still resolved and then re-checked by
# the canonical-dir / unsafe-target / non-empty guards below.)
if [ -L "$WORKDIR" ]; then
    echo "REFUSING: WORKDIR '$WORKDIR' is a symlink; pass a real directory" >&2
    exit 3
fi

CANON_DIR=$(realpath -m "$CANON_PROJECT_DIR")
WORK_ABS=$(realpath -m "$WORKDIR")
HOME_ABS=$(realpath -m "$HOME")
XDF_ABS=$(realpath -m "$XDF")
BIN_ABS=$(realpath -m "$BIN")

# --- guards -------------------------------------------------------------------
[ -n "$WORK_ABS" ] && [ "$WORK_ABS" != "/" ] && [ "$WORK_ABS" != "$HOME_ABS" ] || {
    echo "REFUSING: unsafe WORKDIR '$WORK_ABS'" >&2; exit 3; }
[ -d "$tool/xdf2a2l" ] || { echo "xdf2a2l package not found in $tool" >&2; exit 2; }
[ -d "$CANON_DIR/$CANON_PROJECT.rep" ] || { echo "canonical project not found: $CANON_DIR/$CANON_PROJECT.rep" >&2; exit 2; }
[ -f "$XDF_ABS" ] || { echo "XDF not found: $XDF_ABS" >&2; exit 2; }
[ -f "$BIN_ABS" ] || { echo "BIN not found: $BIN_ABS" >&2; exit 2; }
case "$WORK_ABS/" in
  "$CANON_DIR"/*) echo "REFUSING: WORKDIR is inside the canonical project dir" >&2; exit 3;;
esac
if [ -e "$WORK_ABS" ] || [ -L "$WORK_ABS" ]; then
    if [ -L "$WORK_ABS" ] || [ ! -d "$WORK_ABS" ]; then
        echo "REFUSING: WORKDIR '$WORK_ABS' already exists and is not a directory" >&2
        exit 3
    fi
    if [ -n "$(ls -A "$WORK_ABS" 2>/dev/null)" ]; then
        echo "REFUSING: WORKDIR '$WORK_ABS' already exists and is not empty; pass a new or empty directory" >&2
        exit 3
    fi
fi
bin_sha=$(sha256sum "$BIN_ABS" | awk '{print $1}')
[ "$bin_sha" = "$PIN_SHA256" ] || { echo "REFUSING: BIN sha256 $bin_sha != pinned $PIN_SHA256" >&2; exit 3; }
echo "[1/5] BIN sha256 verified: $bin_sha"

# --- isolated copy ------------------------------------------------------------
mkdir -p "$WORK_ABS"
cp -a "$CANON_DIR/$CANON_PROJECT.gpr" "$WORK_ABS/"
cp -a "$CANON_DIR/$CANON_PROJECT.rep" "$WORK_ABS/"
find "$WORK_ABS" \( -iname '*.lock' -o -name '.lock' \) -delete 2>/dev/null || true
echo "[2/5] isolated copy -> $WORK_ABS/$CANON_PROJECT  (canonical untouched)"

# --- convert ------------------------------------------------------------------
A2L="$WORK_ABS/demo.a2l"; TSV="$WORK_ABS/demo.import.tsv"; REPORT="$WORK_ABS/demo.report.txt"
conv_rc=0
(
    cd "$tool"
    PYTHONPATH="$tool${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m xdf2a2l convert "$XDF_ABS" -o "$A2L" --bin "$BIN_ABS" \
        --address-base "$ADDRESS_BASE" --report "$REPORT"
) || conv_rc=$?
# convert exits 1 BY DESIGN when definitions were skipped or XDF axes are
# unresolved (the pinned ca654021 XDF carries two such axes); the conversion
# report is the authority, not the exit code. Only hard errors (exit >= 2)
# abort the demo, and the expected output files must still be produced.
if [ "$conv_rc" -ge 2 ]; then
    echo "convert FAILED (exit $conv_rc); see $REPORT" >&2
    exit 4
fi
if [ ! -s "$A2L" ] || [ ! -s "$REPORT" ]; then
    echo "convert FAILED: expected non-empty $A2L and $REPORT (exit $conv_rc)" >&2
    exit 4
fi
if ! grep -q '^/begin PROJECT' "$A2L" || ! grep -q '^/end PROJECT' "$A2L" || ! grep -q '/begin CHARACTERISTIC' "$A2L"; then
    echo "convert FAILED: $A2L is missing expected ASAP2 PROJECT/CHARACTERISTIC blocks" >&2
    exit 4
fi
echo "[3/5] converted -> $A2L (address base $ADDRESS_BASE, convert exit $conv_rc)"

# --- import -------------------------------------------------------------------
cd "$here"
nice -n 10 analyzeHeadless "$WORK_ABS" "$CANON_PROJECT" -process "$PROGRAM" -noanalysis \
    -scriptPath "$here" -postScript ImportXdfA2L.java "$A2L" "$TSV" \
    > "$WORK_ABS/import.log" 2>&1
grep -q "A2LIMPORT DONE" "$WORK_ABS/import.log" || {
    echo "import FAILED; see $WORK_ABS/import.log" >&2
    grep -iE "error|exception" "$WORK_ABS/import.log" | head -10 >&2 || true
    exit 4; }
grep "A2LIMPORT" "$WORK_ABS/import.log" | sed 's/ (GhidraScript)//'
echo "[4/5] import complete -> $TSV"

# --- verify -------------------------------------------------------------------
nice -n 10 analyzeHeadless "$WORK_ABS" "$CANON_PROJECT" -process "$PROGRAM" -noanalysis \
    -scriptPath "$here" -postScript VerifyImport.java "$TSV" \
    > "$WORK_ABS/verify.log" 2>&1
grep -q "VERIFY RESULT: PASS" "$WORK_ABS/verify.log" || {
    echo "verify FAILED; see $WORK_ABS/verify.log" >&2
    grep -iE "VERIFY MISS|error|exception" "$WORK_ABS/verify.log" | head -20 >&2 || true
    exit 5; }
grep "VERIFY" "$WORK_ABS/verify.log" | sed 's/ (GhidraScript)//'
echo "[5/5] DEMO PASS - logs + TSV in $WORK_ABS"