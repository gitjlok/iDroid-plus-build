#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/macos_nac_sign.m"
OUT="$SCRIPT_DIR/macos_nac_sign"
UNIVERSAL=0

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[build_macos_nac_sign] ERROR: must be built on macOS (Darwin)." >&2
  exit 1
fi

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --universal)
      UNIVERSAL=1
      shift
      ;;
    --out)
      shift
      if [[ "$#" -eq 0 ]]; then
        echo "[build_macos_nac_sign] ERROR: missing value for --out" >&2
        exit 2
      fi
      OUT="$1"
      shift
      ;;
    *)
      OUT="$1"
      shift
      ;;
  esac
done

echo "[build_macos_nac_sign] compiling $SRC -> $OUT"
if [[ "$UNIVERSAL" -eq 1 ]]; then
  clang -fobjc-arc -O2 -Wall -Wextra -Werror \
    -arch x86_64 -arch arm64 \
    -framework Foundation -framework Security \
    "$SRC" -o "$OUT"
else
  clang -fobjc-arc -O2 -Wall -Wextra -Werror \
    -framework Foundation -framework Security \
    "$SRC" -o "$OUT"
fi

chmod 0755 "$OUT"
file "$OUT"
echo "[build_macos_nac_sign] OK. Self-test with:"
echo "  \"$OUT\" --self-test"
