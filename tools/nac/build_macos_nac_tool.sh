#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -e
cd "$(dirname "$0")/../.."
if [ "$(uname -s)" != "Darwin" ]; then
  echo "This tool must be built on macOS (it links Cocoa and AppleAccount)." >&2
  exit 1
fi
mkdir -p build
clang -fobjc-arc -fblocks -mmacosx-version-min=11.0 -O2 -Wall -Wextra \
  -framework Cocoa -framework Foundation -framework Security \
  tools/nac/macos_nac_tool.m -o build/macos_nac_tool
echo "built: $(pwd)/build/macos_nac_tool"
