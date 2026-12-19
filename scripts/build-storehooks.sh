#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the two process-gated App Store dylibs (guest/storehooks) for an iOS arm64e device
# into build/guest-storehooks. The kernel injects them into a short process list when the
# app has installed the complete App Store path.
set -e
cd "$(dirname "$0")/.."
SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
O=build/guest-storehooks
mkdir -p "$O"

xcrun -sdk iphoneos clang -arch arm64e -isysroot "$SDK" -miphoneos-version-min="${IOS_DEPLOYMENT_TARGET:-27.0}" \
  -Os -fobjc-arc -fblocks -dynamiclib -Wall -Wextra \
  -install_name /usr/libexec/idroid-storehooks.dylib \
  -framework Foundation -framework CoreFoundation -framework Security -lobjc \
  guest/storehooks/inject_store26.m -o "$O/idroid-storehooks.dylib"
codesign -f -s - "$O/idroid-storehooks.dylib" 2>/dev/null

xcrun -sdk iphoneos clang -arch arm64e -isysroot "$SDK" -miphoneos-version-min="${IOS_DEPLOYMENT_TARGET:-27.0}" \
  -Os -dynamiclib -Wall -Wextra -lobjc \
  -install_name /usr/libexec/idroid-fphooks.dylib \
  guest/storehooks/inject_fp26.c -o "$O/idroid-fphooks.dylib"
codesign -f -s - "$O/idroid-fphooks.dylib" 2>/dev/null

ls -l "$O/idroid-storehooks.dylib" "$O/idroid-fphooks.dylib"
