#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the local loopback Anisette daemon (guest/anisette) for an iOS arm64e device into
# build/guest-anisette/idroid-anisetted. Its apple-auth/MbedTLS dependencies come from
# scripts/build-anisette-deps.sh; the app packages this binary with the App Store hooks.
set -e
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DEPS="${ANISETTE_DEPS:-$ROOT/build/anisette-deps}"
if [ ! -s "$DEPS/arm64e/libapple_auth_adi_arm64e.a" ] ||
   [ ! -s "$DEPS/arm64e/libmbedcrypto_arm64e.a" ] ||
   [ ! -s "$DEPS/arm64e/libmbedx509_arm64e.a" ] ||
   [ ! -f "$DEPS/arm64e/aa_inc/apple_auth/export.h" ]; then
  scripts/build-anisette-deps.sh
fi
SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
O=build/guest-anisette
mkdir -p "$O"
xcrun -sdk iphoneos clang++ -arch arm64e -isysroot "$SDK" -miphoneos-version-min="${IOS_DEPLOYMENT_TARGET:-27.0}" \
  -std=c++20 -Os -fobjc-arc -Wall -Wextra \
  -I"$DEPS/apple-auth/include" -I"$DEPS/arm64e/aa_inc" -I"$DEPS/mbedtls/include" \
  guest/anisette/redwood_anisetted.mm \
  "$DEPS/arm64e/libapple_auth_adi_arm64e.a" \
  "$DEPS/arm64e/libmbedtls_arm64e.a" \
  "$DEPS/arm64e/libmbedx509_arm64e.a" \
  "$DEPS/arm64e/libmbedcrypto_arm64e.a" \
  -framework Foundation -framework Security -o "$O/idroid-anisetted"
rm -rf "$O/idroid-anisetted.dSYM"
codesign -f -s - "$O/idroid-anisetted" 2>/dev/null
ls -l "$O/idroid-anisetted"
