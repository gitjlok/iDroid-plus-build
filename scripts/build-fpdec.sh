#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the offline FairPlay command line tool and the ldid-compatible signing helper that
# the local Anisette daemon runs when it decrypts a downloaded App Store bundle:
#   build/guest-fpdec/idroid-fpdec  (redwood_fpdec.c without the library-only guard)
#   build/guest-fpdec/idroid-ldid   (guest/installer/idroid-ldid.c + guest/installer/adhoc_sign.h)
# The installer daemon still links the same FairPlay library directly.
set -e
cd "$(dirname "$0")/.."
SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
O=build/guest-fpdec
mkdir -p "$O"

xcrun -sdk iphoneos clang -arch arm64e -isysroot "$SDK" -miphoneos-version-min="${IOS_DEPLOYMENT_TARGET:-27.0}" \
  -O2 -Wall -Wextra guest/fpdec/redwood_fpdec.c -o "$O/idroid-fpdec"
codesign -f -s - "$O/idroid-fpdec" 2>/dev/null

xcrun -sdk iphoneos clang -arch arm64e -isysroot "$SDK" -miphoneos-version-min="${IOS_DEPLOYMENT_TARGET:-27.0}" \
  -std=c11 -O2 -Wall -Wextra guest/installer/idroid-ldid.c -o "$O/idroid-ldid"
codesign -f -s - "$O/idroid-ldid" 2>/dev/null

ls -l "$O/idroid-fpdec" "$O/idroid-ldid"
