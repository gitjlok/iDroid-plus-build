#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the two pinned dependencies of the local Anisette daemon for an iOS arm64e device:
#   apple-auth v0.1.3 (MIT) + patches/apple-auth-store-v1-md.patch
#   MbedTLS v3.6.2 (Apache-2.0)
# Outputs, like the reference project, under build/anisette-deps/arm64e:
#   libapple_auth_adi_arm64e.a libmbedcrypto_arm64e.a libmbedx509_arm64e.a libmbedtls_arm64e.a
#   aa_inc/apple_auth/export.h
# Requires Xcode command line tools, git, cmake, ninja, and network access on the build Mac.
set -e
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
DEPS="${ANISETTE_DEPS:-$ROOT/build/anisette-deps}"
SRC="$DEPS/src"
OUT="$DEPS/arm64e"
mkdir -p "$SRC" "$OUT"

SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
CXX="${IOS_CXX:-$(xcrun --find clang++)}"
CC="${IOS_CC:-$(xcrun --find clang)}"
CM="${IOS_CMAKE:-$(command -v cmake)}"
NINJA="${IOS_NINJA:-$(command -v ninja)}"
DEPLOY="${IOS_DEPLOYMENT_TARGET:-27.0}"
[ -n "$SDK" ] && [ -n "$CXX" ] && [ -n "$CC" ] && [ -n "$CM" ] && [ -n "$NINJA" ] || {
  echo "build-anisette-deps.sh: need Xcode/iOS SDK, clang++, cmake and ninja" >&2
  exit 1
}

AA="$SRC/apple-auth"
MB="$SRC/mbedtls"
if [ ! -d "$AA/.git" ]; then
  echo "== cloning apple-auth"
  git clone -q --depth 1 --branch v0.1.3 https://github.com/apple-auth/apple-auth.git "$AA"
fi
git -C "$AA" checkout -q 98c862f7bebc8283a9b87f1578e703f0765dc81d 2>/dev/null || {
  echo "build-anisette-deps.sh: apple-auth checkout 98c862f failed" >&2
  exit 1
}
if ! git -C "$AA" apply --reverse --check "$ROOT/patches/apple-auth-store-v1-md.patch" 2>/dev/null; then
  git -C "$AA" apply "$ROOT/patches/apple-auth-store-v1-md.patch"
fi
if [ ! -d "$MB/.git" ]; then
  echo "== cloning MbedTLS"
  git clone -q --depth 1 --branch v3.6.2 --recurse-submodules --shallow-submodules \
    https://github.com/Mbed-TLS/mbedtls.git "$MB"
fi
git -C "$MB" checkout -q 107ea89daaefb9867ea9121002fbbdf926780e98 2>/dev/null || {
  echo "build-anisette-deps.sh: MbedTLS checkout 107ea89 failed" >&2
  exit 1
}
if [ ! -f "$MB/framework/CMakeLists.txt" ]; then
  git -C "$MB" submodule update --init --depth 1 --recursive
fi

echo "== building MbedTLS for iOS arm64e"
MB_BUILD="$DEPS/mbedtls-build"
rm -rf "$MB_BUILD"
"$CM" -S "$MB" -B "$MB_BUILD" -G Ninja \
  -DCMAKE_SYSTEM_NAME=iOS \
  -DCMAKE_OSX_SYSROOT="$SDK" \
  -DCMAKE_OSX_ARCHITECTURES=arm64e \
  -DCMAKE_OSX_DEPLOYMENT_TARGET="$DEPLOY" \
  -DCMAKE_C_COMPILER="$CC" \
  -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
  -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON
"$CM" --build "$MB_BUILD" -j4 --target mbedcrypto mbedx509 mbedtls
cp "$MB_BUILD/library/libmbedcrypto.a" "$OUT/libmbedcrypto_arm64e.a"
cp "$MB_BUILD/library/libmbedx509.a" "$OUT/libmbedx509_arm64e.a"
cp "$MB_BUILD/library/libmbedtls.a" "$OUT/libmbedtls_arm64e.a"

echo "== generating apple-auth export header"
AA_INC="$OUT/aa_inc"
rm -rf "$AA_INC"
mkdir -p "$AA_INC/apple_auth"
cat > "$AA_INC/apple_auth/export.h" <<'HEADER'
#ifndef APPLE_AUTH_EXPORT_H
#define APPLE_AUTH_EXPORT_H
#ifdef APPLE_AUTH_STATIC_DEFINE
#  define APPLE_AUTH_EXPORT
#  define APPLE_AUTH_CLIENT_EXPORT
#else
#  if defined(_WIN32) || defined(__CYGWIN__)
#    ifdef apple_auth_EXPORTS
#      define APPLE_AUTH_EXPORT __declspec(dllexport)
#      define APPLE_AUTH_CLIENT_EXPORT __declspec(dllexport)
#    else
#      define APPLE_AUTH_EXPORT __declspec(dllimport)
#      define APPLE_AUTH_CLIENT_EXPORT __declspec(dllimport)
#    endif
#  elif defined(__GNUC__) && __GNUC__ >= 4
#    define APPLE_AUTH_EXPORT __attribute__((visibility("default")))
#    define APPLE_AUTH_CLIENT_EXPORT __attribute__((visibility("default")))
#  else
#    define APPLE_AUTH_EXPORT
#    define APPLE_AUTH_CLIENT_EXPORT
#  endif
#endif
#endif
HEADER

echo "== building apple-auth ADI/core/Store core for iOS arm64e"
OBJ="$DEPS/aa-obj"
rm -rf "$OBJ" && mkdir -p "$OBJ"
AA="$AA" OBJ="$OBJ" CXX="$CXX" SDK="$SDK" OUT="$OUT" AA_INC="$AA_INC" MB="$MB" ROOT="$ROOT" \
  DEPLOY="$DEPLOY" \
  sh -c '
    set -e
    for src in $(find "$AA/src/adi" "$AA/src/crypto" "$AA/src/sap" "$AA/src/store" \
                  -name "*.cpp" | sort); do
      name="$(printf "%s" "${src#$AA/src/}" | tr "/" "_")"
      ob="$OBJ/${name%.cpp}.o"
      "$CXX" -arch arm64e -isysroot "$SDK" -miphoneos-version-min="$DEPLOY" \
        -std=c++20 -O2 -DAPPLE_AUTH_STATIC_DEFINE \
        -I"$AA/include" -I"$AA/src" -I"$AA_INC" -I"$MB/include" -c "$src" -o "$ob"
    done
  '
ar rcs "$OUT/libapple_auth_adi_arm64e.a" "$OBJ"/*.o
echo "build-anisette-deps.sh: built $OUT"
ls -l "$OUT"/lib*.a
