#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-"$HOME/Library/Android/sdk"}}
ndk=${ANDROID_NDK_HOME:-${NDK:-"$sdk/ndk/28.2.13676358"}}
if [ ! -d "$ndk" ] && [ -z "${ANDROID_NDK_HOME:-}${NDK:-}" ]; then
  for installed in "$sdk"/ndk/*; do
    [ -d "$installed" ] && ndk=$installed
  done
fi
cc=
for host in "$ndk"/toolchains/llvm/prebuilt/*; do
  candidate="$host/bin/aarch64-linux-android35-clang"
  if [ -x "$candidate" ]; then cc=$candidate; break; fi
done
[ -n "$cc" ] || { echo "Android NDK clang not found under $ndk" >&2; exit 1; }

"$cc" -O2 -std=gnu11 -static -fno-stack-protector -fno-pic \
  -DTIMERROOT_UNSAFE_PTY_EXPERIMENT \
  -ffunction-sections -fdata-sections "$here/timer.c" \
  -o "$here/timer-bzk6-probe" \
  -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread

"$cc" -O2 -std=gnu11 -fno-stack-protector \
  "$here/timer-bootstrap.c" -o "$here/timer-bootstrap" \
  -Wl,-s -Wl,--build-id=none -Wl,-z,max-page-size=16384
