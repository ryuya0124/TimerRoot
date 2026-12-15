#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd)
ndk=${ANDROID_NDK_HOME:-"$HOME/Library/Android/sdk/ndk/28.2.13676358"}
cc="$ndk/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android35-clang"

"$cc" -O2 -std=gnu11 -static -fno-stack-protector -fno-pic \
  -ffunction-sections -fdata-sections "$here/timer.c" \
  -o "$here/timer-bzk6-probe" \
  -Wl,--gc-sections -Wl,-s -Wl,--build-id=none -Wl,-z,norelro -pthread
