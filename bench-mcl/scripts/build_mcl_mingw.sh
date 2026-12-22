#!/usr/bin/env bash
# Cross-compiles native/win-x64/mcl.dll on Linux (Ubuntu: apt install mingw-w64 git make python3).
# Usage: scripts/build_mcl_mingw.sh [work directory]
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"; work="${1:-$(mktemp -d)}"
git clone https://github.com/herumi/mcl "$work/mcl"; cd "$work/mcl"
git checkout e9ca88cf92b2bd04551f57f5c8600c512ced0035          # v4.49
patch -p1 < "$here/third_party/mcl/xbyak-mingw.patch"          # MinGW headers lack one field name
make -j"$(nproc)" OS=mingw64 ARCH=x86_64 CC=x86_64-w64-mingw32-gcc-posix CXX=x86_64-w64-mingw32-g++-posix AR=x86_64-w64-mingw32-ar \
     CFLAGS_USER="-D_WIN32_WINNT=0x0A00 -static" MCL_SLIB=lib/mcl.dll lib/mcl.dll
x86_64-w64-mingw32-strip lib/mcl.dll
cp lib/mcl.dll "$here/native/win-x64/mcl.dll"
x86_64-w64-mingw32-objdump -p "$here/native/win-x64/mcl.dll" | grep 'DLL Name'
