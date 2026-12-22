#!/usr/bin/env bash
# Builds native/linux-x64/libmcl.so for correctness tests on Linux (needs g++, make, git, python3).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"; work="${1:-$(mktemp -d)}"
git clone https://github.com/herumi/mcl "$work/mcl"; cd "$work/mcl"
git checkout e9ca88cf92b2bd04551f57f5c8600c512ced0035
make -j"$(nproc)" lib/libmcl.so
mkdir -p "$here/native/linux-x64"; cp lib/libmcl.so "$here/native/linux-x64/"
