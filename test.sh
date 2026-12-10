#!/bin/sh
set -eu
cd "$(dirname "$0")"

mode="${1:-debug}"
cc="${CC:-cc}"
out="build"
cflags="-std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc"

case "$mode" in
debug)
    cflags="$cflags -O0 -g"
    ;;
release)
    cflags="$cflags -O2 -DNDEBUG"
    ;;
asan)
    cflags="$cflags -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
    out="build/asan"
    ;;
*)
    echo "usage: $0 [debug|release|asan]" >&2
    exit 2
    ;;
esac

mkdir -p "$out"
"$cc" $cflags src/*.c tests/test_main.c -o "$out/test_tdsproto"
"$out/test_tdsproto"

# Committed fuzz inputs, replayed through the same harness libFuzzer runs.
"$cc" $cflags src/*.c fuzz/fuzz_server.c tests/fuzz_replay.c \
    -o "$out/test_fuzz_replay"
files=""
for f in fuzz/regress/*; do
    if [ -e "$f" ]; then
        files="$files $f"
    fi
done
"$out/test_fuzz_replay" $files

# The LOGIN7 framing harness has its own corpus: a record that ends exactly on a
# packet boundary once produced an empty trailing packet.
"$cc" $cflags src/*.c fuzz/fuzz_login7.c tests/fuzz_replay.c \
    -o "$out/test_fuzz_login7_replay"
files=""
for f in fuzz/regress_login7/*; do
    if [ -e "$f" ]; then
        files="$files $f"
    fi
done
"$out/test_fuzz_login7_replay" $files
