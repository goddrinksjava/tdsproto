#!/bin/sh
# Build and run one libFuzzer target against the sans-I/O core.
#
#   ./fuzz.sh server [libFuzzer args...]   arbitrary server bytes
#   ./fuzz.sh api    [libFuzzer args...]   random builder and request calls
#
# The harnesses allocate their own buffers; nothing here links a socket, TLS
# or a server. Any crash, sanitizer report or hang is a core defect.
set -eu
cd "$(dirname "$0")"

target="${1:-server}"
if [ "$#" -gt 0 ]; then
    shift
fi
case "$target" in
server) src=fuzz/fuzz_server.c ;;
api)    src=fuzz/fuzz_api.c ;;
login7) src=fuzz/fuzz_login7.c ;;
*)
    echo "usage: $0 [server|api|login7]" >&2
    exit 2
    ;;
esac

cc="${CC:-clang}"
mkdir -p build
"$cc" -std=c11 -g -O1 -fno-omit-frame-pointer \
    -fsanitize=fuzzer,address,undefined \
    -Iinclude -Isrc src/*.c "$src" -o "build/fuzz_$target"

exec "./build/fuzz_$target" -max_total_time=60 -rss_limit_mb=2048 "$@"
