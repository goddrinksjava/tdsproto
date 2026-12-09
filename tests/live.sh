#!/bin/sh
# Live integration suite: build the C driver and run it against a real server.
#
#   podman run -d --rm --name tdsp-mssql \
#     -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Tdsp_Test1x \
#     -p 127.0.0.1:14333:1433 mcr.microsoft.com/mssql/server:2022-latest
#   sh tests/live.sh                    # 127.0.0.1 14333 sa Tdsp_Test1x master
#   sh tests/live.sh host port user pass db
#
# Not part of test.sh: the unit suite must not need a server.
set -eu
cd "$(dirname "$0")/.."

cc="${CC:-cc}"
cflags="-std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc"

mkdir -p build
"$cc" $cflags src/*.c tests/live.c -o build/test_live
exec ./build/test_live "$@"
