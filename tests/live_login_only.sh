#!/bin/sh
# Live login-only (TDS ENCRYPT_OFF) suite: drives the sans-I/O core with an
# OpenSSL memory-BIO TLS driver that terminates TLS for LOGIN7 and then detaches.
#
#   podman run -d --rm --name tdsp-mssql \
#     -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Tdsp_Test1x \
#     -p 127.0.0.1:14333:1433 mcr.microsoft.com/mssql/server:2022-latest
#   sh tests/live_login_only.sh            # 127.0.0.1 14333 sa Tdsp_Test1x master
#   sh tests/live_login_only.sh host port user pass db
#
# Not part of test.sh: it needs OpenSSL and a server.
set -eu
cd "$(dirname "$0")/.."

cc="${CC:-cc}"
cflags="-std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc"

mkdir -p build
"$cc" $cflags src/*.c tests/live_tls.c -o build/test_live_login_only -lssl -lcrypto
exec ./build/test_live_login_only "$@"
