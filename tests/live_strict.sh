#!/bin/sh
# Live TDS 8.0 (strict encryption) suite: TLS 1.3 + ALPN "tds/8.0" before
# PRELOGIN, then the whole session inside TLS.
#
# Needs a server with strict encryption enabled and a certificate:
#
#   podman run -d --name tdsp-s2025 -e ACCEPT_EULA=Y \
#     -e MSSQL_SA_PASSWORD=Strict_Test1x -p 127.0.0.1:14336:1433 \
#     mcr.microsoft.com/mssql/server:2025-latest
#   podman exec tdsp-s2025 /opt/mssql/bin/mssql-conf set network.forcestrict 1
#   # install a cert as network.tlscert / network.tlskey, then restart
#
# SQL Server 2022 on Linux does not support TLS 1.3 or strict encryption.
#
#   sh tests/live_strict.sh            # 127.0.0.1 14336 sa Strict_Test1x master
#   sh tests/live_strict.sh host port user pass db
#
# Not part of test.sh: it needs OpenSSL and a strict server.
set -eu
cd "$(dirname "$0")/.."

cc="${CC:-cc}"
cflags="-std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc"

mkdir -p build
"$cc" $cflags src/*.c tests/live_tls.c -o build/test_live_strict -lssl -lcrypto
TDSP_STRICT=1 exec ./build/test_live_strict "$@"
