# tdsproto

A sans-I/O TDS 7.4 client core in C11. No allocation, no threads, no socket, no
TLS: every buffer is caller-provided and every byte is moved by the caller. The
core parses and frames; the driver does the I/O.

The public surface is `include/tdsproto.h`; the header is the contract.

## Build and test

Unix (gcc or clang):

```sh
./build.sh              # debug static library -> build/libtdsproto.a
./build.sh asan         # ASan+UBSan static library -> build/asan/libtdsproto.a
./test.sh               # unit tests, debug
./test.sh asan          # unit tests under ASan+UBSan
./test.sh release       # unit tests, -O2
```

Windows (MSVC or clang-cl):

```bat
build.bat
test.bat
```

The unit suite is C11 only and links nothing but libc.

## Fuzzing

`fuzz.sh` builds a libFuzzer target with ASan+UBSan (clang) and runs it:

```sh
./fuzz.sh server          # arbitrary server bytes through the result parser
./fuzz.sh api             # random builder calls and request framing
./fuzz.sh server -max_total_time=600
```

Each run defaults to 60 seconds. The `server` harness is also built by
`test.sh` with `tests/fuzz_replay.c`, which replays every file under
`fuzz/regress/`; an input that found a bug stays there as a regression.

## Live tests

`tests/live.c` drives the core over a blocking TCP socket against a real SQL
Server. It covers login, result cells, a multi-packet batch, a streamed result,
RPC scalar and streamed `nvarchar(max)` parameters, a TVP round trip, an empty
and a two-column/two-row bulk copy, and cancellation followed by a reusable
connection.

```sh
podman run -d --rm --name tdsp-mssql \
  -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Tdsp_Test1x \
  -p 127.0.0.1:14333:1433 mcr.microsoft.com/mssql/server:2022-latest
sh tests/live.sh          # host, port, user, password, database default to localhost
```

It is deliberately **not** part of `test.sh`: the unit suite needs no server.

## What works

- PRELOGIN, encryption negotiation (optional / required / login-only / strict /
  none) and LOGIN7 with SQL authentication, including the UTF8_SUPPORT feature
  block. External authentication supplies each round's token at
  `TDSP_EV_AUTH` (`tdsp_auth_token` gives the server's): the first goes in
  LOGIN7, later ones answer the server with a `0x11` packet, up to eight rounds.
  A login ROUTING ENVCHANGE surfaces as `TDSP_EV_ROUTING` with the alternate host
  and port in `tdsp_routing`.
- LOGINACK, ENVCHANGE, ERROR/INFO and DONE parsing during login.
- `tdsp_exec`: a UTF-8 SQL batch converted to UTF-16LE and framed across as many
  packets as `out` needs, with the ALL_HEADERS transaction-descriptor block.
- `tdsp_rpc` / `tdsp_rpc_id`: one RPC message (packet type 3) carrying a procedure
  name or number, the option flags, and a parameter list. The parameter builders
  (`tdsp_params_*`, `tdsp_param_*`) cover every scalar kind, NULL and OUTPUT,
  `nvarchar`/`varbinary` declared widths, XML, CLR UDTs and `sql_variant`; a
  streamed `nvarchar`/`varbinary`/XML/UDT value is supplied chunk by chunk through
  `TDSP_EV_NEED_PARAM` and `tdsp_param_supply` after declaring its total with
  `tdsp_param_total`, including a UTF-8 sequence split across chunks. The open
  packet is held between chunks so the closing PLP terminator shares the last
  data packet, which the live server requires.
- Table-valued parameters (`tdsp_tvp_*`, `tdsp_param_table`): the table type as a
  schema and name (SQL Server refuses a database part, error 8047), one descriptor
  per column, borrowed column arrays and NULL bitmaps, with declared or derived
  character/byte widths and a resumable `TVP_COLMETADATA` + rows + `TVP_END` body.
  The whole table is validated at `tdsp_rpc` time, so a bad value never leaves half
  a request on the wire.
- Bulk copy (`tdsp_bulk_*`): the generated `INSERT BULK` batch, then the packet
  type 7 stream of `COLMETADATA`, rows and the closing `DONE`, chunk by chunk. A
  chunk's tail waits in the open packet and `tdsp_bulk_end` appends the `DONE`
  there, so a small copy is one packet; the packet ids continue after the batch.
  The copy owns the connection from `tdsp_bulk_begin` to `tdsp_bulk_end`; every
  other request answers `TDSP_BUSY` in between.
- The resumable result token loop: COLMETADATA (every TDS 7.4 TYPE_INFO a result
  can carry), `TDSP_EV_METADATA` and batched `TDSP_EV_COLUMNS`, ROW/NBCROW,
  DONE, ENVCHANGE, ERROR/INFO, RETURNVALUE and RETURNSTATUS.
- Packed typed cells for every fixed-width type, inline `char`/`nchar`/`binary`
  up to 24 bytes, and the 8-byte view for variable-length values. Legacy
  `datetime`/`smalldatetime` are normalized to `tdsp_datetime2` at 100 ns.
- Fills that end mid-row, a partial `values` buffer, and `tdsp_skip` (cell count
  or the rest of the result). `tdsp_cancel` sends ATTENTION and discards the
  cancelled result up to its `DONE_ATTN`, leaving the connection reusable.
- PLP and legacy long values as stream markers with `tdsp_stream_view`,
  `tdsp_stream_raw`, `tdsp_stream_skip`, and transcoding `tdsp_stream_utf8` /
  `tdsp_stream_utf16` that carry a DBCS lead byte or a UTF-16 surrogate across
  chunk and input boundaries.
- `tdsp_sql_variant_decode`, and inline UTF-16LE <-> UTF-8 and code-page
  transcoding via `tdsp_name_utf8`, `tdsp_utf8`/`tdsp_utf16` and `tdsp_text_*`.
  Supported code pages: 437, 850, 874, 932, 936, 949, 950 and 1250–1258, as
  reported by `tdsp_codepage_supported`; unassigned bytes become U+FFFD.

## Not implemented yet

- A prepared-statement convenience layer. The core already carries what it needs:
  `sp_prepare` / `sp_execute` / `sp_unprepare` are ordinary RPC calls, built with
  `tdsp_rpc_id` and OUTPUT parameters.
- A result whose `COLMETADATA` does not fit `meta` fails the connection: the
  rows cannot be parsed without the column descriptors. Reconnect with a larger
  `meta`.

## Layout

```
include/tdsproto.h     the public API
src/                   the core (no external dependencies beyond libc)
tools/nls/             Windows NLS code-page tables, one file per page
tools/gen_codepages.py regenerates src/codepage_tables.c from tools/nls/
tests/test_main.c      unit tests
```
