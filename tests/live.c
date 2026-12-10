/* Live integration test: the sans-I/O core driven by a blocking TCP socket.
 *
 * Not part of the unit suite; run it against a SQL Server container:
 *
 *   podman run -d --rm --name tdsp-mssql \
 *     -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD=Tdsp_Test1x \
 *     -p 127.0.0.1:14333:1433 mcr.microsoft.com/mssql/server:2022-latest
 *   sh tests/live.sh
 *
 * Each test asserts on the bytes the server actually sent, not on a fixture:
 * login, result cells, RPC parameters, a streamed MAX parameter, a TVP, a bulk
 * copy, and cancellation followed by a reusable connection.
 */
#include "tdsproto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define STATE_CAP (64 * 1024)
#define IN_CAP    (64 * 1024)
#define VAL_CAP   (32 * 1024)
#define META_CAP  TDSP_META_MAX
#define DIAG_CAP  (8 * 1024)
#define ENV_CAP   (1024)
#define OUT_CAP   (16 * 1024)

static _Alignas(TDSP_ALIGN) unsigned char g_state[STATE_CAP];
static unsigned char g_in[IN_CAP];
static unsigned char g_values[VAL_CAP];
static unsigned char g_nulls[TDSP_NULLS_BYTES];
static unsigned char g_meta[META_CAP];
static unsigned char g_diag[DIAG_CAP];
static unsigned char g_env[ENV_CAP];
static unsigned char g_out[OUT_CAP];

static int g_fd = -1;

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "check failed: %s (%s:%d)\n", #x, __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

static tdsp_bytes bstr(const char *s)
{
    tdsp_bytes b;
    b.ptr = (const uint8_t *)s;
    b.len = (uint32_t)strlen(s);
    return b;
}

static void fail(const char *what)
{
    fprintf(stderr, "live: %s\n", what);
    exit(1);
}

/* -------------------------------------------------------------- transport */

static void tcp_connect(const char *host, uint16_t port)
{
    int tries;

    for (tries = 0; tries < 120; tries++) {
        struct sockaddr_in a;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct timeval tv;

        if (fd < 0)
            fail("socket()");
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
            close(fd);
            fail("inet_pton");
        }
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            tv.tv_sec = 60;
            tv.tv_usec = 0;
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            g_fd = fd;
            return;
        }
        close(fd);
        sleep(1);
    }
    fail("cannot connect to the server");
}

static void write_all(const void *p, size_t n)
{
    const unsigned char *q = (const unsigned char *)p;

    while (n != 0) {
        ssize_t w = send(g_fd, q, n, 0);
        if (w <= 0)
            fail("send");
        q += (size_t)w;
        n -= (size_t)w;
    }
}

static void flush_out(tdsp_core *c)
{
    uint32_t off, len;

    while (tdsp_out_pending(c, &off, &len)) {
        if (getenv("TDSP_DUMP") != NULL) {
            uint32_t i;
            fprintf(stderr, "send %u:", (unsigned)len);
            for (i = 0; i < len; i++)
                fprintf(stderr, " %02x", g_out[off + i]);
            fprintf(stderr, "\n");
        }
        write_all(g_out + off, len);
        tdsp_out_advance(c, len);
    }
}

static void read_in(tdsp_core *c)
{
    uint32_t off, len;
    ssize_t r;

    tdsp_in_slot(c, &off, &len);
    if (len == 0)
        fail("no input slot while the core wants bytes");
    r = recv(g_fd, g_in + off, len, 0);
    if (r == 0)
        fail("recv: the server closed the connection");
    if (r < 0) {
        fprintf(stderr, "live: recv: %s\n", strerror(errno));
        exit(1);
    }
    if (getenv("TDSP_DUMP") != NULL) {
        uint32_t i;
        fprintf(stderr, "recv %d:", (int)r);
        for (i = 0; i < (uint32_t)r; i++)
            fprintf(stderr, " %02x", g_in[off + i]);
        fprintf(stderr, "\n");
    }
    tdsp_in_advance(c, (uint32_t)r);
}

/* ------------------------------------------------------------- diagnostics */

static void print_error(const tdsp_core *c)
{
    uint32_t off = 0, len = 0;

    tdsp_error_text(c, &off, &len);
    fprintf(stderr, "server error %d (class %u, state %u): %.*s\n",
            (int)tdsp_error_number(c), (unsigned)tdsp_error_class(c),
            (unsigned)tdsp_error_state(c), (int)len,
            len != 0 ? (const char *)g_diag + off : "");
}

/* ------------------------------------------------------------ cell capture */

typedef struct {
    tdsp_core *c;
    uint16_t ncols;
    uint64_t cells;
    uint64_t stream_bytes;
    struct {
        uint8_t null;
        uint32_t len;
        uint8_t bytes[64];
    } v[8][4];
} capture;

static void store(capture *cp, uint64_t row, uint16_t col, int nul,
                  const void *p, uint32_t len)
{
    size_t i;

    if (row >= 8 || col >= 4)
        return;
    cp->v[row][col].null = (uint8_t)nul;
    cp->v[row][col].len = len;
    memset(cp->v[row][col].bytes, 0, sizeof cp->v[row][col].bytes);
    if (p != NULL)
        for (i = 0; i < len && i < sizeof cp->v[row][col].bytes; i++)
            cp->v[row][col].bytes[i] = ((const uint8_t *)p)[i];
}

static void drain_stream(tdsp_core *c, uint16_t col, capture *cp)
{
    int textual = tdsp_col_encoding(c, col) != TDSP_ENC_BINARY;

    cp->stream_bytes = 0;
    for (;;) {
        unsigned char tmp[4096];
        size_t used = 0;
        int more = 1;
        tdsp_rc rc;

        if (textual)
            rc = tdsp_stream_utf8(c, tmp, sizeof tmp, &used, &more);
        else
            rc = tdsp_stream_raw(c, tmp, sizeof tmp, &used, &more);
        if (rc == TDSP_NEED_IN) {
            read_in(c);
            continue;
        }
        if (rc != TDSP_OK)
            fail("stream read");
        cp->stream_bytes += used;
        if (!more)
            return;
    }
}

static void walk_fill(tdsp_core *c, const tdsp_fill *f, capture *cp)
{
    uint32_t k, off = 0;

    for (k = 0; k < tdsp_fill_ncells(f); k++) {
        uint16_t col;
        uint64_t row;
        uint8_t kind;
        uint16_t elem;
        size_t align;
        int nul;

        /* A RETURN (output parameter / status) is one cell that is not a row
           cell; the caller ignores it. */
        if (cp->ncols == 0) {
            cp->cells++;
            continue;
        }
        col = (uint16_t)(cp->cells % cp->ncols);
        row = cp->cells / cp->ncols;
        kind = tdsp_col_kind(c, col);
        elem = tdsp_col_elem(c, col);
        align = kind == TDSP_VAR ? 4
              : (elem < sizeof(void *) ? elem : sizeof(void *));
        if (align == 0)
            align = 1;
        nul = (g_nulls[k >> 3] >> (k & 7)) & 1;

        if (nul) {
            store(cp, row, col, 1, NULL, 0);
        } else {
            off = (off + (uint32_t)align - 1) & ~((uint32_t)align - 1);
            if (kind == TDSP_FIXED) {
                store(cp, row, col, 0, g_values + off, elem);
                off += elem;
            } else {
                uint32_t voff, vlen;
                memcpy(&voff, g_values + off, 4);
                memcpy(&vlen, g_values + off + 4, 4);
                off += TDSP_VAR_CELL_BYTES;
                if (voff == 0xFFFFFFFFu) {
                    drain_stream(c, col, cp);
                    store(cp, row, col, 0, NULL, (uint32_t)cp->stream_bytes);
                } else {
                    store(cp, row, col, 0, g_in + voff, vlen);
                }
            }
        }
        cp->cells++;
    }
}

/* ---------------------------------------------------------------- pumping */

typedef void (*supply_fn)(tdsp_core *c, void *ctx);

static void no_supply(tdsp_core *c, void *ctx)
{
    (void)c;
    (void)ctx;
    fail("unexpected NEED_PARAM");
}

/* Runs one request to its final DONE (or IDLE when there is no response). */
static uint64_t run_request(tdsp_core *c, capture *cp, supply_fn sup, void *ctx)
{
    unsigned long iter = 0;

    for (;;) {
        const tdsp_fill *f = tdsp_poll(c);
        tdsp_ev ev = tdsp_fill_ev(f);

        if (++iter > 200000) {
            fprintf(stderr, "run_request stuck: event %d, param %u\n",
                    (int)ev, (unsigned)tdsp_param_current(c));
            fail("run_request made no progress");
        }

        if (ev != TDSP_EV_RETURN && tdsp_fill_ncells(f) != 0)
            walk_fill(c, f, cp);
        else if (ev == TDSP_EV_RETURN &&
                 (tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0)
            (void)tdsp_stream_skip(c);

        switch (ev) {
        case TDSP_EV_NONE:
        case TDSP_EV_SENT:
        case TDSP_EV_COLUMNS:
        case TDSP_EV_INFO:
        case TDSP_EV_ENVCHANGE:
        case TDSP_EV_BUSY:
            break;
        case TDSP_EV_NEED_OUT:
            flush_out(c);
            break;
        case TDSP_EV_NEED_IN:
            read_in(c);
            break;
        case TDSP_EV_NEED_PARAM:
            sup(c, ctx);
            break;
        case TDSP_EV_METADATA:
            cp->ncols = tdsp_ncols(c);
            cp->cells = 0;
            break;
        case TDSP_EV_DONE:
            if ((tdsp_done_flags(c) & 0x0001) != 0)   /* DONE_MORE */
                break;
            return tdsp_done_affected(c);
        case TDSP_EV_RETURN:
            /* An output parameter or the procedure's return status; not a row. */
            break;
        case TDSP_EV_IDLE:
            return 0;
        case TDSP_EV_ERROR:
            print_error(c);
            fail("server returned an error");
            break;
        case TDSP_EV_TOO_SMALL:
            fail("TDSP_EV_TOO_SMALL");
            break;
        case TDSP_EV_ERR:
            fail("core error");
            break;
        case TDSP_EV_CLOSED:
            fail("connection closed");
            break;
        default:
            fprintf(stderr, "live: run_request event %d\n", (int)ev);
            fail("unexpected event");
            break;
        }
    }
}

/* Pumps a request until its packet is written (no response is waited for). */
static void run_to_sent(tdsp_core *c, supply_fn sup, void *ctx)
{
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));

        switch (ev) {
        case TDSP_EV_NEED_OUT:
            flush_out(c);
            break;
        case TDSP_EV_NEED_PARAM:
            sup(c, ctx);
            break;
        case TDSP_EV_SENT:
            return;
        case TDSP_EV_NONE:
        case TDSP_EV_BUSY:
            break;
        default:
            fail("run_to_sent: unexpected event");
        }
    }
}

/* --------------------------------------------------------------- requests */

static void exec_sql(tdsp_core *c, const char *sql, capture *cp)
{
    cp->ncols = 0;
    cp->cells = 0;
    CHECK(tdsp_exec(c, sql, strlen(sql)) == TDSP_OK);
    (void)run_request(c, cp, no_supply, NULL);
}

static void login(tdsp_core *c)
{
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));

        switch (ev) {
        case TDSP_EV_NEED_OUT:
            flush_out(c);
            break;
        case TDSP_EV_NEED_IN:
            read_in(c);
            break;
        case TDSP_EV_LOGIN_OK:
            return;
        case TDSP_EV_INFO:
        case TDSP_EV_ENVCHANGE:
            break;
        case TDSP_EV_ERROR:
            print_error(c);
            fail("login failed");
            break;
        case TDSP_EV_AUTH:
            fail("SQL authentication asked for a token");
            break;
        case TDSP_EV_ROUTING:
            fail("server asked to route");
            break;
        case TDSP_EV_TLS_START:
            fprintf(stderr, "live: server requires TLS (effective mode %u); "
                            "the core does not terminate TLS\n",
                    (unsigned)tdsp_encrypt_mode(c));
            exit(1);
        case TDSP_EV_ERR:
            print_error(c);
            {
                size_t i;
                fprintf(stderr, "live: first bytes: ");
                for (i = 0; i < 300; i++)
                    fprintf(stderr, "%02x ", g_in[i]);
                fprintf(stderr, "\n");
            }
            fail("core error during login (encryption/state?)");
            break;
        case TDSP_EV_CLOSED:
            fail("connection closed during login");
            break;
        case TDSP_EV_TOO_SMALL:
            fprintf(stderr, "live: TDSP_TOO_SMALL, required %u\n",
                    (unsigned)tdsp_required(c));
            exit(1);
        default:
            fprintf(stderr, "live: login event %d\n", (int)ev);
            fail("login: unexpected event");
        }
    }
}

/* ---------------------------------------------------------------- the tests */

static void test_cells(tdsp_core *c)
{
    capture cap;
    static const char sql[] =
        "SELECT 42, CAST('hi' AS nvarchar(10)), CAST(1.25 AS decimal(5,2))";
    int32_t i;
    tdsp_decimal d;
    uint8_t scale;

    memset(&cap, 0, sizeof cap);
    exec_sql(c, sql, &cap);
    CHECK(cap.ncols == 3);
    CHECK(cap.cells == 3);

    CHECK(!cap.v[0][0].null && cap.v[0][0].len == 4);
    memcpy(&i, cap.v[0][0].bytes, 4);
    CHECK(i == 42);

    CHECK(!cap.v[0][1].null && cap.v[0][1].len == 4);
    CHECK(memcmp(cap.v[0][1].bytes, "h\0i\0", 4) == 0);

    CHECK(!cap.v[0][2].null && cap.v[0][2].len == 16);
    memcpy(&d, cap.v[0][2].bytes, sizeof d);
    scale = tdsp_col_scale(c, 2);
    CHECK(d.hi == 0 && d.lo == 125);
    CHECK(scale == 2);
    puts("  cells: int, nvarchar, decimal ok");
}

static void test_stream_recv(tdsp_core *c)
{
    capture cap;

    memset(&cap, 0, sizeof cap);
    exec_sql(c,
             "SELECT REPLICATE(CAST('x' AS nvarchar(max)), 5000)", &cap);
    CHECK(cap.ncols == 1 && cap.cells == 1);
    CHECK(!cap.v[0][0].null);
    CHECK(cap.v[0][0].len == 5000);
    puts("  streamed result: 5000 bytes ok");
}

static void test_large_batch(tdsp_core *c)
{
    static char sql[6000];
    capture cap;
    int32_t v;

    memcpy(sql, "SELECT 1", 8);
    memset(sql + 8, ' ', sizeof sql - 9);
    sql[sizeof sql - 1] = 0;

    memset(&cap, 0, sizeof cap);
    exec_sql(c, sql, &cap);
    CHECK(cap.cells == 1 && !cap.v[0][0].null && cap.v[0][0].len == 4);
    memcpy(&v, cap.v[0][0].bytes, 4);
    CHECK(v == 1);
    puts("  large batch: multi-packet EXEC ok");
}

static void test_rpc_int(tdsp_core *c)
{
    tdsp_params *ps;
    tdsp_param *p;
    void *mem;
    capture cap;
    int32_t i;

    mem = malloc(tdsp_params_size(3));
    CHECK(mem != NULL);
    ps = tdsp_params_init(mem, 3);
    CHECK(ps != NULL);

    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@stmt", 5 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "SELECT @p1 + 1",
                              (uint32_t)strlen("SELECT @p1 + 1"), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 1);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@params", 7 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "@p1 int", 7, 0) == TDSP_OK);
    p = tdsp_params_at(ps, 2);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@p1", 3 }) == TDSP_OK);
    CHECK(tdsp_param_set(p, TDSP_K_INT, (tdsp_value){ .i32 = 41 }, 0) == TDSP_OK);

    memset(&cap, 0, sizeof cap);
    cap.ncols = 1;
    CHECK(tdsp_rpc(c, "sp_executesql", 13, ps) == TDSP_OK);
    (void)run_request(c, &cap, no_supply, NULL);
    CHECK(cap.cells == 1 && !cap.v[0][0].null && cap.v[0][0].len == 4);
    memcpy(&i, cap.v[0][0].bytes, 4);
    CHECK(i == 42);
    free(mem);
    puts("  rpc: scalar parameter ok");
}

typedef struct {
    uint32_t sent;
    uint32_t total;
} chunks;

/* Real chunk supplier: 1000 bytes of 'x' per round until the value ends. */
static void supply_x(tdsp_core *c, void *ctx)
{
    chunks *ch = (chunks *)ctx;
    static char x[1000];
    uint32_t n = ch->total - ch->sent;
    int more;

    if (x[0] == 0)
        memset(x, 'x', sizeof x);
    if (n > sizeof x)
        n = sizeof x;
    more = (ch->sent + n < ch->total);
    CHECK(tdsp_param_supply(c, x, n, more) == TDSP_OK);
    ch->sent += n;
}

static void test_rpc_large_text(tdsp_core *c)
{
    tdsp_params *ps;
    tdsp_param *p;
    void *mem;
    capture cap;
    static char big[2000];
    int32_t i;

    memset(big, 'x', sizeof big);
    mem = malloc(tdsp_params_size(3));
    CHECK(mem != NULL);
    ps = tdsp_params_init(mem, 3);
    CHECK(ps != NULL);

    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@stmt", 5 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "SELECT LEN(@p1)",
                              (uint32_t)strlen("SELECT LEN(@p1)"), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 1);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@params", 7 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "@p1 nvarchar(2000)",
                              (uint32_t)strlen("@p1 nvarchar(2000)"), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 2);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@p1", 3 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, big, sizeof big, 2000) == TDSP_OK);

    memset(&cap, 0, sizeof cap);
    cap.ncols = 1;
    CHECK(tdsp_rpc(c, "sp_executesql", 13, ps) == TDSP_OK);
    (void)run_request(c, &cap, no_supply, NULL);
    CHECK(cap.cells == 1 && !cap.v[0][0].null && cap.v[0][0].len == 4);
    memcpy(&i, cap.v[0][0].bytes, 4);
    CHECK(i == 2000);
    free(mem);
    puts("  rpc: large nvarchar parameter ok");
}

static void test_rpc_stream_param(tdsp_core *c)
{
    tdsp_params *ps;
    tdsp_param *p;
    void *mem;
    capture cap;
    chunks ch;
    int64_t i;

    mem = malloc(tdsp_params_size(3));
    CHECK(mem != NULL);
    ps = tdsp_params_init(mem, 3);
    CHECK(ps != NULL);

    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@stmt", 5 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "SELECT LEN(@p1)",
                              (uint32_t)strlen("SELECT LEN(@p1)"), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 1);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@params", 7 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "@p1 nvarchar(max)",
                              (uint32_t)strlen("@p1 nvarchar(max)"), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 2);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@p1", 3 }) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "xxxxxxxxxx", 10, 0) == TDSP_OK);
    CHECK(tdsp_param_total(p, 10000) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);

    ch.sent = 10;                 /* the first chunk is in the parameter */
    ch.total = 10000;

    memset(&cap, 0, sizeof cap);
    cap.ncols = 1;
    CHECK(tdsp_rpc(c, "sp_executesql", 13, ps) == TDSP_OK);
    (void)run_request(c, &cap, supply_x, &ch);
    CHECK(ch.sent == ch.total);
    CHECK(cap.cells == 1 && !cap.v[0][0].null && cap.v[0][0].len == 8);
    memcpy(&i, cap.v[0][0].bytes, 8);
    CHECK(i == 10000);
    free(mem);
    puts("  rpc: streamed nvarchar(max) parameter ok");
}

static void test_tvp(tdsp_core *c)
{
    capture cap;
    tdsp_tvp *t;
    tdsp_params *ps;
    tdsp_param *p;
    void *mem, *pmem;
    int32_t a[2] = { 1, 2 };
    tdsp_bytes b[2];
    uint8_t nulls[1] = { 0x02 };
    tdsp_value_arrays arr;
    int32_t i;

    exec_sql(c, "IF OBJECT_ID(N'dbo.p_tvp', N'P') IS NOT NULL DROP PROCEDURE dbo.p_tvp", &cap);
    exec_sql(c, "IF TYPE_ID(N'dbo.tvp_test') IS NOT NULL DROP TYPE dbo.tvp_test", &cap);
    exec_sql(c,
             "CREATE TYPE dbo.tvp_test AS TABLE "
             "(a int NOT NULL, b nvarchar(10) NULL)", &cap);
    exec_sql(c,
             "CREATE PROCEDURE dbo.p_tvp @t dbo.tvp_test READONLY AS "
             "SELECT a, b FROM @t ORDER BY a", &cap);

    mem = malloc(tdsp_tvp_size(2));
    CHECK(mem != NULL);
    t = tdsp_tvp_init(mem, 2, 2);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("tvp_test")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&arr, 0, sizeof arr);
    arr.i32 = a;
    CHECK(tdsp_tvp_col_values(t, 0, arr) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 1, TDSP_K_NVARCHAR, 1, 0, 0, 10) == TDSP_OK);
    b[0] = (tdsp_bytes){ (const uint8_t *)"x", 1 };
    b[1] = (tdsp_bytes){ (const uint8_t *)"", 0 };
    memset(&arr, 0, sizeof arr);
    arr.bytes = b;
    CHECK(tdsp_tvp_col_values(t, 1, arr) == TDSP_OK);
    CHECK(tdsp_tvp_col_nulls(t, 1, nulls) == TDSP_OK);

    pmem = malloc(tdsp_params_size(1));
    CHECK(pmem != NULL);
    ps = tdsp_params_init(pmem, 1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, (tdsp_bytes){ (const uint8_t *)"@t", 2 }) == TDSP_OK);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);

    memset(&cap, 0, sizeof cap);
    cap.ncols = 2;
    CHECK(tdsp_rpc(c, "dbo.p_tvp", 9, ps) == TDSP_OK);
    (void)run_request(c, &cap, no_supply, NULL);
    CHECK(cap.cells == 4);
    CHECK(!cap.v[0][0].null && cap.v[0][0].len == 4);
    memcpy(&i, cap.v[0][0].bytes, 4);
    CHECK(i == 1);
    CHECK(!cap.v[0][1].null && cap.v[0][1].len == 2);
    CHECK(memcmp(cap.v[0][1].bytes, "x\0", 2) == 0);
    CHECK(!cap.v[1][0].null && cap.v[1][1].null);
    memcpy(&i, cap.v[1][0].bytes, 4);
    CHECK(i == 2);

    free(pmem);
    free(mem);
    puts("  tvp: table-valued parameter round trip ok");
}

static void test_bulk(tdsp_core *c)
{
    capture cap;
    tdsp_type_name *tn;
    tdsp_bulk *b;
    void *mem, *tmem;
    int32_t a[2] = { 1, 2 };
    tdsp_bytes bs[2];
    uint8_t nulls[1] = { 0x02 };
    tdsp_value_arrays arr;
    uint64_t affected;

    exec_sql(c, "IF OBJECT_ID(N'dbo.bulk_test', N'U') IS NOT NULL DROP TABLE dbo.bulk_test", &cap);
    exec_sql(c, "CREATE TABLE dbo.bulk_test (a int NOT NULL, b nvarchar(10) NULL)", &cap);

    /* Zero rows first: COLMETADATA + DONE alone, one EOM packet. */
    {
        tdsp_type_name *etn;
        tdsp_bulk *eb;
        void *emem, *etmem;

        etmem = malloc(tdsp_type_name_size());
        CHECK(etmem != NULL);
        etn = tdsp_type_name_init(etmem);
        CHECK(tdsp_type_name_set(etn,
                                 (tdsp_bytes){ (const uint8_t *)"master", 6 },
                                 (tdsp_bytes){ (const uint8_t *)"dbo", 3 },
                                 (tdsp_bytes){ (const uint8_t *)"bulk_test", 9 }) == TDSP_OK);
        emem = malloc(tdsp_bulk_size(1));
        CHECK(emem != NULL);
        eb = tdsp_bulk_init(emem, 1);
        CHECK(tdsp_bulk_table(eb, etn) == TDSP_OK);
        CHECK(tdsp_bulk_col(eb, 0, (tdsp_bytes){ (const uint8_t *)"a", 1 },
                            TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
        CHECK(tdsp_bulk_begin(c, eb) == TDSP_OK);
        (void)run_request(c, &cap, no_supply, NULL);
        CHECK(tdsp_bulk_end(c, eb) == TDSP_OK);
        (void)run_request(c, &cap, no_supply, NULL);
        free(emem);
        free(etmem);
        puts("  bulk: empty copy ok");
    }

    tmem = malloc(tdsp_type_name_size());
    CHECK(tmem != NULL);
    tn = tdsp_type_name_init(tmem);
    CHECK(tdsp_type_name_set(tn,
                             (tdsp_bytes){ (const uint8_t *)"master", 6 },
                             (tdsp_bytes){ (const uint8_t *)"dbo", 3 },
                             (tdsp_bytes){ (const uint8_t *)"bulk_test", 9 }) == TDSP_OK);
    mem = malloc(tdsp_bulk_size(2));
    CHECK(mem != NULL);
    b = tdsp_bulk_init(mem, 2);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 0, (tdsp_bytes){ (const uint8_t *)"a", 1 },
                        TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 1, (tdsp_bytes){ (const uint8_t *)"b", 1 },
                        TDSP_K_NVARCHAR, 1, 0, 0, 10) == TDSP_OK);

    memset(&cap, 0, sizeof cap);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);
    (void)run_request(c, &cap, no_supply, NULL);      /* the INSERT BULK ack */

    bs[0] = (tdsp_bytes){ (const uint8_t *)"x", 1 };
    bs[1] = (tdsp_bytes){ (const uint8_t *)"", 0 };
    memset(&arr, 0, sizeof arr);
    arr.i32 = a;
    CHECK(tdsp_bulk_values(c, b, 0, arr) == TDSP_OK);
    memset(&arr, 0, sizeof arr);
    arr.bytes = bs;
    CHECK(tdsp_bulk_values(c, b, 1, arr) == TDSP_OK);
    CHECK(tdsp_bulk_nulls(c, b, 1, nulls) == TDSP_OK);
    CHECK(tdsp_bulk_rows(c, b, 2) == TDSP_OK);
    run_to_sent(c, no_supply, NULL);

    CHECK(tdsp_bulk_end(c, b) == TDSP_OK);
    affected = run_request(c, &cap, no_supply, NULL);
    (void)affected;              /* the SELECT below is the authoritative count */

    memset(&cap, 0, sizeof cap);
    exec_sql(c, "SELECT COUNT(*), SUM(a) FROM dbo.bulk_test", &cap);
    CHECK(cap.cells == 2);
    CHECK(!cap.v[0][0].null && cap.v[0][0].len == 4);
    CHECK(!cap.v[0][1].null && cap.v[0][1].len == 4);
    {
        int32_t count, sum;
        memcpy(&count, cap.v[0][0].bytes, 4);
        memcpy(&sum, cap.v[0][1].bytes, 4);
        CHECK(count == 2 && sum == 3);
    }

    free(mem);
    free(tmem);
    puts("  bulk: insert and count ok");
}

static void test_cancel(tdsp_core *c)
{
    capture cap;

    memset(&cap, 0, sizeof cap);
    CHECK(tdsp_exec(c, "WAITFOR DELAY '00:00:05'", 24) == TDSP_OK);
    run_to_sent(c, no_supply, NULL);
    CHECK(tdsp_cancel(c) == TDSP_OK);
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_OUT) {
            flush_out(c);
            continue;
        }
        if (ev == TDSP_EV_NEED_IN) {
            read_in(c);
            continue;
        }
        if (ev == TDSP_EV_IDLE)
            break;
        if (ev == TDSP_EV_ERR)
            fail("cancel: core error");
        /* Everything the server sent before the acknowledgement is discarded. */
    }

    memset(&cap, 0, sizeof cap);
    exec_sql(c, "SELECT 7", &cap);
    CHECK(cap.cells == 1 && !cap.v[0][0].null && cap.v[0][0].len == 4);
    {
        int32_t v;
        memcpy(&v, cap.v[0][0].bytes, 4);
        CHECK(v == 7);
    }
    puts("  cancel: attention acknowledged, connection reusable");
}

int main(int argc, char **argv)
{
    const char *host = argc > 1 ? argv[1] : "127.0.0.1";
    uint16_t port = (uint16_t)(argc > 2 ? atoi(argv[2]) : 14333);
    const char *user = argc > 3 ? argv[3] : "sa";
    const char *pass = argc > 4 ? argv[4] : "Tdsp_Test1x";
    const char *db = argc > 5 ? argv[5] : "master";
    tdsp_core *c = NULL;

    if (tdsp_state_size() > sizeof g_state)
        fail("state buffer too small");
    CHECK(tdsp_init(g_state, sizeof g_state, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_IN, g_in, sizeof g_in) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_VALUES, g_values, sizeof g_values) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_NULLS, g_nulls, sizeof g_nulls) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_META, g_meta, sizeof g_meta) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_DIAG, g_diag, sizeof g_diag) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_ENV, g_env, sizeof g_env) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_OUT, g_out, sizeof g_out) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_HOST, host, strlen(host)) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_USER, user, strlen(user)) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_PASSWORD, pass, strlen(pass)) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_DATABASE, db, strlen(db)) == TDSP_OK);
    CHECK(tdsp_set_u32(c, TDSP_OPT_PORT, port) == TDSP_OK);
    CHECK(tdsp_set_u32(c, TDSP_OPT_ENCRYPT, TDSP_ENCRYPT_NONE) == TDSP_OK);
    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);

    tcp_connect(host, port);
    CHECK(tdsp_connect(c) == TDSP_OK);
    login(c);
    puts("login ok");

    test_cells(c);
    test_large_batch(c);
    test_stream_recv(c);
    test_rpc_int(c);
    test_rpc_large_text(c);
    test_rpc_stream_param(c);
    test_tvp(c);
    test_bulk(c);
    test_cancel(c);

    (void)tdsp_close(c);
    close(g_fd);
    puts("live tests passed");
    return 0;
}
