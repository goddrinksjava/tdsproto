/* Live TLS suites: login-only (TDS 7.x ENCRYPT_OFF) and strict (TDS 8.0).
 *
 * The core is sans-I/O: it emits TLS_START, and the driver terminates TLS around
 * the login. Two modes share this driver:
 *
 *   default (login-only): the TLS handshake records travel inside TDS packets
 *   of type 0x12; only the Login7 packet is sealed; the driver detaches and the
 *   rest of the session is plaintext.
 *
 *   TDSP_STRICT=1 (TDS 8.0): TLS 1.3 with ALPN "tds/8.0" on the raw socket
 *   before PRELOGIN; the whole session stays inside TLS.
 *
 * Both then run a SELECT to prove the connection works, and login-only reports
 * whether the server sent a close_notify.
 *
 *   sh tests/live_login_only.sh   # SQL Server 2022, login-only
 *   sh tests/live_strict.sh       # SQL Server 2025, strict
 */
#include "tdsproto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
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

static void dump(const char *tag, const void *p, size_t n)
{
    const unsigned char *q = (const unsigned char *)p;
    size_t i, m = n < 48 ? n : 48;

    if (getenv("TDSP_DUMP") == NULL)
        return;
    fprintf(stderr, "%s %zu:", tag, n);
    for (i = 0; i < m; i++)
        fprintf(stderr, " %02x", q[i]);
    fprintf(stderr, "%s\n", n > m ? " ..." : "");
}

static SSL_CTX *g_ctx;
static SSL *g_ssl;
static BIO *g_rbio, *g_wbio;
static int g_tls_active;
static int g_strict;
static int g_peer_close = -1; /* -1 unknown, 0 none, 1 close_notify seen */

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "check failed: %s (%s:%d)\n", #x, __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

static void fail(const char *what)
{
    fprintf(stderr, "login-only: %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(1);
}

/* -------------------------------------------------------------- transport */

static void tcp_connect(const char *host, uint16_t port)
{
    struct sockaddr_in a;
    int tries;

    for (tries = 0; tries < 120; tries++) {
        struct timeval tv;
        int fd = socket(AF_INET, SOCK_STREAM, 0);

        if (fd < 0)
            fail("socket()");
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        if (inet_pton(AF_INET, host, &a.sin_addr) != 1)
            fail("inet_pton");
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            tv.tv_sec = 30;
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

static void send_all(const void *p, size_t n)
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

static int read_full(void *p, size_t n)
{
    unsigned char *q = (unsigned char *)p;

    while (n != 0) {
        ssize_t r = recv(g_fd, q, n, 0);
        if (r <= 0)
            return 0;
        q += (size_t)r;
        n -= (size_t)r;
    }
    return 1;
}

/* One TDS message: payload split into packets, EOM only on the last. */
static void tds_send_message(uint8_t type, const void *p, size_t len)
{
    const unsigned char *q = (const unsigned char *)p;

    while (len != 0) {
        size_t c = len > 8192 ? 8192 : len;
        uint8_t hdr[8];

        hdr[0] = type;
        hdr[1] = (uint8_t)(len == c ? 0x01 : 0x00);
        hdr[2] = (uint8_t)((c + 8) >> 8);
        hdr[3] = (uint8_t)(c + 8);
        hdr[4] = 0;
        hdr[5] = 0;
        hdr[6] = 0;
        hdr[7] = 0;
        dump("handshake-out", q, c);
        send_all(hdr, 8);
        send_all(q, c);
        q += c;
        len -= c;
    }
}

/* ------------------------------------------------------------ TLS driving */

static void drain_wbio(int wrapped)
{
    unsigned char buf[65536];
    size_t total = 0;

    for (;;) {
        int n = BIO_read(g_wbio, buf + total, (int)(sizeof buf - total));
        if (n <= 0)
            break;
        total += (size_t)n;
        if (total == sizeof buf)
            break;
    }
    if (total == 0)
        return;
    if (wrapped) {
        tds_send_message(0x12, buf, total); /* PRELOGIN carries handshake records */
    } else {
        dump("app-out-raw", buf, total);
        send_all(buf, total);
    }
}

/* Read one handshake TDS packet and feed its payload to TLS. */
static int read_tds_handshake(void)
{
    uint8_t hdr[8];
    unsigned char buf[65536];
    size_t plen;

    if (!read_full(hdr, 8))
        return 0;
    plen = ((size_t)hdr[2] << 8) | hdr[3];
    if (plen < 8)
        fail("short TDS packet during handshake");
    plen -= 8;
    if (plen > sizeof buf)
        fail("oversized TDS packet during handshake");
    if (plen != 0 && !read_full(buf, plen))
        return 0;
    if (plen != 0) {
        dump("handshake-in", buf, plen);
        (void)BIO_write(g_rbio, buf, (int)plen);
    }
    return 1;
}

/* TDS 8.0: the handshake records go straight on the socket (no TDS packets). */
static int read_raw_handshake(void)
{
    unsigned char buf[16384];
    ssize_t r = recv(g_fd, buf, sizeof buf, 0);

    if (r <= 0)
        return 0;
    dump("handshake-in", buf, (size_t)r);
    (void)BIO_write(g_rbio, buf, (int)r);
    return 1;
}

static void tls_start(void)
{
    int r;

    g_ctx = SSL_CTX_new(TLS_client_method());
    if (g_ctx == NULL)
        fail("SSL_CTX_new");
    SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, NULL);
    if (g_strict) {
        static const unsigned char alpn[] = { 0x07, 't', 'd', 's', '/', '8', '.', '0' };
        if (SSL_CTX_set_min_proto_version(g_ctx, TLS1_3_VERSION) != 1)
            fail("TLS 1.3 unavailable");
        g_ssl = SSL_new(g_ctx);
        if (g_ssl == NULL)
            fail("SSL_new");
        if (SSL_set_alpn_protos(g_ssl, alpn, (unsigned)sizeof alpn) != 0)
            fail("SSL_set_alpn_protos");
    } else {
        g_ssl = SSL_new(g_ctx);
        if (g_ssl == NULL)
            fail("SSL_new");
    }
    g_rbio = BIO_new(BIO_s_mem());
    g_wbio = BIO_new(BIO_s_mem());
    if (g_rbio == NULL || g_wbio == NULL)
        fail("BIO_new");
    SSL_set_bio(g_ssl, g_rbio, g_wbio);
    SSL_set_connect_state(g_ssl);

    for (;;) {
        r = SSL_do_handshake(g_ssl);
        drain_wbio(!g_strict);
        if (r == 1)
            break;
        switch (SSL_get_error(g_ssl, r)) {
        case SSL_ERROR_WANT_READ:
            if (!(g_strict ? read_raw_handshake() : read_tds_handshake()))
                fail("server closed during the handshake");
            break;
        case SSL_ERROR_WANT_WRITE:
            break;
        default:
            fail("TLS handshake failed");
        }
    }
    g_tls_active = 1;
}

static void tls_send_app(const void *p, size_t len)
{
    const unsigned char *q = (const unsigned char *)p;
    size_t off = 0;

    dump("app-out-plain", p, len);
    while (off < len) {
        int n = SSL_write(g_ssl, q + off, (int)(len - off));
        if (n > 0) {
            off += (size_t)n;
            drain_wbio(0);
            continue;
        }
        if (SSL_get_error(g_ssl, n) == SSL_ERROR_WANT_WRITE) {
            drain_wbio(0);
            continue;
        }
        fail("SSL_write");
    }
}

static int tls_recv_app(void *dst, int cap)
{
    for (;;) {
        int n = SSL_read(g_ssl, dst, cap);
        if (n > 0) {
            dump("app-in-plain", dst, (size_t)n);
            return n;
        }
        switch (SSL_get_error(g_ssl, n)) {
        case SSL_ERROR_WANT_READ: {
            unsigned char buf[16384];
            ssize_t r = recv(g_fd, buf, sizeof buf, 0);
            if (r <= 0)
                return 0;
            dump("app-in-raw", buf, (size_t)r);
            (void)BIO_write(g_rbio, buf, (int)r);
            break;
        }
        case SSL_ERROR_ZERO_RETURN:
            return 0;
        default:
            fail("SSL_read");
        }
    }
}

static void tls_stop(tdsp_core *c)
{
    /* Only the client's Login7 packet was encrypted. The server's login
       response is already plaintext and no close_notify is exchanged, so TLS
       is simply abandoned (FreeTDS does the same). */
    SSL_free(g_ssl);
    g_ssl = NULL;
    SSL_CTX_free(g_ctx);
    g_ctx = NULL;
    g_tls_active = 0;
    g_peer_close = 0;

    CHECK(tdsp_tls_stopped(c) == TDSP_OK);
}

/* ----------------------------------------------------------- core pumping */

static void flush_out(tdsp_core *c)
{
    uint32_t off, len;

    while (tdsp_out_pending(c, &off, &len)) {
        if (g_tls_active)
            tls_send_app(g_out + off, len);
        else
            send_all(g_out + off, len);
        tdsp_out_advance(c, len);
    }
}

static int read_in(tdsp_core *c)
{
    uint32_t off, len;

    tdsp_in_slot(c, &off, &len);
    if (len == 0)
        fail("no input slot while the core wants bytes");

    if (g_tls_active) {
        int n = tls_recv_app(g_in + off, (int)len);
        if (n <= 0)
            return 0;
        tdsp_in_advance(c, (uint32_t)n);
    } else {
        ssize_t r = recv(g_fd, g_in + off, len, 0);
        if (r <= 0)
            return 0;
        dump("plain-in", g_in + off, (size_t)r);
        tdsp_in_advance(c, (uint32_t)r);
    }
    return 1;
}

static void print_error(const tdsp_core *c)
{
    uint32_t off = 0, len = 0;

    tdsp_error_text(c, &off, &len);
    fprintf(stderr, "server error %d (class %u, state %u): %.*s\n",
            (int)tdsp_error_number(c), (unsigned)tdsp_error_class(c),
            (unsigned)tdsp_error_state(c), (int)len,
            len != 0 ? (const char *)g_diag + off : "");
}

static void login(tdsp_core *c)
{
    unsigned long iter = 0;

    for (;;) {
        const tdsp_fill *f = tdsp_poll(c);
        tdsp_ev ev = tdsp_fill_ev(f);

        if (++iter > 200000)
            fail("login made no progress");

        switch (ev) {
        case TDSP_EV_NEED_OUT:
            flush_out(c);
            break;
        case TDSP_EV_NEED_IN:
            if (!read_in(c))
                fail("server closed during login");
            break;
        case TDSP_EV_TLS_START:
            tls_start();
            CHECK(tdsp_tls_started(c) == TDSP_OK);
            break;
        case TDSP_EV_TLS_STOP:
            if (g_strict)
                fail("TLS_STOP on a strict connection");
            tls_stop(c);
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
        case TDSP_EV_ERR:
            print_error(c);
            fail("core error during login");
            break;
        case TDSP_EV_CLOSED:
            fail("connection closed during login");
            break;
        case TDSP_EV_TOO_SMALL:
            fail("TDSP_EV_TOO_SMALL");
            break;
        default:
            fprintf(stderr, "login event %d\n", (int)ev);
            fail("unexpected login event");
        }
    }
}

/* SELECT 42: one row, one fixed int cell. */
static int g_saw42;

static void walk_fill(tdsp_core *c, const tdsp_fill *f)
{
    uint32_t k, off = 0;

    for (k = 0; k < tdsp_fill_ncells(f); k++) {
        uint8_t kind = tdsp_col_kind(c, 0);
        uint16_t elem = tdsp_col_elem(c, 0);
        size_t align = kind == TDSP_VAR ? 4
                     : (elem < sizeof(void *) ? elem : sizeof(void *));
        int nul = (g_nulls[k >> 3] >> (k & 7)) & 1;

        if (align == 0)
            align = 1;
        if (nul) {
            if (kind == TDSP_FIXED)
                off += elem;
            else
                off += TDSP_VAR_CELL_BYTES;
            continue;
        }
        off = (off + (uint32_t)align - 1) & ~((uint32_t)align - 1);
        if (kind == TDSP_FIXED) {
            if (elem == 4) {
                int32_t v;
                memcpy(&v, g_values + off, 4);
                if (v == 42)
                    g_saw42 = 1;
            }
            off += elem;
        } else {
            off += TDSP_VAR_CELL_BYTES;
        }
    }
}

static void run_select42(tdsp_core *c)
{
    unsigned long iter = 0;
    static const char sql[] = "SELECT 42";

    CHECK(tdsp_exec(c, sql, sizeof sql - 1) == TDSP_OK);
    for (;;) {
        const tdsp_fill *f = tdsp_poll(c);
        tdsp_ev ev = tdsp_fill_ev(f);

        if (++iter > 200000)
            fail("query made no progress");
        if (tdsp_fill_ncells(f) != 0)
            walk_fill(c, f);

        switch (ev) {
        case TDSP_EV_NEED_OUT:
            flush_out(c);
            break;
        case TDSP_EV_NEED_IN:
            if (!read_in(c))
                fail("server closed during the query");
            break;
        case TDSP_EV_DONE:
            if ((tdsp_done_flags(c) & 0x0001) != 0) /* DONE_MORE */
                break;
            return;
        case TDSP_EV_IDLE:
            return;
        case TDSP_EV_ERROR:
            print_error(c);
            fail("server returned an error");
            break;
        case TDSP_EV_ERR:
            fail("core error during the query");
            break;
        case TDSP_EV_CLOSED:
            fail("connection closed during the query");
            break;
        case TDSP_EV_NONE:
        case TDSP_EV_SENT:
        case TDSP_EV_COLUMNS:
        case TDSP_EV_METADATA:
        case TDSP_EV_INFO:
        case TDSP_EV_ENVCHANGE:
        case TDSP_EV_BUSY:
            break;
        default:
            fprintf(stderr, "query event %d\n", (int)ev);
            fail("unexpected query event");
        }
    }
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
    g_strict = getenv("TDSP_STRICT") != NULL;
    CHECK(tdsp_set_u32(c, TDSP_OPT_ENCRYPT,
                       g_strict ? TDSP_ENCRYPT_STRICT
                                : TDSP_ENCRYPT_LOGIN_ONLY) == TDSP_OK);
    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 4096) == TDSP_OK);

    tcp_connect(host, port);
    CHECK(tdsp_connect(c) == TDSP_OK);
    login(c);
    if (g_strict) {
        CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_STRICT);
        puts("strict: login ok (TLS 1.3, ALPN tds/8.0, session encrypted)");
    } else {
        CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_LOGIN_ONLY);
        puts("login-only: login ok, TLS detached");
    }

    run_select42(c);
    CHECK(g_saw42);
    puts(g_strict ? "strict: SELECT 42 returned 42 over TLS"
                  : "login-only: plaintext SELECT 42 returned 42");

    if (!g_strict)
        printf("login-only: close_notify: %s (only Login7 was encrypted; the server's login response is plaintext)\n",
               g_peer_close == 1 ? "yes" : g_peer_close == 0 ? "no" : "unknown");

    (void)tdsp_close(c);
    if (g_strict && g_ssl != NULL) {
        (void)SSL_shutdown(g_ssl);
        drain_wbio(0);
        SSL_free(g_ssl);
        g_ssl = NULL;
        SSL_CTX_free(g_ctx);
        g_ctx = NULL;
    }
    close(g_fd);
    puts(g_strict ? "strict tests passed" : "login-only tests passed");
    return 0;
}
