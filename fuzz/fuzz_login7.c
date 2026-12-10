/* libFuzzer target: LOGIN7 framed across packets.
 *
 * The input drives the negotiated packet size, the five login strings (encoded
 * as valid UTF-8, including two-, three- and four-byte code points, so
 * surrogate pairs and packet-boundary splits are reachable) and an optional
 * external-auth token. The only scripted server byte is the PRELOGIN reply that
 * turns encryption off; the login itself is entirely local.
 *
 * Every framed packet is checked against the record it claims to be: packet
 * type, a length within the negotiated size, EOM only on the last, consecutive
 * packet ids, and a reassembled message whose length field and header offsets
 * are all inside it. A crash, hang, sanitizer report or broken invariant is a
 * defect in the builder.
 *
 * Build and run: sh fuzz.sh login7
 */
#include "tdsproto.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define STATE_CAP (64 * 1024)
#define IN_CAP    (16 * 1024)
#define VAL_CAP   (1024)
#define META_CAP  (1024)
#define DIAG_CAP  (1024)
#define ENV_CAP   (1024)
#define OUT_CAP   (32 * 1024)     /* >= the largest packet size */
#define MSG_CAP   (32 * 1024)
#define TOKEN_CAP (8 * 1024)

static _Alignas(TDSP_ALIGN) unsigned char g_state[STATE_CAP];
static unsigned char g_in[IN_CAP];
static unsigned char g_values[VAL_CAP];
static unsigned char g_nulls[TDSP_NULLS_BYTES];
static unsigned char g_meta[META_CAP];
static unsigned char g_diag[DIAG_CAP];
static unsigned char g_env[ENV_CAP];
static unsigned char g_out[OUT_CAP];
static unsigned char g_token[TOKEN_CAP];
static unsigned char g_msg[MSG_CAP];
static unsigned char g_pkt[8 + 128];

static const unsigned char prelogin_reply[] = {
    0x00, 0x00, 0x0B, 0x00, 0x06,
    0x01, 0x00, 0x11, 0x00, 0x01,
    0xFF,
    15, 0, 40, 0, 0, 0,
    0x02                    /* encryption: not supported -> NONE */
};

typedef struct {
    const uint8_t *p;
    size_t n, i;
} fz;

static uint32_t fz_u8(fz *f)
{
    return f->i < f->n ? f->p[f->i++] : 0;
}

static uint32_t fz_u32(fz *f)
{
    uint32_t v = fz_u8(f);
    v |= fz_u8(f) << 8;
    v |= fz_u8(f) << 16;
    v |= fz_u8(f) << 24;
    return v;
}

static uint32_t fz_below(fz *f, uint32_t m)
{
    return m ? fz_u32(f) % m : 0;
}

static size_t put_utf8(uint8_t *d, uint32_t cp)
{
    if (cp < 0x80) {
        d[0] = (uint8_t)cp;
        return 1;
    }
    if (cp < 0x800) {
        d[0] = (uint8_t)(0xC0 | (cp >> 6));
        d[1] = (uint8_t)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        d[0] = (uint8_t)(0xE0 | (cp >> 12));
        d[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        d[2] = (uint8_t)(0x80 | (cp & 0x3F));
        return 3;
    }
    d[0] = (uint8_t)(0xF0 | (cp >> 18));
    d[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
    d[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
    d[3] = (uint8_t)(0x80 | (cp & 0x3F));
    return 4;
}

/* Fill `dst` with at most `cap` bytes of valid UTF-8, chosen by the input. */
static size_t fill_utf8(fz *f, uint8_t *dst, size_t cap)
{
    uint32_t count = fz_below(f, (uint32_t)cap + 1);
    size_t len = 0;

    while (count-- > 0 && len < cap) {
        uint32_t b = fz_u8(f);
        uint32_t cp;
        size_t n;
        uint8_t tmp[4];

        switch (b & 3u) {
        case 0:
            cp = 0x20 + (b >> 2) % 0x5Fu;            /* printable ASCII */
            break;
        case 1:
            cp = 0x80 + ((b << 8 | fz_u8(f)) % 0x780u);
            break;
        case 2:
            cp = 0x800 + ((b << 8 | fz_u8(f)) % 0xF800u);
            if (cp >= 0xD800 && cp <= 0xDFFF)
                cp += 0x800;                          /* skip surrogates */
            break;
        default:
            cp = 0x10000 + ((b << 8 | fz_u8(f)) % 0x100000u);
            break;
        }
        n = put_utf8(tmp, cp);
        if (len + n > cap)
            break;
        memcpy(dst + len, tmp, n);
        len += n;
    }
    return len;
}

static void check_failed(const char *what, int line)
{
    fprintf(stderr, "login7 fuzz: invariant failed: %s (line %d)\n", what, line);
    abort();
}
#define check(x) do { if (!(x)) check_failed(#x, __LINE__); } while (0)

static uint32_t rd16(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t rd32(const unsigned char *p)
{
    return rd16(p) | (rd16(p + 2) << 16);
}

static void drain(tdsp_core *c, unsigned char *dst, size_t *at, uint32_t cap,
                  int *packets, int *last, uint32_t pkt)
{
    uint32_t off, len;
    uint32_t id;

    check(tdsp_out_pending(c, &off, &len));
    check(len >= 8 && len <= pkt);
    check(g_out[off] == 0x10);                        /* LOGIN7 */
    check((((uint32_t)g_out[off + 2] << 8) | g_out[off + 3]) == len);
    id = *packets + 1;
    check(g_out[off + 6] == (unsigned char)id);
    check(!*last);                                    /* nothing after EOM */
    *last = g_out[off + 1] & 0x01;
    check(*at + (len - 8) <= cap);
    memcpy(dst + *at, g_out + off + 8, len - 8);
    *at += len - 8;
    (*packets)++;
    tdsp_out_advance(c, len);
}

static void feed(tdsp_core *c, const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        uint32_t off, len;
        size_t take;
        tdsp_in_slot(c, &off, &len);
        check(len != 0);
        take = n - i < len ? n - i : len;
        memcpy(g_in + off, p + i, take);
        tdsp_in_advance(c, (uint32_t)take);
        i += take;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fz f;
    tdsp_core *c = NULL;
    const tdsp_fill *fev;
    uint32_t pkt;
    size_t msg_len = 0;
    int external, packets = 0, last = 0;
    uint8_t host[256], user[128], pass[128], app[128], db[128];
    size_t host_len, user_len, pass_len, app_len, db_len;

    if (tdsp_state_size() > sizeof g_state)
        return 0;

    f.p = data;
    f.n = size;
    f.i = 0;

    pkt = 512 + fz_below(&f, 32767u - 512u + 1u);
    external = fz_u8(&f) & 1u;

    host_len = fill_utf8(&f, host, 255);
    user_len = fill_utf8(&f, user, 127);
    pass_len = fill_utf8(&f, pass, 127);
    app_len = fill_utf8(&f, app, 127);
    db_len = fill_utf8(&f, db, 127);

    check(tdsp_init(g_state, sizeof g_state, TDSP_VERSION_MAJOR,
                    TDSP_VERSION_MINOR, &c) == TDSP_OK);
    check(c != NULL);
    check(tdsp_set_buf(c, TDSP_BUF_IN, g_in, sizeof g_in) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_VALUES, g_values, sizeof g_values) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_NULLS, g_nulls, sizeof g_nulls) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_META, g_meta, sizeof g_meta) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_DIAG, g_diag, sizeof g_diag) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_ENV, g_env, sizeof g_env) == TDSP_OK);
    check(tdsp_set_buf(c, TDSP_BUF_OUT, g_out, sizeof g_out) == TDSP_OK);
    check(tdsp_set_str(c, TDSP_STR_HOST, (const char *)host, host_len) == TDSP_OK);
    check(tdsp_set_str(c, TDSP_STR_USER, (const char *)user, user_len) == TDSP_OK);
    check(tdsp_set_str(c, TDSP_STR_PASSWORD, (const char *)pass, pass_len) == TDSP_OK);
    check(tdsp_set_str(c, TDSP_STR_APPNAME, (const char *)app, app_len) == TDSP_OK);
    check(tdsp_set_str(c, TDSP_STR_DATABASE, (const char *)db, db_len) == TDSP_OK);
    if (external)
        check(tdsp_set_u32(c, TDSP_OPT_AUTH, TDSP_AUTH_EXTERNAL) == TDSP_OK);
    check(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, pkt) == TDSP_OK);

    check(tdsp_connect(c) == TDSP_OK);

    /* PRELOGIN out, then in. */
    fev = tdsp_poll(c);
    check(tdsp_fill_ev(fev) == TDSP_EV_NEED_OUT);
    {
        uint32_t off, len;
        check(tdsp_out_pending(c, &off, &len));
        tdsp_out_advance(c, len);
    }
    fev = tdsp_poll(c);
    check(tdsp_fill_ev(fev) == TDSP_EV_NEED_IN);
    {
        size_t n = sizeof prelogin_reply;
        g_pkt[0] = 0x04;
        g_pkt[1] = 0x01;
        g_pkt[2] = (unsigned char)((n + 8) >> 8);
        g_pkt[3] = (unsigned char)(n + 8);
        g_pkt[4] = 0;
        g_pkt[5] = 0;
        g_pkt[6] = 1;
        g_pkt[7] = 0;
        memcpy(g_pkt + 8, prelogin_reply, n);
        feed(c, g_pkt, 8 + n);
    }

    if (external) {
        uint32_t token_len = 1 + fz_below(&f, TOKEN_CAP);
        uint32_t i;
        for (i = 0; i < token_len; i++)
            g_token[i] = (unsigned char)fz_u8(&f);
        fev = tdsp_poll(c);
        check(tdsp_fill_ev(fev) == TDSP_EV_AUTH);
        check(tdsp_auth(c, g_token, token_len) == TDSP_OK);
    }

    for (;;) {
        fev = tdsp_poll(c);
        if (tdsp_fill_ev(fev) == TDSP_EV_NEED_IN)
            break;
        if (tdsp_fill_ev(fev) != TDSP_EV_NEED_OUT) {
            uint32_t eo = 0, el = 0;
            fprintf(stderr,
                    "login7 fuzz: event %u after %d packets (%zu bytes), "
                    "pkt=%u host=%zu user=%zu pass=%zu app=%zu db=%zu ext=%d\n",
                    (unsigned)tdsp_fill_ev(fev), packets, msg_len, pkt,
                    host_len, user_len, pass_len, app_len, db_len, external);
            tdsp_error_text(c, &eo, &el);
            if (el != 0)
                fwrite(g_diag + eo, 1, el, stderr);
            abort();
        }
        drain(c, g_msg, &msg_len, sizeof g_msg, &packets, &last, pkt);
    }

    /* The record is complete and self-consistent. */
    check(packets >= 1);
    check(last);
    check(msg_len >= 94);
    check(rd32(g_msg) == (uint32_t)msg_len);
    {
        /* (offset, length) pairs: strings count UTF-16 units, the extension
           block and the SSPI token count bytes. */
        static const struct { uint16_t off, len, units; } fields[] = {
            { 36, 38, 1 }, { 40, 42, 1 }, { 44, 46, 1 },
            { 48, 50, 1 }, { 52, 54, 1 }, { 68, 70, 1 },
            { 56, 58, 0 }, { 78, 80, 0 }
        };
        size_t k;
        for (k = 0; k < sizeof fields / sizeof fields[0]; k++) {
            uint32_t at = rd16(g_msg + fields[k].off);
            uint32_t n = rd16(g_msg + fields[k].len);
            if (n == 0)
                continue;                            /* absent field */
            check(at >= 94);
            check(at + (fields[k].units ? n * 2 : n) <= msg_len);
        }
    }
    return 0;
}
