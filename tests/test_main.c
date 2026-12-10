#include "tdsproto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { \
    if (!(x)) { \
        fprintf(stderr, "check failed: %s (%s:%d)\n", #x, __FILE__, __LINE__); \
        exit(1); \
    } \
} while (0)

static _Alignas(TDSP_ALIGN) unsigned char state[4096];
static unsigned char in_buf[32 << 10];
static unsigned char values_buf[32 << 10];
static unsigned char nulls_buf[TDSP_NULLS_BYTES];
static unsigned char meta_buf[TDSP_META_MAX];
static unsigned char diag_buf[8 << 10];
static unsigned char env_buf[1 << 10];
static unsigned char out_buf[16 << 10];
static unsigned char sent[64 << 10];
static size_t sent_len;

static void make_packet_ex(unsigned char *out, unsigned char type,
                           unsigned char status, const unsigned char *payload,
                           size_t len)
{
    size_t i;
    out[0] = type;
    out[1] = status;
    out[2] = (unsigned char)((len + 8) >> 8);
    out[3] = (unsigned char)(len + 8);
    out[4] = 0;
    out[5] = 0;
    out[6] = 1;
    out[7] = 0;
    for (i = 0; i < len; i++)
        out[8 + i] = payload[i];
}

static void make_packet(unsigned char *out, unsigned char type,
                        const unsigned char *payload, size_t len)
{
    make_packet_ex(out, type, 0x01, payload, len);
}

static tdsp_core *make_core(void)
{
    tdsp_core *c = NULL;
    tdsp_rc rc;

    CHECK(tdsp_state_size() <= sizeof state);
    rc = tdsp_init(state, sizeof state, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c);
    CHECK(rc == TDSP_OK);
    CHECK(c != NULL);
    CHECK(tdsp_set_buf(c, TDSP_BUF_IN, in_buf, sizeof in_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_VALUES, values_buf, sizeof values_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_NULLS, nulls_buf, sizeof nulls_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_META, meta_buf, sizeof meta_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_DIAG, diag_buf, sizeof diag_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_ENV, env_buf, sizeof env_buf) == TDSP_OK);
    CHECK(tdsp_set_buf(c, TDSP_BUF_OUT, out_buf, sizeof out_buf) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_HOST, "db.local", 8) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_USER, "sa", 2) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_PASSWORD, "secret", 6) == TDSP_OK);
    CHECK(tdsp_set_str(c, TDSP_STR_DATABASE, "master", 6) == TDSP_OK);
    return c;
}

static void drain_out(tdsp_core *c)
{
    uint32_t off, len;
    while (tdsp_out_pending(c, &off, &len)) {
        CHECK(off + len <= sizeof out_buf);
        CHECK(sent_len + len <= sizeof sent);
        memcpy(sent + sent_len, out_buf + off, len);
        sent_len += len;
        tdsp_out_advance(c, len);
    }
}

static void feed(tdsp_core *c, const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        uint32_t off, len;
        size_t take;
        tdsp_in_slot(c, &off, &len);
        CHECK(len != 0);
        take = n - i < len ? n - i : len;
        memcpy(in_buf + off, p + i, take);
        tdsp_in_advance(c, (uint32_t)take);
        i += take;
    }
}

static void test_abi_and_state(void)
{
    tdsp_core *c = NULL;
    unsigned char tiny[8];

    CHECK(tdsp_version_major() == TDSP_VERSION_MAJOR);
    CHECK(tdsp_version_minor() == TDSP_VERSION_MINOR);
    CHECK(tdsp_version_patch() == TDSP_VERSION_PATCH);
    CHECK(tdsp_init(state, sizeof state, TDSP_VERSION_MAJOR + 1, TDSP_VERSION_MINOR, &c) ==
          TDSP_VERSION_MISMATCH);
    CHECK(c == NULL);
    /* The minor is a minimum: a caller built for a newer minor needs a newer
       library, so it is refused like a major mismatch. (TDSP_VERSION_MINOR is 0
       today, so the accepted side is the equal case; a caller built for a lower
       minor takes the same branch.) */
    CHECK(tdsp_init(state, sizeof state, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR + 1, &c) ==
          TDSP_VERSION_MISMATCH);
    CHECK(c == NULL);
    CHECK(tdsp_init(state, sizeof state, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c) ==
          TDSP_OK);
    CHECK(c != NULL);
    CHECK(tdsp_init(tiny, sizeof tiny, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c) == TDSP_TOO_SMALL);
    CHECK(c == NULL);
    CHECK(tdsp_init(state + 1, sizeof state - 1, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c) ==
          TDSP_ERR);
    CHECK(c == NULL);
}

static void test_connect_and_login(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };
    static const unsigned char loginack_done[] = {
        0xAD, 10, 0,
        0x01,
        0x74, 0x00, 0x00, 0x04,
        0x00,
        16, 0,
        0x0A, 0x00,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    unsigned char packet[512];
    tdsp_core *c;
    const tdsp_fill *f;
    uint32_t off, len;
    size_t prelogin_len, login_len;

    sent_len = 0;
    c = make_core();
    CHECK(tdsp_connect(c) == TDSP_OK);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    CHECK(tdsp_packet_size(c) == 4096);
    CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_OPTIONAL);

    CHECK(tdsp_out_pending(c, &off, &len));
    CHECK(len == 47);
    CHECK(out_buf[off + 0] == 0x12);
    CHECK(out_buf[off + 1] == 0x01);
    CHECK(out_buf[off + 2] == 0x00 && out_buf[off + 3] == 47);
    CHECK(out_buf[off + 8 + 25] == 0xFF);
    CHECK(out_buf[off + 8 + 32] == 0x00); /* optional -> ENCRYPT_OFF */
    prelogin_len = len;
    drain_out(c);
    CHECK(sent_len == prelogin_len);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_NONE);

    CHECK(tdsp_out_pending(c, &off, &len));
    CHECK(out_buf[off + 0] == 0x10);
    CHECK(out_buf[off + 1] == 0x01);
    login_len = len;
    CHECK(login_len > 94);
    CHECK((size_t)out_buf[off + 8] == login_len - 8);
    CHECK(out_buf[off + 8 + 4] == 0x04);
    CHECK(out_buf[off + 8 + 7] == 0x74);
    CHECK(out_buf[off + 8 + 24] == 0x60);
    CHECK(out_buf[off + 8 + 25] == 0x02);
    CHECK(out_buf[off + 8 + 26] == 0x01);
    CHECK(out_buf[off + 8 + 27] == 0x10);
    drain_out(c);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, loginack_done, sizeof loginack_done);
    feed(c, packet, 8 + sizeof loginack_done);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_LOGIN_OK);
    {
        uint32_t tds = 0;
        uint16_t major = 0, minor = 0, build = 0;
        tdsp_login(c, &tds, &major, &minor, &build);
        CHECK(tds == 0x74000004u);
        CHECK(major == 16);
        CHECK(minor == 0);
        CHECK(build == 2560);
    }
}

/* LOGIN7 is a message, not a packet: the same record must come out byte for
   byte when the packet size forces it across several packets. */
static void test_login7_split(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };
    unsigned char packet[512];
    static unsigned char whole[4 << 10];
    static unsigned char parts[4 << 10];
    size_t whole_len = 0, parts_len = 0;
    tdsp_core *c;
    const tdsp_fill *f;
    uint32_t off, len;
    char buf[256];
    unsigned char pass_utf16[250];
    size_t i;
    int packets = 0, last = 0;

    sent_len = 0;
    c = make_core();
    for (i = 0; i < 255; i++) buf[i] = 'h';
    CHECK(tdsp_set_str(c, TDSP_STR_HOST, buf, 255) == TDSP_OK);
    for (i = 0; i < 127; i++) buf[i] = 'u';
    CHECK(tdsp_set_str(c, TDSP_STR_USER, buf, 127) == TDSP_OK);
    /* 123 ASCII bytes plus U+1F600, a surrogate pair in UTF-16. */
    for (i = 0; i < 123; i++) buf[i] = 'p';
    buf[123] = (char)0xF0;
    buf[124] = (char)0x9F;
    buf[125] = (char)0x98;
    buf[126] = (char)0x80;
    CHECK(tdsp_set_str(c, TDSP_STR_PASSWORD, buf, 127) == TDSP_OK);
    for (i = 0; i < 123; i++) {
        pass_utf16[i * 2] = 'p';
        pass_utf16[i * 2 + 1] = 0;
    }
    pass_utf16[246] = 0x3D;
    pass_utf16[247] = 0xD8;              /* U+D83D */
    pass_utf16[248] = 0x00;
    pass_utf16[249] = 0xDE;              /* U+DE00 */
    for (i = 0; i < 127; i++) buf[i] = 'a';
    CHECK(tdsp_set_str(c, TDSP_STR_APPNAME, buf, 127) == TDSP_OK);
    for (i = 0; i < 127; i++) buf[i] = 'd';
    CHECK(tdsp_set_str(c, TDSP_STR_DATABASE, buf, 127) == TDSP_OK);

    CHECK(tdsp_connect(c) == TDSP_OK);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);

    /* At the default 4096 the whole record is one packet. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    CHECK(tdsp_out_pending(c, &off, &len));
    CHECK(out_buf[off] == 0x10);
    CHECK(out_buf[off + 1] & 0x01);
    CHECK(len <= 4096);
    whole_len = len - 8;
    CHECK(whole_len <= sizeof whole);
    memcpy(whole, out_buf + off + 8, whole_len);
    drain_out(c);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    CHECK(whole_len > 512);              /* it cannot fit one minimum packet */

    /* The password is obfuscated bytewise; undo it and check the encoding,
       including the surrogate pair. */
    {
        uint32_t poff = (uint32_t)whole[44] | ((uint32_t)whole[45] << 8);
        uint32_t punits = (uint32_t)whole[46] | ((uint32_t)whole[47] << 8);
        CHECK(punits == 125);
        CHECK(poff + punits * 2 <= whole_len);
        for (i = 0; i < punits * 2; i++) {
            uint8_t b = whole[poff + i];
            uint8_t plain = (uint8_t)(((b << 4) | (b >> 4)) ^ 0x5A);
            CHECK(plain == pass_utf16[i]);
        }
    }

    /* At the minimum 512 the same record spans several, identical otherwise. */
    tdsp_reset(c);
    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    CHECK(tdsp_connect(c) == TDSP_OK);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);

    for (;;) {
        f = tdsp_poll(c);
        if (tdsp_fill_ev(f) == TDSP_EV_NEED_IN)
            break;
        CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
        CHECK(!last);
        CHECK(tdsp_out_pending(c, &off, &len));
        CHECK(len <= 512);
        CHECK(out_buf[off] == 0x10);
        CHECK(out_buf[off + 6] == (unsigned char)(packets + 1));
        last = out_buf[off + 1] & 0x01;
        CHECK(parts_len + (len - 8) <= sizeof parts);
        memcpy(parts + parts_len, out_buf + off + 8, len - 8);
        parts_len += len - 8;
        packets++;
        drain_out(c);
    }
    CHECK(packets > 1);
    CHECK(last);
    CHECK(parts_len == whole_len);
    /* Only the declared packet size (bytes 8..11) may differ. */
    CHECK(memcmp(parts, whole, 8) == 0);
    CHECK(memcmp(parts + 12, whole + 12, whole_len - 12) == 0);
    CHECK(parts[8] == 0x00 && parts[9] == 0x02);   /* 512 */
    CHECK(whole[8] == 0x00 && whole[9] == 0x10);   /* 4096 */
    CHECK(((uint32_t)parts[0] | ((uint32_t)parts[1] << 8) |
           ((uint32_t)parts[2] << 16) | ((uint32_t)parts[3] << 24)) ==
          (uint32_t)parts_len);
}

static void test_login_only_detach(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x00                    /* server accepts ENCRYPT_OFF (login-only) */
    };
    static const unsigned char loginack_done[] = {
        0xAD, 10, 0,
        0x01,
        0x74, 0x00, 0x00, 0x04,
        0x00,
        16, 0,
        0x0A, 0x00,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    unsigned char packet[512];
    tdsp_core *c;
    const tdsp_fill *f;

    sent_len = 0;
    c = make_core();
    CHECK(tdsp_set_u32(c, TDSP_OPT_ENCRYPT, TDSP_ENCRYPT_LOGIN_ONLY) == TDSP_OK);
    CHECK(tdsp_connect(c) == TDSP_OK);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_TLS_START);
    CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_LOGIN_ONLY);
    CHECK(tdsp_tls_started(c) == TDSP_OK);

    /* Login7 is the only encrypted packet. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);

    /* Once it is on the wire, detach before the plaintext login response. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_TLS_STOP);
    CHECK(tdsp_tls_stopped(c) == TDSP_OK);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, loginack_done, sizeof loginack_done);
    feed(c, packet, 8 + sizeof loginack_done);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_LOGIN_OK);

    /* The ack is only valid in the stop phase. */
    CHECK(tdsp_tls_stopped(c) == TDSP_BUSY);
}

static void test_strict_tls_order(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x01                    /* ENCRYPT_ON */
    };
    static const unsigned char loginack_done[] = {
        0xAD, 10, 0,
        0x01,
        0x74, 0x00, 0x00, 0x04,
        0x00,
        16, 0,
        0x0A, 0x00,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    unsigned char packet[512];
    tdsp_core *c;
    const tdsp_fill *f;
    uint32_t off, len;

    sent_len = 0;
    c = make_core();
    CHECK(tdsp_set_u32(c, TDSP_OPT_ENCRYPT, TDSP_ENCRYPT_STRICT) == TDSP_OK);
    CHECK(tdsp_connect(c) == TDSP_OK);

    /* TDS 8.0: TLS starts before PRELOGIN, and only once. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_TLS_START);
    CHECK(tdsp_encrypt_mode(c) == TDSP_ENCRYPT_STRICT);
    CHECK(tdsp_tls_started(c) == TDSP_OK);

    /* PRELOGIN is built inside that TLS session. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    CHECK(tdsp_out_pending(c, &off, &len));
    CHECK(out_buf[off + 0] == 0x12);
    drain_out(c);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);

    /* Login7 follows in the same TLS session: no second TLS_START. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, loginack_done, sizeof loginack_done);
    feed(c, packet, 8 + sizeof loginack_done);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_LOGIN_OK);
}

static void test_chunking(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };
    unsigned char packet[256];
    tdsp_core *c;
    const tdsp_fill *f;
    size_t i;

    sent_len = 0;
    c = make_core();
    CHECK(tdsp_connect(c) == TDSP_OK);
    drain_out(c);
    (void)tdsp_poll(c);

    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    for (i = 0; i < 8 + sizeof prelogin_reply; i++) {
        feed(c, packet + i, 1);
    }
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
}

static void do_login(tdsp_core *c)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };
    static const unsigned char loginack_done[] = {
        0xAD, 10, 0,
        0x01,
        0x74, 0x00, 0x00, 0x04,
        0x00,
        16, 0,
        0x0A, 0x00,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    unsigned char packet[512];
    const tdsp_fill *f;

    sent_len = 0;
    CHECK(tdsp_connect(c) == TDSP_OK);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, loginack_done, sizeof loginack_done);
    feed(c, packet, 8 + sizeof loginack_done);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_LOGIN_OK);
}

static void start_result(tdsp_core *c)
{
    const tdsp_fill *f;

    CHECK(tdsp_exec(c, "SELECT 1", 8) == TDSP_OK);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_OUT);
    drain_out(c);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_SENT);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NEED_IN);
}

static const unsigned char result_msg[] = {
    0x81, 0x02, 0x00,
    /* column 0: intn(4), name "id" */
    0, 0, 0, 0, 0x01, 0x00, 0x26, 0x04,
    0x02, 'i', 0, 'd', 0,
    /* column 1: nvarchar(5), raw collation, name "name" */
    0, 0, 0, 0, 0x01, 0x00, 0xE7, 0x0A, 0x00, 0, 0, 0, 0, 0,
    0x04, 'n', 0, 'a', 0, 'm', 0, 'e', 0,
    /* one row */
    0xD1,
    0x04, 0x2A, 0x00, 0x00, 0x00,
    0x06, 0x00, 'a', 0, 'b', 0, 'c', 0,
    /* DONE: count, affected 1 */
    0xFD, 0x10, 0x00, 0x00, 0x00,
    0x01, 0, 0, 0, 0, 0, 0, 0
};

static void test_result_basic(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    char name[32];
    size_t used = 0;
    int32_t v;
    uint32_t off, len;

    do_login(c);
    start_result(c);

    make_packet(packet, 0x04, result_msg, sizeof result_msg);
    feed(c, packet, 8 + sizeof result_msg);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_METADATA);
    CHECK(tdsp_ncols(c) == 2);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_COLUMNS);
    CHECK(tdsp_fill_first(f) == 0);
    CHECK(tdsp_fill_count(f) == 2);
    CHECK(tdsp_col_kind(c, 0) == TDSP_FIXED);
    CHECK(tdsp_col_elem(c, 0) == 4);
    CHECK(tdsp_col_tds_type(c, 0) == 0x26);
    CHECK(tdsp_col_nullable(c, 0) == 1);
    CHECK(tdsp_col_kind(c, 1) == TDSP_VAR);
    CHECK(tdsp_col_elem(c, 1) == TDSP_VAR_CELL_BYTES);
    CHECK(tdsp_col_max_len(c, 1) == 10);
    CHECK(tdsp_col_encoding(c, 1) == TDSP_ENC_UCS2);
    CHECK(tdsp_col_name_utf8(c, 0, name, sizeof name, &used) == TDSP_OK);
    CHECK(used == 2 && memcmp(name, "id", 2) == 0);
    CHECK(tdsp_col_name_utf8(c, 1, name, sizeof name, &used) == TDSP_OK);
    CHECK(used == 4 && memcmp(name, "name", 4) == 0);
    CHECK(tdsp_utf8(c, 1, "H\0i\0", 4, name, sizeof name, &used) == TDSP_OK);
    CHECK(used == 2 && memcmp(name, "Hi", 2) == 0);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 2);
    CHECK(tdsp_fill_nbytes(f) == 12);
    CHECK((nulls_buf[0] & 0x03) == 0);
    memcpy(&v, values_buf + 0, 4);
    CHECK(v == 42);
    memcpy(&off, values_buf + 4, 4);
    memcpy(&len, values_buf + 8, 4);
    CHECK(off != 0xFFFFFFFFu);
    CHECK(len == 6);
    CHECK(off + len <= sizeof in_buf);
    CHECK(memcmp(in_buf + off, "a\0b\0c\0", 6) == 0);
    CHECK(tdsp_done_flags(c) == 0x10);
    CHECK(tdsp_done_affected(c) == 1);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_IDLE);
}

static void test_result_chunked(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    size_t fed = 0, total = 8 + sizeof result_msg;
    int done = 0, saw_meta = 0, saw_cols = 0, saw_done = 0;
    uint32_t cells = 0;

    do_login(c);
    start_result(c);

    make_packet(packet, 0x04, result_msg, sizeof result_msg);
    while (!done) {
        const tdsp_fill *f = tdsp_poll(c);
        tdsp_ev ev = tdsp_fill_ev(f);
        cells += tdsp_fill_ncells(f);
        switch (ev) {
        case TDSP_EV_NEED_OUT:
            drain_out(c);
            break;
        case TDSP_EV_NEED_IN:
            if (fed < total) {
                feed(c, packet + fed, 1);
                fed++;
            } else {
                CHECK(0 && "no more input");
            }
            break;
        case TDSP_EV_METADATA:
            saw_meta++;
            break;
        case TDSP_EV_COLUMNS:
            saw_cols++;
            break;
        case TDSP_EV_DONE:
            saw_done++;
            break;
        case TDSP_EV_IDLE:
            done = 1;
            break;
        case TDSP_EV_ERR:
            CHECK(0 && "protocol error");
            break;
        default:
            break;
        }
    }
    CHECK(saw_meta == 1);
    CHECK(saw_cols >= 1);
    CHECK(saw_done == 1);
    CHECK(cells == 2);
}

static const unsigned char types_msg[] = {
    0x81, 0x08, 0x00,
    /* int4 */
    0,0,0,0, 0,0, 0x38, 0x00,
    /* bigint */
    0,0,0,0, 0,0, 0x7F, 0x00,
    /* money */
    0,0,0,0, 0,0, 0x3C, 0x00,
    /* decimaln: maxlen 8, precision 10, scale 2 */
    0,0,0,0, 0,0, 0x6A, 0x08, 0x0A, 0x02, 0x00,
    /* datetime2(0) */
    0,0,0,0, 0,0, 0x2A, 0x00, 0x00,
    /* uniqueidentifier */
    0,0,0,0, 0,0, 0x24, 0x10, 0x00,
    /* nvarchar(5), raw collation */
    0,0,0,0, 0,0, 0xE7, 0x0A,0x00, 0,0,0,0,0, 0x00,
    /* bit */
    0,0,0,0, 0,0, 0x32, 0x00,
    /* one row */
    0xD1,
    0x07,0x00,0x00,0x00,
    0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x00,0x00,0x00,0x00,0x4E,0x61,0xBC,0x00,
    0x09,0x01,0x39,0x30,0x00,0x00,0x00,0x00,0x00,0x00,
    0x06,0x00,0x00,0x00,0x00,0x00,0x00,
    0x10,0x67,0x45,0x23,0x01,0xAB,0x89,0xEF,0xCD,
         0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10,
    0x04,0x00,0x68,0x00,0x69,0x00,
    0x01,
    /* DONE, affected 0 */
    0xFD, 0x00,0x00, 0x00,0x00, 0,0,0,0,0,0,0,0
};

static void test_result_types(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    int64_t i64;
    tdsp_decimal dec;
    tdsp_datetime2 dt;
    uint8_t uuid[16];
    const uint8_t want_uuid[16] = {
        0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,
        0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10
    };
    uint32_t off, len;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, types_msg, sizeof types_msg);
    feed(c, packet, 8 + sizeof types_msg);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_METADATA);
    CHECK(tdsp_ncols(c) == 8);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_COLUMNS);
    CHECK(tdsp_col_elem(c, 0) == 4);
    CHECK(tdsp_col_elem(c, 1) == 8);
    CHECK(tdsp_col_elem(c, 2) == 8);
    CHECK(tdsp_col_elem(c, 3) == 16);
    CHECK(tdsp_col_scale(c, 3) == 2);
    CHECK(tdsp_col_precision(c, 3) == 10);
    CHECK(tdsp_col_elem(c, 4) == 12);
    CHECK(tdsp_col_elem(c, 5) == 16);
    CHECK(tdsp_col_kind(c, 6) == TDSP_VAR);
    CHECK(tdsp_col_elem(c, 7) == 1);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 8);
    CHECK(tdsp_fill_nbytes(f) == 81);

    memcpy(&i64, values_buf + 8, 8);
    CHECK(i64 == -2);
    memcpy(&i64, values_buf + 16, 8);
    CHECK(i64 == 12345678);
    memcpy(&dec, values_buf + 24, sizeof dec);
    CHECK(dec.lo == 12345 && dec.hi == 0);
    memcpy(&dt, values_buf + 40, sizeof dt);
    CHECK(dt.date.year == 1 && dt.date.month == 1 && dt.date.day == 1);
    CHECK(dt.time.seconds == 0 && dt.time.fraction == 0);
    memcpy(uuid, values_buf + 56, 16);
    CHECK(memcmp(uuid, want_uuid, 16) == 0);
    memcpy(&off, values_buf + 72, 4);
    memcpy(&len, values_buf + 76, 4);
    CHECK(len == 4);
    CHECK(memcmp(in_buf + off, "h\0i\0", 4) == 0);
    CHECK(values_buf[80] == 1);
}

static _Alignas(TDSP_ALIGN) unsigned char small_values[24];

static const unsigned char split_msg[] = {
    0x81, 0x04, 0x00,
    0,0,0,0, 0,0, 0x7F, 0x00,
    0,0,0,0, 0,0, 0x7F, 0x00,
    0,0,0,0, 0,0, 0x7F, 0x00,
    0,0,0,0, 0,0, 0x7F, 0x00,
    0xD1,
    10,0,0,0,0,0,0,0,
    20,0,0,0,0,0,0,0,
    30,0,0,0,0,0,0,0,
    40,0,0,0,0,0,0,0,
    0xFD, 0x00,0x00, 0x00,0x00, 0,0,0,0,0,0,0,0
};

static void test_result_split(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    int64_t v;

    CHECK(tdsp_set_buf(c, TDSP_BUF_VALUES, small_values, sizeof small_values) ==
          TDSP_OK);
    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, split_msg, sizeof split_msg);
    feed(c, packet, 8 + sizeof split_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK(tdsp_fill_ncells(f) == 3);
    CHECK(tdsp_fill_nbytes(f) == 24);
    memcpy(&v, small_values + 0, 8);
    CHECK(v == 10);
    memcpy(&v, small_values + 8, 8);
    CHECK(v == 20);
    memcpy(&v, small_values + 16, 8);
    CHECK(v == 30);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 1);
    CHECK(tdsp_fill_nbytes(f) == 8);
    memcpy(&v, small_values + 0, 8);
    CHECK(v == 40);
}

static const unsigned char nbc_msg[] = {
    0x81, 0x02, 0x00,
    0,0,0,0, 0,0, 0x26, 0x04, 0x00,
    0,0,0,0, 0,0, 0x26, 0x04, 0x00,
    /* NBCROW: column 1 is NULL */
    0xD2, 0x02,
    0x04, 0x01,0,0,0,
    0xFD, 0x00,0x00, 0x00,0x00, 0,0,0,0,0,0,0,0
};

static void test_result_nulls(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    int32_t v;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, nbc_msg, sizeof nbc_msg);
    feed(c, packet, 8 + sizeof nbc_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 2);
    CHECK((nulls_buf[0] & 0x03) == 0x02);
    CHECK(tdsp_fill_nbytes(f) == 4);
    memcpy(&v, values_buf + 0, 4);
    CHECK(v == 1);
}

static const unsigned char env_error_msg[] = {
    /* ENVCHANGE database: new "db2", old "m" */
    0xE3, 0x0B, 0x00,
    0x01,
    0x03, 'd',0,'b',0,'2',0,
    0x01, 'm',0,
    /* ERROR 208, state 1, class 16, text "hi" */
    0xAA, 0x12, 0x00,
    0xD0,0x00,0x00,0x00,
    0x01, 0x10,
    0x02,0x00, 'h',0,'i',0,
    0x00, 0x00,
    0x00,0x00,0x00,0x00,
    /* DONE with DONE_ERR */
    0xFD, 0x02,0x00, 0x00,0x00, 0,0,0,0,0,0,0,0
};

static void test_result_env_error(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    uint8_t kind = 0;
    uint32_t off = 0, len = 0;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, env_error_msg, sizeof env_error_msg);
    feed(c, packet, 8 + sizeof env_error_msg);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_ENVCHANGE);
    tdsp_envchange(c, &kind, &off, &len, NULL);
    CHECK(kind == TDSP_ENV_DATABASE);
    CHECK(len == 3 && memcmp(env_buf + off, "db2", 3) == 0);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_ERROR);
    CHECK(tdsp_error_number(c) == 208);
    CHECK(tdsp_error_state(c) == 1);
    CHECK(tdsp_error_class(c) == 16);
    tdsp_error_text(c, &off, &len);
    CHECK(len == 2 && memcmp(diag_buf + off, "hi", 2) == 0);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_done_flags(c) == 2);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static void test_result_skip(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    uint32_t off, len;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, result_msg, sizeof result_msg);
    feed(c, packet, 8 + sizeof result_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);

    /* Skip just the int, then read the nvarchar normally. */
    CHECK(tdsp_skip(c, 1) == TDSP_OK);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 1);
    memcpy(&off, values_buf + 0, 4);
    memcpy(&len, values_buf + 4, 4);
    CHECK(len == 6);
    CHECK(memcmp(in_buf + off, "a\0b\0c\0", 6) == 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static void test_result_skip_to_end(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, result_msg, sizeof result_msg);
    feed(c, packet, 8 + sizeof result_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    CHECK(tdsp_skip(c, 0) == TDSP_OK);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static void test_result_multipacket(void)
{
    unsigned char p1[512], p2[512];
    tdsp_core *c = make_core();
    size_t split = 20;
    int phase = 0, done = 0, saw_done = 0;
    uint32_t cells = 0;

    do_login(c);
    start_result(c);
    make_packet_ex(p1, 0x04, 0x00, result_msg, split);
    make_packet_ex(p2, 0x04, 0x01, result_msg + split,
                   sizeof result_msg - split);

    while (!done) {
        const tdsp_fill *f = tdsp_poll(c);
        tdsp_ev ev = tdsp_fill_ev(f);
        cells += tdsp_fill_ncells(f);
        if (ev == TDSP_EV_NEED_IN) {
            if (phase == 0) {
                feed(c, p1, 8 + split);
                phase = 1;
            } else if (phase == 1) {
                feed(c, p2, 8 + (sizeof result_msg - split));
                phase = 2;
            } else {
                CHECK(0 && "no more input");
            }
        } else if (ev == TDSP_EV_DONE) {
            saw_done = 1;
        } else if (ev == TDSP_EV_IDLE) {
            done = 1;
        } else if (ev == TDSP_EV_ERR) {
            CHECK(0 && "protocol error");
        }
    }
    CHECK(cells == 2);
    CHECK(saw_done == 1);
}

static const unsigned char env_state_msg[] = {
    /* ENVCHANGE 8: begin transaction, descriptor 11..88 */
    0xE3, 0x0A, 0x00, 0x08, 0x08,
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
    /* ENVCHANGE 7: collation */
    0xE3, 0x07, 0x00, 0x07, 0x05, 0x09,0x04,0xD0,0x00,0x34,
    0xFD, 0x00,0x00, 0x00,0x00, 0,0,0,0,0,0,0,0
};

static void test_result_env_state(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const uint8_t want[8] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88};
    uint8_t coll[5];
    const uint8_t want_coll[5] = {0x09,0x04,0xD0,0x00,0x34};
    const tdsp_fill *f;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, env_state_msg, sizeof env_state_msg);
    feed(c, packet, 8 + sizeof env_state_msg);

    /* Both ENVCHANGEs are connection state, so the first event is DONE. */
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_in_transaction(c) == 1);
    tdsp_session_collation(c, coll);
    CHECK(memcmp(coll, want_coll, 5) == 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);

    /* The next request repeats the transaction descriptor in ALL_HEADERS. */
    CHECK(tdsp_exec(c, "SELECT 2", 8) == TDSP_OK);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    CHECK(memcmp(out_buf + 8 + 10, want, 8) == 0);
    CHECK(out_buf[8 + 0] == 22 && out_buf[8 + 4] == 18);
    CHECK(out_buf[8 + 8] == 2 && out_buf[8 + 9] == 0);
}

static uint32_t rng_state = 0x12345678u;

static uint32_t rng(void)
{
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_state = x;
    return x;
}

/* Random response payloads must never crash, hang, or leave the core in a
   state that makes poll spin. Under ASan this is the cheap fuzz loop. */
static void test_fuzz_smoke(void)
{
    unsigned char packet[600];
    unsigned char payload[560];
    int trial;

    for (trial = 0; trial < 200; trial++) {
        tdsp_core *c;
        size_t n, i;
        int iter, settled = 0;

        c = make_core();
        do_login(c);
        start_result(c);

        n = rng() % (sizeof payload + 1);
        for (i = 0; i < n; i++)
            payload[i] = (unsigned char)rng();
        make_packet(packet, 0x04, payload, n);
        feed(c, packet, 8 + n);

        for (iter = 0; iter < 2000; iter++) {
            const tdsp_fill *f = tdsp_poll(c);
            tdsp_ev ev = tdsp_fill_ev(f);
            if (ev == TDSP_EV_NEED_OUT) {
                drain_out(c);
            } else if (ev == TDSP_EV_NEED_IN || ev == TDSP_EV_BUSY ||
                       ev == TDSP_EV_CLOSED || ev == TDSP_EV_IDLE ||
                       ev == TDSP_EV_ERR) {
                settled = 1;
                break;
            }
        }
        CHECK(settled);
    }
}

static void test_variant(void)
{
    tdsp_sql_variant v;
    uint8_t enc = 0;

    /* int 1 */
    {
        static const uint8_t b[] = {0x38,0x00,0x01,0x00,0x00,0x00};
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, NULL) == TDSP_OK);
        CHECK(v.value.kind == TDSP_K_INT && v.value.v.i32 == 1);
    }
    /* decimal(5,2) 1.25 */
    {
        static const uint8_t b[] = {
            0x6A,0x02,0x05,0x02,
            0x01,0x7D,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
        };
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, NULL) == TDSP_OK);
        CHECK(v.value.kind == TDSP_K_DECIMAL);
        CHECK(v.value.v.dec.lo == 125 && v.value.v.dec.hi == 0);
        CHECK(v.value.precision == 5 && v.value.scale == 2);
    }
    /* nvarchar 'abc' */
    {
        static const uint8_t b[] = {
            0xE7,0x07,0x09,0x04,0xD0,0x00,0x34,0x0A,0x00,
            'a',0,'b',0,'c',0
        };
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, &enc) == TDSP_OK);
        CHECK(v.value.kind == TDSP_K_NVARCHAR);
        CHECK(v.value.len == 6);
        CHECK(v.value.max_len == 10);
        CHECK(enc == TDSP_ENC_UCS2);
        CHECK(memcmp(v.value.v.ptr, "a\0b\0c\0", 6) == 0);
    }
    /* money 1.0000 */
    {
        static const uint8_t b[] = {
            0x3C,0x00, 0x00,0x00,0x00,0x00, 0x10,0x27,0x00,0x00
        };
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, NULL) == TDSP_OK);
        CHECK(v.value.kind == TDSP_K_MONEY && v.value.v.i64 == 10000);
    }
    /* datetime2(0) 0001-01-01 00:00:00 */
    {
        static const uint8_t b[] = {
            0x2A,0x01,0x00, 0,0,0, 0,0,0
        };
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, NULL) == TDSP_OK);
        CHECK(v.value.kind == TDSP_K_DATETIME2);
        CHECK(v.value.v.dt2.date.year == 1 && v.value.v.dt2.date.month == 1);
        CHECK(v.value.v.dt2.time.seconds == 0);
    }
    /* a wrong property width is refused */
    {
        static const uint8_t b[] = {0x38,0x01,0x00, 1,0,0,0};
        CHECK(tdsp_sql_variant_decode(b, sizeof b, &v, NULL) == TDSP_ERR);
    }
}

static const unsigned char stream_msg[] = {
    0x81, 0x02, 0x00,
    /* nvarchar(max), raw collation */
    0,0,0,0, 0,0, 0xE7, 0xFF,0xFF, 0,0,0,0,0, 0x00,
    /* int4 */
    0,0,0,0, 0,0, 0x38, 0x00,
    0xD1,
    /* PLP: total 4, chunk 4 = "ab", terminator */
    0x04,0,0,0,0,0,0,0,
    0x04,0,0,0, 'a',0,'b',0,
    0,0,0,0,
    0x07,0,0,0,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static void test_result_stream(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    uint32_t off = 0, len = 0;
    int more = 0;
    int32_t v;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, stream_msg, sizeof stream_msg);
    feed(c, packet, 8 + sizeof stream_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);
    CHECK(tdsp_fill_ncells(f) == 1);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_BUSY);

    CHECK(tdsp_stream_view(c, &off, &len, &more) == TDSP_OK);
    CHECK(len == 4 && more == 1);
    CHECK(memcmp(in_buf + off, "a\0b\0", 4) == 0);
    CHECK(tdsp_stream_skip(c) == TDSP_OK);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 1);
    CHECK(tdsp_fill_nbytes(f) == 4);
    memcpy(&v, values_buf + 0, 4);
    CHECK(v == 7);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static const unsigned char text_msg[] = {
    0x81, 0x02, 0x00,
    /* text, max 0x7FFFFFFF, raw collation, no table name, no name */
    0,0,0,0, 0,0, 0x23, 0xFF,0xFF,0xFF,0x7F, 0,0,0,0,0, 0x00, 0x00,
    /* int4 */
    0,0,0,0, 0,0, 0x38, 0x00,
    0xD1,
    /* text pointer: length 1, pointer AA, timestamp 8 bytes */
    0x01, 0xAA, 0,0,0,0,0,0,0,0,
    /* length 4, data */
    0x04,0,0,0, 'a',0,'b',0,
    0x07,0,0,0,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static const unsigned char stream_short_msg[] = {
    0x81, 0x01, 0x00,
    /* varbinary(max) */
    0,0,0,0, 0,0, 0xA5, 0xFF,0xFF, 0x00,
    0xD1,
    /* PLP: unknown total, a chunk that claims 100 bytes, only 2 follow */
    0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x64,0,0,0, 0xDE,0xAD
};

/* A chunk header is not payload: the view/read must not count its four bytes
   as available data (found by the server fuzzer). */
static void test_stream_short_chunk(void)
{
    unsigned char packet[512];
    unsigned char dst[8];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    uint32_t off = 0, len = 0;
    size_t used = 0;
    int more = 0;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, stream_short_msg, sizeof stream_short_msg);
    feed(c, packet, 8 + sizeof stream_short_msg);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    f = tdsp_poll(c);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);
    CHECK(tdsp_fill_ncells(f) == 1);

    CHECK(tdsp_stream_view(c, &off, &len, &more) == TDSP_OK);
    CHECK(len == 2 && more == 1);
    CHECK(memcmp(in_buf + off, "\xDE\xAD", 2) == 0);
    CHECK(tdsp_stream_view(c, &off, &len, &more) == TDSP_NEED_IN);

    /* The same through raw(): a short destination must stop at the 2 bytes. */
    c = make_core();
    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, stream_short_msg, sizeof stream_short_msg);
    feed(c, packet, 8 + sizeof stream_short_msg);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    f = tdsp_poll(c);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);
    CHECK(tdsp_stream_raw(c, dst, sizeof dst, &used, &more) == TDSP_OK);
    CHECK(used == 2 && more == 1);
    CHECK(memcmp(dst, "\xDE\xAD", 2) == 0);
    CHECK(tdsp_stream_raw(c, dst, sizeof dst, &used, &more) == TDSP_NEED_IN);
}

static void test_result_text(void)
{
    unsigned char packet[512];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    int32_t v;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, text_msg, sizeof text_msg);
    feed(c, packet, 8 + sizeof text_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    CHECK(tdsp_col_encoding(c, 0) == TDSP_ENC_BINARY);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);
    CHECK(tdsp_fill_ncells(f) == 1);
    CHECK(tdsp_stream_skip(c) == TDSP_OK);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 1);
    memcpy(&v, values_buf + 0, 4);
    CHECK(v == 7);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static void test_text(void)
{
    char out[16];
    size_t used = 0;
    static const uint8_t ucs2[] = {'H', 0, 'i', 0};
    static const uint8_t u8[] = {0xC3, 0xA9};

    CHECK(tdsp_text_utf8(TDSP_ENC_UCS2, NULL, ucs2, 4, out, sizeof out, &used)
          == TDSP_OK);
    CHECK(used == 2 && out[0] == 'H' && out[1] == 'i');
    CHECK(tdsp_text_utf8(TDSP_ENC_UCS2, NULL, ucs2, 4, out, 1, &used)
          == TDSP_TOO_SMALL);
    CHECK(used == 2);
    CHECK(tdsp_text_utf16(TDSP_ENC_UTF8, NULL, u8, 2, out, sizeof out, &used)
          == TDSP_OK);
    CHECK(used == 2 && (uint8_t)out[0] == 0xE9 && out[1] == 0);
    CHECK(tdsp_name_utf8(ucs2, 4, out, sizeof out, &used) == TDSP_OK);
    CHECK(used == 2 && memcmp(out, "Hi", 2) == 0);
    CHECK(tdsp_text_utf8(TDSP_ENC_BINARY, NULL, u8, 2, out, sizeof out, &used)
          == TDSP_NOT_TEXT);
    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, NULL, u8, 2, out, sizeof out, &used)
          == TDSP_ENCODING);
}

static void test_text_codepage(void)
{
    /* Latin1_General: LCID 0x0409, sort id 0x34 -> CP1252. Japanese: LCID
       0x0411 with sort id 0 -> CP932. */
    static const uint8_t latin1[5] = {0x09, 0x04, 0xD0, 0x00, 0x34};
    static const uint8_t japanese[5] = {0x11, 0x04, 0x00, 0x00, 0x00};
    static const uint8_t unknown[5] = {0x00, 0x00, 0x00, 0x00, 0xFF};
    static const uint8_t euro_e[] = {0x80, 0xE9};          /* CP1252 */
    static const uint8_t a_i[] = {0x82, 0xA0, 0x82, 0xA2}; /* CP932 */
    unsigned char out[16];
    size_t used = 0;

    CHECK(tdsp_codepage_supported(1252));
    CHECK(tdsp_codepage_supported(932));
    CHECK(tdsp_codepage_supported(65001));
    CHECK(!tdsp_codepage_supported(9999));

    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, latin1, euro_e, 2, (char *)out,
                         sizeof out, &used) == TDSP_OK);
    CHECK(used == 5);
    CHECK(memcmp(out, "\xE2\x82\xAC\xC3\xA9", 5) == 0);
    CHECK(tdsp_text_utf16(TDSP_ENC_CODEPAGE, latin1, euro_e, 2, out,
                          sizeof out, &used) == TDSP_OK);
    CHECK(used == 4);
    CHECK(out[0] == 0xAC && out[1] == 0x20 && out[2] == 0xE9 && out[3] == 0x00);

    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, japanese, a_i, 4, (char *)out,
                         sizeof out, &used) == TDSP_OK);
    CHECK(used == 6);
    CHECK(memcmp(out, "\xE3\x81\x82\xE3\x81\x84", 6) == 0);
    CHECK(tdsp_text_utf16(TDSP_ENC_CODEPAGE, japanese, a_i, 4, out,
                          sizeof out, &used) == TDSP_OK);
    CHECK(used == 4);
    CHECK(out[0] == 0x42 && out[1] == 0x30 && out[2] == 0x44 && out[3] == 0x30);

    /* A short destination reports the exact size. */
    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, japanese, a_i, 4, (char *)out, 2,
                         &used) == TDSP_TOO_SMALL);
    CHECK(used == 6);
    /* A dangling lead byte at the end is one replacement, not a failure. */
    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, japanese, a_i, 3, (char *)out,
                         sizeof out, &used) == TDSP_OK);
    CHECK(used == 6);
    /* A collation that names no code page this build has. */
    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, unknown, euro_e, 2, (char *)out,
                         sizeof out, &used) == TDSP_ENCODING);
    CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, NULL, euro_e, 2, (char *)out,
                         sizeof out, &used) == TDSP_ENCODING);
}

static const unsigned char codepage_msg[] = {
    0x81, 0x01, 0x00,
    /* varchar(10), Latin1_General (CP1252), name "s" */
    0,0,0,0, 0,0, 0xA7, 0x0A,0x00, 0x09,0x04,0xD0,0x00,0x34,
    0x01, 's', 0x00,
    0xD1,
    0x02,0x00, 0x80,0xE9,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static void test_result_codepage(void)
{
    unsigned char packet[256];
    unsigned char out[16];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    uint32_t off, len;
    size_t used = 0;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, codepage_msg, sizeof codepage_msg);
    feed(c, packet, 8 + sizeof codepage_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    CHECK(tdsp_col_encoding(c, 0) == TDSP_ENC_CODEPAGE);
    CHECK(tdsp_col_codepage(c, 0) == 1252);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ncells(f) == 1);
    memcpy(&off, values_buf + 0, 4);
    memcpy(&len, values_buf + 4, 4);
    CHECK(len == 2);
    CHECK(memcmp(in_buf + off, "\x80\xE9", 2) == 0);
    CHECK(tdsp_utf8(c, 0, in_buf + off, len, out, sizeof out, &used) == TDSP_OK);
    CHECK(used == 5 && memcmp(out, "\xE2\x82\xAC\xC3\xA9", 5) == 0);
    CHECK(tdsp_utf16(c, 0, in_buf + off, len, out, sizeof out, &used) == TDSP_OK);
    CHECK(used == 4 && out[0] == 0xAC && out[1] == 0x20);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

/* varchar(max) CP932 whose first DBCS pair is split across two PLP chunks and
   also split across two input feeds. */
static const unsigned char cp_stream_msg[] = {
    0x81, 0x01, 0x00,
    0,0,0,0, 0,0, 0xA7, 0xFF,0xFF, 0x11,0x04,0x00,0x00,0x00, 0x00,
    0xD1,
    0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, /* total unknown */
    0x01,0,0,0, 0x82,                         /* chunk 1: lead only */
    0x03,0,0,0, 0xA0, 0x82, 0xA2,            /* chunk 2: trail + one pair */
    0,0,0,0,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static void test_stream_codepage(void)
{
    unsigned char packet[256];
    unsigned char out[16];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    size_t used = 0;
    int more = 1;
    /* Through the lead byte at index 31 (message offset 3 + 28). */
    size_t prefix = 32;

    do_login(c);
    start_result(c);
    /* Not EOM: the message continues after the lead byte. */
    make_packet_ex(packet, 0x04, 0x00, cp_stream_msg, prefix);
    feed(c, packet, 8 + prefix);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    CHECK(tdsp_col_encoding(c, 0) == TDSP_ENC_CODEPAGE);
    CHECK(tdsp_col_codepage(c, 0) == 932);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);
    CHECK(tdsp_fill_ncells(f) == 1);

    /* The trail byte is still in the next chunk: the lead is carried. */
    CHECK(tdsp_stream_utf8(c, out, sizeof out, &used, &more) == TDSP_NEED_IN);

    make_packet(packet, 0x04, cp_stream_msg + prefix,
                sizeof cp_stream_msg - prefix);
    feed(c, packet, 8 + (sizeof cp_stream_msg - prefix));
    CHECK(tdsp_stream_utf8(c, out, sizeof out, &used, &more) == TDSP_OK);
    CHECK(used == 6 && more == 0);
    CHECK(memcmp(out, "\xE3\x81\x82\xE3\x81\x84", 6) == 0);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

/* nvarchar(max) with a surrogate pair split across two PLP chunks. */
static const unsigned char surrogate_msg[] = {
    0x81, 0x01, 0x00,
    0,0,0,0, 0,0, 0xE7, 0xFF,0xFF, 0,0,0,0,0, 0x00,
    0xD1,
    0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x02,0,0,0, 0x3D, 0xD8,   /* high surrogate U+1F600 */
    0x02,0,0,0, 0x00, 0xDE,   /* low surrogate */
    0,0,0,0,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static void test_stream_surrogate(void)
{
    unsigned char packet[256];
    unsigned char out[16];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    size_t used = 0;
    int more = 1;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, surrogate_msg, sizeof surrogate_msg);
    feed(c, packet, 8 + sizeof surrogate_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);

    CHECK(tdsp_stream_utf8(c, out, sizeof out, &used, &more) == TDSP_OK);
    CHECK(used == 4 && more == 0);
    CHECK(memcmp(out, "\xF0\x9F\x98\x80", 4) == 0);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

/* varchar(max) UTF-8 (fUTF8 collation) with the two bytes of U+00E9 split
   across two PLP chunks; asked for UTF-16. */
static const unsigned char utf8_stream_msg[] = {
    0x81, 0x01, 0x00,
    0,0,0,0, 0,0, 0xA7, 0xFF,0xFF, 0x09,0x04,0x00,0x04,0x00, 0x00,
    0xD1,
    0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x01,0,0,0, 0xC3,
    0x01,0,0,0, 0xA9,
    0,0,0,0,
    0xFD, 0,0, 0,0, 0,0,0,0,0,0,0,0
};

static void test_stream_utf8_to_utf16(void)
{
    unsigned char packet[256];
    unsigned char out[16];
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    size_t used = 0;
    int more = 1;

    do_login(c);
    start_result(c);
    make_packet(packet, 0x04, utf8_stream_msg, sizeof utf8_stream_msg);
    feed(c, packet, 8 + sizeof utf8_stream_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_METADATA);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_COLUMNS);
    CHECK(tdsp_col_encoding(c, 0) == TDSP_ENC_UTF8);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_NONE);
    CHECK((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0);

    CHECK(tdsp_stream_utf16(c, out, sizeof out, &used, &more) == TDSP_OK);
    CHECK(used == 2 && more == 0);
    CHECK(out[0] == 0xE9 && out[1] == 0x00);

    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_DONE);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);
}

static void test_codepage_all(void)
{
    /* One LCID per supported page; sort id 0 makes the LCID choose the page. */
    static const struct { uint16_t cp; uint32_t lcid; } pages[] = {
        {437, 0x0409}, {850, 0x0409}, {874, 0x041E}, {932, 0x0411},
        {936, 0x0804}, {949, 0x0412}, {950, 0x0404},
        {1250, 0x0405}, {1251, 0x0402}, {1252, 0x0403}, {1253, 0x0408},
        {1254, 0x041F}, {1255, 0x040D}, {1256, 0x0401}, {1257, 0x0425},
        {1258, 0x042A}
    };
    static const uint8_t ascii[] = {'A', 'B'};
    uint8_t all[256];
    unsigned char out[1024];
    size_t used = 0, i, p;

    for (i = 0; i < 256; i++)
        all[i] = (uint8_t)i;
    for (p = 0; p < sizeof pages / sizeof pages[0]; p++) {
        uint8_t coll[5];
        uint16_t cp = pages[p].cp;

        CHECK(tdsp_codepage_supported(cp));
        if (pages[p].lcid == 0x0409) {
            /* CP437 and CP850 share the US LCID, so pick their sort ids. */
            coll[0] = 0x09; coll[1] = 0x04; coll[2] = 0xD0; coll[3] = 0x00;
            coll[4] = (uint8_t)(cp == 437 ? 30 : 40);
        } else {
            coll[0] = (uint8_t)pages[p].lcid;
            coll[1] = (uint8_t)(pages[p].lcid >> 8);
            coll[2] = 0; coll[3] = 0; coll[4] = 0;
        }
        CHECK(tdsp_text_utf8(TDSP_ENC_CODEPAGE, coll, ascii, 2,
                             (char *)out, sizeof out, &used) == TDSP_OK);
        CHECK(used == 2 && out[0] == 'A' && out[1] == 'B');
        /* Every byte decodes; a DBCS page yields at most one unit per byte. */
        CHECK(tdsp_text_utf16(TDSP_ENC_CODEPAGE, coll, all, 256, out,
                              sizeof out, &used) == TDSP_OK);
        CHECK(used != 0 && used <= 512);
    }
}

static tdsp_bytes bstr(const char *s)
{
    tdsp_bytes b;
    b.ptr = (const uint8_t *)s;
    b.len = (uint32_t)strlen(s);
    return b;
}

static tdsp_value vi32(int32_t x)
{
    tdsp_value v;
    memset(&v, 0, sizeof v);
    v.i32 = x;
    return v;
}

static tdsp_params *new_params(size_t n)
{
    void *mem = malloc(tdsp_params_size(n));
    CHECK(mem != NULL);
    return tdsp_params_init(mem, n);
}

static size_t strip_payload(const unsigned char *pkts, size_t n,
                            unsigned char *body)
{
    size_t i = 0, o = 0;
    while (i < n) {
        size_t plen = ((size_t)pkts[i + 2] << 8) | pkts[i + 3];
        CHECK(plen >= 8 && i + plen <= n);
        CHECK(pkts[i] == 0x03);          /* RPC */
        memcpy(body + o, pkts + i + 8, plen - 8);
        o += plen - 8;
        i += plen;
    }
    CHECK(i == n);
    return o;
}

static void check_bytes(const unsigned char *got, size_t n,
                        const unsigned char *want, size_t wn)
{
    size_t i;
    if (n != wn) {
        fprintf(stderr, "rpc body is %zu bytes, expected %zu\n", n, wn);
        for (i = 0; i < n && i < 96; i++)
            fprintf(stderr, "%02x ", got[i]);
        fprintf(stderr, "\n");
        for (i = 0; i < wn && i < 96; i++)
            fprintf(stderr, "%02x ", want[i]);
        fprintf(stderr, "\n");
        exit(1);
    }
    for (i = 0; i < n; i++) {
        if (got[i] != want[i]) {
            fprintf(stderr, "rpc body byte %zu: got %02x, want %02x\n",
                    i, got[i], want[i]);
            exit(1);
        }
    }
}

/* Poll until SENT, draining `out`; the framed body is stripped of headers. */
static size_t run_rpc(tdsp_core *c, unsigned char *body)
{
    sent_len = 0;
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_OUT) {
            drain_out(c);
            continue;
        }
        if (ev == TDSP_EV_SENT)
            break;
        fprintf(stderr, "rpc: unexpected event %d\n", (int)ev);
        exit(1);
    }
    return strip_payload(sent, sent_len, body);
}

static size_t run_rpc_stream(tdsp_core *c, unsigned char *body,
                             const void *chunk, uint32_t len, int more)
{
    int supplied = 0;
    sent_len = 0;
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_OUT) {
            drain_out(c);
            continue;
        }
        if (ev == TDSP_EV_NEED_PARAM) {
            CHECK(!supplied);
            CHECK(tdsp_param_current(c) == 0);
            CHECK(tdsp_param_supply(c, chunk, len, more) == TDSP_OK);
            supplied = 1;
            continue;
        }
        if (ev == TDSP_EV_SENT)
            break;
        fprintf(stderr, "rpc stream: unexpected event %d\n", (int)ev);
        exit(1);
    }
    CHECK(supplied);
    return strip_payload(sent, sent_len, body);
}

static void test_rpc_simple(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* @p1 int 42 */
        3, 0x40, 0, 0x70, 0, 0x31, 0,
        0,
        0x26, 4,
        4, 42, 0, 0, 0,
        /* @p2 nvarchar "hi" */
        3, 0x40, 0, 0x70, 0, 0x32, 0,
        0,
        0xE7, 4, 0, 0, 0, 0, 0, 0,
        4, 0, 'h', 0, 'i', 0
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;

    do_login(c);
    ps = new_params(2);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, bstr("@p1")) == TDSP_OK);
    CHECK(tdsp_param_set(p, TDSP_K_INT, vi32(42), 0) == TDSP_OK);
    p = tdsp_params_at(ps, 1);
    CHECK(tdsp_param_name(p, bstr("@p2")) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(p, "hi", 2, 0) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_by_name(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        5, 0, 'd', 0, 'b', 0, 'o', 0, '.', 0, 'p', 0,
        0, 0
    };
    tdsp_core *c = make_core();
    unsigned char body[256];
    size_t n;

    do_login(c);
    CHECK(tdsp_rpc(c, "dbo.p", 5, NULL) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
}

static void test_rpc_kinds(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* decimal(5,2) 1.25 */
        0, 0,
        0x6A, 5, 5, 2,
        5, 1, 0x7D, 0, 0, 0,
        /* date 0001-01-01 */
        0, 0,
        0x28, 3,
        0, 0, 0,
        /* time(1) 00:00:01.5 */
        0, 0,
        0x29, 1,
        3, 0x0F, 0, 0,
        /* uniqueidentifier 00 01 ... 0F */
        0, 0,
        0x24, 16,
        16, 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_decimal dec;
    tdsp_date date;
    tdsp_time tm;
    tdsp_value v;
    uint8_t uuid[16];
    unsigned char body[512];
    size_t n;
    int i;

    do_login(c);
    ps = new_params(4);

    dec.lo = 125; dec.hi = 0;
    CHECK(tdsp_param_decimal(tdsp_params_at(ps, 0), &dec, 5, 2) == TDSP_OK);

    date.year = 1; date.month = 1; date.day = 1;
    memset(&v, 0, sizeof v); v.date = date;
    CHECK(tdsp_param_set(tdsp_params_at(ps, 1), TDSP_K_DATE, v, 0) == TDSP_OK);

    tm.seconds = 1; tm.fraction = 5000000;
    memset(&v, 0, sizeof v); v.time = tm;
    CHECK(tdsp_param_set(tdsp_params_at(ps, 2), TDSP_K_TIME, v, 1) == TDSP_OK);

    for (i = 0; i < 16; i++) uuid[i] = (uint8_t)i;
    CHECK(tdsp_param_uniqueidentifier(tdsp_params_at(ps, 3), uuid) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_null_output(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* NULL OUTPUT int: by-ref status, type still named */
        0, 1,
        0x26, 4,
        0,
        /* NULL nvarchar(10): the declared width is what the NULL needs */
        0, 0,
        0xE7, 0x14, 0, 0, 0, 0, 0, 0,
        0xFF, 0xFF
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    tdsp_value zero;
    unsigned char body[256];
    size_t n;

    do_login(c);
    memset(&zero, 0, sizeof zero);
    ps = new_params(2);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_set(p, TDSP_K_INT, zero, 0) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_NULL | TDSP_PARAM_OUTPUT) == TDSP_OK);
    p = tdsp_params_at(ps, 1);
    CHECK(tdsp_param_nvarchar(p, NULL, 0, 10) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_NULL) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_variant_udt(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* sql_variant(int 7) */
        0, 0,
        0x62, 0x49, 0x1F, 0, 0,
        6, 0, 0, 0, 0x38, 0, 7, 0, 0, 0,
        /* sql_variant(nvarchar 'hi') */
        0, 0,
        0x62, 0x49, 0x1F, 0, 0,
        13, 0, 0, 0, 0xE7, 7, 0, 0, 0, 0, 0, 4, 0, 'h', 0, 'i', 0,
        /* UDT db.dbo.T = 0xAA 0xBB */
        0, 0,
        0xF0, 2, 'd', 0, 'b', 0,
        3, 'd', 0, 'b', 0, 'o', 0,
        1, 'T', 0,
        2, 0, 0, 0, 0, 0, 0, 0,
        2, 0, 0, 0, 0xAA, 0xBB,
        0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_sql_variant sv0, sv1;
    _Alignas(TDSP_ALIGN) unsigned char tnbuf[TDSP_TYPE_NAME_MAX];
    tdsp_type_name *tn;
    uint8_t udt[2] = { 0xAA, 0xBB };
    tdsp_bytes udtb;
    unsigned char body[512];
    size_t n;

    do_login(c);
    ps = new_params(3);

    memset(&sv0, 0, sizeof sv0);
    sv0.value.kind = TDSP_K_INT;
    sv0.value.v.i32 = 7;
    CHECK(tdsp_param_sql_variant(tdsp_params_at(ps, 0), &sv0) == TDSP_OK);

    memset(&sv1, 0, sizeof sv1);
    sv1.value.kind = TDSP_K_NVARCHAR;
    sv1.value.v.ptr = (const uint8_t *)"hi";
    sv1.value.len = 2;
    CHECK(tdsp_param_sql_variant(tdsp_params_at(ps, 1), &sv1) == TDSP_OK);

    tn = tdsp_type_name_init(tnbuf);
    CHECK(tn != NULL);
    CHECK(tdsp_type_name_set(tn, bstr("db"), bstr("dbo"), bstr("T")) == TDSP_OK);
    udtb.ptr = udt;
    udtb.len = sizeof udt;
    CHECK(tdsp_param_udt(tdsp_params_at(ps, 2), tn, udtb) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_max_known(void)
{
    static const unsigned char bin[3] = { 0xAA, 0xBB, 0xCC };
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* nvarchar(max) 'hi': a known total, one chunk, the terminator */
        0, 0,
        0xE7, 0xFF, 0xFF, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 'h', 0, 'i', 0,
        0, 0, 0, 0,
        /* varbinary(max) AA BB CC */
        0, 0,
        0xA5, 0xFF, 0xFF,
        3, 0, 0, 0, 0, 0, 0, 0,
        3, 0, 0, 0, 0xAA, 0xBB, 0xCC,
        0, 0, 0, 0,
        /* empty nvarchar(max): total 0, no chunk, the terminator */
        0, 0,
        0xE7, 0xFF, 0xFF, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    unsigned char body[512];
    size_t n;

    do_login(c);
    ps = new_params(3);
    CHECK(tdsp_param_nvarchar(tdsp_params_at(ps, 0), "hi", 2, 0xFFFF) == TDSP_OK);
    CHECK(tdsp_param_varbinary(tdsp_params_at(ps, 1), bin, sizeof bin, 0xFFFF) == TDSP_OK);
    CHECK(tdsp_param_nvarchar(tdsp_params_at(ps, 2), NULL, 0, 0xFFFF) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_stream(void)
{
    /* The first chunk is the first byte of the euro sign (U+20AC); the second
       completes it and adds 'x'. A partial first chunk produces no PLP chunk. */
    static const unsigned char first[] = { 0xE2 };
    static const unsigned char rest[] = { 0x82, 0xAC, 'x' };
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        0, 0,
        0xE7, 0xFF, 0xFF, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0xAC, 0x20, 'x', 0,
        0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;

    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, first, sizeof first, 0) == TDSP_OK);
    CHECK(tdsp_param_total(p, 2) == TDSP_OK);   /* the euro sign and 'x' */
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc_stream(c, body, rest, sizeof rest, 0);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_stream_empty(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        0, 0,
        0xE7, 0xFF, 0xFF, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 'x', 0, 'y', 0,
        0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;

    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, NULL, 0, 0) == TDSP_OK);
    CHECK(tdsp_param_total(p, 2) == TDSP_OK);   /* "xy" */
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc_stream(c, body, "xy", 2, 0);
    check_bytes(body, n, want, sizeof want);
    free(ps);
}

static void test_rpc_multipacket(void)
{
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    char text[301];
    unsigned char body[2048];
    size_t n, i;
    size_t packets = 0, off = 0;

    memset(text, 'a', 300);
    text[300] = 0;

    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, text, 300, 0) == TDSP_OK);

    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);

    /* 22 ALL_HEADERS + 4 ProcID + 2 options + name/status/TYPE_INFO (10)
       + 2-byte length + 600 UTF-16 bytes. */
    CHECK(n == 640);
    CHECK(body[22 + 6 + 1 + 1] == 0xE7);
    CHECK(body[22 + 6 + 1 + 1 + 1] == 0x58);   /* MAXLEN 600 = 0x0258 */
    CHECK(body[22 + 6 + 1 + 1 + 2] == 0x02);
    CHECK(body[22 + 6 + 10] == 0x58);          /* value length 600 */
    CHECK(body[22 + 6 + 10 + 1] == 0x02);
    for (i = 0; i < 600; i += 2) {
        CHECK(body[22 + 6 + 10 + 2 + i] == 'a');
        CHECK(body[22 + 6 + 10 + 2 + i + 1] == 0);
    }

    /* Every packet but the last must say "more follows". */
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        int last = (off + plen == sent_len);
        CHECK(plen <= 512);
        CHECK(((sent[off + 1] & 0x01) != 0) == last);
        off += plen;
        packets++;
    }
    CHECK(packets == 2);
    free(ps);
}

static tdsp_tvp *new_tvp(uint16_t ncols, uint32_t nrows)
{
    void *mem = malloc(tdsp_tvp_size(ncols));
    CHECK(mem != NULL);
    return tdsp_tvp_init(mem, ncols, nrows);
}

static tdsp_type_name *new_type_name(const char *db, const char *schema,
                                     const char *type)
{
    void *mem = malloc(tdsp_type_name_size());
    tdsp_type_name *n;
    CHECK(mem != NULL);
    n = tdsp_type_name_init(mem);
    CHECK(n != NULL);
    CHECK(tdsp_type_name_set(n, bstr(db), bstr(schema), bstr(type)) == TDSP_OK);
    return n;
}

static void test_rpc_tvp(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        /* @t */
        2, 0x40, 0, 0x74, 0,
        0,
        0xF3,
        0,
        3, 'd', 0, 'b', 0, 'o', 0,
        1, 'T', 0,
        2, 0,                          /* two columns */
        /* INT, not nullable */
        0, 0, 0, 0, 0, 0, 0x26, 4, 0,
        /* NVARCHAR(10), nullable */
        0, 0, 0, 0, 1, 0, 0xE7, 20, 0, 0, 0, 0, 0, 0, 0,
        0,                             /* end of TVP_COLMETADATA */
        1, 4, 1, 0, 0, 0, 2, 0, 'a', 0,
        1, 4, 2, 0, 0, 0, 0xFF, 0xFF,
        0
    };
    int32_t ints[2] = { 1, 2 };
    tdsp_bytes texts[2];
    uint8_t nulls[1] = { 0x02 };
    tdsp_value_arrays a;
    tdsp_tvp *t = new_tvp(2, 2);
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;

    texts[0] = bstr("a");
    texts[1] = bstr("");           /* a NULL row: the entry is never read */

    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.i32 = ints;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 1, TDSP_K_NVARCHAR, 1, 0, 0, 10) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.bytes = texts;
    CHECK(tdsp_tvp_col_values(t, 1, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_nulls(t, 1, nulls) == TDSP_OK);

    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_name(p, bstr("@t")) == TDSP_OK);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
    free(t);
}

static void test_rpc_tvp_derived(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        0,                             /* unnamed parameter */
        0,
        0xF3,
        0,
        3, 'd', 0, 'b', 0, 'o', 0,
        1, 'T', 0,
        2, 0,
        /* NVARCHAR, maximum derived from "ab": 2 characters */
        0, 0, 0, 0, 1, 0, 0xE7, 4, 0, 0, 0, 0, 0, 0, 0,
        /* DATE: no length in TYPE_INFO */
        0, 0, 0, 0, 0, 0, 0x28, 0,
        0,
        1, 4, 0, 'a', 0, 'b', 0, 3, 0, 0, 0,
        1, 2, 0, 'a', 0, 3, 0, 0, 0,
        0
    };
    tdsp_bytes texts[2];
    tdsp_date dates[2];
    tdsp_value_arrays a;
    tdsp_tvp *t = new_tvp(2, 2);
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;
    int i;

    texts[0] = bstr("ab");
    texts[1] = bstr("a");
    for (i = 0; i < 2; i++) {
        dates[i].year = 1;
        dates[i].month = 1;
        dates[i].day = 1;
    }

    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_NVARCHAR, 1, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.bytes = texts;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 1, TDSP_K_DATE, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.date = dates;
    CHECK(tdsp_tvp_col_values(t, 1, a) == TDSP_OK);

    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
    free(t);
}

static void test_rpc_tvp_max_udt(void)
{
    static const unsigned char want[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0,
        0xFF, 0xFF, 10, 0,
        0, 0,
        0,
        0,
        0xF3,
        0,
        3, 'd', 0, 'b', 0, 'o', 0,
        1, 'T', 0,
        2, 0,
        /* UDT geometry, nullable */
        0, 0, 0, 0, 1, 0, 0xF0,
        2, 'd', 0, 'b', 0,
        3, 'd', 0, 'b', 0, 'o', 0,
        8, 'g', 0, 'e', 0, 'o', 0, 'm', 0, 'e', 0, 't', 0, 'r', 0, 'y', 0,
        0,
        /* NVARCHAR(MAX), nullable */
        0, 0, 0, 0, 1, 0, 0xE7, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0,
        0,
        1,
        /* UDT value: known total, one chunk, terminator */
        2, 0, 0, 0, 0, 0, 0, 0,
        2, 0, 0, 0, 0xE6, 0x10,
        0, 0, 0, 0,
        /* NVARCHAR(MAX) "hi": unknown total, one chunk, terminator */
        0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        4, 0, 0, 0, 'h', 0, 'i', 0,
        0, 0, 0, 0,
        1,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0
    };
    tdsp_bytes udts[2];
    tdsp_bytes texts[2];
    uint8_t nulls[1] = { 0x02 };
    uint8_t geom[2] = { 0xE6, 0x10 };
    tdsp_value_arrays a;
    tdsp_type_name *udt = new_type_name("db", "dbo", "geometry");
    tdsp_tvp *t = new_tvp(2, 2);
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char body[512];
    size_t n;

    udts[0].ptr = geom;
    udts[0].len = sizeof geom;
    udts[1] = bstr("");
    texts[0] = bstr("hi");
    texts[1] = bstr("");

    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_UDT, 1, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_tvp_col_udt(t, 0, udt) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.bytes = udts;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_nulls(t, 0, nulls) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 1, TDSP_K_NVARCHAR, 1, 0, 0, 0xFFFF) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.bytes = texts;
    CHECK(tdsp_tvp_col_values(t, 1, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_nulls(t, 1, nulls) == TDSP_OK);

    do_login(c);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, sizeof want);
    free(ps);
    free(t);
    free(udt);
}

static void test_rpc_tvp_multipacket(void)
{
    enum { ROWS = 100 };
    static int32_t ints[ROWS];
    static unsigned char want[2048];
    tdsp_value_arrays a;
    tdsp_tvp *t = new_tvp(1, ROWS);
    tdsp_core *c = make_core();
    tdsp_params *ps;
    unsigned char body[2048];
    size_t n, w = 0, off = 0, packets = 0;
    int i;

    for (i = 0; i < ROWS; i++)
        ints[i] = i;

    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a);
    a.i32 = ints;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);

    /* Build the body the wire must reassemble to. */
    {
        static const unsigned char head[] = {
            0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 0, 0, 0,
            0xFF, 0xFF, 10, 0,
            0, 0,
            0, 0, 0xF3,
            0,
            3, 'd', 0, 'b', 0, 'o', 0,
            1, 'T', 0,
            1, 0,
            0, 0, 0, 0, 0, 0, 0x26, 4, 0,
            0
        };
        memcpy(want, head, sizeof head);
        w = sizeof head;
        for (i = 0; i < ROWS; i++) {
            want[w++] = 1;
            want[w++] = 4;
            want[w++] = (unsigned char)i;
            want[w++] = 0;
            want[w++] = 0;
            want[w++] = 0;
        }
        want[w++] = 0;
    }

    do_login(c);
    ps = new_params(1);
    CHECK(tdsp_param_table(tdsp_params_at(ps, 0), t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);
    n = run_rpc(c, body);
    check_bytes(body, n, want, w);

    /* Every packet but the last must say "more follows". */
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        int last = (off + plen == sent_len);
        CHECK(plen <= 512);
        CHECK(((sent[off + 1] & 0x01) != 0) == last);
        off += plen;
        packets++;
    }
    CHECK(packets > 1);
    free(ps);
    free(t);
}

static void test_rpc_tvp_validate(void)
{
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    tdsp_type_name *udt = new_type_name("db", "dbo", "geometry");
    tdsp_tvp *t;
    tdsp_value_arrays a;
    int32_t one[1] = { 1 };
    tdsp_bytes text[1];
    uint8_t nulls[1] = { 0x01 };

    do_login(c);

    /* No columns. */
    t = new_tvp(0, 0);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    ps = new_params(1);
    CHECK(tdsp_param_table(tdsp_params_at(ps, 0), t) == TDSP_ERR);
    free(ps);
    free(t);

    /* No table type named. */
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a); a.i32 = one;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    ps = new_params(1);
    CHECK(tdsp_param_table(tdsp_params_at(ps, 0), t) == TDSP_ERR);
    free(ps);
    free(t);

    /* A column whose shape was never set survives the builder and is refused
       when the call is framed. */
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);
    free(t);

    /* A non-nullable column cannot carry a NULL bit. */
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a); a.i32 = one;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    CHECK(tdsp_tvp_col_nulls(t, 0, nulls) == TDSP_OK);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);
    free(t);

    /* A value wider than the declared maximum. */
    text[0] = bstr("abc");
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_NVARCHAR, 0, 0, 0, 2) == TDSP_OK);
    memset(&a, 0, sizeof a); a.bytes = text;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);
    free(t);

    /* Rows without arrays. */
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a);
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_ERR);
    free(t);

    /* Shapes that do not exist. */
    t = new_tvp(4, 0);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_XML, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_SQL_VARIANT, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_TABLE, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_DECIMAL, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_DECIMAL, 0, 39, 0, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_DECIMAL, 0, 5, 6, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_TIME, 0, 0, 8, 0) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 5) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_NVARCHAR, 0, 0, 0, 4001) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_VARBINARY, 0, 0, 0, 8001) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 2, 0, 0, 0) == TDSP_ERR);

    /* A UDT name only on a UDT column. */
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_tvp_col_udt(t, 0, udt) == TDSP_ERR);
    CHECK(tdsp_tvp_col_shape(t, 1, TDSP_K_UDT, 1, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_tvp_col_udt(t, 1, udt) == TDSP_OK);
    free(t);

    /* A table is input only. */
    t = new_tvp(1, 1);
    CHECK(tdsp_tvp_type(t, bstr("dbo"), bstr("T")) == TDSP_OK);
    CHECK(tdsp_tvp_col_shape(t, 0, TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    memset(&a, 0, sizeof a); a.i32 = one;
    CHECK(tdsp_tvp_col_values(t, 0, a) == TDSP_OK);
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_table(p, t) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_ERR);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_OUTPUT) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);
    free(t);

    free(udt);
}

static void run_sent(tdsp_core *c)
{
    sent_len = 0;
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_OUT) {
            drain_out(c);
            continue;
        }
        if (ev == TDSP_EV_SENT)
            break;
        fprintf(stderr, "run_sent: unexpected event %d\n", (int)ev);
        exit(1);
    }
}

/* Concatenate the payloads of the packets in `sent`. */
static size_t sent_body(unsigned char *body)
{
    size_t off = 0, o = 0;
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        CHECK(plen >= 8 && off + plen <= sent_len);
        memcpy(body + o, sent + off + 8, plen - 8);
        o += plen - 8;
        off += plen;
    }
    CHECK(off == sent_len);
    return o;
}

/* Every packet has `type`; only the last carries EOM when `last_eom`. */
static void sent_packets(unsigned char type, int last_eom)
{
    size_t off = 0;
    CHECK(sent_len != 0);
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        int last;
        CHECK(plen >= 8 && off + plen <= sent_len);
        CHECK(sent[off] == type);
        last = (off + plen == sent_len);
        CHECK(((sent[off + 1] & 0x01) != 0) == (last && last_eom));
        off += plen;
    }
    CHECK(off == sent_len);
}

static tdsp_bulk *new_bulk(uint16_t ncols)
{
    void *mem = malloc(tdsp_bulk_size(ncols));
    CHECK(mem != NULL);
    return tdsp_bulk_init(mem, ncols);
}

static void test_bulk_sql(void)
{
    static const char text[] =
        "INSERT BULK [db].[dbo].[t] ([a] int, [b]]x] nvarchar(10)) "
        "WITH (TABLOCK, KEEP_NULLS, FIRE_TRIGGERS)";
    static const unsigned char ack[] = {
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    static const unsigned char head[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0
    };
    tdsp_type_name *tn = new_type_name("db", "dbo", "t");
    tdsp_bulk *b = new_bulk(2);
    tdsp_core *c = make_core();
    unsigned char body[512], packet[512];
    size_t n, i;

    do_login(c);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 1, bstr("b]x"), TDSP_K_NVARCHAR, 1, 0, 0, 10) == TDSP_OK);
    CHECK(tdsp_bulk_options(b, TDSP_BULK_TABLOCK | TDSP_BULK_FIRE_TRIGGERS) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);

    run_sent(c);
    sent_packets(0x01, 1);
    n = sent_body(body);
    CHECK(n == sizeof head + 2 * strlen(text));
    CHECK(memcmp(body, head, sizeof head) == 0);
    for (i = 0; i < strlen(text); i++) {
        CHECK(body[sizeof head + 2 * i] == (unsigned char)text[i]);
        CHECK(body[sizeof head + 2 * i + 1] == 0);
    }

    /* The server acknowledges the statement; only then does the stream open. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, ack, sizeof ack);
    feed(c, packet, 8 + sizeof ack);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);

    free(b);
    free(tn);
}

static void test_bulk_stream(void)
{
    static const unsigned char want1[] = {
        0x81, 2, 0,
        0, 0, 0, 0, 4, 0, 0x26, 4, 1, 'a', 0,
        0, 0, 0, 0, 5, 0, 0xE7, 20, 0, 0, 0, 0, 0, 0,
        3, 'b', 0, ']', 0, 'x', 0,
        0xD1, 4, 1, 0, 0, 0, 4, 0, 'h', 0, 'i', 0,
        0xD1, 4, 2, 0, 0, 0, 0xFF, 0xFF
    };
    static const unsigned char want2[] = {
        0xD1, 4, 3, 0, 0, 0, 4, 0, 'o', 0, 'k', 0
    };
    static const unsigned char want_end[] = {
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    static const unsigned char done[] = {
        0xFD, 0x10, 0x00, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0
    };
    static const unsigned char ack[] = {
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_type_name *tn = new_type_name("db", "dbo", "t");
    tdsp_bulk *b = new_bulk(2);
    tdsp_core *c = make_core();
    int32_t ints1[2] = { 1, 2 };
    int32_t ints2[1] = { 3 };
    tdsp_bytes texts1[2];
    tdsp_bytes texts2[1];
    uint8_t nulls[1] = { 0x02 };
    tdsp_value_arrays a;
    unsigned char body[512], packet[512];
    size_t n;

    texts1[0] = bstr("hi");
    texts1[1] = bstr("");
    texts2[0] = bstr("ok");

    do_login(c);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 1, bstr("b]x"), TDSP_K_NVARCHAR, 1, 0, 0, 10) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);
    run_sent(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, ack, sizeof ack);
    feed(c, packet, 8 + sizeof ack);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);

    /* First chunk: staged in the open packet; nothing leaves yet. */
    memset(&a, 0, sizeof a); a.i32 = ints1;
    CHECK(tdsp_bulk_values(c, b, 0, a) == TDSP_OK);
    memset(&a, 0, sizeof a); a.bytes = texts1;
    CHECK(tdsp_bulk_values(c, b, 1, a) == TDSP_OK);
    CHECK(tdsp_bulk_nulls(c, b, 1, nulls) == TDSP_OK);
    CHECK(tdsp_bulk_rows(c, b, 2) == TDSP_OK);
    /* A chunk outstanding: setters, another chunk and other requests wait. */
    CHECK(tdsp_bulk_rows(c, b, 1) == TDSP_BUSY);
    memset(&a, 0, sizeof a); a.i32 = ints1;
    CHECK(tdsp_bulk_values(c, b, 0, a) == TDSP_BUSY);
    CHECK(tdsp_exec(c, "select 1", 8) == TDSP_BUSY);
    run_sent(c);
    CHECK(sent_len == 0);             /* the chunk is staged, not sent yet */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);

    /* Second chunk with the arrays supplied again, appended to the same packet. */
    memset(&a, 0, sizeof a); a.i32 = ints2;
    CHECK(tdsp_bulk_values(c, b, 0, a) == TDSP_OK);
    memset(&a, 0, sizeof a); a.bytes = texts2;
    CHECK(tdsp_bulk_values(c, b, 1, a) == TDSP_OK);
    CHECK(tdsp_bulk_nulls(c, b, 1, NULL) == TDSP_OK);
    CHECK(tdsp_bulk_rows(c, b, 1) == TDSP_OK);
    run_sent(c);
    CHECK(sent_len == 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);

    /* The closing DONE joins the staged metadata and rows: one EOM packet. */
    CHECK(tdsp_bulk_end(c, b) == TDSP_OK);
    run_sent(c);
    sent_packets(0x07, 1);
    n = sent_body(body);
    {
        unsigned char all[sizeof want1 + sizeof want2 + sizeof want_end];
        size_t o = 0;
        memcpy(all + o, want1, sizeof want1); o += sizeof want1;
        memcpy(all + o, want2, sizeof want2); o += sizeof want2;
        memcpy(all + o, want_end, sizeof want_end); o += sizeof want_end;
        check_bytes(body, n, all, o);
    }

    /* The server's reply is an ordinary result; the count is its DONE's. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, done, sizeof done);
    feed(c, packet, 8 + sizeof done);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);
    CHECK(tdsp_done_affected(c) == 3);

    free(b);
    free(tn);
}

static void test_bulk_sql_long(void)
{
    static const unsigned char head[] = {
        0x16, 0, 0, 0, 0x12, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        1, 0, 0, 0
    };
    char name[201], expected[600];
    tdsp_type_name *tn;
    tdsp_bulk *b = new_bulk(1);
    tdsp_core *c = make_core();
    unsigned char body[2048];
    size_t n, i;

    memset(name, 'x', 200);
    name[200] = 0;
    snprintf(expected, sizeof expected,
             "INSERT BULK [db].[dbo].[%s] ([a] int) WITH (KEEP_NULLS)",
             name);

    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    do_login(c);
    tn = new_type_name("db", "dbo", name);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);
    run_sent(c);
    sent_packets(0x01, 1);
    CHECK(sent_len > 512);             /* the statement needs two packets */
    n = sent_body(body);
    CHECK(n == sizeof head + 2 * strlen(expected));
    CHECK(memcmp(body, head, sizeof head) == 0);
    for (i = 0; i < strlen(expected); i++) {
        CHECK(body[sizeof head + 2 * i] == (unsigned char)expected[i]);
        CHECK(body[sizeof head + 2 * i + 1] == 0);
    }
    free(b);
    free(tn);
}

static void test_bulk_multipacket(void)
{
    enum { ROWS = 200 };
    static int32_t ints[ROWS];
    static unsigned char want[4096];
    static const unsigned char head[] = {
        0x81, 1, 0, 0, 0, 0, 0, 4, 0, 0x26, 4, 1, 'a', 0
    };
    static const unsigned char done[] = {
        0xFD, 0x10, 0x00, 0, 0, 0xC8, 0, 0, 0, 0, 0, 0, 0
    };
    static const unsigned char ack[] = {
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_type_name *tn = new_type_name("db", "dbo", "t");
    tdsp_bulk *b = new_bulk(1);
    tdsp_core *c = make_core();
    tdsp_value_arrays a;
    unsigned char body[4096], packet[512];
    size_t n, w = 0, off = 0, packets = 0;
    int i;

    for (i = 0; i < ROWS; i++)
        ints[i] = i;
    memcpy(want, head, sizeof head);
    w = sizeof head;
    for (i = 0; i < ROWS; i++) {
        want[w++] = 0xD1;
        want[w++] = 4;
        want[w++] = (unsigned char)i;
        want[w++] = 0;
        want[w++] = 0;
        want[w++] = 0;
    }

    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    do_login(c);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);
    run_sent(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, ack, sizeof ack);
    feed(c, packet, 8 + sizeof ack);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);

    memset(&a, 0, sizeof a); a.i32 = ints;
    CHECK(tdsp_bulk_values(c, b, 0, a) == TDSP_OK);
    CHECK(tdsp_bulk_rows(c, b, ROWS) == TDSP_OK);
    run_sent(c);
    sent_packets(0x07, 0);
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        off += plen;
        packets++;
    }
    CHECK(packets > 1);
    /* Only the full packets left; the tail is staged for the end. */
    n = sent_body(body);
    CHECK(n < w);
    CHECK(memcmp(body, want, n) == 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_IDLE);

    CHECK(tdsp_bulk_end(c, b) == TDSP_OK);
    run_sent(c);
    sent_packets(0x07, 1);
    {
        size_t tail = sent_body(body);
        CHECK(n + tail == w + 13);     /* the rows plus the client's DONE */
        {
            static unsigned char all[4096];
            static const unsigned char cdone[] = {
                0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            };
            memcpy(all, want, w);
            memcpy(all + w, cdone, sizeof cdone);
            check_bytes(body, tail, all + n, tail);
        }
    }
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, done, sizeof done);
    feed(c, packet, 8 + sizeof done);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);
    CHECK(tdsp_done_affected(c) == ROWS);

    free(b);
    free(tn);
}

static void test_bulk_validate(void)
{
    tdsp_type_name *tn = new_type_name("db", "dbo", "t");
    tdsp_bulk *b = new_bulk(2);
    tdsp_core *c = make_core();
    int32_t one[1] = { 1 };
    tdsp_value_arrays a;

    do_login(c);

    /* A schema is required before begin. */
    CHECK(tdsp_bulk_begin(c, b) == TDSP_ERR);
    CHECK(tdsp_bulk_table(b, tn) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_ERR);          /* no columns */

    CHECK(tdsp_bulk_col(b, 0, bstr(""), TDSP_K_INT, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_UDT, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_XML, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_NVARCHAR, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_NVARCHAR, 0, 0, 0, 4001) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_VARBINARY, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 5) == TDSP_ERR);
    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_DECIMAL, 0, 0, 0, 0) == TDSP_ERR);
    CHECK(tdsp_bulk_options(b, 0x80) == TDSP_ERR);
    CHECK(tdsp_bulk_options(b, 0) == TDSP_OK);

    CHECK(tdsp_bulk_col(b, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
    CHECK(tdsp_bulk_col(b, 1, bstr("b"), TDSP_K_NVARCHAR, 0, 0, 0, 2) == TDSP_OK);
    CHECK(tdsp_bulk_begin(c, b) == TDSP_OK);

    /* A second copy shares the connection only after the first ends. */
    {
        tdsp_bulk *b2 = new_bulk(1);
        CHECK(tdsp_bulk_table(b2, tn) == TDSP_OK);
        CHECK(tdsp_bulk_col(b2, 0, bstr("a"), TDSP_K_INT, 0, 0, 0, 0) == TDSP_OK);
        CHECK(tdsp_bulk_begin(c, b2) == TDSP_BUSY);
        free(b2);
    }

    run_sent(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);

    /* A rejected INSERT BULK (DONE with the error flag) never opens the stream. */
    {
        static const unsigned char bad[] = {
            0xFD, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        };
        unsigned char packet[512];
        make_packet(packet, 0x04, bad, sizeof bad);
        feed(c, packet, 8 + sizeof bad);
    }
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_DONE);

    memset(&a, 0, sizeof a); a.i32 = one;
    CHECK(tdsp_bulk_values(c, b, 0, a) == TDSP_OK);
    CHECK(tdsp_bulk_rows(c, b, 1) == TDSP_ERR);
    CHECK(tdsp_bulk_end(c, b) == TDSP_ERR);

    free(b);
    free(tn);
}

static void test_cancel(void)
{
    static const unsigned char p1[] = {
        0x81, 1, 0,
        0, 0, 0, 0, 1, 0, 0x26, 4, 1, 'a', 0,
        0xD1, 4, 42, 0, 0, 0
    };
    static const unsigned char p2[] = {
        0xFD, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xFD, 0x20, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    const tdsp_fill *f;
    unsigned char packet[512];

    do_login(c);
    CHECK(tdsp_cancel(c) == TDSP_OK);      /* nothing in flight */

    start_result(c);
    make_packet_ex(packet, 0x04, 0x00, p1, sizeof p1);
    feed(c, packet, 8 + sizeof p1);

    CHECK(tdsp_cancel(c) == TDSP_OK);
    sent_len = 0;
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    drain_out(c);
    CHECK(sent_len == 8);
    CHECK(sent[0] == 0x06 && sent[1] == 0x01);
    CHECK((((size_t)sent[2] << 8) | sent[3]) == 8);
    CHECK(sent[7] == 0);

    /* What the server was producing is discarded, including a DONE that is
       not the acknowledgement. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, p2, sizeof p2);
    feed(c, packet, 8 + sizeof p2);
    f = tdsp_poll(c);
    CHECK(tdsp_fill_ev(f) == TDSP_EV_IDLE);
    CHECK(tdsp_fill_ncells(f) == 0);

    /* The connection carries the next request. */
    CHECK(tdsp_exec(c, "select 1", 8) == TDSP_OK);
}

static void test_login_routing(void)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };
    static const unsigned char routed[] = {
        0xE3, 28, 0,
        20, 25,
        23, 0, 0, 0xA4, 0x05, 9, 0,
        's', 0, 'r', 0, 'v', 0, '.', 0, 'l', 0, 'o', 0, 'c', 0, 'a', 0,
        'l', 0,
        0,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    uint32_t off, len;
    uint16_t port;
    unsigned char packet[512];

    CHECK(tdsp_connect(c) == TDSP_OK);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, routed, sizeof routed);
    feed(c, packet, 8 + sizeof routed);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_ROUTING);
    tdsp_routing(c, &off, &len, &port);
    CHECK(off == 0 && len == 9 && port == 1444);
    CHECK(memcmp(env_buf, "srv.local", 9) == 0);

    /* The rest of the login message still parses. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK);
}

static void start_external(tdsp_core *c, unsigned char *packet)
{
    static const unsigned char prelogin_reply[] = {
        0x00, 0x00, 0x0B, 0x00, 0x06,
        0x01, 0x00, 0x11, 0x00, 0x01,
        0xFF,
        15, 0, 40, 0, 0, 0,
        0x02
    };

    CHECK(tdsp_set_u32(c, TDSP_OPT_AUTH, TDSP_AUTH_EXTERNAL) == TDSP_OK);
    CHECK(tdsp_connect(c) == TDSP_OK);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
    feed(c, packet, 8 + sizeof prelogin_reply);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
}

static void start_login_sent(tdsp_core *c, unsigned char *packet)
{
    uint32_t off = 1, len = 1;

    start_external(c, packet);
    tdsp_auth_token(c, &off, &len);
    CHECK(off == 0 && len == 0);      /* no server token on the first round */
    CHECK(tdsp_auth(c, "NEGO", 4) == TDSP_OK);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    sent_len = 0;
    drain_out(c);
    CHECK(sent_len >= 8 && sent[0] == 0x10);
    CHECK((sent[1] & 0x01) != 0);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
}

/* The server's challenge as token 0xED inside the login result, then the
   client's answer as a 0x11 message, then the DONE that finishes the login. */
static void test_login_sspi_token(void)
{
    static const unsigned char sspi_msg[] = {
        0xED, 4, 0, 'C', 'H', 'A', 'L',
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    unsigned char packet[512];
    uint32_t off, len;

    start_login_sent(c, packet);
    make_packet(packet, 0x04, sspi_msg, sizeof sspi_msg);
    feed(c, packet, 8 + sizeof sspi_msg);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
    tdsp_auth_token(c, &off, &len);
    CHECK(len == 4);
    CHECK(memcmp(in_buf + off, "CHAL", 4) == 0);

    CHECK(tdsp_auth(c, "REPLY", 5) == TDSP_OK);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    sent_len = 0;
    drain_out(c);
    CHECK(sent_len == 8 + 5);
    CHECK(sent[0] == 0x11);
    CHECK((sent[1] & 0x01) != 0);          /* last (and only) packet */
    CHECK(memcmp(sent + 8, "REPLY", 5) == 0);

    /* The DONE that followed the token in the same message finishes the login. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK);

    /* One more exchange proves a second round is accepted too. */
    c = make_core();
    start_login_sent(c, packet);
    make_packet(packet, 0x04, sspi_msg, sizeof sspi_msg);
    feed(c, packet, 8 + sizeof sspi_msg);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
    tdsp_auth_token(c, &off, &len);
    CHECK(len == 4);
    CHECK(tdsp_auth(c, "R2", 2) == TDSP_OK);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK);
}

/* Some servers send the challenge as a whole packet of type 0x11 instead. */
static void test_login_sspi_packet(void)
{
    static const unsigned char login_ok[] = {
        0xAD, 10, 0,
        0x01, 0x74, 0x00, 0x00, 0x04, 0x00, 16, 0, 0x0A, 0x00,
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    unsigned char packet[512];
    uint32_t off, len;

    start_login_sent(c, packet);
    make_packet(packet, 0x11, (const unsigned char *)"CHAL", 4);
    feed(c, packet, 8 + 4);

    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
    tdsp_auth_token(c, &off, &len);
    CHECK(off == 8 && len == 4);
    CHECK(memcmp(in_buf + off, "CHAL", 4) == 0);

    CHECK(tdsp_auth(c, "REPLY", 5) == TDSP_OK);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    sent_len = 0;
    drain_out(c);
    CHECK(sent_len == 13 && sent[0] == 0x11);
    CHECK(memcmp(sent + 8, "REPLY", 5) == 0);

    /* The 0x11 request was the whole message: the next one is new input. */
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    make_packet(packet, 0x04, login_ok, sizeof login_ok);
    feed(c, packet, 8 + sizeof login_ok);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK);
}

/* A reply larger than one packet is split, EOM only on the last. */
static void test_login_sspi_split(void)
{
    static const unsigned char sspi_msg[] = {
        0xED, 4, 0, 'C', 'H', 'A', 'L',
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    static unsigned char big[600];
    tdsp_core *c = make_core();
    unsigned char packet[512];
    size_t off = 0, packets = 0;
    uint32_t a, b;

    memset(big, 0x5A, sizeof big);
    CHECK(tdsp_set_u32(c, TDSP_OPT_PACKET_SIZE, 512) == TDSP_OK);
    start_login_sent(c, packet);
    make_packet(packet, 0x04, sspi_msg, sizeof sspi_msg);
    feed(c, packet, 8 + sizeof sspi_msg);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
    tdsp_auth_token(c, &a, &b);
    CHECK(b == 4);

    CHECK(tdsp_auth(c, big, sizeof big) == TDSP_OK);
    sent_len = 0;
    for (;;) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_OUT) {
            drain_out(c);
            continue;
        }
        CHECK(ev == TDSP_EV_LOGIN_OK);
        break;
    }
    while (off < sent_len) {
        size_t plen = ((size_t)sent[off + 2] << 8) | sent[off + 3];
        int last;
        CHECK(plen >= 8 && off + plen <= sent_len);
        CHECK(sent[off] == 0x11);
        last = (off + plen == sent_len);
        CHECK(((sent[off + 1] & 0x01) != 0) == last);
        off += plen;
        packets++;
    }
    CHECK(packets > 1);
    CHECK(packets == 2);
}

static void test_login_sspi_round_cap(void)
{
    tdsp_core *c = make_core();
    unsigned char packet[512];
    int i;

    start_login_sent(c, packet);
    for (i = 0; i < 8; i++) {
        make_packet(packet, 0x11, (const unsigned char *)"T", 1);
        feed(c, packet, 8 + 1);
        CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_AUTH);
        CHECK(tdsp_auth(c, "R", 1) == TDSP_OK);
        CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
        drain_out(c);
        CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    }
    make_packet(packet, 0x11, (const unsigned char *)"T", 1);
    feed(c, packet, 8 + 1);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_ERR);
}

static void test_login_sspi_sql_refused(void)
{
    static const unsigned char sspi_msg[] = {
        0xED, 1, 0, 'X',
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    tdsp_core *c = make_core();
    unsigned char packet[512];

    /* SQL auth: the server must not ask for an SSPI token. */
    CHECK(tdsp_connect(c) == TDSP_OK);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);
    {
        static const unsigned char prelogin_reply[] = {
            0x00, 0x00, 0x0B, 0x00, 0x06,
            0x01, 0x00, 0x11, 0x00, 0x01,
            0xFF,
            15, 0, 40, 0, 0, 0,
            0x02
        };
        make_packet(packet, 0x04, prelogin_reply, sizeof prelogin_reply);
        feed(c, packet, 8 + sizeof prelogin_reply);
    }
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_OUT);
    drain_out(c);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN);

    make_packet(packet, 0x04, sspi_msg, sizeof sspi_msg);
    feed(c, packet, 8 + sizeof sspi_msg);
    CHECK(tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_ERR);
}

static void test_param_total(void)
{
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;

    do_login(c);

    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, "abc", 3, 0) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);      /* no declared total */
    CHECK(tdsp_param_total(p, 3) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_OK);       /* accepted now */
    free(ps);

    /* A fixed-size kind has no stream and no total. */
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_set(p, TDSP_K_INT, vi32(1), 0) == TDSP_OK);
    CHECK(tdsp_param_total(p, 1) == TDSP_ERR);
    free(ps);
}

static void test_rpc_validate(void)
{
    tdsp_core *c = make_core();
    tdsp_params *ps;
    tdsp_param *p;
    unsigned char small[8];

    do_login(c);

    /* A streamed NVARCHAR must not also declare a finite width. */
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, "x", 1, 10) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);

    /* A NULL without a declared width has nothing to derive one from. */
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, NULL, 0, 0) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_NULL) == TDSP_OK);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);

    /* A parameter whose kind was never set. */
    ps = new_params(1);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);

    /* More than 2100 parameters. */
    ps = new_params(2101);
    CHECK(tdsp_rpc_id(c, 10, ps) == TDSP_ERR);
    free(ps);

    /* Supply is only valid while a need is outstanding. */
    ps = new_params(1);
    p = tdsp_params_at(ps, 0);
    CHECK(tdsp_param_nvarchar(p, NULL, 0, 0) == TDSP_OK);
    CHECK(tdsp_param_flags(p, TDSP_PARAM_STREAM) == TDSP_OK);
    CHECK(tdsp_param_supply(c, small, 0, 0) == TDSP_BUSY);
    free(ps);

    /* An empty procedure name is not a call. */
    CHECK(tdsp_rpc(c, "", 0, NULL) == TDSP_ERR);
}

int main(void)
{
    test_abi_and_state();
    test_connect_and_login();
    test_login7_split();
    test_login_only_detach();
    test_strict_tls_order();
    test_chunking();
    test_result_basic();
    test_result_chunked();
    test_result_multipacket();
    test_result_types();
    test_result_split();
    test_result_nulls();
    test_result_env_error();
    test_result_env_state();
    test_fuzz_smoke();
    test_variant();
    test_result_stream();
    test_stream_short_chunk();
    test_result_text();
    test_text();
    test_text_codepage();
    test_codepage_all();
    test_result_codepage();
    test_stream_codepage();
    test_stream_surrogate();
    test_stream_utf8_to_utf16();
    test_rpc_simple();
    test_rpc_by_name();
    test_rpc_kinds();
    test_rpc_null_output();
    test_rpc_variant_udt();
    test_rpc_max_known();
    test_rpc_stream();
    test_rpc_stream_empty();
    test_param_total();
    test_rpc_multipacket();
    test_rpc_tvp();
    test_rpc_tvp_derived();
    test_rpc_tvp_max_udt();
    test_rpc_tvp_multipacket();
    test_rpc_tvp_validate();
    test_bulk_sql();
    test_bulk_sql_long();
    test_bulk_stream();
    test_bulk_multipacket();
    test_bulk_validate();
    test_cancel();
    test_login_routing();
    test_login_sspi_token();
    test_login_sspi_packet();
    test_login_sspi_split();
    test_login_sspi_round_cap();
    test_login_sspi_sql_refused();
    test_rpc_validate();
    test_result_skip();
    test_result_skip_to_end();
    puts("tdsproto tests passed");
    return 0;
}
