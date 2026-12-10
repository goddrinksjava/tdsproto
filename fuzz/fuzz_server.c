/* libFuzzer target: arbitrary server bytes after a scripted login.
 *
 * The bytes are handed to the result parser as one EOM result packet. Every
 * event is consumed (cells are skipped, streams drained) until the parser
 * needs input again, so COLMETADATA, ROW/NBCROW, both PLP forms, ENVCHANGE,
 * ERROR/INFO, RETURNVALUE, every TYPE_INFO and every transcoder path are
 * reachable from one input. Any crash, hang or sanitizer report is a defect in
 * the core: a server is allowed to send anything.
 *
 * Build and run: sh fuzz.sh server
 */
#include "tdsproto.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STATE_CAP (64 * 1024)
#define IN_CAP    (64 * 1024)
#define VAL_CAP   (32 * 1024)
#define META_CAP  (128 * 1024)
#define DIAG_CAP  (8 * 1024)
#define ENV_CAP   (1024)
#define OUT_CAP   (16 * 1024)

static unsigned char g_in[IN_CAP];
static unsigned char g_values[VAL_CAP];
static unsigned char g_nulls[TDSP_NULLS_BYTES];
static unsigned char g_meta[META_CAP];
static unsigned char g_diag[DIAG_CAP];
static unsigned char g_env[ENV_CAP];
static unsigned char g_out[OUT_CAP];
static unsigned char g_pkt[8 + IN_CAP];

static const unsigned char prelogin_reply[] = {
    0x00, 0x00, 0x0B, 0x00, 0x06,
    0x01, 0x00, 0x11, 0x00, 0x01,
    0xFF,
    15, 0, 40, 0, 0, 0,
    0x02
};

static const unsigned char login_ok[] = {
    0xAD, 10, 0,
    0x01,
    0x74, 0x00, 0x00, 0x04,
    0x00,
    16, 0,
    0x0A, 0x00,
    0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static void drain(tdsp_core *c)
{
    uint32_t off, len;
    while (tdsp_out_pending(c, &off, &len))
        tdsp_out_advance(c, len);
}

static void feed(tdsp_core *c, unsigned char type, unsigned char status,
                 const uint8_t *p, size_t n)
{
    size_t i = 0, total;

    if (n > IN_CAP)
        n = IN_CAP;
    total = n + 8;
    g_pkt[0] = type;
    g_pkt[1] = status;
    g_pkt[2] = (unsigned char)((total >> 8) & 0xFF);
    g_pkt[3] = (unsigned char)(total & 0xFF);
    g_pkt[4] = 0;
    g_pkt[5] = 0;
    g_pkt[6] = 1;
    g_pkt[7] = 0;
    memcpy(g_pkt + 8, p, n);
    while (i < total) {
        uint32_t off, len, take;
        tdsp_in_slot(c, &off, &len);
        if (len == 0)
            return;
        take = (uint32_t)(total - i < len ? total - i : len);
        memcpy(g_in + off, g_pkt + i, take);
        tdsp_in_advance(c, take);
        i += take;
    }
}

static int do_login(tdsp_core *c)
{
    if (tdsp_connect(c) != TDSP_OK)
        return 0;
    drain(c);
    if (tdsp_fill_ev(tdsp_poll(c)) != TDSP_EV_NEED_IN)
        return 0;
    feed(c, 0x04, 0x01, prelogin_reply, sizeof prelogin_reply);
    if (tdsp_fill_ev(tdsp_poll(c)) != TDSP_EV_NEED_OUT)
        return 0;
    drain(c);
    if (tdsp_fill_ev(tdsp_poll(c)) != TDSP_EV_NEED_IN)
        return 0;
    feed(c, 0x04, 0x01, login_ok, sizeof login_ok);
    return tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static _Alignas(TDSP_ALIGN) unsigned char state[STATE_CAP];
    tdsp_core *c = NULL;
    const tdsp_fill *f;
    uint32_t i;

    if (tdsp_state_size() > sizeof state)
        return 0;
    if (tdsp_init(state, sizeof state, TDSP_VERSION_MAJOR, TDSP_VERSION_MINOR, &c) != TDSP_OK)
        return 0;
    if (tdsp_set_buf(c, TDSP_BUF_IN, g_in, sizeof g_in) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_VALUES, g_values, sizeof g_values) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_NULLS, g_nulls, sizeof g_nulls) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_META, g_meta, sizeof g_meta) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_DIAG, g_diag, sizeof g_diag) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_ENV, g_env, sizeof g_env) != TDSP_OK ||
        tdsp_set_buf(c, TDSP_BUF_OUT, g_out, sizeof g_out) != TDSP_OK)
        return 0;
    if (tdsp_set_str(c, TDSP_STR_HOST, "h", 1) != TDSP_OK ||
        tdsp_set_str(c, TDSP_STR_USER, "u", 1) != TDSP_OK ||
        tdsp_set_str(c, TDSP_STR_PASSWORD, "p", 1) != TDSP_OK ||
        tdsp_set_str(c, TDSP_STR_DATABASE, "d", 1) != TDSP_OK)
        return 0;

    if (!do_login(c))
        return 0;

    /* One request, then the fuzz bytes are its answer. */
    if (tdsp_exec(c, "x", 1) != TDSP_OK)
        return 0;
    for (i = 0; i < 64; i++) {
        tdsp_ev ev;
        drain(c);
        ev = tdsp_fill_ev(tdsp_poll(c));
        if (ev == TDSP_EV_NEED_IN)
            break;
        if (ev != TDSP_EV_SENT && ev != TDSP_EV_NEED_OUT)
            break;
    }
    if (i == 64)
        return 0;

    if (size > 0)
        feed(c, 0x04, 0x01, data, size);

    for (i = 0; i < 4096; i++) {
        tdsp_ev ev;
        f = tdsp_poll(c);
        ev = tdsp_fill_ev(f);
        switch (ev) {
        case TDSP_EV_NEED_OUT:
            drain(c);
            break;
        case TDSP_EV_NEED_IN:
        case TDSP_EV_IDLE:
        case TDSP_EV_CLOSED:
        case TDSP_EV_ERR:
            return 0;
        case TDSP_EV_TOO_SMALL:
            (void)tdsp_skip(c, 0);
            break;
        default:
            if (tdsp_fill_ncells(f) != 0) {
                if ((tdsp_fill_flags(f) & TDSP_FILL_STREAM) != 0)
                    (void)tdsp_stream_skip(c);
                else
                    (void)tdsp_skip(c, 0);
            }
            break;
        }
    }
    return 0;
}
