/* libFuzzer target: random builder calls and request framing.
 *
 * Each input is a script of pseudo-random API calls on a freshly logged-in
 * core: parameter names, kinds, flags and values; type names; table-valued
 * parameters; bulk copies and chunks. Requests are pumped to the point where
 * the server would answer, with streamed parameters fed one chunk. Return
 * codes are not asserted — every path is allowed to refuse — so the target is
 * looking for crashes, sanitizer reports and hangs in the validation and
 * serialization code.
 *
 * Build and run: sh fuzz.sh api
 */
#include "tdsproto.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define STATE_CAP (64 * 1024)
#define IN_CAP    (16 * 1024)
#define VAL_CAP   (8 * 1024)
#define META_CAP  (32 * 1024)
#define DIAG_CAP  (4096)
#define ENV_CAP   (1024)
#define OUT_CAP   (16 * 1024)

static unsigned char g_in[IN_CAP];
static unsigned char g_values[VAL_CAP];
static unsigned char g_nulls[TDSP_NULLS_BYTES];
static unsigned char g_meta[META_CAP];
static unsigned char g_diag[DIAG_CAP];
static unsigned char g_env[ENV_CAP];
static unsigned char g_out[OUT_CAP];
static unsigned char g_pkt[8 + 128];

/* Enough room for four rows of any cell the builders carry (16 bytes each). */
static uint64_t g_cells[4][2];
static unsigned char g_bits[1];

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

typedef struct {
    const uint8_t *p;
    size_t n, i;
} rd;

static uint8_t r8(rd *r)
{
    return r->i < r->n ? r->p[r->i++] : 0;
}

static void drain(tdsp_core *c)
{
    uint32_t off, len;
    while (tdsp_out_pending(c, &off, &len))
        tdsp_out_advance(c, len);
}

static void feed(tdsp_core *c, unsigned char type, const uint8_t *p, size_t n)
{
    size_t i = 0, total;

    if (n > sizeof g_pkt - 8)
        n = sizeof g_pkt - 8;
    total = n + 8;
    g_pkt[0] = type;
    g_pkt[1] = 0x01;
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
    feed(c, 0x04, prelogin_reply, sizeof prelogin_reply);
    if (tdsp_fill_ev(tdsp_poll(c)) != TDSP_EV_NEED_OUT)
        return 0;
    drain(c);
    if (tdsp_fill_ev(tdsp_poll(c)) != TDSP_EV_NEED_IN)
        return 0;
    feed(c, 0x04, login_ok, sizeof login_ok);
    return tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_LOGIN_OK;
}

/* Pump a framed request, supplying a streamed parameter once. */
static void pump(tdsp_core *c, const uint8_t *chunk, uint32_t len)
{
    uint32_t i;
    int fed = 0;

    for (i = 0; i < 4096; i++) {
        tdsp_ev ev = tdsp_fill_ev(tdsp_poll(c));
        switch (ev) {
        case TDSP_EV_NEED_OUT:
            drain(c);
            break;
        case TDSP_EV_NEED_PARAM:
            if (!fed) {
                (void)tdsp_param_supply(c, chunk, len, 0);
                fed = 1;
            } else {
                return;
            }
            break;
        default:
            return;
        }
    }
}

static tdsp_value random_value(rd *r)
{
    tdsp_value v;
    memset(&v, 0, sizeof v);
    v.i64 = (int64_t)((uint64_t)r8(r) | ((uint64_t)r8(r) << 8) |
                      ((uint64_t)r8(r) << 16) | ((uint64_t)r8(r) << 24));
    return v;
}

static void build_param(rd *r, tdsp_param *p, const uint8_t *data, size_t size,
                        uint32_t *off)
{
    static const int32_t fixed_kinds[] = {
        TDSP_K_BIT, TDSP_K_TINYINT, TDSP_K_SMALLINT, TDSP_K_INT,
        TDSP_K_BIGINT, TDSP_K_REAL, TDSP_K_FLOAT, TDSP_K_MONEY,
        TDSP_K_DATE, TDSP_K_TIME, TDSP_K_DATETIME2, TDSP_K_DATETIMEOFFSET
    };
    uint8_t op = r8(r);
    uint8_t len;

    switch (op % 9) {
    case 0: {
        size_t start = *off % size;
        len = (uint8_t)(r8(r) % 9);
        if (len > size - start)
            len = (uint8_t)(size - start);
        (void)tdsp_param_name(p, (tdsp_bytes){ data + start, len });
        break;
    }
    case 1:
        (void)tdsp_param_flags(p, r8(r) & 7);
        break;
    case 2: {
        int32_t k = fixed_kinds[r8(r) % (sizeof fixed_kinds / sizeof *fixed_kinds)];
        (void)tdsp_param_set(p, k, random_value(r), (uint8_t)(r8(r) % 8));
        break;
    }
    case 3: {
        tdsp_decimal d;
        uint8_t prec = (uint8_t)(1 + r8(r) % 38);
        d.lo = (uint64_t)r8(r) << 32 | r8(r);
        d.hi = r8(r) ? (uint64_t)1 << 63 : 0;
        (void)tdsp_param_decimal(p, &d, prec, (uint8_t)(r8(r) % (prec + 1)));
        break;
    }
    case 4: {
        uint8_t uuid[16];
        size_t i;
        for (i = 0; i < 16; i++)
            uuid[i] = r8(r);
        (void)tdsp_param_uniqueidentifier(p, uuid);
        break;
    }
    case 5: {
        static const uint16_t widths[] = { 0, 1, 2, 10, 4000, 0xFFFF };
        uint32_t n = (uint32_t)(r8(r) % 33);
        if (n > size - (*off % size))
            n = (uint32_t)(size - (*off % size));
        (void)tdsp_param_nvarchar(p, data + (*off % size), n,
                                  widths[r8(r) % (sizeof widths / sizeof *widths)]);
        break;
    }
    case 6: {
        static const uint16_t widths[] = { 0, 1, 2, 10, 8000, 0xFFFF };
        uint32_t n = (uint32_t)(r8(r) % 33);
        if (n > size - (*off % size))
            n = (uint32_t)(size - (*off % size));
        (void)tdsp_param_varbinary(p, data + (*off % size), n,
                                   widths[r8(r) % (sizeof widths / sizeof *widths)]);
        break;
    }
    case 7: {
        uint32_t n = (uint32_t)(r8(r) % 33);
        if (n > size - (*off % size))
            n = (uint32_t)(size - (*off % size));
        (void)tdsp_param_xml(p, data + (*off % size), n);
        break;
    }
    default:
        (void)tdsp_param_flags(p, TDSP_PARAM_STREAM);
        break;
    }
    *off = (uint32_t)((*off + r8(r)) % (size ? size : 1));
}

static void build_tvp(rd *r, tdsp_param *p, const uint8_t *data, size_t size,
                      uint32_t *off)
{
    static const int32_t kinds[] = {
        TDSP_K_BIT, TDSP_K_TINYINT, TDSP_K_SMALLINT, TDSP_K_INT,
        TDSP_K_BIGINT, TDSP_K_REAL, TDSP_K_FLOAT, TDSP_K_NVARCHAR,
        TDSP_K_VARBINARY, TDSP_K_UNIQUEIDENTIFIER, TDSP_K_DECIMAL,
        TDSP_K_MONEY, TDSP_K_DATE, TDSP_K_TIME, TDSP_K_DATETIME2,
        TDSP_K_DATETIMEOFFSET, TDSP_K_UDT, TDSP_K_XML, TDSP_K_TABLE
    };
    uint16_t ncols = (uint16_t)(r8(r) % 4);
    uint32_t nrows = r8(r) % 5;
    tdsp_tvp *t;
    tdsp_type_name *tn;
    void *mem, *tmem;
    uint16_t i;

    mem = malloc(tdsp_tvp_size(ncols));
    tmem = malloc(tdsp_type_name_size());
    if (mem == NULL || tmem == NULL) {
        free(mem);
        free(tmem);
        return;
    }
    t = tdsp_tvp_init(mem, ncols, nrows);
    tn = tdsp_type_name_init(tmem);
    (void)tdsp_type_name_set(tn, (tdsp_bytes){ (const uint8_t *)"d", 1 },
                             (tdsp_bytes){ (const uint8_t *)"s", 1 },
                             (tdsp_bytes){ (const uint8_t *)"t", 1 });
    (void)tdsp_tvp_type(t, (tdsp_bytes){ (const uint8_t *)"s", 1 },
                        (tdsp_bytes){ (const uint8_t *)"t", 1 });

    for (i = 0; i < ncols; i++) {
        int32_t k = kinds[r8(r) % (sizeof kinds / sizeof *kinds)];
        tdsp_value_arrays a;
        uint8_t maxlen_choice = r8(r) % 3;
        uint16_t max_len = 0;
        uint8_t prec = (uint8_t)(1 + r8(r) % 38);
        uint8_t scale = (uint8_t)(r8(r) % (prec + 1));
        uint8_t nul = r8(r);

        memset(&a, 0, sizeof a);
        a.u8 = (const uint8_t *)g_cells;
        g_bits[0] = nul;
        (void)tdsp_tvp_col_shape(t, i, k, (uint8_t)(r8(r) & 1),
                                 k == TDSP_K_DECIMAL ? prec : 0,
                                 (k == TDSP_K_DECIMAL ||
                                  k == TDSP_K_TIME || k == TDSP_K_DATETIME2 ||
                                  k == TDSP_K_DATETIMEOFFSET)
                                     ? (uint8_t)(scale > 7 ? 7 : scale) : 0,
                                 (k == TDSP_K_NVARCHAR || k == TDSP_K_VARBINARY)
                                     ? (maxlen_choice == 0 ? 0
                                        : maxlen_choice == 1 ? 10 : 0xFFFF)
                                     : 0);
        (void)tdsp_tvp_col_values(t, i, a);
        if (nul & 0x80)
            (void)tdsp_tvp_col_nulls(t, i, g_bits);
        if (k == TDSP_K_UDT) {
            (void)tdsp_type_name_set(tn, (tdsp_bytes){ (const uint8_t *)"d", 1 },
                                     (tdsp_bytes){ (const uint8_t *)"s", 1 },
                                     (tdsp_bytes){ (const uint8_t *)"t", 1 });
            (void)tdsp_tvp_col_udt(t, i, tn);
        }
    }
    (void)tdsp_param_table(p, t);
    /* The params list (and so the table pointer) outlives this call only until
       it is freed in run_rpc; the core keeps no live reference after SENT. A
       small ring keeps the storage allocated without leaking unboundedly. */
    {
        static void *ring[16];
        static unsigned idx;
        free(ring[idx]);
        ring[idx] = mem;
        idx = (idx + 1) % 16;
    }
    free(tmem);
    *off = (uint32_t)((*off + r8(r)) % (size ? size : 1));
}

static void run_rpc(rd *r, tdsp_core *c, const uint8_t *data, size_t size)
{
    size_t nparams = r8(r) % 9;
    tdsp_params *ps;
    void *mem;
    size_t i;
    uint32_t off = r8(r);

    mem = malloc(tdsp_params_size(nparams));
    if (mem == NULL)
        return;
    ps = tdsp_params_init(mem, nparams);
    if (ps == NULL) {
        free(mem);
        return;
    }
    for (i = 0; i < nparams; i++) {
        tdsp_param *p = tdsp_params_at(ps, i);
        if (p == NULL)
            break;
        if ((r8(r) & 3) == 0)
            build_tvp(r, p, data, size ? size : 1, &off);
        else
            build_param(r, p, data, size ? size : 1, &off);
    }
    if (r8(r) & 1) {
        if (tdsp_rpc(c, "p", 1, ps) == TDSP_OK)
            pump(c, data, (uint32_t)(size < 16 ? size : 16));
    } else {
        if (tdsp_rpc_id(c, (uint16_t)r8(r), ps) == TDSP_OK)
            pump(c, data, (uint32_t)(size < 16 ? size : 16));
    }
    free(ps);
}

static void run_bulk(rd *r, tdsp_core *c, const uint8_t *data, size_t size)
{
    static const int32_t kinds[] = {
        TDSP_K_BIT, TDSP_K_TINYINT, TDSP_K_SMALLINT, TDSP_K_INT,
        TDSP_K_BIGINT, TDSP_K_REAL, TDSP_K_FLOAT, TDSP_K_NVARCHAR,
        TDSP_K_VARBINARY, TDSP_K_UNIQUEIDENTIFIER, TDSP_K_DECIMAL,
        TDSP_K_MONEY, TDSP_K_DATE, TDSP_K_TIME, TDSP_K_DATETIME2,
        TDSP_K_DATETIMEOFFSET
    };
    static const unsigned char ack[] = {
        0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    uint16_t ncols = (uint16_t)(1 + r8(r) % 4);
    tdsp_bulk *b;
    tdsp_type_name *tn;
    void *mem, *tmem;
    uint16_t i;

    mem = malloc(tdsp_bulk_size(ncols));
    tmem = malloc(tdsp_type_name_size());
    if (mem == NULL || tmem == NULL) {
        free(mem);
        free(tmem);
        return;
    }
    b = tdsp_bulk_init(mem, ncols);
    tn = tdsp_type_name_init(tmem);
    (void)tdsp_type_name_set(tn, (tdsp_bytes){ (const uint8_t *)"d", 1 },
                             (tdsp_bytes){ (const uint8_t *)"s", 1 },
                             (tdsp_bytes){ (const uint8_t *)"t", 1 });
    (void)tdsp_bulk_table(b, tn);
    for (i = 0; i < ncols; i++) {
        int32_t k = kinds[r8(r) % (sizeof kinds / sizeof *kinds)];
        uint8_t choice = r8(r) % 3;
        uint8_t prec = (uint8_t)(1 + r8(r) % 38);
        uint8_t scale = (uint8_t)(r8(r) % (prec + 1));
        (void)tdsp_bulk_col(b, i,
                            (tdsp_bytes){ (const uint8_t *)"c", 1 }, k,
                            (uint8_t)(r8(r) & 1),
                            k == TDSP_K_DECIMAL ? prec : 0,
                            (k == TDSP_K_DECIMAL || k == TDSP_K_TIME ||
                             k == TDSP_K_DATETIME2 || k == TDSP_K_DATETIMEOFFSET)
                                ? (uint8_t)(scale > 7 ? 7 : scale) : 0,
                            (k == TDSP_K_NVARCHAR || k == TDSP_K_VARBINARY)
                                ? (choice == 0 ? 0 : choice == 1 ? 10 : 0xFFFF)
                                : 0);
    }
    (void)tdsp_bulk_options(b, r8(r) & 0x0F);

    if (tdsp_bulk_begin(c, b) == TDSP_OK) {
        uint32_t j;
        pump(c, data, (uint32_t)(size < 16 ? size : 16));
        feed(c, 0x04, ack, sizeof ack);
        (void)tdsp_poll(c);
        for (j = 0; j < 4; j++) {
            tdsp_value_arrays a;
            uint32_t rows = r8(r) % 5;
            for (i = 0; i < ncols; i++) {
                memset(&a, 0, sizeof a);
                a.u8 = (const uint8_t *)g_cells;
                g_bits[0] = r8(r);
                (void)tdsp_bulk_values(c, b, i, a);
                if (r8(r) & 1)
                    (void)tdsp_bulk_nulls(c, b, i, g_bits);
            }
            if (tdsp_bulk_rows(c, b, rows) == TDSP_OK)
                pump(c, data, (uint32_t)(size < 16 ? size : 16));
            else
                break;
        }
        if (tdsp_bulk_end(c, b) == TDSP_OK) {
            static const unsigned char done[] = {
                0xFD, 0x10, 0x00, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0
            };
            pump(c, data, (uint32_t)(size < 16 ? size : 16));
            feed(c, 0x04, done, sizeof done);
            (void)tdsp_poll(c);
        }
    }
    {
        static void *ring[16];
        static unsigned idx;
        free(ring[idx]);
        ring[idx] = mem;
        idx = (idx + 1) % 16;
    }
    free(tmem);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static _Alignas(TDSP_ALIGN) unsigned char state[STATE_CAP];
    tdsp_core *c = NULL;
    rd r;
    uint32_t pass;

    if (size == 0 || tdsp_state_size() > sizeof state)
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

    r.p = data;
    r.n = size;
    r.i = 0;
    for (pass = 0; pass < 4; pass++) {
        /* A request needs a READY core; once one is in flight, stop. */
        if ((r8(&r) & 1) != 0)
            run_bulk(&r, c, data, size);
        else
            run_rpc(&r, c, data, size);
        if (tdsp_out_pending(c, NULL, NULL) ||
            tdsp_fill_ev(tdsp_poll(c)) == TDSP_EV_NEED_IN)
            break;
    }
    return 0;
}
