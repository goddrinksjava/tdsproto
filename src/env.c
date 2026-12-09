/* ENVCHANGE, ERROR/INFO, RETURNVALUE and RETURNSTATUS. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

typedef struct {
    const uint8_t *b;
    uint32_t len;
    uint32_t p;
    int bad;
} brd;

static int br_u8(brd *r, uint8_t *v)
{
    if (r->bad) return 0;
    if (r->len - r->p < 1) { r->bad = 1; return 0; }
    *v = r->b[r->p++];
    return 1;
}

static int br_u16(brd *r, uint16_t *v)
{
    if (r->bad) return 0;
    if (r->len - r->p < 2) { r->bad = 1; return 0; }
    *v = tdsp_get_le16(r->b + r->p);
    r->p += 2;
    return 1;
}

static int br_u32(brd *r, uint32_t *v)
{
    if (r->bad) return 0;
    if (r->len - r->p < 4) { r->bad = 1; return 0; }
    *v = tdsp_get_le32(r->b + r->p);
    r->p += 4;
    return 1;
}

static int br_bytes(brd *r, uint32_t n, const uint8_t **p)
{
    if (r->bad) return 0;
    if (r->len - r->p < n) { r->bad = 1; return 0; }
    *p = r->b + r->p;
    r->p += n;
    return 1;
}

/* B_VARCHAR: one byte of characters, then UTF-16LE. */
static int br_bv(brd *r, const uint8_t **p, uint32_t *bytes)
{
    uint8_t n;
    if (!br_u8(r, &n)) return 0;
    *bytes = (uint32_t)n * 2u;
    return br_bytes(r, *bytes, p);
}

/* B_VARBYTE: one byte of bytes. */
static int br_bvarbyte(brd *r, const uint8_t **p, uint32_t *bytes)
{
    uint8_t n;
    if (!br_u8(r, &n)) return 0;
    *bytes = n;
    return br_bytes(r, *bytes, p);
}

static uint32_t env_put(tdsp_core *c, const uint8_t *src, uint32_t bytes)
{
    size_t used = 0;
    (void)tdsp_utf16le_to_utf8(src, bytes, c->buf[TDSP_BUF_ENV],
                               c->cap[TDSP_BUF_ENV], &used, 1);
    return (uint32_t)used;
}

static uint32_t diag_put(tdsp_core *c, const uint8_t *src, uint32_t bytes)
{
    size_t used = 0;
    (void)tdsp_utf16le_to_utf8(src, bytes, c->buf[TDSP_BUF_DIAG],
                               c->cap[TDSP_BUF_DIAG], &used, 1);
    return (uint32_t)used;
}

tdsp_rc tdsp_token_envchange(tdsp_core *c, int *stall)
{
    uint32_t start = c->in_pos;
    uint32_t total, body;
    uint16_t len;
    brd r;
    uint8_t kind;

    *stall = 0;
    if (c->in_len - start < 3) {
        *stall = 1;
        return TDSP_OK;
    }
    len = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + start + 1);
    total = 3u + len;
    if (len > c->cap[TDSP_BUF_IN] - 8)
        return TDSP_ERR;
    if (c->in_len - start < total) {
        *stall = 1;
        return TDSP_OK;
    }

    body = start + 3;
    r.b = c->buf[TDSP_BUF_IN] + 8 + body;
    r.len = len;
    r.p = 0;
    r.bad = 0;

    if (!br_u8(&r, &kind))
        goto bad;

    switch (kind) {
    case TDSP_ENV_DATABASE:
    case TDSP_ENV_LANGUAGE:
    case TDSP_ENV_CHARSET: {
        const uint8_t *nv;
        uint32_t nbytes;
        if (!br_bv(&r, &nv, &nbytes))
            goto bad;
        c->env_kind = kind;
        c->env_off = 0;
        c->env_len = env_put(c, nv, nbytes);
        c->env_packet_size = 0;
        break;
    }
    case TDSP_ENV_PACKET_SIZE: {
        const uint8_t *nv;
        uint32_t nbytes, i, value = 0;
        if (!br_bv(&r, &nv, &nbytes))
            goto bad;
        if (nbytes == 0 || (nbytes & 1u))
            goto bad;
        for (i = 0; i < nbytes; i += 2) {
            uint8_t d = nv[i];
            if (nv[i + 1] != 0 || d < '0' || d > '9')
                goto bad;
            value = value * 10u + (uint32_t)(d - '0');
            if (value > 32767u)
                goto bad;
        }
        if (value < 512u || value > 32767u)
            goto bad;
        c->env_kind = kind;
        c->env_off = 0;
        c->env_len = env_put(c, nv, nbytes);
        c->env_packet_size = (uint16_t)value;
        if (value < c->effective_packet_size)
            c->effective_packet_size = (uint16_t)value;
        break;
    }
    case TDSP_ENV_COLLATION: {
        const uint8_t *v;
        uint32_t n;
        if (!br_bvarbyte(&r, &v, &n))
            goto bad;
        if (n == 5)
            memcpy(c->session_collation, v, 5);
        c->in_pos = start + total;
        return TDSP_OK;          /* consumed by the core */
    }
    case TDSP_ENV_BEGIN_TXN:
    case TDSP_ENV_ENLIST_DTC:
    case TDSP_ENV_TXN_ENDED: {
        const uint8_t *v;
        uint32_t n;
        if (!br_bvarbyte(&r, &v, &n))
            goto bad;
        if (n == 8) {
            memcpy(c->txn, v, 8);
            c->in_txn = 1;
        }
        c->in_pos = start + total;
        return TDSP_OK;
    }
    case TDSP_ENV_COMMIT_TXN:
    case TDSP_ENV_ROLLBACK_TXN:
    case TDSP_ENV_DEFECT_TXN:
        memset(c->txn, 0, sizeof c->txn);
        c->in_txn = 0;
        c->in_pos = start + total;
        return TDSP_OK;
    case TDSP_ENV_ROUTING:
        /* A ROUTING token belongs to the login response ([MS-TDS] 2.2.7.9). */
        return TDSP_ERR;
    default:
        c->in_pos = start + total;
        return TDSP_OK;          /* unknown or legacy kind: ignored */
    }

    if (r.bad)
        goto bad;
    c->in_pos = start + total;
    return TDSP_OK;

bad:
    return TDSP_ERR;
}

tdsp_rc tdsp_token_error(tdsp_core *c, int is_error, int *stall)
{
    uint32_t start = c->in_pos;
    uint32_t total, body;
    uint16_t len;
    brd r;
    uint32_t number, line;
    uint8_t state, cls;
    const uint8_t *msg, *srv, *proc;
    uint32_t msgbytes, srvbytes, procbytes;

    *stall = 0;
    if (c->in_len - start < 3) {
        *stall = 1;
        return TDSP_OK;
    }
    len = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + start + 1);
    total = 3u + len;
    if (len > c->cap[TDSP_BUF_IN] - 8)
        return TDSP_ERR;
    if (c->in_len - start < total) {
        *stall = 1;
        return TDSP_OK;
    }

    body = start + 3;
    r.b = c->buf[TDSP_BUF_IN] + 8 + body;
    r.len = len;
    r.p = 0;
    r.bad = 0;

    if (!br_u32(&r, &number) || !br_u8(&r, &state) || !br_u8(&r, &cls))
        return TDSP_ERR;
    if (!br_u16(&r, &len))
        return TDSP_ERR;
    msgbytes = (uint32_t)len * 2u;
    if (!br_bytes(&r, msgbytes, &msg))
        return TDSP_ERR;
    if (!br_bv(&r, &srv, &srvbytes))
        return TDSP_ERR;
    if (!br_bv(&r, &proc, &procbytes))
        return TDSP_ERR;
    if (!br_u32(&r, &line))
        return TDSP_ERR;
    (void)srv;
    (void)srvbytes;
    (void)proc;
    (void)procbytes;
    (void)line;

    c->err_number = (int32_t)number;
    c->err_state = state;
    c->err_class = cls;
    c->err_retry = TDSP_RETRY_NO;
    c->err_off = 0;
    c->err_len = diag_put(c, msg, msgbytes);

    c->in_pos = start + total;
    (void)is_error;
    return TDSP_OK;
}

tdsp_rc tdsp_token_return_status(tdsp_core *c, int *stall)
{
    uint32_t start = c->in_pos;
    uint32_t value;
    struct tdsp_col col;
    tdsp_cellres res;

    *stall = 0;
    if (c->in_len - start < 5) {
        *stall = 1;
        return TDSP_OK;
    }
    value = tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + start + 1);
    c->in_pos = start + 5;

    memset(&col, 0, sizeof col);
    col.tds_type = TDSP_TY_INT4;
    col.max_len = 4;
    memset(&res, 0, sizeof res);
    res.cell_len = 4;
    res.cell[0] = (uint8_t)value;
    res.cell[1] = (uint8_t)(value >> 8);
    res.cell[2] = (uint8_t)(value >> 16);
    res.cell[3] = (uint8_t)(value >> 24);

    c->ret_ordinal = 0;
    c->ret_status = 0;
    c->ret_name_off = 0;
    c->ret_name_len = 0;
    c->ret_tds_type = TDSP_TY_INT4;
    c->ret_flags = 0;
    c->ret_scale = 0;
    c->ret_precision = 0;
    c->ret_max_len = 4;
    memset(c->ret_collation, 0, sizeof c->ret_collation);

    tdsp_fill_set(c, TDSP_EV_RETURN);
    if (tdsp_fill_put(c, &col, &res) != 0)
        return TDSP_ERR;
    return TDSP_OK;
}

tdsp_rc tdsp_token_return(tdsp_core *c, int *stall)
{
    uint32_t start = c->in_pos;
    uint32_t p;
    uint32_t ordinal, usertype;
    uint16_t flags;
    uint8_t status;
    const uint8_t *name;
    uint32_t namebytes;
    struct tdsp_col col;
    tdsp_cellres res;
    int need, rc;
    uint32_t end;

    *stall = 0;

    /* ordinal u16, name B_VARCHAR, status u8, usertype u32, flags u16 */
    p = start + 1;
    if (c->in_len - p < 2) { *stall = 1; return TDSP_OK; }
    ordinal = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + p);
    p += 2;
    if (c->in_len - p < 1) { *stall = 1; return TDSP_OK; }
    {
        uint8_t nc = c->buf[TDSP_BUF_IN][8 + p++];
        namebytes = (uint32_t)nc * 2u;
        if (c->in_len - p < namebytes) { *stall = 1; return TDSP_OK; }
        name = c->buf[TDSP_BUF_IN] + 8 + p;
        p += namebytes;
    }
    if (c->in_len - p < 1 + 4 + 2) { *stall = 1; return TDSP_OK; }
    status = c->buf[TDSP_BUF_IN][8 + p++];
    usertype = tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + p);
    p += 4;
    flags = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + p);
    p += 2;
    (void)usertype;
    (void)flags;

    if (status & 0x08u) {
        static const char msg[] =
            "Always Encrypted: a RETURNVALUE carries CryptoMetadata, which "
            "this core cannot skip";
        uint32_t n = (uint32_t)(sizeof msg - 1);
        if (n > c->cap[TDSP_BUF_DIAG])
            n = (uint32_t)c->cap[TDSP_BUF_DIAG];
        memcpy(c->buf[TDSP_BUF_DIAG], msg, n);
        c->err_off = 0;
        c->err_len = n;
        return TDSP_ERR;
    }

    rc = tdsp_type_info_at(c, p, &col, &end, &need);
    if (rc < 0)
        return TDSP_ERR;
    if (rc == 0) {
        if (!need)
            return TDSP_ERR;
        *stall = 1;
        return TDSP_OK;
    }

    c->in_pos = end;
    rc = tdsp_parse_cell(c, &col, &res);
    if (rc < 0)
        return TDSP_ERR;
    if (rc == 0) {
        c->in_pos = start;
        if (c->in_len >= c->cap[TDSP_BUF_IN] - 8)
            return TDSP_ERR;      /* a value that cannot fit even when full */
        *stall = 1;
        return TDSP_OK;
    }

    c->ret_ordinal = (uint16_t)ordinal;
    c->ret_status = status;
    c->ret_name_off = namebytes != 0 ? 8 + (uint32_t)(name - (c->buf[TDSP_BUF_IN] + 8)) : 0;
    c->ret_name_len = (uint16_t)namebytes;
    c->ret_tds_type = col.tds_type;
    c->ret_flags = col.flags;
    c->ret_scale = col.scale;
    c->ret_precision = col.precision;
    c->ret_max_len = col.max_len;
    memcpy(c->ret_collation, col.collation, 5);

    tdsp_fill_set(c, TDSP_EV_RETURN);
    if (tdsp_fill_put(c, &col, &res) != 0)
        return TDSP_ERR;

    if (res.is_stream) {
        c->fill.flags |= TDSP_FILL_STREAM;
        c->stream_active = 1;
        c->stream_col = 0;
        c->stream_kind = res.stream_kind;
        c->stream_total = res.total;
        c->stream_total_known = res.total_known;
        c->stream_chunk = 0;
        c->stream_is_return = 1;
        c->stream_column = 0;
    }
    return TDSP_OK;
}
