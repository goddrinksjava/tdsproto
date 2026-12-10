/* Core lifecycle: init and version, buffers, configuration, connect, reset,
   poisoning and the fill record. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

#include <stdint.h>

static int tdsp_core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static void tdsp_reset_protocol(tdsp_core *c)
{
    c->flags = 0;
    c->phase = TDSP_PHASE_INIT;
    c->fill.magic = TDSP_FILL_MAGIC;
    c->fill.ev = TDSP_EV_NONE;
    c->fill.flags = 0;
    c->fill.ncells = 0;
    c->fill.nbytes = 0;
    c->fill.first = 0;
    c->fill.count = 0;

    c->effective_encrypt = c->encrypt;
    c->effective_packet_size = (uint16_t)c->packet_size;
    c->required = 0;

    c->out_len = 0;
    c->out_sent = 0;
    c->out_fill = 0;

    c->in_len = 0;
    c->in_pos = 0;
    c->hdr_used = 0;
    c->pkt_active = 0;
    c->pkt_remaining = 0;
    c->pkt_eom = 0;
    c->msg_eom = 0;

    c->prelogin_major = c->prelogin_minor = c->prelogin_build = 0;
    c->server_tds = 0;
    c->server_major = c->server_minor = c->server_build = 0;
    memset(c->session_collation, 0, sizeof c->session_collation);
    memset(c->txn, 0, sizeof c->txn);
    c->in_txn = 0;

    c->auth_token = NULL;
    c->auth_len = 0;
    c->auth_ready = 0;
    c->login_sent = 0;
    c->l7_active = 0;
    c->l7_stage = 0;
    c->l7_src = 0;
    c->l7_token = NULL;
    c->l7_token_len = 0;
    c->sspi_rounds = 0;
    c->sspi_packet = 0;
    c->sspi_off = c->sspi_len = 0;
    c->sspi_reply = NULL;
    c->sspi_reply_len = c->sspi_reply_off = 0;
    c->pkt_type = 0;

    c->err_number = 0;
    c->err_class = 0;
    c->err_state = 0;
    c->err_off = c->err_len = 0;
    c->env_kind = 0;
    c->env_off = c->env_len = 0;
    c->env_packet_size = 0;
    c->done_flags = 0;
    c->done_affected = 0;
    c->routing_off = 0;
    c->routing_len = 0;
    c->routing_port = 0;

    c->login_ack_seen = 0;
    c->login_done_seen = 0;
    c->login_error = 0;

    c->rs_state = TDSP_RS_TOKEN;
    c->batch_done = 0;
    c->rs_meta_started = 0;
    c->ncols = 0;
    c->meta_parsed = 0;
    c->meta_announced = 0;
    c->meta_skip = 0;
    c->skip_mode = 0;
    c->skip_to_end = 0;
    c->skip_cells = 0;
    c->row_active = 0;
    c->row_nbc = 0;
    c->row_col = 0;
    memset(c->row_nulls, 0, sizeof c->row_nulls);
    c->cancel_drain = 0;
    c->stream_active = 0;
    c->stream_col = 0;
    c->stream_kind = TDSP_STREAM_NONE;
    c->stream_skip = 0;
    c->stream_is_return = 0;
    c->stream_column = 0;
    c->stream_total_known = 0;
    c->stream_total = 0;
    c->stream_chunk = 0;
    c->ret_ordinal = 0;
    c->ret_status = 0;
    c->ret_name_off = 0;
    c->ret_name_len = 0;
    c->ret_tds_type = 0;
    c->ret_flags = 0;
    c->ret_scale = 0;
    c->ret_precision = 0;
    c->ret_max_len = 0;
    memset(c->ret_collation, 0, sizeof c->ret_collation);
    c->req_kind = TDSP_REQ_NONE;
    c->req_started = 0;
    c->req_sent = 0;
    c->req_eom = 0;
    c->pkt_id = 1;
    c->req_src = NULL;
    c->req_len = 0;
    c->req_pos = 0;

    tdsp_rpc_reset(c);

    c->bk_bulk = NULL;
    c->bk_stage = BKF_ST_META;
    c->bk_sub = 0;
    c->bk_final = 0;
    c->bk_chunk_done = 0;
    c->bk_sql_stage = BKS_ST_HEADERS;
    c->bk_sql_quote = 0;
    c->bk_sql_part = 0;
    c->bk_sql_col = 0;
}

size_t tdsp_state_size(void)
{
    return sizeof(tdsp_core);
}

uint32_t tdsp_version_major(void)
{
    return TDSP_VERSION_MAJOR;
}

uint32_t tdsp_version_minor(void)
{
    return TDSP_VERSION_MINOR;
}

uint32_t tdsp_version_patch(void)
{
    return TDSP_VERSION_PATCH;
}

tdsp_rc tdsp_init(void *state, size_t state_cap, uint32_t version_major,
                  uint32_t version_minor, tdsp_core **out)
{
    tdsp_core *c;

    if (out != NULL)
        *out = NULL;
    if (out == NULL)
        return TDSP_ERR;
    if (version_major != TDSP_VERSION_MAJOR)
        return TDSP_VERSION_MISMATCH;
    /* The minor is a minimum, not a match: a caller built for a newer minor may
       use additions this library does not have, so it is refused up front, the
       same way a major mismatch is. A caller built for an older one works. */
    if (version_minor > TDSP_VERSION_MINOR)
        return TDSP_VERSION_MISMATCH;
    if (state == NULL)
        return TDSP_ERR;
    if (((uintptr_t)state % TDSP_ALIGN) != 0)
        return TDSP_ERR;
    if (state_cap < sizeof(tdsp_core))
        return TDSP_TOO_SMALL;

    memset(state, 0, sizeof(tdsp_core));
    c = (tdsp_core *)state;
    c->magic = TDSP_CORE_MAGIC;
    c->version = TDSP_VERSION_MAJOR;
    c->caller_minor = version_minor;
    c->fill.magic = TDSP_FILL_MAGIC;
    c->fill.ev = TDSP_EV_NONE;

    c->port = 1433;
    c->encrypt = TDSP_ENCRYPT_OPTIONAL;
    c->auth = TDSP_AUTH_SQL;
    c->packet_size = 4096;
    c->effective_packet_size = 4096;
    c->effective_encrypt = TDSP_ENCRYPT_OPTIONAL;

    *out = c;
    return TDSP_OK;
}

void tdsp_reset_session(tdsp_core *c, int keep_config)
{
    if (!tdsp_core_ok(c))
        return;
    (void)keep_config; /* The public reset always keeps configuration. */
    tdsp_reset_protocol(c);
}

void tdsp_reset(tdsp_core *c)
{
    tdsp_reset_session(c, 1);
}

tdsp_rc tdsp_set_buf(tdsp_core *c, uint32_t which, void *p, size_t cap)
{
    if (!tdsp_core_ok(c) || c->phase != TDSP_PHASE_INIT)
        return TDSP_ERR;
    if (which > TDSP_BUF_OUT || p == NULL || cap == 0)
        return TDSP_ERR;
    if (which == TDSP_BUF_VALUES &&
        ((uintptr_t)p % sizeof(void *)) != 0)
        return TDSP_ERR;
    c->buf[which] = (uint8_t *)p;
    c->cap[which] = cap;
    return TDSP_OK;
}

tdsp_rc tdsp_set_str(tdsp_core *c, uint32_t which, const char *s, size_t len)
{
    uint8_t *dst;
    size_t max;

    if (!tdsp_core_ok(c) || c->phase != TDSP_PHASE_INIT)
        return TDSP_ERR;
    if (s == NULL && len != 0)
        return TDSP_ERR;
    if (len != 0 && !tdsp_utf8_valid((const uint8_t *)s, len))
        return TDSP_ERR;

    switch (which) {
    case TDSP_STR_HOST:
        dst = c->host;
        max = 255;
        break;
    case TDSP_STR_USER:
        dst = c->user;
        max = 127;
        break;
    case TDSP_STR_PASSWORD:
        dst = c->password;
        max = 127;
        break;
    case TDSP_STR_DATABASE:
        dst = c->database;
        max = 127;
        break;
    case TDSP_STR_APPNAME:
        dst = c->appname;
        max = 127;
        break;
    default:
        return TDSP_ERR;
    }
    if (len > max)
        return TDSP_TOO_LONG;
    if (len != 0)
        memcpy(dst, s, len);

    switch (which) {
    case TDSP_STR_HOST: c->host_len = len; break;
    case TDSP_STR_USER: c->user_len = len; break;
    case TDSP_STR_PASSWORD: c->password_len = len; break;
    case TDSP_STR_DATABASE: c->database_len = len; break;
    case TDSP_STR_APPNAME: c->appname_len = len; break;
    default: break;
    }
    return TDSP_OK;
}

tdsp_rc tdsp_set_u32(tdsp_core *c, uint32_t which, uint32_t v)
{
    if (!tdsp_core_ok(c) || c->phase != TDSP_PHASE_INIT)
        return TDSP_ERR;
    switch (which) {
    case TDSP_OPT_PORT:
        if (v == 0 || v > 65535)
            return TDSP_ERR;
        c->port = v;
        return TDSP_OK;
    case TDSP_OPT_ENCRYPT:
        if (v > TDSP_ENCRYPT_NONE)
            return TDSP_ERR;
        c->encrypt = v;
        c->effective_encrypt = v;
        return TDSP_OK;
    case TDSP_OPT_AUTH:
        if (v > TDSP_AUTH_EXTERNAL)
            return TDSP_ERR;
        c->auth = v;
        return TDSP_OK;
    case TDSP_OPT_PACKET_SIZE:
        if (v < 512 || v > 32767)
            return TDSP_ERR;
        c->packet_size = v;
        c->effective_packet_size = (uint16_t)v;
        return TDSP_OK;
    default:
        return TDSP_ERR;
    }
}

tdsp_rc tdsp_connect(tdsp_core *c)
{
    tdsp_rc rc;
    int i;

    if (!tdsp_core_ok(c) || c->phase != TDSP_PHASE_INIT)
        return TDSP_ERR;
    for (i = 0; i < 7; i++) {
        if (c->buf[i] == NULL || c->cap[i] == 0)
            return TDSP_ERR;
    }
    if (c->cap[TDSP_BUF_IN] < TDSP_IN_MIN)
        return TDSP_TOO_SMALL;
    if (c->cap[TDSP_BUF_VALUES] < TDSP_FIXED_INLINE_MAX ||
        c->cap[TDSP_BUF_VALUES] < TDSP_VAR_CELL_BYTES)
        return TDSP_TOO_SMALL;
    if (c->cap[TDSP_BUF_NULLS] < TDSP_NULLS_BYTES)
        return TDSP_TOO_SMALL;
    if (c->cap[TDSP_BUF_META] < TDSP_COL_BYTES)
        return TDSP_TOO_SMALL;
    if (c->cap[TDSP_BUF_OUT] < c->packet_size)
        return TDSP_TOO_SMALL;

    c->effective_packet_size = (uint16_t)c->packet_size;
    if (c->cap[TDSP_BUF_OUT] < c->effective_packet_size)
        c->effective_packet_size = (uint16_t)c->cap[TDSP_BUF_OUT];
    c->effective_encrypt = c->encrypt;

    if (c->encrypt == TDSP_ENCRYPT_STRICT) {
        c->phase = TDSP_PHASE_TLS_BEFORE_PRELOGIN;
        return TDSP_OK;
    }
    rc = tdsp_build_prelogin(c);
    if (rc != TDSP_OK) {
        tdsp_poison(c, rc);
        return rc;
    }
    c->phase = TDSP_PHASE_PRELOGIN_OUT;
    return TDSP_OK;
}

uint16_t tdsp_packet_size(const tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return 0;
    return c->effective_packet_size;
}

uint32_t tdsp_encrypt_mode(const tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return TDSP_ENCRYPT_NONE;
    return c->effective_encrypt;
}

int tdsp_in_transaction(const tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return 0;
    return c->in_txn;
}

void tdsp_session_collation(const tdsp_core *c, uint8_t out[5])
{
    if (out == NULL)
        return;
    if (!tdsp_core_ok(c)) {
        memset(out, 0, 5);
        return;
    }
    memcpy(out, c->session_collation, 5);
}

void tdsp_poison(tdsp_core *c, tdsp_rc rc)
{
    if (!tdsp_core_ok(c))
        return;
    c->flags |= TDSP_CORE_F_POISONED;
    c->phase = TDSP_PHASE_FAILED;
    c->required = 0;
    (void)rc;
}

void tdsp_fill_set(tdsp_core *c, tdsp_ev ev)
{
    c->fill.magic = TDSP_FILL_MAGIC;
    c->fill.ev = (uint16_t)ev;
    c->fill.flags = 0;
    c->fill.ncells = 0;
    c->fill.nbytes = 0;
    c->fill.first = 0;
    c->fill.count = 0;
}
