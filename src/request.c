/* Request framing: SQL batch and RPC, across as many packets as fit. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static void result_reset(tdsp_core *c)
{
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
    c->stream_active = 0;
    c->stream_col = 0;
    c->stream_kind = TDSP_STREAM_NONE;
    c->stream_skip = 0;
    c->stream_is_return = 0;
    c->stream_column = 0;
    c->stream_total = 0;
    c->stream_chunk = 0;
    c->stream_total_known = 0;
}

void tdsp_request_begin(tdsp_core *c, uint8_t kind)
{
    if (c->batch_done) {
        tdsp_input_reset(c);
        c->batch_done = 0;
    }
    result_reset(c);
    c->req_kind = kind;
    c->req_src = NULL;
    c->req_len = 0;
    c->req_pos = 0;
    c->req_started = 0;
    c->req_sent = 0;
    c->req_eom = 0;
    c->pkt_id = 1;
    c->rp_off = 0;
    c->rp_src = 0;
    c->phase = TDSP_PHASE_REQUEST_OUT;
    tdsp_fill_set(c, TDSP_EV_NONE);
    c->rp_need_param = 0;
}

tdsp_rc tdsp_exec(tdsp_core *c, const void *sql, size_t len)
{
    if (!core_ok(c))
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_READY)
        return (c->phase == TDSP_PHASE_REQUEST_OUT ||
                c->phase == TDSP_PHASE_REQUEST_IN) ? TDSP_BUSY : TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;
    if (c->stream_active)
        return TDSP_BUSY;
    if (c->bk_bulk != NULL)
        return TDSP_BUSY;            /* a bulk copy owns the connection */
    if (len > 0xFFFFFFFFu)
        return TDSP_TOO_LONG;
    if (sql == NULL && len != 0)
        return TDSP_ERR;
    if (len != 0 && !tdsp_utf8_valid((const uint8_t *)sql, len))
        return TDSP_ERR;

    tdsp_request_begin(c, TDSP_REQ_EXEC);
    c->out_fill = 0;
    c->req_src = (const uint8_t *)sql;
    c->req_len = (uint32_t)len;
    return TDSP_OK;
}

tdsp_rc tdsp_request_frame(tdsp_core *c, int *produced)
{
    uint8_t *o;
    uint32_t cap, used = 0, pkt;
    const uint8_t *s;

    *produced = 0;
    if (c->req_eom)
        return TDSP_OK;
    if (c->out_len != 0)
        return TDSP_BUSY;

    pkt = c->effective_packet_size;
    if (pkt > c->cap[TDSP_BUF_OUT])
        pkt = (uint32_t)c->cap[TDSP_BUF_OUT];
    if (pkt < 8 + 22)
        return TDSP_TOO_SMALL;
    o = c->buf[TDSP_BUF_OUT];
    cap = pkt - 8;

    if (c->req_kind == TDSP_REQ_BULK_SQL) {
        int done = 0;
        tdsp_rc rc = tdsp_bulk_sql_fill(c, o + 8, cap, &used, &done);
        if (rc != TDSP_OK)
            return rc;
        c->req_eom = (uint8_t)(done ? 1 : 0);
        if (used == 0 && done)
            return TDSP_OK;          /* the statement always has bytes */
        o[0] = TDSP_PKT_SQL_BATCH;
        o[1] = (uint8_t)(c->req_eom ? TDSP_STATUS_EOM : 0);
        tdsp_put_be16(o + 2, (uint16_t)(used + 8));
        tdsp_put_be16(o + 4, 0);
        o[6] = c->pkt_id++;
        o[7] = 0;
        c->out_len = used + 8;
        c->out_sent = 0;
        *produced = 1;
        return TDSP_OK;
    }

    if (c->req_kind == TDSP_REQ_BULK) {
        int done = 0;
        tdsp_rc rc;

        if (c->bk_chunk_done)
            return TDSP_OK;          /* completion was found last time */

        /* The stream stages into the next packet, as the reference does: a
           partial packet waits for more rows (or the closing DONE), and only
           full packets leave with status 0. This is what lets SQL Server see
           metadata + rows + DONE in one packet instead of a DONE alone. */
        if (c->out_fill == cap) {
            o[0] = TDSP_PKT_BULK;
            o[1] = 0;
            tdsp_put_be16(o + 2, (uint16_t)(cap + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = cap + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
            return TDSP_OK;
        }

        rc = tdsp_bulk_fill(c, o + 8 + c->out_fill, cap - c->out_fill,
                            &used, &done);
        if (rc != TDSP_OK)
            return rc;
        c->out_fill += used;

        if (done) {
            c->bk_chunk_done = 1;
            if (c->bk_final)
                c->req_eom = 1;      /* the closing DONE is the last packet */
        }

        if (c->out_fill == cap) {
            o[0] = TDSP_PKT_BULK;
            o[1] = (uint8_t)((done && c->bk_final) ? TDSP_STATUS_EOM : 0);
            tdsp_put_be16(o + 2, (uint16_t)(cap + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = cap + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
        } else if (done && c->bk_final) {
            o[0] = TDSP_PKT_BULK;
            o[1] = TDSP_STATUS_EOM;
            tdsp_put_be16(o + 2, (uint16_t)(c->out_fill + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = c->out_fill + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
        } else if (!done && c->out_fill > 0) {
            /* The next unit does not fit; send the partial packet. */
            o[0] = TDSP_PKT_BULK;
            o[1] = 0;
            tdsp_put_be16(o + 2, (uint16_t)(c->out_fill + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = c->out_fill + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
        }
        return TDSP_OK;
    }

    if (c->req_kind == TDSP_REQ_RPC) {
        int done = 0, need = 0;
        tdsp_rc rc;

        c->rp_need_param = 0;

        /* A streamed value stages into the open packet: a chunk boundary must
           not flush a partial packet, or the closing PLP terminator would land
           in a packet of its own (which SQL Server refuses). Full packets go
           with status 0; the packet holding the terminator carries EOM. */
        if (c->out_fill == cap) {
            o[0] = TDSP_PKT_RPC;
            o[1] = 0;
            tdsp_put_be16(o + 2, (uint16_t)(cap + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = cap + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
            return TDSP_OK;
        }

        rc = tdsp_rpc_fill(c, o + 8 + c->out_fill, cap - c->out_fill,
                           &used, &need, &done);
        if (rc != TDSP_OK)
            return rc;
        c->out_fill += used;

        if (done) {
            c->req_eom = 1;
        }
        if (c->out_fill == cap || done) {
            o[0] = TDSP_PKT_RPC;
            o[1] = (uint8_t)(done ? TDSP_STATUS_EOM : 0);
            tdsp_put_be16(o + 2, (uint16_t)(c->out_fill + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = c->out_fill + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
        } else if (need) {
            c->rp_need_param = 1;   /* keep the partial packet staged */
        } else if (c->out_fill > 0) {
            /* The fill stopped because the next UTF-16 unit does not fit; send
               the partial packet and continue in a fresh one. */
            o[0] = TDSP_PKT_RPC;
            o[1] = 0;
            tdsp_put_be16(o + 2, (uint16_t)(c->out_fill + 8));
            tdsp_put_be16(o + 4, 0);
            o[6] = c->pkt_id++;
            o[7] = 0;
            c->out_len = c->out_fill + 8;
            c->out_sent = 0;
            c->out_fill = 0;
            *produced = 1;
        }
        return TDSP_OK;
    }

    if (!c->req_started) {
        tdsp_put_le32(o + 8 + 0, 22);
        tdsp_put_le32(o + 8 + 4, 18);
        tdsp_put_le16(o + 8 + 8, 2);
        memcpy(o + 8 + 10, c->txn, 8);
        tdsp_put_le32(o + 8 + 18, 1);
        used = 22;
        c->req_started = 1;
    }

    s = c->req_src;
    while (c->req_pos < c->req_len) {
        uint32_t p = c->req_pos;
        uint8_t b = s[p];
        uint32_t cp, consumed, need;

        if (b < 0x80) {
            cp = b;
            consumed = 1;
        } else if (b >= 0xC2 && b <= 0xDF) {
            cp = (uint32_t)(b & 0x1F) << 6 | (s[p + 1] & 0x3Fu);
            consumed = 2;
        } else if (b >= 0xE0 && b <= 0xEF) {
            cp = (uint32_t)(b & 0x0F) << 12 |
                 (uint32_t)(s[p + 1] & 0x3F) << 6 |
                 (uint32_t)(s[p + 2] & 0x3F);
            consumed = 3;
        } else {
            cp = (uint32_t)(b & 0x07) << 18 |
                 (uint32_t)(s[p + 1] & 0x3F) << 12 |
                 (uint32_t)(s[p + 2] & 0x3F) << 6 |
                 (uint32_t)(s[p + 3] & 0x3F);
            consumed = 4;
        }
        need = cp > 0xFFFF ? 4u : 2u;
        if (cap - used < need)
            break;
        if (cp <= 0xFFFF) {
            tdsp_put_le16(o + 8 + used, (uint16_t)cp);
        } else {
            uint32_t v = cp - 0x10000u;
            tdsp_put_le16(o + 8 + used, (uint16_t)(0xD800u + (v >> 10)));
            tdsp_put_le16(o + 8 + used + 2, (uint16_t)(0xDC00u + (v & 0x3FFu)));
        }
        used += need;
        c->req_pos += consumed;
    }

    if (c->req_pos >= c->req_len)
        c->req_eom = 1;

    o[0] = TDSP_PKT_SQL_BATCH;
    o[1] = (uint8_t)(c->req_eom ? TDSP_STATUS_EOM : 0);
    tdsp_put_be16(o + 2, (uint16_t)(used + 8));
    tdsp_put_be16(o + 4, 0);
    o[6] = c->pkt_id++;
    o[7] = 0;
    c->out_len = used + 8;
    c->out_sent = 0;
    *produced = 1;
    return TDSP_OK;
}

tdsp_rc tdsp_skip(tdsp_core *c, uint32_t cells)
{
    if (!core_ok(c))
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_REQUEST_IN)
        return c->phase == TDSP_PHASE_REQUEST_OUT ? TDSP_BUSY : TDSP_ERR;
    if (c->stream_active)
        return TDSP_BUSY;
    if (c->bk_bulk != NULL)
        return TDSP_BUSY;            /* a bulk copy owns the connection */
    c->skip_mode = 1;
    c->skip_to_end = (uint8_t)(cells == 0);
    c->skip_cells = cells;
    return TDSP_OK;
}

tdsp_rc tdsp_cancel(tdsp_core *c)
{
    uint8_t *o;

    if (!core_ok(c))
        return TDSP_ERR;
    if (c->flags & TDSP_CORE_F_POISONED)
        return TDSP_ERR;
    if (c->bk_bulk != NULL)
        return TDSP_BUSY;            /* a bulk stream is finished, not cancelled */
    if (c->cancel_drain)
        return TDSP_OK;              /* the attention is already out */
    if (c->out_len != 0)
        return TDSP_BUSY;            /* let the driver drain `out` first */
    if (c->phase == TDSP_PHASE_READY)
        return TDSP_OK;              /* nothing is in flight */
    if (c->phase == TDSP_PHASE_REQUEST_OUT) {
        /* The whole request must be on the wire before ATTENTION: a partial
           message cannot be resynchronised. Once its last packet is drained,
           this is exactly the position the next poll would leave. */
        if (!c->req_eom)
            return TDSP_BUSY;
    } else if (c->phase != TDSP_PHASE_REQUEST_IN) {
        return TDSP_ERR;             /* init/TLS/login cannot be interrupted here */
    }
    if (c->cap[TDSP_BUF_OUT] < 8)
        return TDSP_TOO_SMALL;

    /* [MS-TDS] 2.2.3.7: an empty packet of type 6. The server flushes what it
       was producing and ends the exchange with a DONE that carries DONE_ATTN;
       data between the two MUST be discarded. */
    o = c->buf[TDSP_BUF_OUT];
    o[0] = TDSP_PKT_ATTENTION;
    o[1] = TDSP_STATUS_EOM;
    tdsp_put_be16(o + 2, 8);
    tdsp_put_be16(o + 4, 0);
    o[6] = c->pkt_id++;
    o[7] = 0;
    c->out_len = 8;
    c->out_sent = 0;

    c->cancel_drain = 1;
    c->skip_mode = 1;
    c->skip_to_end = 1;
    c->skip_cells = 0;
    c->phase = TDSP_PHASE_REQUEST_IN;
    return TDSP_OK;
}

tdsp_rc tdsp_close(tdsp_core *c)
{
    if (!core_ok(c))
        return TDSP_ERR;
    tdsp_input_closed(c);
    return TDSP_OK;
}
