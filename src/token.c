/* The resumable token loop for a response. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int rs_has(const tdsp_core *c, uint32_t n)
{
    return c->in_pos <= c->in_len && c->in_len - c->in_pos >= n;
}

tdsp_rc tdsp_token_done(tdsp_core *c, int *stall)
{
    uint32_t start = c->in_pos;
    uint16_t status;
    uint64_t count;

    *stall = 0;
    if (!rs_has(c, 13)) {
        *stall = 1;
        return TDSP_OK;
    }
    status = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + start + 1);
    count = tdsp_get_le64(c->buf[TDSP_BUF_IN] + 8 + start + 5);
    c->in_pos = start + 13;

    c->done_flags = status;
    c->done_affected = (status & TDSP_DONE_COUNT) ? count : 0;

    if (c->cancel_drain) {
        /* Everything before the acknowledgement is discarded, including DONE
           tokens that are not the end of the cancelled batch. */
        if ((status & TDSP_DONE_ATTN) != 0) {
            c->cancel_drain = 0;
            c->skip_mode = 0;
            c->skip_to_end = 0;
            c->skip_cells = 0;
            c->stream_active = 0;
            c->stream_skip = 0;
            c->batch_done = 1;
            c->phase = TDSP_PHASE_READY;
            c->row_active = 0;
        } else {
            c->batch_done = 0;
            c->phase = TDSP_PHASE_REQUEST_IN;
            c->row_active = 0;
        }
        return TDSP_OK;
    }

    if ((status & TDSP_DONE_ATTN) != 0 || (status & TDSP_DONE_MORE) == 0) {
        c->batch_done = 1;
        c->phase = TDSP_PHASE_READY;
        c->row_active = 0;
        /* The input is dropped at the next poll: this fill may still carry
           cells that reference it. */
    }
    return TDSP_OK;
}

/* Skips a token with a 2-byte length prefix (ORDER, SSPI, FEATUREEXTACK). */
static tdsp_rc skip_lp_token(tdsp_core *c, int *stall)
{
    uint32_t start = c->in_pos;
    uint16_t len;
    if (!rs_has(c, 3)) {
        *stall = 1;
        return TDSP_OK;
    }
    len = tdsp_get_le16(c->buf[TDSP_BUF_IN] + 8 + start + 1);
    if ((uint32_t)len + 3u > c->cap[TDSP_BUF_IN] - 8)
        return TDSP_ERR;
    if (!rs_has(c, (uint32_t)len + 3u)) {
        *stall = 1;
        return TDSP_OK;
    }
    c->in_pos = start + 3u + len;
    return TDSP_OK;
}

tdsp_rc tdsp_result_step(tdsp_core *c, tdsp_ev *ev, int *stall)
{
    *ev = TDSP_EV_NONE;
    *stall = 0;

    for (;;) {
        /* A skip in progress drains its stream here, without surfacing BUSY. */
        if (c->skip_mode && c->stream_active) {
            int more = 0;
            tdsp_rc rc = tdsp_stream_skip_inner(c, &more);
            if (rc == TDSP_NEED_IN) {
                *stall = 1;
                return TDSP_OK;
            }
            if (rc != TDSP_OK)
                return rc;
            if (more) {
                *stall = 1;
                return TDSP_OK;
            }
        }

        switch (c->rs_state) {
        case TDSP_RS_TOKEN: {
            uint8_t tok;
            if (!rs_has(c, 1)) {
                if (c->fill.ncells != 0)
                    return TDSP_OK;    /* flush the partial fill */
                *stall = 1;
                return TDSP_OK;
            }
            tok = c->buf[TDSP_BUF_IN][8 + c->in_pos];

            /* Events that must not share a fill with row cells. */
            if (c->fill.ncells != 0 &&
                (tok == TDSP_TOKEN_COLMETADATA || tok == TDSP_TOKEN_RETURN_VALUE ||
                 tok == TDSP_TOKEN_RETURN_STATUS))
                return TDSP_OK;

            switch (tok) {
            case TDSP_TOKEN_COLMETADATA: {
                tdsp_rc rc;
                if (!rs_has(c, 3)) {
                    if (c->fill.ncells != 0)
                        return TDSP_OK;
                    *stall = 1;
                    return TDSP_OK;
                }
                c->in_pos++;
                rc = tdsp_meta_begin(c, stall);
                if (rc == TDSP_TOO_SMALL) {
                    *stall = 0;
                    *ev = TDSP_EV_TOO_SMALL;
                    c->phase = TDSP_PHASE_FAILED;   /* no buffer can fix it here */
                    return TDSP_OK;
                }
                if (rc != TDSP_OK)
                    return rc;
                if (*stall)
                    return TDSP_OK;
                c->rs_state = TDSP_RS_COLMETA;
                continue;
            }
            case TDSP_TOKEN_ROW:
            case TDSP_TOKEN_NBCROW: {
                uint32_t nbytes = (uint32_t)((c->ncols + 7) / 8);
                if (tok == TDSP_TOKEN_NBCROW && !rs_has(c, 1 + nbytes)) {
                    if (c->fill.ncells != 0)
                        return TDSP_OK;
                    *stall = 1;
                    return TDSP_OK;
                }
                if (tok == TDSP_TOKEN_ROW && c->ncols != 0 && c->meta_parsed == 0)
                    return TDSP_ERR;   /* ROW before COLMETADATA */
                c->in_pos++;
                if (tok == TDSP_TOKEN_NBCROW) {
                    memcpy(c->row_nulls, c->buf[TDSP_BUF_IN] + 8 + c->in_pos,
                           nbytes);
                    c->in_pos += nbytes;
                }
                c->row_active = 1;
                c->row_nbc = (uint8_t)(tok == TDSP_TOKEN_NBCROW);
                c->row_col = 0;
                c->rs_state = TDSP_RS_ROW;
                continue;
            }
            case TDSP_TOKEN_DONE:
            case TDSP_TOKEN_DONE_PROC:
            case TDSP_TOKEN_DONE_IN_PROC: {
                tdsp_rc rc = tdsp_token_done(c, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0)
                        return TDSP_OK;
                    return TDSP_OK;
                }
                *ev = TDSP_EV_DONE;
                *stall = 0;
                return TDSP_OK;
            }
            case TDSP_TOKEN_ERROR:
            case TDSP_TOKEN_INFO: {
                tdsp_rc rc = tdsp_token_error(c, tok == TDSP_TOKEN_ERROR, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0) {
                        *stall = 0;
                        return TDSP_OK;
                    }
                    return TDSP_OK;
                }
                if (!c->skip_mode)
                    *ev = tok == TDSP_TOKEN_ERROR ? TDSP_EV_ERROR : TDSP_EV_INFO;
                *stall = 0;
                return TDSP_OK;
            }
            case TDSP_TOKEN_ENVCHANGE: {
                tdsp_rc rc;
                c->env_kind = 0;
                rc = tdsp_token_envchange(c, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0) {
                        *stall = 0;
                        return TDSP_OK;
                    }
                    return TDSP_OK;
                }
                if (!c->skip_mode && c->env_kind != 0)
                    *ev = TDSP_EV_ENVCHANGE;
                *stall = 0;
                return TDSP_OK;
            }
            case TDSP_TOKEN_RETURN_VALUE: {
                tdsp_rc rc = tdsp_token_return(c, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0) {
                        *stall = 0;
                        return TDSP_OK;
                    }
                    return TDSP_OK;
                }
                if (c->fill.ncells != 0 && !c->skip_mode)
                    *ev = TDSP_EV_RETURN;
                return TDSP_OK;
            }
            case TDSP_TOKEN_RETURN_STATUS: {
                tdsp_rc rc = tdsp_token_return_status(c, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0) {
                        *stall = 0;
                        return TDSP_OK;
                    }
                    return TDSP_OK;
                }
                if (!c->skip_mode && c->fill.ncells != 0)
                    *ev = TDSP_EV_RETURN;
                return TDSP_OK;
            }
            case TDSP_TOKEN_ORDER:
            case TDSP_TOKEN_SSPI: {
                tdsp_rc rc = skip_lp_token(c, stall);
                if (rc != TDSP_OK)
                    return rc;
                if (*stall) {
                    if (c->fill.ncells != 0) {
                        *stall = 0;
                        return TDSP_OK;
                    }
                    return TDSP_OK;
                }
                continue;
            }
            default:
                return TDSP_ERR;
            }
        }

        case TDSP_RS_COLMETA: {
            tdsp_rc rc;
            if (!c->rs_meta_started) {
                c->rs_meta_started = 1;
                tdsp_fill_set(c, TDSP_EV_METADATA);
                c->fill.first = 0;
                c->fill.count = 0;
                if (!c->skip_mode)
                    *ev = TDSP_EV_METADATA;
                return TDSP_OK;
            }
            rc = tdsp_meta_columns(c, stall);
            if (rc != TDSP_OK)
                return rc;
            if (c->meta_parsed > c->meta_announced) {
                tdsp_fill_set(c, TDSP_EV_COLUMNS);
                c->fill.first = c->meta_announced;
                c->fill.count = (uint16_t)(c->meta_parsed - c->meta_announced);
                c->meta_announced = c->meta_parsed;
                if (c->meta_parsed >= c->ncols)
                    c->rs_state = TDSP_RS_TOKEN;
                *stall = 0;
                if (!c->skip_mode)
                    *ev = TDSP_EV_COLUMNS;
                return TDSP_OK;
            }
            if (*stall)
                return TDSP_OK;
            if (c->meta_parsed < c->ncols)
                return TDSP_ERR;
            c->rs_state = TDSP_RS_TOKEN;
            continue;
        }

        case TDSP_RS_ROW: {
            tdsp_rc rc = tdsp_row_cells(c, stall);
            if (rc != TDSP_OK)
                return rc;
            if (*stall)
                return TDSP_OK;
            if (c->stream_active) {
                if (c->skip_mode)
                    continue;         /* drain at the top of the loop */
                return TDSP_OK;       /* the fill ends at the stream marker */
            }
            if (c->row_active) {
                /* The fill is full. */
                if (c->fill.ncells != 0)
                    return TDSP_OK;
                *stall = 1;
                return TDSP_OK;
            }
            c->rs_state = TDSP_RS_TOKEN;
            continue;
        }

        default:
            return TDSP_ERR;
        }
    }
}
