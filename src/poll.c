/* tdsp_poll's phase machine: one step per call, turning buffered input into
   the next fill or event, plus the TLS and auth acknowledgements. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int tdsp_core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static const tdsp_fill tdsp_bad_fill = {
    TDSP_FILL_MAGIC, TDSP_EV_ERR, 0, 0, 0, 0, 0
};

static const tdsp_fill *tdsp_return(tdsp_core *c, tdsp_ev ev)
{
    tdsp_fill_set(c, ev);
    return &c->fill;
}

static const tdsp_fill *tdsp_wait_input(tdsp_core *c)
{
    if (c->flags & TDSP_CORE_F_INPUT_CLOSED)
        return tdsp_return(c, TDSP_EV_CLOSED);
    return tdsp_return(c, TDSP_EV_NEED_IN);
}

static const tdsp_fill *tdsp_request_in(tdsp_core *c)
{
    int stall = 0;
    tdsp_rc rc;

    if (c->stream_active && !c->skip_mode)
        return tdsp_return(c, TDSP_EV_BUSY);

    tdsp_result_compact(c);

    /* ATTENTION is out: discard every token until its DONE_ATTN. Nothing is
       surfaced, so the caller sees NEED_IN (or IDLE once the acknowledgement
       is consumed) instead of the tail of the cancelled result. */
    if (c->cancel_drain) {
        for (;;) {
            int cstall = 0;
            tdsp_ev cev = TDSP_EV_NONE;
            tdsp_fill_set(c, TDSP_EV_NONE);
            rc = tdsp_result_step(c, &cev, &cstall);
            if (rc != TDSP_OK) {
                tdsp_poison(c, rc);
                return tdsp_return(c, TDSP_EV_ERR);
            }
            if (!c->cancel_drain)
                return tdsp_return(c, TDSP_EV_IDLE);
            if (cstall) {
                /* The message was complete but carried no attention ack (the
                   statement may have finished on its own first). Drop it and
                   wait for the server's next message. */
                if (c->msg_eom)
                    tdsp_input_reset(c);
                return tdsp_wait_input(c);
            }
        }
    }

    for (;;) {
        tdsp_ev ev = TDSP_EV_NONE;
        stall = 0;
        tdsp_fill_set(c, TDSP_EV_NONE);
        rc = tdsp_result_step(c, &ev, &stall);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }

        if (ev != TDSP_EV_NONE)
            c->fill.ev = (uint16_t)ev;

        if (c->fill.ncells != 0)
            return &c->fill;          /* cells, with or without an event */
        if (stall)
            return tdsp_wait_input(c);
        if (ev != TDSP_EV_NONE)
            return &c->fill;
        /* A suppressed event (skip mode): keep going. */
    }
}

/* A bulk chunk's last packet is drained: its arrays are free from here on and
   the connection accepts the next chunk. */
static const tdsp_fill *tdsp_bulk_sent(tdsp_core *c)
{
    struct tdsp_bulk *b = c->bk_bulk;
    uint16_t i;

    if (b != NULL) {
        b->state = (b->state == TDSP_BULK_END) ? TDSP_BULK_DONE
                                               : TDSP_BULK_OPEN;
        b->nrows = 0;
        for (i = 0; i < b->ncols; i++)
            ((struct tdsp_bulk_col *)((uint8_t *)b + b->first))[i].set = 0;
    }
    c->phase = TDSP_PHASE_READY;
    return tdsp_return(c, TDSP_EV_SENT);
}

/* The login response: either a whole SSPI message (packet type 0x11, some
   servers send the challenge this way) or a result message whose tokens may
   include an SSPI request. */
static const tdsp_fill *tdsp_login_in(tdsp_core *c)
{
    tdsp_rc rc;

    if (!c->msg_eom)
        return tdsp_wait_input(c);

    if (c->pkt_type == TDSP_PKT_SSPI) {
        if (c->auth != TDSP_AUTH_EXTERNAL ||
            ++c->sspi_rounds > TDSP_SSPI_MAX_ROUNDS) {
            tdsp_poison(c, TDSP_ERR);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        c->sspi_off = 8;
        c->sspi_len = c->in_len;
        c->sspi_packet = 1;
        c->phase = TDSP_PHASE_AUTH;
        return tdsp_return(c, TDSP_EV_AUTH);
    }

    {
        tdsp_ev ev = tdsp_parse_login_message(c, &rc);
        if (ev == TDSP_EV_ERR) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        return tdsp_return(c, ev);
    }
}

const tdsp_fill *tdsp_poll(tdsp_core *c)
{
    tdsp_rc rc;

    if (!tdsp_core_ok(c))
        return &tdsp_bad_fill;
    if (c->flags & TDSP_CORE_F_POISONED)
        return tdsp_return(c, TDSP_EV_ERR);
    if (c->out_sent < c->out_len)
        return tdsp_return(c, TDSP_EV_NEED_OUT);

    switch (c->phase) {
    case TDSP_PHASE_INIT:
        return tdsp_return(c, TDSP_EV_IDLE);

    case TDSP_PHASE_TLS_BEFORE_PRELOGIN:
    case TDSP_PHASE_TLS_LOGIN:
        return tdsp_return(c, TDSP_EV_TLS_START);

    case TDSP_PHASE_PRELOGIN_OUT:
        if (c->out_len != 0)
            return tdsp_return(c, TDSP_EV_NEED_OUT);
        c->phase = TDSP_PHASE_PRELOGIN_IN;
        /* fall through */

    case TDSP_PHASE_PRELOGIN_IN:
        if (!c->msg_eom)
            return tdsp_wait_input(c);
        rc = tdsp_parse_prelogin(c);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        if (c->effective_encrypt == TDSP_ENCRYPT_REQUIRED ||
            c->effective_encrypt == TDSP_ENCRYPT_LOGIN_ONLY) {
            c->phase = TDSP_PHASE_TLS_LOGIN;
            return tdsp_return(c, TDSP_EV_TLS_START);
        }
        rc = tdsp_start_login(c);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        if (c->phase == TDSP_PHASE_AUTH)
            return tdsp_return(c, TDSP_EV_AUTH);
        return tdsp_return(c, TDSP_EV_NEED_OUT);

    case TDSP_PHASE_AUTH:
        return tdsp_return(c, TDSP_EV_AUTH);

    case TDSP_PHASE_LOGIN7_OUT: {
        int produced = 0;
        rc = tdsp_login7_next(c, &produced);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        if (produced)
            return tdsp_return(c, TDSP_EV_NEED_OUT);
        /* The whole LOGIN7 message is on the wire. Login-only encrypts just
           that message: the response is plaintext, so detach before reading
           it. */
        if (c->effective_encrypt == TDSP_ENCRYPT_LOGIN_ONLY) {
            c->phase = TDSP_PHASE_TLS_STOP;
            return tdsp_return(c, TDSP_EV_TLS_STOP);
        }
        c->phase = TDSP_PHASE_LOGIN_IN;
        return tdsp_login_in(c);
    }

    case TDSP_PHASE_LOGIN_IN:
        return tdsp_login_in(c);

    case TDSP_PHASE_SSPI_OUT: {
        int produced = 0;
        if (c->sspi_reply_off < c->sspi_reply_len) {
            rc = tdsp_sspi_frame(c, &produced);
            if (rc != TDSP_OK) {
                tdsp_poison(c, rc);
                return tdsp_return(c, TDSP_EV_ERR);
            }
            if (produced)
                return tdsp_return(c, TDSP_EV_NEED_OUT);
        }
        /* The reply is on the wire. A whole 0x11 message was the request and is
           gone; a result message keeps whatever followed the SSPI token (a
           DONE), unless the token ended it. */
        if (c->sspi_packet || c->in_pos >= c->in_len)
            tdsp_input_reset(c);
        c->phase = TDSP_PHASE_LOGIN_IN;
        return tdsp_login_in(c);
    }

    case TDSP_PHASE_TLS_STOP:
        return tdsp_return(c, TDSP_EV_TLS_STOP);

    case TDSP_PHASE_READY:
        if (c->batch_done) {
            tdsp_input_reset(c);
            c->batch_done = 0;
        }
        return tdsp_return(c, TDSP_EV_IDLE);

    case TDSP_PHASE_REQUEST_OUT: {
        int produced = 0;
        if (c->req_eom) {
            if (!c->req_sent) {
                c->req_sent = 1;
                if (c->req_kind == TDSP_REQ_BULK && c->bk_bulk != NULL) {
                    /* The stream's closing DONE is on the wire. */
                    c->bk_bulk->state = TDSP_BULK_DONE;
                    c->bk_bulk->nrows = 0;
                    c->bk_bulk = NULL;
                }
                return tdsp_return(c, TDSP_EV_SENT);
            }
            c->phase = TDSP_PHASE_REQUEST_IN;
            return tdsp_request_in(c);
        }
        /* A mid-stream chunk has no response: once its last packet is drained,
           SENT and the connection is ready for the next chunk. */
        if (c->req_kind == TDSP_REQ_BULK && c->bk_chunk_done)
            return tdsp_bulk_sent(c);
        rc = tdsp_request_frame(c, &produced);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return tdsp_return(c, TDSP_EV_ERR);
        }
        if (produced)
            return tdsp_return(c, TDSP_EV_NEED_OUT);
        if (c->req_kind == TDSP_REQ_BULK && c->bk_chunk_done)
            return tdsp_bulk_sent(c);
        if (c->rp_need_param)
            return tdsp_return(c, TDSP_EV_NEED_PARAM);
        return tdsp_return(c, TDSP_EV_NEED_IN);
    }

    case TDSP_PHASE_REQUEST_IN:
        return tdsp_request_in(c);

    case TDSP_PHASE_FAILED:
    default:
        return tdsp_return(c, TDSP_EV_ERR);
    }
}

tdsp_rc tdsp_tls_started(tdsp_core *c)
{
    tdsp_rc rc;

    if (!tdsp_core_ok(c))
        return TDSP_ERR;
    switch (c->phase) {
    case TDSP_PHASE_TLS_BEFORE_PRELOGIN:
        rc = tdsp_build_prelogin(c);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return rc;
        }
        c->phase = TDSP_PHASE_PRELOGIN_OUT;
        return TDSP_OK;
    case TDSP_PHASE_TLS_LOGIN:
        rc = tdsp_start_login(c);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return rc;
        }
        return TDSP_OK;
    default:
        return TDSP_BUSY;
    }
}

tdsp_rc tdsp_tls_stopped(tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return TDSP_ERR;
    switch (c->phase) {
    case TDSP_PHASE_TLS_STOP:
        /* The Login7 packet is on the wire; the login response is plaintext. */
        c->phase = TDSP_PHASE_LOGIN_IN;
        return TDSP_OK;
    default:
        return TDSP_BUSY;
    }
}

tdsp_rc tdsp_auth(tdsp_core *c, const void *token, size_t len)
{
    tdsp_rc rc;

    if (!tdsp_core_ok(c))
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_AUTH)
        return TDSP_BUSY;
    if (token == NULL && len != 0)
        return TDSP_ERR;
    if (len > 0xFFFFFFFFu)
        return TDSP_TOO_LONG;

    if (!c->login_sent) {
        /* The first token is the one LOGIN7 carries. An empty one would leave
           fIntSecurity clear and turn this into a passwordless SQL login. */
        if (len == 0)
            return TDSP_ERR;
        c->auth_token = (const uint8_t *)token;
        c->auth_len = (uint32_t)len;
        c->auth_ready = 1;
        rc = tdsp_start_login(c);
        if (rc != TDSP_OK) {
            tdsp_poison(c, rc);
            return rc;
        }
        return TDSP_OK;
    }

    /* A later round answers the server's SSPI token with a 0x11 message. */
    if (len == 0)
        return TDSP_ERR;            /* the exchange cannot continue without one */
    c->sspi_reply = (const uint8_t *)token;
    c->sspi_reply_len = (uint32_t)len;
    c->sspi_reply_off = 0;
    c->pkt_id = 1;
    c->phase = TDSP_PHASE_SSPI_OUT;
    return TDSP_OK;
}
