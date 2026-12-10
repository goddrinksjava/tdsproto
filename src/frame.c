/* Packet framing: outbound packet headers and pending runs, inbound header
   assembly and input rebasing, and the SSPI reply packet. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int tdsp_core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

tdsp_rc tdsp_out_packet(tdsp_core *c, uint8_t type, uint8_t status,
                        const void *payload, size_t len)
{
    uint8_t *o;
    if (!tdsp_core_ok(c) || (payload == NULL && len != 0))
        return TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;
    if (len + 8 > c->cap[TDSP_BUF_OUT])
        return TDSP_TOO_SMALL;
    o = c->buf[TDSP_BUF_OUT];
    o[0] = type;
    o[1] = status;
    tdsp_put_be16(o + 2, (uint16_t)(len + 8));
    tdsp_put_be16(o + 4, 0);
    o[6] = 1;
    o[7] = 0;
    if (len != 0)
        memcpy(o + 8, payload, len);
    c->out_len = (uint32_t)(len + 8);
    c->out_sent = 0;
    return TDSP_OK;
}

int tdsp_out_pending(const tdsp_core *c, uint32_t *off, uint32_t *len)
{
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_core_ok(c))
        return 0;
    if (c->out_sent >= c->out_len)
        return 0;
    if (off != NULL)
        *off = c->out_sent;
    if (len != NULL)
        *len = c->out_len - c->out_sent;
    return 1;
}

void tdsp_out_advance(tdsp_core *c, uint32_t written)
{
    if (!tdsp_core_ok(c))
        return;
    if (written > c->out_len - c->out_sent) {
        tdsp_poison(c, TDSP_ERR);
        return;
    }
    c->out_sent += written;
    if (c->out_sent == c->out_len) {
        c->out_len = 0;
        c->out_sent = 0;
    }
}

void tdsp_in_parse_header(tdsp_core *c)
{
    uint8_t *in;
    uint16_t len;
    uint8_t status;

    if (!tdsp_core_ok(c)) {
        return;
    }
    in = c->buf[TDSP_BUF_IN];
    len = tdsp_get_be16(in + 2);
    status = in[1];

    c->hdr_used = 0;
    if (len < 8 || len > 32767) {
        tdsp_poison(c, TDSP_ERR);
        return;
    }
    c->pkt_type = in[0];
    c->pkt_eom = (uint8_t)((status & TDSP_STATUS_EOM) != 0);
    c->pkt_remaining = (uint32_t)(len - 8);
    c->pkt_active = c->pkt_remaining != 0;
    if (!c->pkt_active && c->pkt_eom)
        c->msg_eom = 1;
}

void tdsp_in_slot(const tdsp_core *c, uint32_t *off, uint32_t *len)
{
    uint32_t free_bytes;

    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_core_ok(c) || (c->flags & TDSP_CORE_F_INPUT_CLOSED) ||
        c->msg_eom)
        return;

    if (!c->pkt_active) {
        if (c->hdr_used < 8) {
            if (off != NULL)
                *off = c->hdr_used;
            if (len != NULL)
                *len = (uint32_t)(8 - c->hdr_used);
        }
        return;
    }

    free_bytes = (uint32_t)(c->cap[TDSP_BUF_IN] - 8 - c->in_len);
    if (free_bytes == 0) {
        /* The current parser has not consumed enough. That is a fatal size
           problem for this slice; later parsers compact at poll entry. */
        return;
    }
    if (free_bytes > c->pkt_remaining)
        free_bytes = c->pkt_remaining;
    if (off != NULL)
        *off = (uint32_t)(8 + c->in_len);
    if (len != NULL)
        *len = free_bytes;
}

void tdsp_in_advance(tdsp_core *c, uint32_t received)
{
    uint32_t room;

    if (!tdsp_core_ok(c) || (c->flags & TDSP_CORE_F_INPUT_CLOSED))
        return;
    if (received == 0)
        return;

    if (!c->pkt_active) {
        room = (uint32_t)(8 - c->hdr_used);
        if (received > room) {
            tdsp_poison(c, TDSP_ERR);
            return;
        }
        c->hdr_used = (uint8_t)(c->hdr_used + received);
        if (c->hdr_used == 8)
            tdsp_in_parse_header(c);
        return;
    }

    if (received > c->pkt_remaining) {
        tdsp_poison(c, TDSP_ERR);
        return;
    }
    c->in_len += received;
    c->pkt_remaining -= received;
    if (c->pkt_remaining == 0) {
        c->pkt_active = 0;
        if (c->pkt_eom)
            c->msg_eom = 1;
    }
}

void tdsp_input_closed(tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return;
    c->flags |= TDSP_CORE_F_INPUT_CLOSED;
}

int tdsp_in_message_ready(const tdsp_core *c)
{
    return tdsp_core_ok(c) && c->msg_eom;
}

void tdsp_input_reset(tdsp_core *c)
{
    if (!tdsp_core_ok(c))
        return;
    c->in_len = 0;
    c->in_pos = 0;
    c->hdr_used = 0;
    c->pkt_active = 0;
    c->pkt_remaining = 0;
    c->pkt_eom = 0;
    c->msg_eom = 0;
    c->pkt_type = 0;
}

void tdsp_result_compact(tdsp_core *c)
{
    uint32_t tail;

    if (!tdsp_core_ok(c) || c->in_pos == 0)
        return;
    if (c->in_pos > c->in_len) {
        /* Every parser must leave the cursor inside the payload; a violation
           is a protocol error, not something to memmove with. */
        c->in_pos = c->in_len;
        tdsp_poison(c, TDSP_ERR);
        return;
    }
    tail = c->in_len - c->in_pos;
    if (tail != 0)
        memmove(c->buf[TDSP_BUF_IN] + 8,
                c->buf[TDSP_BUF_IN] + 8 + c->in_pos, tail);
    c->in_len = tail;
    c->in_pos = 0;
}

/* Frames one packet of the client's SSPI answer (type 0x11): the whole payload
   is the caller's token, split only by the packet size, and the last packet
   carries EOM. There is no ALL_HEADERS and no length prefix. */
tdsp_rc tdsp_sspi_frame(tdsp_core *c, int *produced)
{
    uint8_t *o;
    uint32_t cap, pkt, n;
    int eom;

    *produced = 0;
    if (!tdsp_core_ok(c))
        return TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;

    pkt = c->effective_packet_size;
    if (pkt > c->cap[TDSP_BUF_OUT])
        pkt = (uint32_t)c->cap[TDSP_BUF_OUT];
    if (pkt <= 8)
        return TDSP_TOO_SMALL;
    cap = pkt - 8;

    n = c->sspi_reply_len - c->sspi_reply_off;
    if (n > cap)
        n = cap;
    eom = (c->sspi_reply_off + n == c->sspi_reply_len);

    o = c->buf[TDSP_BUF_OUT];
    memcpy(o + 8, c->sspi_reply + c->sspi_reply_off, n);
    c->sspi_reply_off += n;
    o[0] = TDSP_PKT_SSPI;
    o[1] = (uint8_t)(eom ? TDSP_STATUS_EOM : 0);
    tdsp_put_be16(o + 2, (uint16_t)(n + 8));
    tdsp_put_be16(o + 4, 0);
    o[6] = c->pkt_id++;
    o[7] = 0;
    c->out_len = n + 8;
    c->out_sent = 0;
    *produced = 1;
    return TDSP_OK;
}
