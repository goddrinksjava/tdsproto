/* The login exchange: the PRELOGIN reply, LOGINACK, the auth rounds and the
   transitions between them. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static uint32_t tdsp_be32(const uint8_t *p)
{
    return tdsp_get_be32(p);
}

static tdsp_rc tdsp_login_envchange(tdsp_core *c, const uint8_t *d, uint32_t len)
{
    uint8_t kind;
    uint32_t i = 1;
    uint32_t n;

    if (len < 1)
        return TDSP_ERR;
    kind = d[0];

    switch (kind) {
    case TDSP_ENV_DATABASE:
    case TDSP_ENV_LANGUAGE:
    case TDSP_ENV_CHARSET:
        if (i >= len)
            return TDSP_ERR;
        n = d[i++];
        if (n > len - i || (len - i - n) < 1)
            return TDSP_ERR;
        i += n * 2;
        n = d[i++];
        if (n > len - i)
            return TDSP_ERR;
        return TDSP_OK;

    case TDSP_ENV_PACKET_SIZE: {
        uint32_t value = 0;
        uint32_t chars;
        if (i >= len)
            return TDSP_ERR;
        chars = d[i++];
        if (chars == 0 || chars * 2 > len - i)
            return TDSP_ERR;
        for (n = 0; n < chars; n++) {
            uint8_t hi = d[i + n * 2];
            uint8_t lo = d[i + n * 2 + 1];
            if (hi < '0' || hi > '9' || lo != 0)
                return TDSP_ERR;
            value = value * 10 + (uint32_t)(hi - '0');
            if (value > 32767)
                return TDSP_ERR;
        }
        if (value < 512 || value > 32767)
            return TDSP_ERR;
        if (value < c->effective_packet_size)
            c->effective_packet_size = (uint16_t)value;
        return TDSP_OK;
    }

    case TDSP_ENV_COLLATION:
        if (i >= len)
            return TDSP_ERR;
        n = d[i++];
        if (n > len - i)
            return TDSP_ERR;
        if (n == 5)
            memcpy(c->session_collation, d + i, 5);
        return TDSP_OK;

    case TDSP_ENV_BEGIN_TXN:
    case TDSP_ENV_ENLIST_DTC:
    case TDSP_ENV_TXN_ENDED:
        if (i >= len)
            return TDSP_ERR;
        n = d[i++];
        if (n > len - i)
            return TDSP_ERR;
        if (n == 8) {
            memcpy(c->txn, d + i, 8);
            c->in_txn = 1;
        }
        return TDSP_OK;

    case TDSP_ENV_COMMIT_TXN:
    case TDSP_ENV_ROLLBACK_TXN:
    case TDSP_ENV_DEFECT_TXN:
        memset(c->txn, 0, sizeof c->txn);
        c->in_txn = 0;
        return TDSP_OK;

    case TDSP_ENV_ROUTING: {
        /* [MS-TDS] 2.2.7.9: NewValue is a B_VARBYTE holding RoutingData, which
           is a USHORT length, the protocol byte (0 = TCP), the port, and the
           alternate server as US_VARCHAR (a two-byte unit count). The host goes
           to `env` as UTF-8, truncated if it does not fit. */
        uint32_t vlen, rd_len, chars, port;
        const uint8_t *v, *p;
        size_t used = 0;

        if (len < 2)
            return TDSP_ERR;
        vlen = d[1];
        if (vlen > len - 2)
            return TDSP_ERR;
        v = d + 2;
        if (vlen < 2)
            return TDSP_ERR;
        rd_len = tdsp_get_le16(v);
        if (rd_len > vlen - 2 || rd_len < 5)
            return TDSP_ERR;
        p = v + 2;
        if (p[0] != 0)               /* only TCP is routable here */
            return TDSP_ERR;
        port = tdsp_get_le16(p + 1);
        chars = tdsp_get_le16(p + 3);
        if (port == 0 || chars == 0 || 5 + chars * 2 > rd_len)
            return TDSP_ERR;

        (void)tdsp_utf16le_to_utf8(p + 5, (size_t)chars * 2,
                                   c->buf[TDSP_BUF_ENV], c->cap[TDSP_BUF_ENV],
                                   &used, 1);
        c->routing_off = 0;
        c->routing_len = used > 0xFFFFu ? 0xFFFFu : (uint16_t)used;
        c->routing_port = (uint16_t)port;
        c->env_kind = TDSP_ENV_ROUTING;
        return TDSP_OK;
    }

    default:
        return TDSP_OK;
    }
}

static tdsp_rc tdsp_login_loginack(tdsp_core *c, const uint8_t *d, uint32_t len)
{
    uint32_t i = 0;
    uint8_t name_chars;

    if (len < 1 + 4 + 1)
        return TDSP_ERR;
    i = 1; /* interface */
    c->server_tds = tdsp_be32(d + i);
    i += 4;
    name_chars = d[i++];
    if ((uint32_t)name_chars * 2 > len - i)
        return TDSP_ERR;
    i += (uint32_t)name_chars * 2;
    if (len - i < 4)
        return TDSP_ERR;
    c->server_major = d[i++];
    c->server_minor = d[i++];
    c->server_build = tdsp_get_be16(d + i);
    c->login_ack_seen = 1;
    return TDSP_OK;
}

static tdsp_rc tdsp_login_error(tdsp_core *c, const uint8_t *d, uint32_t len,
                                int is_error)
{
    uint32_t i = 0;
    if (len < 4 + 1 + 1 + 2)
        return TDSP_ERR;
    c->err_number = (int32_t)tdsp_get_le32(d + i);
    i += 4;
    c->err_state = d[i++];
    c->err_class = d[i++];
    (void)is_error;
    c->err_off = 0;
    c->err_len = 0;
    return TDSP_OK;
}

tdsp_ev tdsp_parse_login_message(tdsp_core *c, tdsp_rc *rc)
{
    const uint8_t *p = c->buf[TDSP_BUF_IN] + 8;
    uint32_t len = c->in_len;

    *rc = TDSP_OK;
    while (c->in_pos < len) {
        uint8_t token = p[c->in_pos++];
        uint32_t remaining = len - c->in_pos;

        switch (token) {
        case TDSP_TOKEN_LOGINACK: {
            uint16_t n;
            if (remaining < 2)
                goto bad;
            n = tdsp_get_le16(p + c->in_pos);
            c->in_pos += 2;
            if ((uint32_t)n > len - c->in_pos)
                goto bad;
            if (tdsp_login_loginack(c, p + c->in_pos, n) != TDSP_OK)
                goto bad;
            c->in_pos += n;
            break;
        }
        case TDSP_TOKEN_ENVCHANGE: {
            uint16_t n;
            if (remaining < 2)
                goto bad;
            n = tdsp_get_le16(p + c->in_pos);
            c->in_pos += 2;
            if ((uint32_t)n > len - c->in_pos)
                goto bad;
            c->env_kind = 0;
            if (tdsp_login_envchange(c, p + c->in_pos, n) != TDSP_OK)
                goto bad;
            c->in_pos += n;
            if (c->env_kind == TDSP_ENV_ROUTING)
                return TDSP_EV_ROUTING;
            break;
        }
        case TDSP_TOKEN_SSPI: {
            /* [MS-TDS] 2.2.7.22: a two-byte length and the server's token.
               The exchange belongs to the caller; the core only carries the
               bytes. The token stays in `in` until the next poll. */
            uint16_t n;
            if (c->auth != TDSP_AUTH_EXTERNAL)
                goto bad;
            if (remaining < 2)
                goto bad;
            n = tdsp_get_le16(p + c->in_pos);
            c->in_pos += 2;
            if ((uint32_t)n > len - c->in_pos)
                goto bad;
            if (++c->sspi_rounds > TDSP_SSPI_MAX_ROUNDS)
                goto bad;
            c->sspi_off = 8u + c->in_pos;
            c->sspi_len = n;
            c->sspi_packet = 0;
            c->in_pos += n;
            c->phase = TDSP_PHASE_AUTH;
            return TDSP_EV_AUTH;
        }
        case TDSP_TOKEN_FEATUREEXTACK: {
            /* FeatureExtAckToken = *(FeatureId (1) DataLen (u32 LE) Data) 0xFF.
               Unlike ORDER/SSPI it has no outer length. */
            for (;;) {
                uint8_t id;
                uint32_t dlen;
                if (c->in_pos >= len)
                    goto bad;
                id = p[c->in_pos++];
                if (id == 0xFF)
                    break;
                if (len - c->in_pos < 4)
                    goto bad;
                dlen = tdsp_get_le32(p + c->in_pos);
                c->in_pos += 4;
                if (dlen > len - c->in_pos)
                    goto bad;
                c->in_pos += dlen;
            }
            break;
        }
        case TDSP_TOKEN_ORDER: {
            uint16_t n;
            if (remaining < 2)
                goto bad;
            n = tdsp_get_le16(p + c->in_pos);
            c->in_pos += 2;
            if ((uint32_t)n > len - c->in_pos)
                goto bad;
            c->in_pos += n;
            break;
        }
        case TDSP_TOKEN_ERROR:
        case TDSP_TOKEN_INFO: {
            uint16_t n;
            if (remaining < 2)
                goto bad;
            n = tdsp_get_le16(p + c->in_pos);
            c->in_pos += 2;
            if ((uint32_t)n > len - c->in_pos)
                goto bad;
            if (tdsp_login_error(c, p + c->in_pos, n,
                                 token == TDSP_TOKEN_ERROR) != TDSP_OK)
                goto bad;
            c->in_pos += n;
            if (token == TDSP_TOKEN_ERROR)
                c->login_error = 1;
            return token == TDSP_TOKEN_ERROR ? TDSP_EV_ERROR : TDSP_EV_INFO;
        }
        case TDSP_TOKEN_DONE:
        case TDSP_TOKEN_DONE_PROC:
        case TDSP_TOKEN_DONE_IN_PROC: {
            uint16_t status;
            if (remaining < 12)
                goto bad;
            status = tdsp_get_le16(p + c->in_pos);
            c->done_flags = status;
            c->done_affected = tdsp_get_le64(p + c->in_pos + 4);
            c->in_pos += 12;
            if ((status & TDSP_DONE_MORE) != 0)
                return TDSP_EV_DONE;
            tdsp_input_reset(c);
            c->login_done_seen = 1;
            if (c->login_error) {
                c->phase = TDSP_PHASE_FAILED;
                *rc = TDSP_ERR;
                return TDSP_EV_ERR;
            }
            c->phase = TDSP_PHASE_READY;
            c->flags |= TDSP_CORE_F_LOGIN_DONE;
            return TDSP_EV_LOGIN_OK;
        }
        default:
            goto bad;
        }
    }
    goto bad;

bad:
    *rc = TDSP_ERR;
    tdsp_poison(c, TDSP_ERR);
    return TDSP_EV_ERR;
}

tdsp_rc tdsp_start_login(tdsp_core *c)
{
    tdsp_rc rc;

    if (!c || c->magic != TDSP_CORE_MAGIC || c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (c->auth == TDSP_AUTH_EXTERNAL && !c->auth_ready) {
        c->phase = TDSP_PHASE_AUTH;
        return TDSP_OK;
    }
    rc = tdsp_login7_begin(c);
    if (rc != TDSP_OK) {
        tdsp_poison(c, rc);
        return rc;
    }
    c->login_sent = 1;
    c->phase = TDSP_PHASE_LOGIN7_OUT;
    return TDSP_OK;
}
