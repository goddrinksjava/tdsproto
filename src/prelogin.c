/* PRELOGIN: the option block the client sends and the server's reply,
   including the encryption decision. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static uint8_t tdsp_wire_encrypt(uint32_t mode)
{
    switch (mode) {
    case TDSP_ENCRYPT_REQUIRED:
    case TDSP_ENCRYPT_STRICT:
        return TDSP_WIRE_ENCRYPT_ON;
    case TDSP_ENCRYPT_NONE:
        return TDSP_WIRE_ENCRYPT_NOT_SUP;
    case TDSP_ENCRYPT_OPTIONAL:
    case TDSP_ENCRYPT_LOGIN_ONLY:
    default:
        return TDSP_WIRE_ENCRYPT_OFF;
    }
}

tdsp_rc tdsp_build_prelogin(tdsp_core *c)
{
    static const uint8_t version_data[6] = {0x09, 0, 0, 0, 0, 0};
    uint8_t payload[39];
    uint8_t tokens[5] = {
        TDSP_PRELOGIN_VERSION, TDSP_PRELOGIN_ENCRYPTION,
        TDSP_PRELOGIN_INSTOPT, TDSP_PRELOGIN_THREADID,
        TDSP_PRELOGIN_MARS
    };
    uint16_t lens[5];
    size_t o = 0, data_off = 26;
    int i;

    lens[0] = 6;
    lens[1] = 1;
    lens[2] = 1;
    lens[3] = 4;
    lens[4] = 1;

    for (i = 0; i < 5; i++) {
        payload[o++] = tokens[i];
        tdsp_put_be16(payload + o, (uint16_t)data_off);
        o += 2;
        tdsp_put_be16(payload + o, lens[i]);
        o += 2;
        data_off += lens[i];
    }
    payload[o++] = TDSP_PRELOGIN_TERMINATOR;
    (void)o;

    memcpy(payload + 26, version_data, 6);
    payload[32] = tdsp_wire_encrypt(c->encrypt);
    payload[33] = 0;
    memset(payload + 34, 0, 4);
    payload[38] = 0;

    return tdsp_out_packet(c, TDSP_PKT_PRELOGIN, TDSP_STATUS_EOM,
                           payload, sizeof payload);
}

tdsp_rc tdsp_parse_prelogin(tdsp_core *c)
{
    const uint8_t *p = c->buf[TDSP_BUF_IN] + 8;
    uint32_t len = c->in_len;
    uint32_t i = 0;
    int have_encryption = 0;
    uint8_t server_enc = TDSP_WIRE_ENCRYPT_NOT_SUP;

    while (1) {
        uint8_t token;
        uint16_t off, n;

        if (i >= len)
            return TDSP_ERR;
        token = p[i];
        if (token == TDSP_PRELOGIN_TERMINATOR)
            break;
        if (len - i < 5)
            return TDSP_ERR;
        off = tdsp_get_be16(p + i + 1);
        n = tdsp_get_be16(p + i + 3);
        i += 5;
        if ((uint32_t)off > len || (uint32_t)n > len - off)
            return TDSP_ERR;
        if (token == TDSP_PRELOGIN_VERSION) {
            if (n < 4)
                return TDSP_ERR;
            c->prelogin_major = p[off];
            c->prelogin_minor = p[off + 1];
            c->prelogin_build = tdsp_get_be16(p + off + 2);
        } else if (token == TDSP_PRELOGIN_ENCRYPTION) {
            if (n < 1)
                return TDSP_ERR;
            server_enc = p[off];
            have_encryption = 1;
        }
    }

    if (!have_encryption)
        server_enc = TDSP_WIRE_ENCRYPT_NOT_SUP;

    if (server_enc == 0x80)
        return TDSP_ERR; /* client-certificate encryption is not supported */
    if (server_enc > TDSP_WIRE_ENCRYPT_REQ)
        return TDSP_ERR;

    switch (c->encrypt) {
    case TDSP_ENCRYPT_OPTIONAL:
        if (server_enc == TDSP_WIRE_ENCRYPT_ON ||
            server_enc == TDSP_WIRE_ENCRYPT_REQ)
            c->effective_encrypt = TDSP_ENCRYPT_REQUIRED;
        else
            c->effective_encrypt = TDSP_ENCRYPT_NONE;
        break;
    case TDSP_ENCRYPT_REQUIRED:
        if (server_enc == TDSP_WIRE_ENCRYPT_NOT_SUP ||
            server_enc == TDSP_WIRE_ENCRYPT_OFF)
            return TDSP_ERR;
        c->effective_encrypt = TDSP_ENCRYPT_REQUIRED;
        break;
    case TDSP_ENCRYPT_LOGIN_ONLY:
        if (server_enc == TDSP_WIRE_ENCRYPT_NOT_SUP)
            return TDSP_ERR;
        c->effective_encrypt = TDSP_ENCRYPT_LOGIN_ONLY;
        break;
    case TDSP_ENCRYPT_NONE:
        if (server_enc == TDSP_WIRE_ENCRYPT_ON ||
            server_enc == TDSP_WIRE_ENCRYPT_REQ)
            return TDSP_ERR;
        c->effective_encrypt = TDSP_ENCRYPT_NONE;
        break;
    case TDSP_ENCRYPT_STRICT:
        c->effective_encrypt = TDSP_ENCRYPT_STRICT;
        break;
    default:
        return TDSP_ERR;
    }

    tdsp_input_reset(c);
    return TDSP_OK;
}
