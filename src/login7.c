#include "tdsp_internal.h"
#include "tdsp_wire.h"

#define TDSP_LOGIN7_HEADER 94u
#define TDSP_LOGIN7_MAX (128u * 1024u - 1u)

static void tdsp_login7_put16(uint8_t *p, size_t at, uint16_t v)
{
    tdsp_put_le16(p + at, v);
}

static void tdsp_login7_put32(uint8_t *p, size_t at, uint32_t v)
{
    tdsp_put_le32(p + at, v);
}

static void tdsp_login7_obfuscate(uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        uint8_t b = p[i];
        p[i] = (uint8_t)(((b << 4) | (b >> 4)) ^ 0xA5);
    }
}

static tdsp_rc tdsp_login7_lengths(const tdsp_core *c, size_t *host,
                                   size_t *user, size_t *pass, size_t *app,
                                   size_t *server, size_t *db)
{
    *host = tdsp_utf16_units(c->host, c->host_len);
    *user = tdsp_utf16_units(c->user, c->user_len);
    *pass = tdsp_utf16_units(c->password, c->password_len);
    *app = tdsp_utf16_units(c->appname, c->appname_len);
    *server = tdsp_utf16_units(c->host, c->host_len);
    *db = tdsp_utf16_units(c->database, c->database_len);
    if (*host == (size_t)-1 || *user == (size_t)-1 || *pass == (size_t)-1 ||
        *app == (size_t)-1 || *server == (size_t)-1 || *db == (size_t)-1)
        return TDSP_ERR;
    return TDSP_OK;
}

static tdsp_rc tdsp_login7_put(uint8_t *out, size_t total, size_t *pos,
                               const uint8_t *s, size_t len, size_t *units)
{
    size_t used = 0;
    tdsp_rc rc;
    if (*pos > total)
        return TDSP_ERR;
    rc = tdsp_utf8_to_utf16le(s, len, out + *pos, total - *pos, &used);
    if (rc != TDSP_OK)
        return rc;
    *pos += used;
    *units = used / 2;
    return TDSP_OK;
}

tdsp_rc tdsp_build_login7(tdsp_core *c, const uint8_t *token, size_t token_len)
{
    size_t host, user, pass, app, server, db;
    size_t units_host, units_user, units_pass, units_app, units_server, units_db;
    size_t total, pos, ext_off, block_off, sspi_off;
    uint8_t *o;
    uint8_t flags2;
    tdsp_rc rc;

    if (!c || c->magic != TDSP_CORE_MAGIC || c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;
    if (token == NULL && token_len != 0)
        return TDSP_ERR;

    rc = tdsp_login7_lengths(c, &host, &user, &pass, &app, &server, &db);
    if (rc != TDSP_OK)
        return rc;

    total = TDSP_LOGIN7_HEADER + (host + user + pass + app + server + db) * 2;
    if (token_len > TDSP_LOGIN7_MAX)
        return TDSP_TOO_LONG;
    if (total > TDSP_LOGIN7_MAX - 4 - 7 - token_len)
        return TDSP_TOO_LONG;
    total += 4 + 7 + token_len;
    if (total + 8 > c->cap[TDSP_BUF_OUT])
        return TDSP_TOO_SMALL;

    o = c->buf[TDSP_BUF_OUT] + 8;
    memset(o, 0, TDSP_LOGIN7_HEADER);

    pos = TDSP_LOGIN7_HEADER;
    rc = tdsp_login7_put(o, total, &pos, c->host, c->host_len, &units_host);
    if (rc != TDSP_OK)
        return rc;
    rc = tdsp_login7_put(o, total, &pos, c->user, c->user_len, &units_user);
    if (rc != TDSP_OK)
        return rc;
    rc = tdsp_login7_put(o, total, &pos, c->password, c->password_len, &units_pass);
    if (rc != TDSP_OK)
        return rc;
    tdsp_login7_obfuscate(o + pos - units_pass * 2, units_pass * 2);
    rc = tdsp_login7_put(o, total, &pos, c->appname, c->appname_len, &units_app);
    if (rc != TDSP_OK)
        return rc;
    rc = tdsp_login7_put(o, total, &pos, c->host, c->host_len, &units_server);
    if (rc != TDSP_OK)
        return rc;
    rc = tdsp_login7_put(o, total, &pos, c->database, c->database_len, &units_db);
    if (rc != TDSP_OK)
        return rc;

    ext_off = pos;
    block_off = ext_off + 4;
    if (block_off > 0xFFFFu)
        return TDSP_TOO_LONG;
    tdsp_login7_put32(o, ext_off, (uint32_t)block_off);
    o[block_off + 0] = 0x0A; /* UTF8_SUPPORT */
    o[block_off + 1] = 1;
    o[block_off + 2] = 0;
    o[block_off + 3] = 0;
    o[block_off + 4] = 0;
    o[block_off + 5] = 1;
    o[block_off + 6] = 0xFF;
    pos = block_off + 7;

    sspi_off = pos;
    if (sspi_off > 0xFFFFu)
        return TDSP_TOO_LONG;
    if (token_len != 0) {
        memcpy(o + sspi_off, token, token_len);
        pos += token_len;
    }

    if (pos != total)
        return TDSP_ERR;

    tdsp_login7_put32(o, 0, (uint32_t)total);
    tdsp_login7_put32(o, 4, TDSP_TDS_VERSION_7_4);
    tdsp_login7_put32(o, 8, c->effective_packet_size);
    tdsp_login7_put32(o, 12, 0);
    tdsp_login7_put32(o, 16, 0);
    tdsp_login7_put32(o, 20, 0);
    o[24] = (1u << 5) | (1u << 6); /* fUseDB | fDatabase */
    flags2 = (1u << 1);            /* fODBC */
    if (token_len != 0)
        flags2 |= (1u << 7);       /* fIntSecurity */
    o[25] = flags2;
    o[26] = 0x01;                  /* fSQLType = SQL_TSQL */
    o[27] = (1u << 4);             /* fExtension */
    tdsp_login7_put32(o, 28, 0);
    tdsp_login7_put32(o, 32, 0);

    tdsp_login7_put16(o, 36, (uint16_t)TDSP_LOGIN7_HEADER);
    tdsp_login7_put16(o, 38, (uint16_t)units_host);
    tdsp_login7_put16(o, 40, (uint16_t)(TDSP_LOGIN7_HEADER + host * 2));
    tdsp_login7_put16(o, 42, (uint16_t)units_user);
    tdsp_login7_put16(o, 44, (uint16_t)(TDSP_LOGIN7_HEADER + (host + user) * 2));
    tdsp_login7_put16(o, 46, (uint16_t)units_pass);
    tdsp_login7_put16(o, 48, (uint16_t)(TDSP_LOGIN7_HEADER + (host + user + pass) * 2));
    tdsp_login7_put16(o, 50, (uint16_t)units_app);
    tdsp_login7_put16(o, 52, (uint16_t)(TDSP_LOGIN7_HEADER +
                                         (host + user + pass + app) * 2));
    tdsp_login7_put16(o, 54, (uint16_t)units_server);
    tdsp_login7_put16(o, 56, (uint16_t)ext_off);
    tdsp_login7_put16(o, 58, 4);
    tdsp_login7_put16(o, 60, (uint16_t)pos);
    tdsp_login7_put16(o, 62, 0);
    tdsp_login7_put16(o, 64, (uint16_t)pos);
    tdsp_login7_put16(o, 66, 0);
    tdsp_login7_put16(o, 68, (uint16_t)(TDSP_LOGIN7_HEADER +
                                         (host + user + pass + app + server) * 2));
    tdsp_login7_put16(o, 70, (uint16_t)units_db);
    if (token_len != 0) {
        tdsp_login7_put16(o, 78, (uint16_t)sspi_off);
        if (token_len > 0xFFFF) {
            tdsp_login7_put16(o, 80, 0xFFFF);
            tdsp_login7_put32(o, 90, (uint32_t)token_len);
        } else {
            tdsp_login7_put16(o, 80, (uint16_t)token_len);
        }
    }

    c->buf[TDSP_BUF_OUT][0] = TDSP_PKT_LOGIN7;
    c->buf[TDSP_BUF_OUT][1] = TDSP_STATUS_EOM;
    tdsp_put_be16(c->buf[TDSP_BUF_OUT] + 2, (uint16_t)(total + 8));
    tdsp_put_be16(c->buf[TDSP_BUF_OUT] + 4, 0);
    c->buf[TDSP_BUF_OUT][6] = 1;
    c->buf[TDSP_BUF_OUT][7] = 0;
    c->out_len = (uint32_t)(total + 8);
    c->out_sent = 0;
    return TDSP_OK;
}
