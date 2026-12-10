/* LOGIN7: the record's fixed layout, its computed length and the field
   encoding. The record is a message, not a packet: it is framed across as many
   packets as the negotiated size requires, resuming after each drain. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

#define TDSP_LOGIN7_MAX (128u * 1024u - 1u)

/* Stages, in wire order. The strings are UTF-8 in the core and UTF-16LE on the
   wire; L7_PASS is obfuscated as it is emitted. */
enum {
    L7_HEADER = 0,
    L7_HOST, L7_USER, L7_PASS, L7_APP, L7_SERVER, L7_DB,
    L7_EXT, L7_TOKEN, L7_DONE
};

static void tdsp_login7_put16(uint8_t *p, size_t at, uint16_t v)
{
    tdsp_put_le16(p + at, v);
}

static void tdsp_login7_put32(uint8_t *p, size_t at, uint32_t v)
{
    tdsp_put_le32(p + at, v);
}

static uint8_t tdsp_login7_obf(uint8_t b)
{
    return (uint8_t)(((b << 4) | (b >> 4)) ^ 0xA5);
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

/* The stage's source buffer: the strings are the core's fixed fields, and the
   server name is the client's host (there is no separate setting). */
static const uint8_t *tdsp_login7_src(const tdsp_core *c, uint8_t stage,
                                      size_t *len)
{
    switch (stage) {
    case L7_HOST:
    case L7_SERVER: *len = c->host_len; return c->host;
    case L7_USER:   *len = c->user_len; return c->user;
    case L7_PASS:   *len = c->password_len; return c->password;
    case L7_APP:    *len = c->appname_len; return c->appname;
    case L7_DB:     *len = c->database_len; return c->database;
    default:        *len = 0; return NULL;
    }
}

/* Emit as much of one string as fits, from c->l7_src. Stops on a code-point
   boundary, so a packet boundary never splits a surrogate pair. */
static tdsp_rc tdsp_login7_emit(tdsp_core *c, const uint8_t *s, size_t len,
                                uint8_t *dst, uint32_t cap, uint32_t *used,
                                int obfuscate)
{
    while (c->l7_src < len) {
        uint32_t cp, take, n, at;
        take = tdsp_utf8_unit(s + c->l7_src,
                              (uint32_t)(len - c->l7_src), &cp);
        if (take == 0)
            return TDSP_ERR;
        n = cp > 0xFFFF ? 4u : 2u;
        if (cap - *used < n)
            return TDSP_OK;              /* the packet is full for this unit */
        at = *used;
        if (n == 2) {
            tdsp_put_le16(dst + at, (uint16_t)cp);
        } else {
            uint32_t v = cp - 0x10000u;
            tdsp_put_le16(dst + at, (uint16_t)(0xD800u + (v >> 10)));
            tdsp_put_le16(dst + at + 2, (uint16_t)(0xDC00u + (v & 0x3FFu)));
        }
        if (obfuscate) {
            uint32_t k;
            for (k = 0; k < n; k++)
                dst[at + k] = tdsp_login7_obf(dst[at + k]);
        }
        *used += n;
        c->l7_src += take;
    }
    return TDSP_OK;
}

/* Frame the next packet of the record. The caller drains `out` between calls;
   `produced` is 0 once the whole message is on the wire. */
tdsp_rc tdsp_login7_next(tdsp_core *c, int *produced)
{
    uint8_t *o;
    uint32_t cap, used = 0, pkt;
    tdsp_rc rc;

    *produced = 0;
    if (!c->l7_active)
        return TDSP_OK;
    if (c->out_len != 0)
        return TDSP_BUSY;

    pkt = c->effective_packet_size;
    if (pkt > c->cap[TDSP_BUF_OUT])
        pkt = (uint32_t)c->cap[TDSP_BUF_OUT];
    if (pkt <= 8)
        return TDSP_TOO_SMALL;
    cap = pkt - 8;
    o = c->buf[TDSP_BUF_OUT] + 8;

    while (c->l7_active) {
        switch (c->l7_stage) {
        case L7_HEADER:
            while (c->l7_src < TDSP_LOGIN7_HEADER && used < cap)
                o[used++] = c->l7_head[c->l7_src++];
            if (c->l7_src == TDSP_LOGIN7_HEADER) {
                c->l7_stage = L7_HOST;
                c->l7_src = 0;
            } else {
                goto full;               /* the packet is full */
            }
            break;

        case L7_HOST: case L7_USER: case L7_PASS:
        case L7_APP: case L7_SERVER: case L7_DB: {
            size_t len;
            const uint8_t *s = tdsp_login7_src(c, c->l7_stage, &len);
            rc = tdsp_login7_emit(c, s, len, o, cap, &used,
                                  c->l7_stage == L7_PASS);
            if (rc != TDSP_OK)
                return rc;
            if (c->l7_src >= len) {
                c->l7_stage++;
                c->l7_src = 0;
            } else {
                goto full;               /* the next unit does not fit */
            }
            break;
        }

        case L7_EXT:
            while (c->l7_src < TDSP_LOGIN7_EXT && used < cap)
                o[used++] = c->l7_ext[c->l7_src++];
            if (c->l7_src == TDSP_LOGIN7_EXT) {
                c->l7_stage = L7_TOKEN;
                c->l7_src = 0;
            } else {
                goto full;
            }
            break;

        case L7_TOKEN:
            while (c->l7_src < c->l7_token_len && used < cap)
                o[used++] = c->l7_token[c->l7_src++];
            if (c->l7_src >= c->l7_token_len) {
                c->l7_stage = L7_DONE;
                c->l7_active = 0;
            } else {
                goto full;
            }
            break;

        default:
            c->l7_active = 0;
            break;
        }
    }
full:

    if (used == 0) {
        /* Every stage that is left is empty (the record ended exactly at the
           previous packet's boundary), so there is no packet to emit. */
        return c->l7_active ? TDSP_TOO_SMALL : TDSP_OK;
    }

    c->buf[TDSP_BUF_OUT][0] = TDSP_PKT_LOGIN7;
    c->buf[TDSP_BUF_OUT][1] = c->l7_active ? 0 : TDSP_STATUS_EOM;
    tdsp_put_be16(c->buf[TDSP_BUF_OUT] + 2, (uint16_t)(used + 8));
    tdsp_put_be16(c->buf[TDSP_BUF_OUT] + 4, 0);
    c->buf[TDSP_BUF_OUT][6] = c->pkt_id++;
    c->buf[TDSP_BUF_OUT][7] = 0;
    c->out_len = used + 8;
    c->out_sent = 0;
    *produced = 1;
    return TDSP_OK;
}

/* Lay the record out (fixed header, extension block, lengths) and frame its
   first packet. The caller supplies the auth token through `c->auth_token`. */
tdsp_rc tdsp_login7_begin(tdsp_core *c)
{
    size_t host, user, pass, app, server, db;
    size_t sum, ext_off, sspi_off, total, token_len;
    const uint8_t *token;
    uint8_t *h;
    uint8_t flags2;
    tdsp_rc rc;
    int produced = 0;

    if (!c || c->magic != TDSP_CORE_MAGIC || c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;

    token = c->auth_token;
    token_len = c->auth_len;
    if (token == NULL && token_len != 0)
        return TDSP_ERR;

    rc = tdsp_login7_lengths(c, &host, &user, &pass, &app, &server, &db);
    if (rc != TDSP_OK)
        return rc;

    sum = host + user + pass + app + server + db;
    if (token_len > TDSP_LOGIN7_MAX)
        return TDSP_TOO_LONG;
    if (TDSP_LOGIN7_HEADER + sum * 2 + TDSP_LOGIN7_EXT >
        TDSP_LOGIN7_MAX - token_len)
        return TDSP_TOO_LONG;
    ext_off = TDSP_LOGIN7_HEADER + sum * 2;
    sspi_off = ext_off + TDSP_LOGIN7_EXT;
    total = sspi_off + token_len;
    if (ext_off > 0xFFFFu || sspi_off > 0xFFFFu)
        return TDSP_TOO_LONG;            /* the offset table is 16-bit */

    h = c->l7_head;
    memset(h, 0, TDSP_LOGIN7_HEADER);
    tdsp_login7_put32(h, 0, (uint32_t)total);
    tdsp_login7_put32(h, 4, TDSP_TDS_VERSION_7_4);
    tdsp_login7_put32(h, 8, c->effective_packet_size);
    tdsp_login7_put32(h, 12, 0);
    tdsp_login7_put32(h, 16, 0);
    tdsp_login7_put32(h, 20, 0);
    h[24] = (1u << 5) | (1u << 6);       /* fUseDB | fDatabase */
    flags2 = (1u << 1);                  /* fODBC */
    if (token_len != 0)
        flags2 |= (1u << 7);             /* fIntSecurity */
    h[25] = flags2;
    h[26] = 0x01;                        /* fSQLType = SQL_TSQL */
    h[27] = (1u << 4);                   /* fExtension */
    tdsp_login7_put32(h, 28, 0);
    tdsp_login7_put32(h, 32, 0);

    tdsp_login7_put16(h, 36, (uint16_t)TDSP_LOGIN7_HEADER);
    tdsp_login7_put16(h, 38, (uint16_t)host);
    tdsp_login7_put16(h, 40, (uint16_t)(TDSP_LOGIN7_HEADER + host * 2));
    tdsp_login7_put16(h, 42, (uint16_t)user);
    tdsp_login7_put16(h, 44,
                      (uint16_t)(TDSP_LOGIN7_HEADER + (host + user) * 2));
    tdsp_login7_put16(h, 46, (uint16_t)pass);
    tdsp_login7_put16(h, 48, (uint16_t)(TDSP_LOGIN7_HEADER +
                                        (host + user + pass) * 2));
    tdsp_login7_put16(h, 50, (uint16_t)app);
    tdsp_login7_put16(h, 52, (uint16_t)(TDSP_LOGIN7_HEADER +
                                        (host + user + pass + app) * 2));
    tdsp_login7_put16(h, 54, (uint16_t)server);
    tdsp_login7_put16(h, 56, (uint16_t)ext_off);
    tdsp_login7_put16(h, 58, 4);
    tdsp_login7_put16(h, 60, (uint16_t)sspi_off);
    tdsp_login7_put16(h, 62, 0);
    tdsp_login7_put16(h, 64, (uint16_t)sspi_off);
    tdsp_login7_put16(h, 66, 0);
    tdsp_login7_put16(h, 68, (uint16_t)(TDSP_LOGIN7_HEADER +
                                        (host + user + pass + app + server) * 2));
    tdsp_login7_put16(h, 70, (uint16_t)db);
    if (token_len != 0) {
        tdsp_login7_put16(h, 78, (uint16_t)sspi_off);
        if (token_len > 0xFFFF) {
            tdsp_login7_put16(h, 80, 0xFFFF);
            tdsp_login7_put32(h, 90, (uint32_t)token_len);
        } else {
            tdsp_login7_put16(h, 80, (uint16_t)token_len);
        }
    }

    tdsp_login7_put32(c->l7_ext, 0, (uint32_t)(ext_off + 4));
    c->l7_ext[4] = 0x0A;                 /* UTF8_SUPPORT */
    c->l7_ext[5] = 1;
    c->l7_ext[6] = 0;
    c->l7_ext[7] = 0;
    c->l7_ext[8] = 0;
    c->l7_ext[9] = 1;
    c->l7_ext[10] = 0xFF;

    c->l7_token = token;
    c->l7_token_len = (uint32_t)token_len;
    c->l7_stage = L7_HEADER;
    c->l7_src = 0;
    c->l7_active = 1;
    c->pkt_id = 1;

    rc = tdsp_login7_next(c, &produced);
    if (rc != TDSP_OK)
        return rc;
    if (!produced)
        return TDSP_ERR;                 /* the header alone must fit a packet */
    return TDSP_OK;
}
