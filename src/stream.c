/* Draining a PLP or legacy long value. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static void end_stream(tdsp_core *c)
{
    c->stream_active = 0;
    c->stream_skip = 0;
    c->stream_is_return = 0;
    c->stream_chunk = 0;
    c->stream_total = 0;
    c->stream_total_known = 0;
    c->str_pend_len = 0;
    c->str_end = 0;
    c->str_hi_valid = 0;
    c->str_cp_valid = 0;
}

/* Source bytes that a transcode consumed but holds for the next code unit.
   Handing the raw bytes to the caller would silently drop them. */
static int carry_pending(const tdsp_core *c)
{
    return c->str_pend_len != 0 || c->str_cp_valid || c->str_hi_valid;
}

static int stream_desc(tdsp_core *c, struct tdsp_col *col)
{
    if (c->stream_is_return) {
        memset(col, 0, sizeof *col);
        col->tds_type = c->ret_tds_type;
        col->max_len = c->ret_max_len;
        col->scale = c->ret_scale;
        col->precision = c->ret_precision;
        memcpy(col->collation, c->ret_collation, 5);
        return 1;
    }
    return tdsp_col_load(c, c->stream_column, col);
}

tdsp_rc tdsp_stream_skip_inner(tdsp_core *c, int *more)
{
    *more = 0;
    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (!c->stream_active)
        return TDSP_BUSY;
    if (c->str_end) {
        end_stream(c);
        return TDSP_OK;
    }

    for (;;) {
        uint32_t avail;
        tdsp_result_compact(c);
        avail = c->in_len - c->in_pos;
        if (c->stream_kind == TDSP_STREAM_PLP) {
            uint32_t n;
            if (c->stream_chunk == 0) {
                if (avail < 4) { *more = 1; return TDSP_NEED_IN; }
                c->stream_chunk =
                    tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
                c->in_pos += 4;
                if (c->stream_chunk == 0) {
                    end_stream(c);
                    return TDSP_OK;
                }
                /* The header just consumed is not payload. */
                avail = c->in_len - c->in_pos;
            }
            n = (uint32_t)(c->stream_chunk < avail ? c->stream_chunk : avail);
            if (n == 0) { *more = 1; return TDSP_NEED_IN; }
            c->in_pos += n;
            c->stream_chunk -= n;
            if (c->stream_chunk != 0) { *more = 1; return TDSP_NEED_IN; }
        } else {
            uint32_t n;
            if (c->stream_total == 0) {
                end_stream(c);
                return TDSP_OK;
            }
            n = (uint32_t)(c->stream_total < avail ? c->stream_total : avail);
            if (n == 0) { *more = 1; return TDSP_NEED_IN; }
            c->in_pos += n;
            c->stream_total -= n;
            if (c->stream_total != 0) { *more = 1; return TDSP_NEED_IN; }
        }
    }
}

tdsp_rc tdsp_stream_read(tdsp_core *c, void *dst, size_t cap, size_t *used,
                         int *more)
{
    uint8_t *out = (uint8_t *)dst;
    size_t o = 0;

    if (used != NULL)
        *used = 0;
    if (more != NULL)
        *more = 1;
    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (!c->stream_active)
        return TDSP_BUSY;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    if (carry_pending(c))
        return TDSP_ERR;   /* a transcode already holds a partial unit */

    for (;;) {
        uint32_t avail, n;
        tdsp_result_compact(c);
        avail = c->in_len - c->in_pos;
        if (c->stream_kind == TDSP_STREAM_PLP) {
            if (c->stream_chunk == 0) {
                if (avail < 4)
                    return TDSP_NEED_IN;
                c->stream_chunk =
                    tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
                c->in_pos += 4;
                if (c->stream_chunk == 0) {
                    end_stream(c);
                    if (more != NULL)
                        *more = 0;
                    if (used != NULL)
                        *used = o;
                    return TDSP_OK;
                }
                /* The header just consumed is not payload. */
                avail = c->in_len - c->in_pos;
            }
            n = (uint32_t)(c->stream_chunk < avail ? c->stream_chunk : avail);
        } else {
            if (c->stream_total == 0) {
                end_stream(c);
                if (more != NULL)
                    *more = 0;
                if (used != NULL)
                    *used = o;
                return TDSP_OK;
            }
            n = (uint32_t)(c->stream_total < avail ? c->stream_total : avail);
        }
        if (n == 0)
            return TDSP_NEED_IN;
        if (cap - o < n)
            n = (uint32_t)(cap - o);
        if (n == 0) {
            if (used != NULL)
                *used = o;
            if (more != NULL)
                *more = 1;
            return TDSP_OK;
        }
        memcpy(out + o, c->buf[TDSP_BUF_IN] + 8 + c->in_pos, n);
        c->in_pos += n;
        o += n;
        if (c->stream_kind == TDSP_STREAM_PLP)
            c->stream_chunk -= n;
        else
            c->stream_total -= n;
        if (used != NULL)
            *used = o;
        if (more != NULL)
            *more = 1;
        return TDSP_OK;
    }
}

tdsp_rc tdsp_stream_view(tdsp_core *c, uint32_t *off, uint32_t *len, int *more)
{
    uint32_t avail, n;

    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (more != NULL)
        *more = 1;
    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR)
        return TDSP_ERR;
    if (!c->stream_active)
        return TDSP_BUSY;
    if (carry_pending(c))
        return TDSP_ERR;   /* a transcode already holds a partial unit */

    tdsp_result_compact(c);
    avail = c->in_len - c->in_pos;

    if (c->stream_kind == TDSP_STREAM_PLP) {
        if (c->stream_chunk == 0) {
            if (avail < 4)
                return TDSP_NEED_IN;
            c->stream_chunk =
                tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
            c->in_pos += 4;
            if (c->stream_chunk == 0) {
                end_stream(c);
                if (more != NULL)
                    *more = 0;
                return TDSP_OK;
            }
            /* The header just consumed is not payload. */
            avail = c->in_len - c->in_pos;
        }
        n = (uint32_t)(c->stream_chunk < avail ? c->stream_chunk : avail);
    } else {
        if (c->stream_total == 0) {
            end_stream(c);
            if (more != NULL)
                *more = 0;
            return TDSP_OK;
        }
        n = (uint32_t)(c->stream_total < avail ? c->stream_total : avail);
    }
    if (n == 0)
        return TDSP_NEED_IN;

    if (off != NULL)
        *off = 8 + c->in_pos;
    if (len != NULL)
        *len = n;
    c->in_pos += n;
    if (c->stream_kind == TDSP_STREAM_PLP) {
        c->stream_chunk -= n;
        if (more != NULL)
            *more = 1;
    } else {
        c->stream_total -= n;
        if (c->stream_total == 0) {
            end_stream(c);
            if (more != NULL)
                *more = 0;
        }
    }
    return TDSP_OK;
}

tdsp_rc tdsp_stream_raw(tdsp_core *c, void *dst, size_t cap, size_t *used,
                        int *more)
{
    return tdsp_stream_read(c, dst, cap, used, more);
}

tdsp_rc tdsp_stream_skip(tdsp_core *c)
{
    int more = 0;
    return tdsp_stream_skip_inner(c, &more);
}

enum { TDSP_SRC_OK = 0, TDSP_SRC_NEED, TDSP_SRC_END };

/* The next contiguous run of source bytes inside the current chunk. A PLP chunk
   header is consumed here, so the caller only ever sees payload bytes. */
static int src_window(tdsp_core *c, const uint8_t **p, uint32_t *n)
{
    uint32_t avail;

    tdsp_result_compact(c);
    if (c->stream_kind == TDSP_STREAM_PLP) {
        if (c->stream_chunk == 0) {
            avail = c->in_len - c->in_pos;
            if (avail < 4)
                return TDSP_SRC_NEED;
            c->stream_chunk =
                tdsp_get_le32(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
            c->in_pos += 4;
            if (c->stream_chunk == 0)
                return TDSP_SRC_END;
        }
        avail = c->in_len - c->in_pos;
        *n = (uint32_t)(c->stream_chunk < avail ? c->stream_chunk : avail);
    } else {
        if (c->stream_total == 0)
            return TDSP_SRC_END;
        avail = c->in_len - c->in_pos;
        *n = (uint32_t)(c->stream_total < avail ? c->stream_total : avail);
    }
    if (*n == 0)
        return TDSP_SRC_NEED;
    *p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
    return TDSP_SRC_OK;
}

static void src_consume(tdsp_core *c, uint32_t n)
{
    c->in_pos += n;
    if (c->stream_kind == TDSP_STREAM_PLP)
        c->stream_chunk -= n;
    else
        c->stream_total -= n;
}

static void pend_drop(tdsp_core *c, uint32_t n)
{
    if (n >= c->str_pend_len) {
        c->str_pend_len = 0;
        return;
    }
    memmove(c->str_pend, c->str_pend + n, c->str_pend_len - n);
    c->str_pend_len = (uint8_t)(c->str_pend_len - n);
}

/* Fill str_pend with up to `want` (<= 4) bytes, crossing chunk headers and the
   input refills that NEED_IN brings. A partial unit is left in str_pend. */
static int src_pull(tdsp_core *c, uint32_t want, const uint8_t **p,
                    uint32_t *have)
{
    while (c->str_pend_len < want) {
        const uint8_t *w;
        uint32_t n, take;
        int st;

        if (c->str_end) {
            *p = c->str_pend;
            *have = c->str_pend_len;
            return TDSP_SRC_END;
        }
        st = src_window(c, &w, &n);
        if (st != TDSP_SRC_OK) {
            if (st == TDSP_SRC_END)
                c->str_end = 1;
            *p = c->str_pend;
            *have = c->str_pend_len;
            return st;
        }
        take = want - c->str_pend_len;
        if (take > n)
            take = n;
        memcpy(c->str_pend + c->str_pend_len, w, take);
        c->str_pend_len = (uint8_t)(c->str_pend_len + take);
        src_consume(c, take);
    }
    *p = c->str_pend;
    *have = c->str_pend_len;
    return TDSP_SRC_OK;
}

static size_t emit_utf8(uint8_t *dst, uint32_t cp)
{
    if (cp < 0x80) {
        dst[0] = (uint8_t)cp;
        return 1;
    }
    if (cp < 0x800) {
        dst[0] = (uint8_t)(0xC0 | (cp >> 6));
        dst[1] = (uint8_t)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        dst[0] = (uint8_t)(0xE0 | (cp >> 12));
        dst[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
        dst[2] = (uint8_t)(0x80 | (cp & 0x3F));
        return 3;
    }
    dst[0] = (uint8_t)(0xF0 | (cp >> 18));
    dst[1] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
    dst[2] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
    dst[3] = (uint8_t)(0x80 | (cp & 0x3F));
    return 4;
}

static size_t cp_size(uint8_t target, uint32_t cp)
{
    if (target == TDSP_ENC_UTF8)
        return cp < 0x80 ? 1u : cp < 0x800 ? 2u : cp < 0x10000 ? 3u : 4u;
    return cp <= 0xFFFF ? 2u : 4u;
}

static size_t emit_cp(uint8_t *dst, uint8_t target, uint32_t cp)
{
    if (target == TDSP_ENC_UTF8)
        return emit_utf8(dst, cp);
    if (cp <= 0xFFFF) {
        tdsp_put_le16(dst, (uint16_t)cp);
        return 2;
    }
    cp -= 0x10000u;
    tdsp_put_le16(dst, (uint16_t)(0xD800u + (cp >> 10)));
    tdsp_put_le16(dst + 2, (uint16_t)(0xDC00u + (cp & 0x3FFu)));
    return 4;
}

static uint32_t utf8_len_hint(uint8_t b)
{
    if (b < 0x80)
        return 1;
    if (b <= 0xC1)
        return 0;
    if (b <= 0xDF)
        return 2;
    if (b <= 0xEF)
        return 3;
    if (b <= 0xF4)
        return 4;
    return 0;
}

static tdsp_rc need_more(size_t o, size_t *used, int *more)
{
    if (o != 0) {
        if (used != NULL)
            *used = o;
        if (more != NULL)
            *more = 1;
        return TDSP_OK;
    }
    return TDSP_NEED_IN;
}

static tdsp_rc stream_transcode(tdsp_core *c, uint8_t target, void *dst,
                                size_t cap, size_t *used, int *more)
{
    uint8_t *out = (uint8_t *)dst;
    struct tdsp_col col;
    const struct tdsp_cp_table *cp_tab = NULL;
    uint8_t enc;
    size_t o = 0;

    if (used != NULL)
        *used = 0;
    if (more != NULL)
        *more = 1;
    if (!c->stream_active)
        return TDSP_BUSY;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    if (!stream_desc(c, &col))
        return TDSP_ERR;
    enc = tdsp_wire_encoding(&col);
    if (enc == TDSP_ENC_BINARY)
        return TDSP_NOT_TEXT;
    if (enc == TDSP_ENC_CODEPAGE) {
        cp_tab = tdsp_cp_find(tdsp_wire_codepage(&col));
        if (cp_tab == NULL)
            return TDSP_ENCODING;
    }
    if ((enc == TDSP_ENC_UTF8 && target == TDSP_ENC_UTF8) ||
        (enc == TDSP_ENC_UCS2 && target == TDSP_ENC_UCS2))
        return tdsp_stream_read(c, dst, cap, used, more);

    for (;;) {
        uint32_t code = 0, consumed = 0;
        const uint8_t *p;
        uint32_t have;
        int st;

        if (c->str_cp_valid) {
            code = c->str_cp;
            c->str_cp_valid = 0;
        } else {
            if (c->str_end && c->str_pend_len == 0 && !c->str_hi_valid) {
                end_stream(c);
                if (more != NULL)
                    *more = 0;
                if (used != NULL)
                    *used = o;
                return TDSP_OK;
            }
            if (enc == TDSP_ENC_UCS2) {
                st = src_pull(c, 2, &p, &have);
                if (have < 2) {
                    if (st == TDSP_SRC_NEED)
                        return need_more(o, used, more);
                    if (c->str_hi_valid) {
                        c->str_hi_valid = 0;
                        code = 0xFFFDu;
                        consumed = 0;
                    } else if (have != 0) {
                        code = 0xFFFDu;   /* dangling byte at the end */
                        consumed = have;
                    } else {
                        continue;         /* the loop top ends the stream */
                    }
                } else {
                    uint32_t u = tdsp_get_le16(p);
                    consumed = 2;
                    if (c->str_hi_valid) {
                        c->str_hi_valid = 0;
                        if (u >= 0xDC00 && u <= 0xDFFF) {
                            code = 0x10000u +
                                   (((uint32_t)c->str_hi - 0xD800u) << 10) +
                                   (u - 0xDC00u);
                        } else {
                            code = 0xFFFDu;   /* lone high surrogate */
                            consumed = 0;     /* keep u for the next unit */
                        }
                    } else if (u >= 0xD800 && u <= 0xDBFF) {
                        c->str_hi = (uint16_t)u;
                        c->str_hi_valid = 1;
                        pend_drop(c, 2);
                        continue;             /* need the low surrogate */
                    } else if (u >= 0xDC00 && u <= 0xDFFF) {
                        code = 0xFFFDu;       /* lone low surrogate */
                    } else {
                        code = u;
                    }
                }
            } else if (enc == TDSP_ENC_CODEPAGE) {
                uint16_t u;
                st = src_pull(c, 1, &p, &have);
                if (have < 1) {
                    if (st == TDSP_SRC_NEED)
                        return need_more(o, used, more);
                    continue;
                }
                if (cp_tab->lead_first != NULL &&
                    cp_tab->lead_first[p[0]] <= cp_tab->lead_last[p[0]]) {
                    st = src_pull(c, 2, &p, &have);
                    if (have < 2) {
                        if (st == TDSP_SRC_NEED)
                            return need_more(o, used, more);
                        code = 0xFFFDu;   /* dangling lead byte */
                        consumed = have;
                    } else {
                        (void)tdsp_cp_unit(cp_tab, p, 2, &u);
                        code = u;
                        consumed = 2;
                    }
                } else {
                    code = cp_tab->single[p[0]];
                    consumed = 1;
                }
            } else {   /* UTF-8 -> UTF-16 */
                uint32_t len, k;
                st = src_pull(c, 1, &p, &have);
                if (have < 1) {
                    if (st == TDSP_SRC_NEED)
                        return need_more(o, used, more);
                    continue;
                }
                len = utf8_len_hint(p[0]);
                if (len == 0) {
                    code = 0xFFFDu;
                    consumed = 1;
                } else if (len == 1) {
                    code = p[0];
                    consumed = 1;
                } else {
                    st = src_pull(c, len, &p, &have);
                    if (have < len) {
                        if (st == TDSP_SRC_NEED)
                            return need_more(o, used, more);
                        code = 0xFFFDu;   /* truncated sequence */
                        consumed = have;
                    } else {
                        k = tdsp_utf8_unit(p, len, &code);
                        consumed = k == 0 ? 1u : k;
                    }
                }
            }
            if (consumed != 0)
                pend_drop(c, consumed);
        }

        {
            size_t need = cp_size(target, code);
            if (cap - o < need) {
                c->str_cp = code;
                c->str_cp_valid = 1;
                if (o == 0) {
                    if (used != NULL)
                        *used = need;
                    return TDSP_TOO_SMALL;
                }
                if (used != NULL)
                    *used = o;
                return TDSP_OK;
            }
            o += emit_cp(out + o, target, code);
        }
    }
}

tdsp_rc tdsp_stream_utf8(tdsp_core *c, void *dst, size_t cap, size_t *used,
                         int *more)
{
    return stream_transcode(c, TDSP_ENC_UTF8, dst, cap, used, more);
}

tdsp_rc tdsp_stream_utf16(tdsp_core *c, void *dst, size_t cap, size_t *used,
                          int *more)
{
    return stream_transcode(c, TDSP_ENC_UCS2, dst, cap, used, more);
}
