/* Code-page tables and transcoding. The tables themselves live in the
   generated codepage_tables.c; nothing here allocates or does I/O. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

#define TDSP_CP_UNMAPPED 0xFFFDu

const struct tdsp_cp_table *tdsp_cp_find(uint16_t codepage)
{
    switch (codepage) {
    case 437:  return &tdsp_cp_437;
    case 850:  return &tdsp_cp_850;
    case 874:  return &tdsp_cp_874;
    case 932:  return &tdsp_cp_932;
    case 936:  return &tdsp_cp_936;
    case 949:  return &tdsp_cp_949;
    case 950:  return &tdsp_cp_950;
    case 1250: return &tdsp_cp_1250;
    case 1251: return &tdsp_cp_1251;
    case 1252: return &tdsp_cp_1252;
    case 1253: return &tdsp_cp_1253;
    case 1254: return &tdsp_cp_1254;
    case 1255: return &tdsp_cp_1255;
    case 1256: return &tdsp_cp_1256;
    case 1257: return &tdsp_cp_1257;
    case 1258: return &tdsp_cp_1258;
    default:   return NULL;
    }
}

int tdsp_codepage_supported(uint16_t codepage)
{
    if (codepage == 65001)   /* UTF-8 is decoded without a table */
        return 1;
    return tdsp_cp_find(codepage) != NULL;
}

uint32_t tdsp_cp_unit(const struct tdsp_cp_table *t, const uint8_t *p,
                      uint32_t avail, uint16_t *cp)
{
    uint8_t b, first, last;
    uint32_t idx;

    if (avail == 0) {
        *cp = 0;
        return 0;
    }
    b = p[0];
    if (t->lead_first != NULL) {
        first = t->lead_first[b];
        last = t->lead_last[b];
        if (first <= last) {
            if (avail < 2)
                return 0;
            if (p[1] < first || p[1] > last) {
                *cp = TDSP_CP_UNMAPPED;
                return 2;
            }
            idx = (uint32_t)t->lead_off[b] + (uint32_t)(p[1] - first);
            *cp = idx < t->values_len ? t->values[idx] : TDSP_CP_UNMAPPED;
            return 2;
        }
    }
    *cp = t->single[b];
    return 1;
}

static size_t cp_units(const struct tdsp_cp_table *t, const uint8_t *src,
                       size_t len)
{
    size_t i = 0, n = 0;

    while (i < len) {
        uint16_t u;
        uint32_t k = tdsp_cp_unit(t, src + i, (uint32_t)(len - i), &u);
        i += k == 0 ? 1u : k;   /* dangling lead byte: one replacement */
        n++;
    }
    return n;
}

static size_t put_utf8(uint8_t *dst, uint32_t cp)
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
    dst[0] = (uint8_t)(0xE0 | (cp >> 12));
    dst[1] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
    dst[2] = (uint8_t)(0x80 | (cp & 0x3F));
    return 3;
}

tdsp_rc tdsp_cp_to_utf8(uint16_t codepage, const uint8_t *src, size_t len,
                        uint8_t *dst, size_t cap, size_t *used)
{
    const struct tdsp_cp_table *t = tdsp_cp_find(codepage);
    size_t i = 0, o = 0, need = 0;

    if (used != NULL)
        *used = 0;
    if (t == NULL)
        return TDSP_ENCODING;
    if (src == NULL && len != 0)
        return TDSP_ERR;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;

    for (i = 0; i < len; ) {
        uint16_t u;
        uint32_t k = tdsp_cp_unit(t, src + i, (uint32_t)(len - i), &u);
        if (k == 0) {   /* truncated lead: replacement, consume the byte */
            u = TDSP_CP_UNMAPPED;
            k = 1;
        }
        need += u < 0x80 ? 1u : u < 0x800 ? 2u : 3u;
        i += k;
    }
    if (cap < need) {
        if (used != NULL)
            *used = need;
        return TDSP_TOO_SMALL;
    }

    for (i = 0; i < len; ) {
        uint16_t u;
        uint32_t k = tdsp_cp_unit(t, src + i, (uint32_t)(len - i), &u);
        if (k == 0) {
            u = TDSP_CP_UNMAPPED;
            k = 1;
        }
        o += put_utf8(dst + o, u);
        i += k;
    }
    if (used != NULL)
        *used = o;
    return TDSP_OK;
}

tdsp_rc tdsp_cp_to_utf16(uint16_t codepage, const uint8_t *src, size_t len,
                         uint8_t *dst, size_t cap, size_t *used)
{
    const struct tdsp_cp_table *t = tdsp_cp_find(codepage);
    size_t i = 0, o = 0, need;

    if (used != NULL)
        *used = 0;
    if (t == NULL)
        return TDSP_ENCODING;
    if (src == NULL && len != 0)
        return TDSP_ERR;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;

    need = cp_units(t, src, len) * 2;
    if (cap < need) {
        if (used != NULL)
            *used = need;
        return TDSP_TOO_SMALL;
    }

    for (i = 0; i < len; ) {
        uint16_t u;
        uint32_t k = tdsp_cp_unit(t, src + i, (uint32_t)(len - i), &u);
        if (k == 0) {
            u = TDSP_CP_UNMAPPED;
            k = 1;
        }
        tdsp_put_le16(dst + o, u);
        o += 2;
        i += k;
    }
    if (used != NULL)
        *used = o;
    return TDSP_OK;
}
