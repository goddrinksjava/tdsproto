/* UTF-8 and UTF-16 validation, length counting and transcoding primitives. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

/* Decode one UTF-8 code point. Returns 1 on success, 0 on invalid input. */
static int tdsp_utf8_next(const uint8_t *s, size_t len, size_t *i, uint32_t *cp)
{
    size_t p = *i;
    uint32_t v;
    uint8_t b;

    if (p >= len)
        return 0;
    b = s[p++];
    if (b < 0x80) {
        *cp = b;
        *i = p;
        return 1;
    }
    if (b >= 0xC2 && b <= 0xDF) {
        if (p >= len || (s[p] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(b & 0x1F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if (b == 0xE0) {
        if (p + 1 >= len || s[p] < 0xA0 || s[p] > 0xBF ||
            (s[p + 1] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if ((b >= 0xE1 && b <= 0xEC) || b == 0xEE || b == 0xEF) {
        if (p + 1 >= len || (s[p] & 0xC0) != 0x80 ||
            (s[p + 1] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(b & 0x0F) << 12;
        v |= (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if (b == 0xED) {
        if (p + 1 >= len || s[p] < 0x80 || s[p] > 0x9F ||
            (s[p + 1] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(b & 0x0F) << 12;
        v |= (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if (b == 0xF0) {
        if (p + 2 >= len || s[p] < 0x90 || s[p] > 0xBF ||
            (s[p + 1] & 0xC0) != 0x80 || (s[p + 2] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(s[p++] & 0x3F) << 12;
        v |= (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if (b >= 0xF1 && b <= 0xF3) {
        if (p + 2 >= len || (s[p] & 0xC0) != 0x80 ||
            (s[p + 1] & 0xC0) != 0x80 || (s[p + 2] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(b & 0x07) << 18;
        v |= (uint32_t)(s[p++] & 0x3F) << 12;
        v |= (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    if (b == 0xF4) {
        if (p + 2 >= len || s[p] < 0x80 || s[p] > 0x8F ||
            (s[p + 1] & 0xC0) != 0x80 || (s[p + 2] & 0xC0) != 0x80)
            return 0;
        v = (uint32_t)(b & 0x07) << 18;
        v |= (uint32_t)(s[p++] & 0x3F) << 12;
        v |= (uint32_t)(s[p++] & 0x3F) << 6;
        v |= (uint32_t)(s[p++] & 0x3F);
        *cp = v;
        *i = p;
        return 1;
    }
    return 0;
}

int tdsp_utf8_valid(const uint8_t *s, size_t len)
{
    size_t i = 0;
    uint32_t cp;
    while (i < len) {
        if (!tdsp_utf8_next(s, len, &i, &cp))
            return 0;
    }
    return 1;
}

size_t tdsp_utf16_units(const uint8_t *s, size_t len)
{
    size_t i = 0, units = 0;
    uint32_t cp;
    while (i < len) {
        if (!tdsp_utf8_next(s, len, &i, &cp))
            return (size_t)-1;
        units += cp > 0xFFFF ? 2u : 1u;
    }
    return units;
}

tdsp_rc tdsp_utf8_to_utf16le(const uint8_t *s, size_t len,
                             uint8_t *dst, size_t cap, size_t *used)
{
    size_t i = 0, o = 0;
    uint32_t cp;

    if (used)
        *used = 0;
    while (i < len) {
        if (!tdsp_utf8_next(s, len, &i, &cp))
            return TDSP_ERR;
        if (cp <= 0xFFFF) {
            if (cap - o < 2)
                goto too_small;
            tdsp_put_le16(dst + o, (uint16_t)cp);
            o += 2;
        } else {
            uint32_t v = cp - 0x10000u;
            uint16_t hi = (uint16_t)(0xD800u + (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00u + (v & 0x3FFu));
            if (cap - o < 4)
                goto too_small;
            tdsp_put_le16(dst + o, hi);
            tdsp_put_le16(dst + o + 2, lo);
            o += 4;
        }
    }
    if (used)
        *used = o;
    return TDSP_OK;

too_small:
    if (used)
        *used = o + (cp <= 0xFFFF ? 2u : 4u);
    return TDSP_TOO_SMALL;
}

/* Decode one UTF-16LE unit, folding a surrogate pair into one code point. An
   unpaired surrogate becomes U+FFFD, so a misbehaving server cannot make the
   transcoder fail. */
static int tdsp_utf16le_next(const uint8_t *s, size_t len, size_t *i,
                             uint32_t *cp)
{
    size_t p = *i;
    uint16_t u;

    if (len - p < 2)
        return 0;
    u = tdsp_get_le16(s + p);
    p += 2;
    if (u >= 0xD800 && u <= 0xDBFF) {
        uint16_t lo;
        if (len - p >= 2) {
            lo = tdsp_get_le16(s + p);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                *cp = 0x10000u + (((uint32_t)u - 0xD800u) << 10) +
                      ((uint32_t)lo - 0xDC00u);
                *i = p + 2;
                return 1;
            }
        }
        *cp = 0xFFFDu;
        *i = p;
        return 1;
    }
    if (u >= 0xDC00 && u <= 0xDFFF) {
        *cp = 0xFFFDu;
        *i = p;
        return 1;
    }
    *cp = u;
    *i = p;
    return 1;
}

size_t tdsp_utf16le_to_utf8_size(const uint8_t *s, size_t len)
{
    size_t i = 0, n = 0;
    uint32_t cp;

    while (i < len) {
        if (!tdsp_utf16le_next(s, len, &i, &cp))
            break;
        n += cp < 0x80 ? 1u : cp < 0x800 ? 2u : cp < 0x10000 ? 3u : 4u;
    }
    return n;
}

uint32_t tdsp_utf8_unit(const uint8_t *s, uint32_t avail, uint32_t *cp)
{
    uint8_t b;

    if (avail == 0) {
        *cp = 0;
        return 0;
    }
    b = s[0];
    if (b < 0x80) {
        *cp = b;
        return 1;
    }
    if (b <= 0xC1 || b >= 0xF5) {   /* continuation byte or past U+10FFFF */
        *cp = 0xFFFDu;
        return 1;
    }
    if (b <= 0xDF) {
        if (avail < 2)
            return 0;
        if ((s[1] & 0xC0) != 0x80) {
            *cp = 0xFFFDu;
            return 1;
        }
        *cp = ((uint32_t)(b & 0x1F) << 6) | (s[1] & 0x3Fu);
        return 2;
    }
    if (b <= 0xEF) {
        uint8_t lo = 0x80, hi = 0xBF;
        if (b == 0xE0)
            lo = 0xA0;   /* overlong */
        else if (b == 0xED)
            hi = 0x9F;   /* surrogate */
        if (avail >= 2) {
            if (s[1] < lo || s[1] > hi) {
                *cp = 0xFFFDu;
                return 1;
            }
            if (avail < 3)
                return 0;
            if ((s[2] & 0xC0) != 0x80) {
                *cp = 0xFFFDu;
                return 1;
            }
            *cp = ((uint32_t)(b & 0x0F) << 12) |
                  ((uint32_t)(s[1] & 0x3F) << 6) | (s[2] & 0x3Fu);
            return 3;
        }
        return 0;
    }
    {
        uint8_t lo = 0x80, hi = 0xBF;
        if (b == 0xF0)
            lo = 0x90;   /* overlong */
        else if (b == 0xF4)
            hi = 0x8F;   /* past U+10FFFF */
        if (avail >= 2) {
            if (s[1] < lo || s[1] > hi) {
                *cp = 0xFFFDu;
                return 1;
            }
            if (avail < 3)
                return 0;
            if ((s[2] & 0xC0) != 0x80) {
                *cp = 0xFFFDu;
                return 1;
            }
            if (avail < 4)
                return 0;
            if ((s[3] & 0xC0) != 0x80) {
                *cp = 0xFFFDu;
                return 1;
            }
            *cp = ((uint32_t)(b & 0x07) << 18) |
                  ((uint32_t)(s[1] & 0x3F) << 12) |
                  ((uint32_t)(s[2] & 0x3F) << 6) | (s[3] & 0x3Fu);
            return 4;
        }
        return 0;
    }
}

tdsp_rc tdsp_utf16le_to_utf8(const uint8_t *s, size_t len, uint8_t *dst,
                             size_t cap, size_t *used, int truncate)
{
    size_t i = 0, o = 0;
    uint32_t cp;

    if (used)
        *used = 0;
    while (i < len) {
        size_t need;
        if (!tdsp_utf16le_next(s, len, &i, &cp))
            break;
        need = cp < 0x80 ? 1u : cp < 0x800 ? 2u : cp < 0x10000 ? 3u : 4u;
        if (cap - o < need) {
            if (truncate)
                break;
            if (used)
                *used = tdsp_utf16le_to_utf8_size(s, len);
            return TDSP_TOO_SMALL;
        }
        if (need == 1) {
            dst[o++] = (uint8_t)cp;
        } else if (need == 2) {
            dst[o++] = (uint8_t)(0xC0 | (cp >> 6));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        } else if (need == 3) {
            dst[o++] = (uint8_t)(0xE0 | (cp >> 12));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        } else {
            dst[o++] = (uint8_t)(0xF0 | (cp >> 18));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 12) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | ((cp >> 6) & 0x3F));
            dst[o++] = (uint8_t)(0x80 | (cp & 0x3F));
        }
    }
    if (used)
        *used = o;
    return TDSP_OK;
}
