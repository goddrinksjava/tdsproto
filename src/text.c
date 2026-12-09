/* Inline text transcoding: UTF-16LE <-> UTF-8, same-encoding copies. */
#include "tdsp_internal.h"

static int core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static tdsp_rc text_copy(const void *src, uint32_t len, void *dst, size_t cap,
                         size_t *used)
{
    if (used != NULL)
        *used = 0;
    if (src == NULL && len != 0)
        return TDSP_ERR;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    if (cap < len) {
        if (used != NULL)
            *used = len;
        return TDSP_TOO_SMALL;
    }
    if (len != 0)
        memcpy(dst, src, len);
    if (used != NULL)
        *used = len;
    return TDSP_OK;
}

static tdsp_rc text_to(int target, uint8_t encoding, uint16_t codepage,
                        const void *src, uint32_t len, void *dst, size_t cap,
                        size_t *used)
{
    if (used != NULL)
        *used = 0;
    if (src == NULL && len != 0)
        return TDSP_ERR;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    if (encoding == TDSP_ENC_BINARY)
        return TDSP_NOT_TEXT;
    if (encoding == TDSP_ENC_CODEPAGE && codepage == 65001)
        encoding = TDSP_ENC_UTF8;   /* fUTF8 named through a code-page caller */
    if (encoding == TDSP_ENC_CODEPAGE) {
        if (codepage == 0 || !tdsp_codepage_supported(codepage))
            return TDSP_ENCODING;
        if (target == TDSP_ENC_UTF8)
            return tdsp_cp_to_utf8(codepage, (const uint8_t *)src, len,
                                   (uint8_t *)dst, cap, used);
        return tdsp_cp_to_utf16(codepage, (const uint8_t *)src, len,
                                (uint8_t *)dst, cap, used);
    }
    if (target == TDSP_ENC_UTF8) {
        if (encoding == TDSP_ENC_UTF8)
            return text_copy(src, len, dst, cap, used);
        return tdsp_utf16le_to_utf8((const uint8_t *)src, len,
                                    (uint8_t *)dst, cap, used, 0);
    }
    if (encoding == TDSP_ENC_UCS2)
        return text_copy(src, len, dst, cap, used);
    return tdsp_utf8_to_utf16le((const uint8_t *)src, len, (uint8_t *)dst,
                                cap, used);
}

tdsp_rc tdsp_text_utf8(uint8_t encoding, const uint8_t collation[5],
                       const void *src, uint32_t len, char *dst, size_t cap,
                       size_t *used)
{
    uint16_t codepage = 0;
    if (encoding == TDSP_ENC_CODEPAGE && collation != NULL)
        codepage = tdsp_collation_codepage(collation);
    return text_to(TDSP_ENC_UTF8, encoding, codepage, src, len, dst, cap, used);
}

tdsp_rc tdsp_text_utf16(uint8_t encoding, const uint8_t collation[5],
                        const void *src, uint32_t len, void *dst, size_t cap,
                        size_t *used)
{
    uint16_t codepage = 0;
    if (encoding == TDSP_ENC_CODEPAGE && collation != NULL)
        codepage = tdsp_collation_codepage(collation);
    return text_to(TDSP_ENC_UCS2, encoding, codepage, src, len, dst, cap, used);
}

tdsp_rc tdsp_utf8(const tdsp_core *c, uint16_t col, const void *src,
                  uint32_t len, void *dst, size_t cap, size_t *used)
{
    if (!core_ok(c))
        return TDSP_ERR;
    return text_to(TDSP_ENC_UTF8, tdsp_col_encoding(c, col),
                   tdsp_col_codepage(c, col), src, len, dst, cap, used);
}

tdsp_rc tdsp_utf16(const tdsp_core *c, uint16_t col, const void *src,
                   uint32_t len, void *dst, size_t cap, size_t *used)
{
    if (!core_ok(c))
        return TDSP_ERR;
    return text_to(TDSP_ENC_UCS2, tdsp_col_encoding(c, col),
                   tdsp_col_codepage(c, col), src, len, dst, cap, used);
}
