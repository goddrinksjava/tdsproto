/* sql_variant decoding: the envelope after the outer 4-byte length. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static uint64_t vle64(const uint8_t *p)
{
    return (uint64_t)tdsp_get_le32(p) |
           (uint64_t)tdsp_get_le32(p + 4) << 32;
}

static int base_is_text(uint8_t t)
{
    return t == TDSP_TY_CHAR || t == TDSP_TY_VARCHAR ||
           t == TDSP_TY_NCHAR || t == TDSP_TY_NVARCHAR ||
           t == TDSP_TY_BIGCHAR || t == TDSP_TY_BIGVARCHAR;
}

static int base_is_binary(uint8_t t)
{
    return t == TDSP_TY_BINARY || t == TDSP_TY_VARBINARY ||
           t == TDSP_TY_BIGBINARY || t == TDSP_TY_BIGVARBINARY;
}

static uint8_t text_encoding(uint8_t base, const uint8_t coll[5])
{
    if (base == TDSP_TY_NCHAR || base == TDSP_TY_NVARCHAR)
        return TDSP_ENC_UCS2;
    if ((coll[0] | coll[1] | coll[2] | coll[3] | coll[4]) == 0)
        return TDSP_ENC_BINARY;
    if ((coll[2] & 0x04u) != 0)          /* fUTF8 lives in ColFlags bit 6 */
        return TDSP_ENC_UTF8;
    return TDSP_ENC_CODEPAGE;
}

tdsp_rc tdsp_sql_variant_decode(const void *src, uint32_t len,
                                tdsp_sql_variant *out, uint8_t *encoding)
{
    const uint8_t *b = (const uint8_t *)src;
    uint8_t base, prop_len;
    const uint8_t *props, *data;
    uint32_t dlen;
    uint8_t scale = 0, precision = 0;
    uint16_t max_len = 0;
    uint8_t coll[5] = {0, 0, 0, 0, 0};
    struct tdsp_col col;
    tdsp_cellres res;
    int n;

    if (out == NULL)
        return TDSP_ERR;
    if (encoding != NULL)
        *encoding = TDSP_ENC_BINARY;
    memset(out, 0, sizeof *out);
    if (b == NULL || len < 2)
        return TDSP_ERR;

    base = b[0];
    prop_len = b[1];
    if ((uint32_t)prop_len + 2u > len)
        return TDSP_ERR;
    props = b + 2;
    data = b + 2 + prop_len;
    dlen = len - 2u - prop_len;

    switch (base) {
    case TDSP_TY_DECIMALN:
    case TDSP_TY_NUMERICN:
        if (prop_len != 2)
            return TDSP_ERR;
        precision = props[0];
        scale = props[1];
        if (precision < 1 || precision > 38 || scale > precision)
            return TDSP_ERR;
        out->value.kind = TDSP_K_DECIMAL;
        break;
    case TDSP_TY_TIME:
    case TDSP_TY_DATETIME2:
    case TDSP_TY_DATETIMEOFFSET:
        if (prop_len != 1)
            return TDSP_ERR;
        scale = props[0];
        if (scale > 7)
            return TDSP_ERR;
        break;
    case TDSP_TY_CHAR:
    case TDSP_TY_VARCHAR:
    case TDSP_TY_NCHAR:
    case TDSP_TY_NVARCHAR:
    case TDSP_TY_BIGCHAR:
    case TDSP_TY_BIGVARCHAR:
        if (prop_len != 7)
            return TDSP_ERR;
        memcpy(coll, props, 5);
        max_len = tdsp_get_le16(props + 5);
        break;
    case TDSP_TY_BINARY:
    case TDSP_TY_VARBINARY:
    case TDSP_TY_BIGBINARY:
    case TDSP_TY_BIGVARBINARY:
        if (prop_len != 2)
            return TDSP_ERR;
        max_len = tdsp_get_le16(props);
        break;
    default:
        if (prop_len != 0)
            return TDSP_ERR;
        break;
    }

    out->value.precision = precision;
    out->value.scale = scale;
    out->value.max_len = max_len;
    memcpy(out->collation, coll, 5);

    if (base_is_text(base)) {
        out->value.kind = TDSP_K_NVARCHAR;
        out->value.v.ptr = data;
        out->value.len = dlen;
        if (encoding != NULL)
            *encoding = text_encoding(base, coll);
        return TDSP_OK;
    }
    if (base_is_binary(base)) {
        out->value.kind = TDSP_K_VARBINARY;
        out->value.v.ptr = data;
        out->value.len = dlen;
        return TDSP_OK;
    }

    memset(&col, 0, sizeof col);
    col.tds_type = base;

    switch (base) {
    case TDSP_TY_BIT:
        if (dlen != 1) return TDSP_ERR;
        out->value.kind = TDSP_K_BIT;
        out->value.v.u8 = data[0] != 0;
        return TDSP_OK;
    case TDSP_TY_INT1:
        if (dlen != 1) return TDSP_ERR;
        out->value.kind = TDSP_K_TINYINT;
        out->value.v.u8 = data[0];
        return TDSP_OK;
    case TDSP_TY_INT2:
        if (dlen != 2) return TDSP_ERR;
        out->value.kind = TDSP_K_SMALLINT;
        out->value.v.i16 = (int16_t)tdsp_get_le16(data);
        return TDSP_OK;
    case TDSP_TY_INT4:
        if (dlen != 4) return TDSP_ERR;
        out->value.kind = TDSP_K_INT;
        out->value.v.i32 = (int32_t)tdsp_get_le32(data);
        return TDSP_OK;
    case TDSP_TY_INT8:
        if (dlen != 8) return TDSP_ERR;
        out->value.kind = TDSP_K_BIGINT;
        out->value.v.i64 = (int64_t)vle64(data);
        return TDSP_OK;
    case TDSP_TY_FLT4:
        if (dlen != 4) return TDSP_ERR;
        out->value.kind = TDSP_K_REAL;
        memcpy(&out->value.v.f32, data, 4);
        return TDSP_OK;
    case TDSP_TY_FLT8:
        if (dlen != 8) return TDSP_ERR;
        out->value.kind = TDSP_K_FLOAT;
        memcpy(&out->value.v.f64, data, 8);
        return TDSP_OK;
    case TDSP_TY_MONEY4:
        if (dlen != 4) return TDSP_ERR;
        out->value.kind = TDSP_K_MONEY;
        out->value.v.i64 = (int64_t)(int32_t)tdsp_get_le32(data);
        return TDSP_OK;
    case TDSP_TY_MONEY:
        if (dlen != 8) return TDSP_ERR;
        out->value.kind = TDSP_K_MONEY;
        out->value.v.i64 = (int64_t)(int32_t)tdsp_get_le32(data) * 0x100000000ll +
                           (int64_t)tdsp_get_le32(data + 4);
        return TDSP_OK;
    case TDSP_TY_DECIMALN:
    case TDSP_TY_NUMERICN: {
        uint64_t lo, hi;
        if (dlen != 17 || data[0] > 1)
            return TDSP_ERR;
        lo = vle64(data + 1);
        hi = vle64(data + 9);
        if (data[0] == 0) {
            lo = ~lo;
            hi = ~hi;
            lo += 1;
            if (lo == 0)
                hi += 1;
        }
        out->value.kind = TDSP_K_DECIMAL;
        out->value.v.dec.lo = lo;
        out->value.v.dec.hi = hi;
        return TDSP_OK;
    }
    case TDSP_TY_GUID:
        if (dlen != 16) return TDSP_ERR;
        col.tds_type = TDSP_TY_GUID;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 16) return TDSP_ERR;
        out->value.kind = TDSP_K_UNIQUEIDENTIFIER;
        memcpy(out->value.v.uuid, res.cell, 16);
        return TDSP_OK;
    case TDSP_TY_DATE:
        col.tds_type = TDSP_TY_DATE;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 4) return TDSP_ERR;
        out->value.kind = TDSP_K_DATE;
        memcpy(&out->value.v.date, res.cell, 4);
        return TDSP_OK;
    case TDSP_TY_TIME:
        col.tds_type = TDSP_TY_TIME;
        col.scale = scale;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 8) return TDSP_ERR;
        out->value.kind = TDSP_K_TIME;
        memcpy(&out->value.v.time, res.cell, 8);
        return TDSP_OK;
    case TDSP_TY_DATETIME:
    case TDSP_TY_DATETIME4:
        col.tds_type = base;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 12) return TDSP_ERR;
        out->value.kind = TDSP_K_DATETIME2;
        memcpy(&out->value.v.dt2, res.cell, 12);
        return TDSP_OK;
    case TDSP_TY_DATETIME2:
        col.tds_type = TDSP_TY_DATETIME2;
        col.scale = scale;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 12) return TDSP_ERR;
        out->value.kind = TDSP_K_DATETIME2;
        memcpy(&out->value.v.dt2, res.cell, 12);
        return TDSP_OK;
    case TDSP_TY_DATETIMEOFFSET:
        col.tds_type = TDSP_TY_DATETIMEOFFSET;
        col.scale = scale;
        n = tdsp_decode_value(&col, data, dlen, &res);
        if (n != 16) return TDSP_ERR;
        out->value.kind = TDSP_K_DATETIMEOFFSET;
        memcpy(&out->value.v.dto, res.cell, 16);
        return TDSP_OK;
    default:
        return TDSP_ERR;
    }
}
