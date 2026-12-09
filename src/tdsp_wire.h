/* Private TDS wire constants and byte helpers. */
#ifndef TDSP_WIRE_H
#define TDSP_WIRE_H

#include <stdint.h>

enum {
    TDSP_PKT_SQL_BATCH = 0x01,
    TDSP_PKT_RPC = 0x03,
    TDSP_PKT_RESULT = 0x04,
    TDSP_PKT_ATTENTION = 0x06,
    TDSP_PKT_BULK = 0x07,
    TDSP_PKT_LOGIN7 = 0x10,
    TDSP_PKT_SSPI = 0x11,
    TDSP_PKT_PRELOGIN = 0x12
};

enum {
    TDSP_STATUS_EOM = 0x01,
    TDSP_STATUS_IGNORE = 0x02,
    TDSP_STATUS_RESET = 0x08,
    TDSP_STATUS_RESET_SKIP = 0x10
};

enum {
    TDSP_PRELOGIN_VERSION = 0x00,
    TDSP_PRELOGIN_ENCRYPTION = 0x01,
    TDSP_PRELOGIN_INSTOPT = 0x02,
    TDSP_PRELOGIN_THREADID = 0x03,
    TDSP_PRELOGIN_MARS = 0x04,
    TDSP_PRELOGIN_TERMINATOR = 0xFF
};

enum {
    TDSP_WIRE_ENCRYPT_OFF = 0x00,
    TDSP_WIRE_ENCRYPT_ON = 0x01,
    TDSP_WIRE_ENCRYPT_NOT_SUP = 0x02,
    TDSP_WIRE_ENCRYPT_REQ = 0x03
};

enum {
    TDSP_TOKEN_TVP_ROW = 0x01,
    TDSP_TOKEN_RETURN_STATUS = 0x79,
    TDSP_TOKEN_COLMETADATA = 0x81,
    TDSP_TOKEN_ORDER = 0xA9,
    TDSP_TOKEN_ERROR = 0xAA,
    TDSP_TOKEN_INFO = 0xAB,
    TDSP_TOKEN_RETURN_VALUE = 0xAC,
    TDSP_TOKEN_LOGINACK = 0xAD,
    TDSP_TOKEN_FEATUREEXTACK = 0xAE,
    TDSP_TOKEN_ROW = 0xD1,
    TDSP_TOKEN_NBCROW = 0xD2,
    TDSP_TOKEN_ENVCHANGE = 0xE3,
    TDSP_TOKEN_SSPI = 0xED,
    TDSP_TOKEN_DONE = 0xFD,
    TDSP_TOKEN_DONE_PROC = 0xFE,
    TDSP_TOKEN_DONE_IN_PROC = 0xFF
};

enum {
    TDSP_DONE_MORE = 0x0001,
    TDSP_DONE_ERR = 0x0002,
    TDSP_DONE_IN_XACT = 0x0004,
    TDSP_DONE_COUNT = 0x0010,
    TDSP_DONE_ATTN = 0x0020,
    TDSP_DONE_SRV_ERR = 0x0100
};

enum {
    TDSP_TDS_VERSION_7_4 = 0x74000004u,
    TDSP_TDS_VERSION_8_0 = 0x08000000u
};

/* [MS-TDS] 2.2.5.4 wire type codes. */
enum {
    TDSP_TY_NULL = 0x1F,
    TDSP_TY_INT1 = 0x30, TDSP_TY_BIT = 0x32, TDSP_TY_INT2 = 0x34,
    TDSP_TY_INT4 = 0x38, TDSP_TY_DATETIME4 = 0x3A, TDSP_TY_FLT4 = 0x3B,
    TDSP_TY_MONEY = 0x3C, TDSP_TY_DATETIME = 0x3D, TDSP_TY_FLT8 = 0x3E,
    TDSP_TY_MONEY4 = 0x7A, TDSP_TY_INT8 = 0x7F,
    TDSP_TY_DECIMAL_LEGACY = 0x37, TDSP_TY_NUMERIC_LEGACY = 0x3F,
    TDSP_TY_GUID = 0x24, TDSP_TY_INTN = 0x26, TDSP_TY_BITN = 0x68,
    TDSP_TY_DECIMALN = 0x6A, TDSP_TY_NUMERICN = 0x6C,
    TDSP_TY_FLTN = 0x6D, TDSP_TY_MONEYN = 0x6E, TDSP_TY_DATETIMN = 0x6F,
    TDSP_TY_DATE = 0x28, TDSP_TY_TIME = 0x29, TDSP_TY_DATETIME2 = 0x2A,
    TDSP_TY_DATETIMEOFFSET = 0x2B,
    TDSP_TY_CHAR = 0x2F, TDSP_TY_VARCHAR = 0x27,
    TDSP_TY_BINARY = 0x2D, TDSP_TY_VARBINARY = 0x25,
    TDSP_TY_BIGVARBINARY = 0xA5, TDSP_TY_BIGVARCHAR = 0xA7,
    TDSP_TY_BIGBINARY = 0xAD, TDSP_TY_BIGCHAR = 0xAF,
    TDSP_TY_NVARCHAR = 0xE7, TDSP_TY_NCHAR = 0xEF,
    TDSP_TY_XML = 0xF1, TDSP_TY_UDT = 0xF0, TDSP_TY_TVP = 0xF3,
    TDSP_TY_TEXT = 0x23, TDSP_TY_IMAGE = 0x22, TDSP_TY_NTEXT = 0x63,
    TDSP_TY_SSVARIANT = 0x62
};

/* How a value of a wire type is framed. `FIXED` has no length prefix. */
typedef enum {
    TDSP_WT_UNKNOWN = -1,
    TDSP_WT_NULL = 0,
    TDSP_WT_FIXED,
    TDSP_WT_VAR_BYTE,
    TDSP_WT_VAR_USHORT,
    TDSP_WT_VAR_LONG,
    TDSP_WT_VAR_USHORT_OR_PLP,
    TDSP_WT_PART_LEN,
    TDSP_WT_DATE,
    TDSP_WT_SCALED,
    TDSP_WT_DECIMAL,
    TDSP_WT_VARIANT
} tdsp_wiretype;

static inline tdsp_wiretype tdsp_wire_kind(uint8_t t, uint8_t *fixed_size)
{
    *fixed_size = 0;
    switch (t) {
    case TDSP_TY_NULL: return TDSP_WT_NULL;
    case TDSP_TY_INT1: case TDSP_TY_BIT: *fixed_size = 1; return TDSP_WT_FIXED;
    case TDSP_TY_INT2: *fixed_size = 2; return TDSP_WT_FIXED;
    case TDSP_TY_INT4: case TDSP_TY_DATETIME4: case TDSP_TY_FLT4: case TDSP_TY_MONEY4:
        *fixed_size = 4; return TDSP_WT_FIXED;
    case TDSP_TY_MONEY: case TDSP_TY_DATETIME: case TDSP_TY_FLT8: case TDSP_TY_INT8:
        *fixed_size = 8; return TDSP_WT_FIXED;
    case TDSP_TY_GUID: case TDSP_TY_INTN: case TDSP_TY_BITN: case TDSP_TY_FLTN:
    case TDSP_TY_MONEYN: case TDSP_TY_DATETIMN:
    case TDSP_TY_CHAR: case TDSP_TY_VARCHAR:
    case TDSP_TY_BINARY: case TDSP_TY_VARBINARY:
        return TDSP_WT_VAR_BYTE;
    case TDSP_TY_DECIMALN: case TDSP_TY_NUMERICN: return TDSP_WT_DECIMAL;
    case TDSP_TY_DATE: return TDSP_WT_DATE;
    case TDSP_TY_TIME: case TDSP_TY_DATETIME2: case TDSP_TY_DATETIMEOFFSET:
        return TDSP_WT_SCALED;
    case TDSP_TY_BIGVARBINARY: case TDSP_TY_BIGVARCHAR: case TDSP_TY_BIGBINARY:
    case TDSP_TY_BIGCHAR: case TDSP_TY_NVARCHAR: case TDSP_TY_NCHAR:
        return TDSP_WT_VAR_USHORT_OR_PLP;
    case TDSP_TY_XML: case TDSP_TY_UDT: return TDSP_WT_PART_LEN;
    case TDSP_TY_TEXT: case TDSP_TY_IMAGE: case TDSP_TY_NTEXT:
        return TDSP_WT_VAR_LONG;
    case TDSP_TY_SSVARIANT: return TDSP_WT_VARIANT;
    default: return TDSP_WT_UNKNOWN;
    }
}

static inline int tdsp_type_has_collation(uint8_t t)
{
    switch (t) {
    case TDSP_TY_BIGCHAR: case TDSP_TY_BIGVARCHAR: case TDSP_TY_TEXT:
    case TDSP_TY_NTEXT: case TDSP_TY_NCHAR: case TDSP_TY_NVARCHAR:
        return 1;
    default:
        return 0;
    }
}

static inline int tdsp_type_has_text_pointer(uint8_t t)
{
    return t == TDSP_TY_TEXT || t == TDSP_TY_NTEXT || t == TDSP_TY_IMAGE;
}

static inline int tdsp_type_is_char_binary(uint8_t t)
{
    return t == TDSP_TY_CHAR || t == TDSP_TY_VARCHAR ||
           t == TDSP_TY_BINARY || t == TDSP_TY_VARBINARY;
}

/* Width of a time(n)/datetime2(n)/datetimeoffset(n) value by scale. */
static inline uint32_t tdsp_scaled_value_len(uint8_t t, uint8_t scale)
{
    uint32_t tb = scale <= 2 ? 3u : scale <= 4 ? 4u : 5u;
    switch (t) {
    case TDSP_TY_DATE: return 3;
    case TDSP_TY_TIME: return tb;
    case TDSP_TY_DATETIME2: return tb + 3;
    case TDSP_TY_DATETIMEOFFSET: return tb + 3 + 2;
    default: return 0;
    }
}

static inline uint16_t tdsp_get_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static inline uint32_t tdsp_get_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

static inline uint16_t tdsp_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[1] << 8 | p[0]);
}

static inline uint32_t tdsp_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t tdsp_get_le64(const uint8_t *p)
{
    return (uint64_t)tdsp_get_le32(p) |
           (uint64_t)tdsp_get_le32(p + 4) << 32;
}

static inline void tdsp_put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline void tdsp_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void tdsp_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void tdsp_put_le64(uint8_t *p, uint64_t v)
{
    tdsp_put_le32(p, (uint32_t)v);
    tdsp_put_le32(p + 4, (uint32_t)(v >> 32));
}

#endif
