/* RPC requests: one procedure call, framed straight into `out`.
 *
 * [MS-TDS] 2.2.6.6
 *
 *     RPCRequest  = ALL_HEADERS RPCReqBatch [BatchFlag]
 *     RPCReqBatch = NameLenProcID OptionFlags *ParameterData
 *     NameLenProcID = ProcName (US_VARCHAR) / (ProcIDSwitch %xFF %xFF, ProcID USHORT)
 *     ParameterData = ParamMetaData ParamLenData
 *     ParamMetaData = B_VARCHAR StatusFlags TYPE_INFO
 *
 * One RPC per message, and (as in the 4.8 sample) no trailing BatchFlag after
 * the last parameter.
 *
 * Nothing is buffered: the cursor below walks the caller's parameter list and
 * writes into whatever room the current packet has. A fixed piece is small and
 * regenerated when it spills; a text value is transcoded a code point at a
 * time; a streamed value is one PLP chunk per supplied chunk. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

#define RP_UNKNOWN_PLP 0xFFFFFFFFFFFFFFFEull
#define RP_NULL_PLP    0xFFFFFFFFFFFFFFFFull
#define RP_VAR_MAX     8009u

enum {
    RP_ST_ALL = 0,
    RP_ST_PROC_SWITCH,
    RP_ST_PROC_ID,
    RP_ST_PROC_LEN,
    RP_ST_PROC_TEXT,
    RP_ST_OPTIONS,
    RP_ST_PARAM,
    RP_ST_NAME_LEN,
    RP_ST_NAME_TEXT,
    RP_ST_STATUS,
    RP_ST_TYPE,
    RP_ST_TYPE_BCOUNT,
    RP_ST_TYPE_BTEXT,
    RP_ST_VALUE,
    RP_ST_NEXT,
    RP_ST_DONE
};

enum {
    RP_VM_FIXED = 0,
    RP_VM_TEXT,
    RP_VM_RAW,
    RP_VM_PLP_TEXT_KNOWN,
    RP_VM_PLP_RAW_KNOWN,
    RP_VM_PLP_TEXT_STREAM,
    RP_VM_PLP_RAW_STREAM,
    RP_VM_VARIANT_FIXED,
    RP_VM_VARIANT_TEXT,
    RP_VM_VARIANT_RAW
};

enum {
    RP_VS_START = 0,
    RP_VS_PREFIX,
    RP_VS_TEXT,
    RP_VS_RAW,
    RP_VS_CHUNK_LEN,
    RP_VS_CHUNK_DATA,
    RP_VS_END,
    RP_VS_DONE
};

/* TVP body: the metadata block, then one token per row, then TVP_END. */
enum {
    TB_ST_COUNT = 0,
    TB_ST_COL,
    TB_ST_COL_UDT_LEN,
    TB_ST_COL_UDT_TEXT,
    TB_ST_ENDMETA,
    TB_ST_ROW_TOKEN,
    TB_ST_CELL,
    TB_ST_END,
    TB_ST_DONE
};

/* One cell: its fixed prefix, then its data if it has any, then the PLP
   terminator when the column is MAX. */
enum {
    TC_START = 0,
    TC_PREFIX,
    TC_TEXT,
    TC_RAW,
    TC_END,
    TC_DONE
};

static int core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static const struct tdsp_param *param_at(const tdsp_core *c, uint32_t i)
{
    return tdsp_params_at_raw(c->rp_params, i);
}

/* ------------------------------------------------------------- fixed values */

static uint64_t pow10u(uint8_t s)
{
    uint64_t v = 1;
    while (s--)
        v *= 10;
    return v;
}

static uint32_t magnitude_width(uint8_t precision)
{
    if (precision <= 9) return 4;
    if (precision <= 19) return 8;
    if (precision <= 28) return 12;
    return 16;
}

static int64_t floor_div(int64_t a, int64_t b)
{
    int64_t q = a / b;
    if ((a % b) != 0 && ((a < 0) != (b < 0)))
        q--;
    return q;
}

/* Howard Hinnant's days_from_civil: days since 1970-01-01. */
static int64_t days_from_civil(int year, int month, int day)
{
    int64_t y = (int64_t)year - (month <= 2);
    int64_t era = floor_div(y, 400);
    int64_t yoe = y - era * 400;
    int64_t m = (int64_t)month + (month > 2 ? -3 : 9);
    int64_t doy = (153 * m + 2) / 5 + (int64_t)day - 1;
    int64_t doe = yoe * 365 + floor_div(yoe, 4) - floor_div(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

static int leap(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

static int valid_date(int y, int m, int d)
{
    static const uint8_t mdays[13] = {
        0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    int dim;
    if (y < 1 || y > 9999 || m < 1 || m > 12 || d < 1)
        return 0;
    dim = mdays[m] + (m == 2 && leap(y));
    return d <= dim;
}

/* Days since 0001-01-01, the number a date value carries. */
static int enc_date(const tdsp_date *d, uint8_t out[3])
{
    int64_t days;
    if (!valid_date(d->year, d->month, d->day))
        return 0;
    days = days_from_civil(d->year, d->month, d->day) + 719162;
    if (days < 0 || days > 3652058)
        return 0;
    out[0] = (uint8_t)days;
    out[1] = (uint8_t)(days >> 8);
    out[2] = (uint8_t)(days >> 16);
    return 1;
}

/* 10^-scale seconds since midnight, and its width. */
static int enc_time(const tdsp_time *t, uint8_t scale, uint8_t *out,
                    uint32_t *n)
{
    uint64_t p, units;
    uint32_t i, width;
    if (scale > 7 || t->seconds >= 86400u || t->fraction >= 10000000u)
        return 0;
    p = pow10u(scale);
    units = (uint64_t)t->seconds * p + t->fraction / (10000000u / p);
    width = scale <= 2 ? 3u : scale <= 4 ? 4u : 5u;
    for (i = 0; i < width; i++)
        out[i] = (uint8_t)(units >> (8 * i));
    *n = width;
    return 1;
}

/* datetime2: time(n) then date. */
static int enc_dt2(const tdsp_datetime2 *v, uint8_t scale, uint8_t *out,
                   uint32_t *n)
{
    uint32_t tw;
    if (!enc_time(&v->time, scale, out, &tw))
        return 0;
    if (!enc_date(&v->date, out + tw))
        return 0;
    *n = tw + 3;
    return 1;
}

/* datetimeoffset: datetime2(n) then the signed offset. */
static int enc_dto(const tdsp_datetimeoffset *v, uint8_t scale, uint8_t *out,
                   uint32_t *n)
{
    uint32_t w;
    int16_t off = (int16_t)v->offset_minutes;
    if (off < -840 || off > 840)
        return 0;
    if (!enc_dt2(&v->utc, scale, out, &w))
        return 0;
    tdsp_put_le16(out + w, (uint16_t)off);
    *n = w + 2;
    return 1;
}

/* decimal/numeric: sign byte then the little-endian magnitude. tdsp_decimal is
   two's complement, so a negative value is negated first. `force16` is the
   sql_variant's fixed 16-byte magnitude. */
static int enc_decimal(const tdsp_decimal *d, uint8_t precision, uint8_t scale,
                       int force16, uint8_t *out, uint32_t *n)
{
    uint64_t hi, lo;
    uint32_t width, i;
    int neg;

    if (precision < 1 || precision > 38 || scale > precision)
        return 0;
    width = force16 ? 16u : magnitude_width(precision);
    hi = d->hi;
    lo = d->lo;
    neg = (hi >> 63) != 0;
    if (neg) {
        lo = ~lo;
        hi = ~hi;
        lo += 1;
        if (lo == 0)
            hi += 1;
    }
    for (i = width; i < 16; i++) {
        uint8_t byte = i < 8 ? (uint8_t)(lo >> (8 * i))
                             : (uint8_t)(hi >> (8 * (i - 8)));
        if (byte != 0)
            return 0;               /* does not fit the declared precision */
    }
    out[0] = (uint8_t)(neg ? 0 : 1);
    for (i = 0; i < width; i++)
        out[1 + i] = i < 8 ? (uint8_t)(lo >> (8 * i))
                           : (uint8_t)(hi >> (8 * (i - 8)));
    *n = width + 1;
    return 1;
}

/* ------------------------------------------------------- value descriptions */

/* UTF-16 units for a non-streamed text value; (uint32_t)-1 when not UTF-8. */
static uint32_t text_units(const uint8_t *s, uint32_t len)
{
    size_t n = tdsp_utf16_units(s, len);
    if (n == (size_t)-1)
        return (uint32_t)-1;
    return (uint32_t)n;
}

/* The wire maximum NVARCHAR declares, in bytes. */
static int nvarchar_max_bytes(const tdsp_core *c, const tdsp_param *p,
                              uint32_t units, uint16_t *max_bytes)
{
    uint32_t chars;
    (void)c;
    if (p->flags & TDSP_PARAM_STREAM) {
        *max_bytes = 0xFFFF;
        return 1;
    }
    if (p->max_len != 0) {
        chars = p->max_len;
    } else if (p->flags & TDSP_PARAM_NULL) {
        return 0;                   /* a NULL has no value to derive from */
    } else {
        chars = units > 4000 ? 0xFFFFu : (units ? units : 1u);
    }
    *max_bytes = chars == 0xFFFF ? 0xFFFF : (uint16_t)(chars * 2);
    return 1;
}

static int varbinary_max_bytes(const tdsp_param *p, uint16_t *max_bytes)
{
    uint32_t bytes;
    if (p->flags & TDSP_PARAM_STREAM) {
        *max_bytes = 0xFFFF;
        return 1;
    }
    if (p->max_len != 0) {
        bytes = p->max_len;
    } else if (p->flags & TDSP_PARAM_NULL) {
        return 0;
    } else {
        bytes = p->len > 8000 ? 0xFFFFu : (p->len ? p->len : 1u);
    }
    *max_bytes = (uint16_t)bytes;
    return 1;
}

/* Build the fixed TYPE_INFO of a non-UDT parameter. */
static int build_type_info(const tdsp_core *c, const tdsp_param *p,
                           uint8_t *b, uint32_t *len)
{
    uint32_t units = 0;
    uint16_t max_bytes = 0;

    switch (p->kind) {
    case TDSP_K_BIT:
        b[0] = TDSP_TY_BITN; b[1] = 1; *len = 2; return 1;
    case TDSP_K_TINYINT:
        b[0] = TDSP_TY_INTN; b[1] = 1; *len = 2; return 1;
    case TDSP_K_SMALLINT:
        b[0] = TDSP_TY_INTN; b[1] = 2; *len = 2; return 1;
    case TDSP_K_INT:
        b[0] = TDSP_TY_INTN; b[1] = 4; *len = 2; return 1;
    case TDSP_K_BIGINT:
        b[0] = TDSP_TY_INTN; b[1] = 8; *len = 2; return 1;
    case TDSP_K_REAL:
        b[0] = TDSP_TY_FLTN; b[1] = 4; *len = 2; return 1;
    case TDSP_K_FLOAT:
        b[0] = TDSP_TY_FLTN; b[1] = 8; *len = 2; return 1;
    case TDSP_K_MONEY:
        b[0] = TDSP_TY_MONEYN; b[1] = 8; *len = 2; return 1;
    case TDSP_K_UNIQUEIDENTIFIER:
        b[0] = TDSP_TY_GUID; b[1] = 16; *len = 2; return 1;
    case TDSP_K_DECIMAL:
        b[0] = TDSP_TY_DECIMALN;
        b[1] = (uint8_t)(magnitude_width(p->precision) + 1);
        b[2] = p->precision;
        b[3] = p->scale;
        *len = 4;
        return 1;
    case TDSP_K_DATE:
        b[0] = TDSP_TY_DATE; b[1] = 3; *len = 2; return 1;
    case TDSP_K_TIME:
        b[0] = TDSP_TY_TIME; b[1] = p->scale; *len = 2; return 1;
    case TDSP_K_DATETIME2:
        b[0] = TDSP_TY_DATETIME2; b[1] = p->scale; *len = 2; return 1;
    case TDSP_K_DATETIMEOFFSET:
        b[0] = TDSP_TY_DATETIMEOFFSET; b[1] = p->scale; *len = 2; return 1;
    case TDSP_K_NVARCHAR:
        if (!(p->flags & TDSP_PARAM_NULL))
            units = text_units(p->ptr, p->len);
        if (!nvarchar_max_bytes(c, p, units, &max_bytes))
            return 0;
        b[0] = TDSP_TY_NVARCHAR;
        tdsp_put_le16(b + 1, max_bytes);
        memcpy(b + 3, c->session_collation, 5);
        *len = 8;
        return 1;
    case TDSP_K_VARBINARY:
        if (!varbinary_max_bytes(p, &max_bytes))
            return 0;
        b[0] = TDSP_TY_BIGVARBINARY;
        tdsp_put_le16(b + 1, max_bytes);
        *len = 3;
        return 1;
    case TDSP_K_XML:
        b[0] = TDSP_TY_XML; b[1] = 0; *len = 2; return 1;
    case TDSP_K_SQL_VARIANT:
        b[0] = TDSP_TY_SSVARIANT;
        tdsp_put_le32(b + 1, RP_VAR_MAX);
        *len = 5;
        return 1;
    default:
        return 0;
    }
}

/* A fixed-size value's TYPE_VARBYTE, without the length for DATE. */
static int build_fixed_value(const tdsp_param *p, uint8_t *b, uint32_t *len)
{
    uint32_t n;

    switch (p->kind) {
    case TDSP_K_BIT:
        b[0] = 1; b[1] = (uint8_t)(p->v.u8 != 0); *len = 2; return 1;
    case TDSP_K_TINYINT:
        b[0] = 1; b[1] = p->v.u8; *len = 2; return 1;
    case TDSP_K_SMALLINT: {
        int16_t v = p->v.i16;
        b[0] = 2; tdsp_put_le16(b + 1, (uint16_t)v); *len = 3; return 1;
    }
    case TDSP_K_INT:
        b[0] = 4; tdsp_put_le32(b + 1, (uint32_t)p->v.i32); *len = 5; return 1;
    case TDSP_K_BIGINT:
        b[0] = 8; tdsp_put_le64(b + 1, (uint64_t)p->v.i64); *len = 9; return 1;
    case TDSP_K_REAL: {
        uint32_t u;
        memcpy(&u, &p->v.f32, 4);
        b[0] = 4; tdsp_put_le32(b + 1, u); *len = 5; return 1;
    }
    case TDSP_K_FLOAT: {
        uint64_t u;
        memcpy(&u, &p->v.f64, 8);
        b[0] = 8; tdsp_put_le64(b + 1, u); *len = 9; return 1;
    }
    case TDSP_K_MONEY: {
        uint64_t u = (uint64_t)p->v.i64;
        b[0] = 8;
        tdsp_put_le32(b + 1, (uint32_t)(u >> 32));
        tdsp_put_le32(b + 5, (uint32_t)u);
        *len = 9;
        return 1;
    }
    case TDSP_K_UNIQUEIDENTIFIER: {
        const uint8_t *u = p->v.uuid;
        b[0] = 16;
        b[1] = u[3]; b[2] = u[2]; b[3] = u[1]; b[4] = u[0];
        b[5] = u[5]; b[6] = u[4]; b[7] = u[7]; b[8] = u[6];
        memcpy(b + 9, u + 8, 8);
        *len = 17;
        return 1;
    }
    case TDSP_K_DECIMAL:
        if (!enc_decimal(&p->v.dec, p->precision, p->scale, 0, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATE:
        *len = 3;
        return enc_date(&p->v.date, b);      /* no length: TYPE_INFO has it */
    case TDSP_K_TIME:
        if (!enc_time(&p->v.time, p->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATETIME2:
        if (!enc_dt2(&p->v.dt2, p->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATETIMEOFFSET:
        if (!enc_dto(&p->v.dto, p->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    default:
        return 0;
    }
}

/* The value's first bytes for a NULL: a length sentinel shaped by TYPE_INFO. */
static int build_null_value(const tdsp_core *c, const tdsp_param *p,
                            uint8_t *b, uint32_t *len)
{
    uint16_t max_bytes;
    uint32_t units = 0;

    switch (p->kind) {
    case TDSP_K_NVARCHAR:
        if (!nvarchar_max_bytes(c, p, units, &max_bytes))
            return 0;
        if (max_bytes == 0xFFFF) {
            tdsp_put_le64(b, RP_NULL_PLP); *len = 8;
        } else {
            tdsp_put_le16(b, 0xFFFF); *len = 2;
        }
        return 1;
    case TDSP_K_VARBINARY:
        if (!varbinary_max_bytes(p, &max_bytes))
            return 0;
        if (max_bytes == 0xFFFF) {
            tdsp_put_le64(b, RP_NULL_PLP); *len = 8;
        } else {
            tdsp_put_le16(b, 0xFFFF); *len = 2;
        }
        return 1;
    case TDSP_K_XML:
    case TDSP_K_UDT:
        tdsp_put_le64(b, RP_NULL_PLP); *len = 8; return 1;
    case TDSP_K_SQL_VARIANT:
        tdsp_put_le32(b, 0xFFFFFFFFu); *len = 4; return 1;
    default:
        b[0] = 0; *len = 1; return 1;    /* fixed kinds: length 0 */
    }
}

/* ------------------------------------------------------------ sql_variant */

static int variant_base(int32_t kind, uint8_t *base, uint8_t *prop_len)
{
    switch (kind) {
    case TDSP_K_BIT: *base = TDSP_TY_BIT; *prop_len = 0; return 1;
    case TDSP_K_TINYINT: *base = TDSP_TY_INT1; *prop_len = 0; return 1;
    case TDSP_K_SMALLINT: *base = TDSP_TY_INT2; *prop_len = 0; return 1;
    case TDSP_K_INT: *base = TDSP_TY_INT4; *prop_len = 0; return 1;
    case TDSP_K_BIGINT: *base = TDSP_TY_INT8; *prop_len = 0; return 1;
    case TDSP_K_REAL: *base = TDSP_TY_FLT4; *prop_len = 0; return 1;
    case TDSP_K_FLOAT: *base = TDSP_TY_FLT8; *prop_len = 0; return 1;
    case TDSP_K_MONEY: *base = TDSP_TY_MONEY; *prop_len = 0; return 1;
    case TDSP_K_UNIQUEIDENTIFIER: *base = TDSP_TY_GUID; *prop_len = 0; return 1;
    case TDSP_K_DATE: *base = TDSP_TY_DATE; *prop_len = 0; return 1;
    case TDSP_K_TIME: *base = TDSP_TY_TIME; *prop_len = 1; return 1;
    case TDSP_K_DATETIME2: *base = TDSP_TY_DATETIME2; *prop_len = 1; return 1;
    case TDSP_K_DATETIMEOFFSET:
        *base = TDSP_TY_DATETIMEOFFSET; *prop_len = 1; return 1;
    case TDSP_K_DECIMAL: *base = TDSP_TY_DECIMALN; *prop_len = 2; return 1;
    case TDSP_K_NVARCHAR: *base = TDSP_TY_NVARCHAR; *prop_len = 7; return 1;
    case TDSP_K_VARBINARY: *base = TDSP_TY_BIGVARBINARY; *prop_len = 2; return 1;
    default: return 0;
    }
}

/* The variant's fixed data (everything but NVARCHAR/VARBINARY). */
static int build_variant_data(const tdsp_sql_variant_value *v, uint8_t *b,
                              uint32_t *len)
{
    uint32_t n;
    switch (v->kind) {
    case TDSP_K_BIT: b[0] = (uint8_t)(v->v.u8 != 0); *len = 1; return 1;
    case TDSP_K_TINYINT: b[0] = v->v.u8; *len = 1; return 1;
    case TDSP_K_SMALLINT:
        tdsp_put_le16(b, (uint16_t)v->v.i16); *len = 2; return 1;
    case TDSP_K_INT:
        tdsp_put_le32(b, (uint32_t)v->v.i32); *len = 4; return 1;
    case TDSP_K_BIGINT:
        tdsp_put_le64(b, (uint64_t)v->v.i64); *len = 8; return 1;
    case TDSP_K_REAL: {
        memcpy(&n, &v->v.f32, 4); tdsp_put_le32(b, n); *len = 4; return 1;
    }
    case TDSP_K_FLOAT: {
        uint64_t u; memcpy(&u, &v->v.f64, 8); tdsp_put_le64(b, u); *len = 8; return 1;
    }
    case TDSP_K_MONEY: {
        uint64_t u = (uint64_t)v->v.i64;
        tdsp_put_le32(b, (uint32_t)(u >> 32));
        tdsp_put_le32(b + 4, (uint32_t)u);
        *len = 8;
        return 1;
    }
    case TDSP_K_UNIQUEIDENTIFIER: {
        const uint8_t *u = v->v.uuid;
        b[0] = u[3]; b[1] = u[2]; b[2] = u[1]; b[3] = u[0];
        b[4] = u[5]; b[5] = u[4]; b[6] = u[7]; b[7] = u[6];
        memcpy(b + 8, u + 8, 8);
        *len = 16;
        return 1;
    }
    case TDSP_K_DECIMAL:
        return enc_decimal(&v->v.dec, v->precision, v->scale, 1, b, len);
    case TDSP_K_DATE:
        *len = 3; return enc_date(&v->v.date, b);
    case TDSP_K_TIME:
        return enc_time(&v->v.time, v->scale, b, len);
    case TDSP_K_DATETIME2:
        return enc_dt2(&v->v.dt2, v->scale, b, len);
    case TDSP_K_DATETIMEOFFSET:
        return enc_dto(&v->v.dto, v->scale, b, len);
    default:
        return 0;
    }
}

/* Validate and measure one variant, and say which data path it uses. */
static int variant_prepare(const tdsp_core *c, const tdsp_param *p,
                           uint8_t *base, uint8_t props[7], uint8_t *prop_len,
                           uint32_t *data_len, uint8_t *mode)
{
    const tdsp_sql_variant *var = p->variant;
    const tdsp_sql_variant_value *v;
    uint32_t units = 0;
    uint16_t max_bytes;

    if (var == NULL)
        return 0;
    v = &var->value;
    if (!variant_base(v->kind, base, prop_len))
        return 0;
    if (v->kind == TDSP_K_NVARCHAR) {
        if (v->v.ptr == NULL && v->len != 0)
            return 0;
        units = text_units(v->v.ptr, v->len);
        if (units == (uint32_t)-1)
            return 0;
        *data_len = units * 2;
        max_bytes = v->max_len ? v->max_len : (uint16_t)(*data_len > 0xFFFF ? 0xFFFF : *data_len);
        memcpy(props, ((var->collation[0] | var->collation[1] |
                        var->collation[2] | var->collation[3] |
                        var->collation[4]) == 0) ? c->session_collation
                                                  : var->collation, 5);
        tdsp_put_le16(props + 5, max_bytes);
        *mode = RP_VM_VARIANT_TEXT;
    } else if (v->kind == TDSP_K_VARBINARY) {
        if (v->v.ptr == NULL && v->len != 0)
            return 0;
        *data_len = v->len;
        max_bytes = v->max_len ? v->max_len
                               : (uint16_t)(v->len > 0xFFFF ? 0xFFFF : v->len);
        tdsp_put_le16(props, max_bytes);
        *mode = RP_VM_VARIANT_RAW;
    } else {
        uint8_t tmp[16];
        uint32_t n = 0;
        if (!build_variant_data(v, tmp, &n))
            return 0;
        *data_len = n;
        if (*prop_len == 1)
            props[0] = v->scale;
        else if (*prop_len == 2) {
            if (v->precision < 1 || v->precision > 38 || v->scale > v->precision)
                return 0;
            props[0] = v->precision;
            props[1] = v->scale;
        }
        *mode = RP_VM_VARIANT_FIXED;
    }
    if (2 + *prop_len + *data_len > RP_VAR_MAX)
        return 0;
    return 1;
}

/* The whole variant header (and, for a fixed inner value, its data). */
static int build_variant_prefix(const tdsp_core *c, const tdsp_param *p,
                                uint8_t *b, uint32_t *len)
{
    uint8_t base = 0, props[7] = {0}, prop_len = 0, mode = 0;
    uint32_t data_len = 0, total, o;
    const tdsp_sql_variant_value *v = &p->variant->value;

    if (!variant_prepare(c, p, &base, props, &prop_len, &data_len, &mode))
        return 0;
    total = 2 + prop_len + data_len;
    tdsp_put_le32(b, total);
    b[4] = base;
    b[5] = prop_len;
    memcpy(b + 6, props, prop_len);
    o = 6u + prop_len;
    if (mode == RP_VM_VARIANT_FIXED) {
        if (!build_variant_data(v, b + o, &data_len))
            return 0;
        o += data_len;
    }
    *len = o;
    return 1;
}

/* ------------------------------------------------- table-valued parameters */

static const struct tdsp_tvp_col *tvp_col_at(const tdsp_tvp *t, uint16_t i)
{
    return (const struct tdsp_tvp_col *)((const uint8_t *)t + t->first) + i;
}

/* Row `row` of the column is NULL. */
static int tvp_null(const struct tdsp_tvp_col *col, uint32_t row)
{
    return col->nulls != NULL &&
           ((col->nulls[row >> 3] >> (row & 7)) & 1) != 0;
}

/* A type name a B_VARCHAR can carry: schema and type present and UTF-8; the
   database part may be empty (the session's current database, and the only
   legal shape for a TVP). */
static int tvp_name_ok(const tdsp_type_name *n)
{
    if (n->schema.len == 0 || n->type.len == 0)
        return 0;
    if ((n->db.len != 0 && n->db.ptr == NULL) ||
        n->schema.ptr == NULL || n->type.ptr == NULL)
        return 0;
    if ((n->db.len != 0 && !tdsp_utf8_valid(n->db.ptr, n->db.len)) ||
        !tdsp_utf8_valid(n->schema.ptr, n->schema.len) ||
        !tdsp_utf8_valid(n->type.ptr, n->type.len))
        return 0;
    return (n->db.len == 0 || tdsp_utf16_units(n->db.ptr, n->db.len) <= 255) &&
           tdsp_utf16_units(n->schema.ptr, n->schema.len) <= 255 &&
           tdsp_utf16_units(n->type.ptr, n->type.len) <= 255;
}

/* A B_VARCHAR part of a type name: schema and type are always present; a TVP's
   database part is the empty string. */
static tdsp_bytes param_type_part(const tdsp_param *p, unsigned k)
{
    if (p->kind == TDSP_K_TABLE) {
        const struct tdsp_tvp *t = p->table;
        if (k == 0)
            return (tdsp_bytes){ NULL, 0 };
        return k == 1 ? t->schema : t->type;
    }
    if (p->type == NULL)
        return (tdsp_bytes){ NULL, 0 };
    return k == 0 ? p->type->db
         : k == 1 ? p->type->schema : p->type->type;
}

static int tvp_part_ok(tdsp_bytes s)
{
    return s.ptr != NULL && s.len != 0 &&
           tdsp_utf8_valid(s.ptr, s.len) &&
           tdsp_utf16_units(s.ptr, s.len) <= 255;
}

/* Refuse a table before any packet is framed: resolve every declared maximum
   and run every check that could otherwise fail once the request is already
   partly on the wire (a text value that does not fit, invalid UTF-8, a date or
   decimal the encoder rejects). The resolved maximum is cached in the column
   descriptor so the row loop never rescans the column. */
static int table_validate(const tdsp_tvp *t)
{
    struct tdsp_tvp *mt = (struct tdsp_tvp *)(uintptr_t)t;
    struct tdsp_tvp_col *cols;
    uint32_t r, i, n, max;
    uint8_t scratch[20];

    if (t == NULL || t->magic != TDSP_TVP_MAGIC || t->ncols == 0)
        return 0;
    if (!t->type_set)
        return 0;
    if (!tvp_part_ok(t->schema) || !tvp_part_ok(t->type))
        return 0;

    cols = (struct tdsp_tvp_col *)((uint8_t *)mt + mt->first);
    for (i = 0; i < t->ncols; i++) {
        struct tdsp_tvp_col *col = &cols[i];
        const tdsp_bytes *vals;

        if (!tdsp_tvp_kind_ok(col->kind))
            return 0;
        if (col->kind == TDSP_K_UDT && !tvp_name_ok(&col->udt))
            return 0;
        if (t->nrows > 0 && col->values.u8 == NULL)
            return 0;
        if (col->nulls != NULL && !col->nullable) {
            for (r = 0; r < t->nrows; r++)
                if (tvp_null(col, r))
                    return 0;
        }

        vals = col->values.bytes;
        max = 0;
        switch (col->kind) {
        case TDSP_K_NVARCHAR:
            if (col->max_len != 0 && col->max_len != 0xFFFF &&
                (col->max_len < 1 || col->max_len > 4000))
                return 0;
            for (r = 0; r < t->nrows; r++) {
                if (tvp_null(col, r))
                    continue;
                if (vals[r].ptr == NULL && vals[r].len != 0)
                    return 0;
                n = text_units(vals[r].ptr, vals[r].len);
                if (n == (uint32_t)-1)
                    return 0;
                if (n > max)
                    max = n;
            }
            col->resolved = col->max_len != 0
                            ? col->max_len
                            : (uint16_t)(max > 4000 ? 0xFFFF
                                                   : (max ? max : 1));
            if (col->resolved != 0xFFFF && max > col->resolved)
                return 0;
            break;

        case TDSP_K_VARBINARY:
            if (col->max_len != 0 && col->max_len != 0xFFFF &&
                (col->max_len < 1 || col->max_len > 8000))
                return 0;
            for (r = 0; r < t->nrows; r++) {
                if (tvp_null(col, r))
                    continue;
                if (vals[r].ptr == NULL && vals[r].len != 0)
                    return 0;
                if (vals[r].len > max)
                    max = vals[r].len;
            }
            col->resolved = col->max_len != 0
                            ? col->max_len
                            : (uint16_t)(max > 8000 ? 0xFFFF
                                                   : (max ? max : 1));
            if (col->resolved != 0xFFFF && max > col->resolved)
                return 0;
            break;

        case TDSP_K_UDT:
            for (r = 0; r < t->nrows; r++) {
                if (tvp_null(col, r))
                    continue;
                if (vals[r].ptr == NULL && vals[r].len != 0)
                    return 0;
            }
            col->resolved = 0;
            break;

        case TDSP_K_DECIMAL:
            if (col->precision < 1 || col->precision > 38 ||
                col->scale > col->precision)
                return 0;
            for (r = 0; r < t->nrows; r++) {
                if (tvp_null(col, r))
                    continue;
                if (!enc_decimal(&col->values.dec[r], col->precision,
                                 col->scale, 0, scratch, &n))
                    return 0;
            }
            col->resolved = 0;
            break;

        case TDSP_K_DATE:
            for (r = 0; r < t->nrows; r++)
                if (!tvp_null(col, r) &&
                    !enc_date(&col->values.date[r], scratch))
                    return 0;
            col->resolved = 0;
            break;

        case TDSP_K_TIME:
            if (col->scale > 7)
                return 0;
            for (r = 0; r < t->nrows; r++)
                if (!tvp_null(col, r) &&
                    !enc_time(&col->values.time[r], col->scale, scratch, &n))
                    return 0;
            col->resolved = 0;
            break;

        case TDSP_K_DATETIME2:
            if (col->scale > 7)
                return 0;
            for (r = 0; r < t->nrows; r++)
                if (!tvp_null(col, r) &&
                    !enc_dt2(&col->values.dt2[r], col->scale, scratch, &n))
                    return 0;
            col->resolved = 0;
            break;

        case TDSP_K_DATETIMEOFFSET:
            if (col->scale > 7)
                return 0;
            for (r = 0; r < t->nrows; r++)
                if (!tvp_null(col, r) &&
                    !enc_dto(&col->values.dto[r], col->scale, scratch, &n))
                    return 0;
            col->resolved = 0;
            break;

        default:
            /* Every bit pattern is a value for the remainder. */
            col->resolved = 0;
            break;
        }
    }
    return 1;
}

/* --------------------------------------------------------------- validation */

static int validate_param(const tdsp_core *c, const tdsp_param *p)
{
    uint32_t units;
    uint16_t max_bytes = 0;
    uint8_t b[48], base = 0, props[7], prop_len = 0, mode;
    uint32_t n;

    if (p == NULL || p->magic != TDSP_PARAM_MAGIC)
        return 0;
    if (p->flags & ~(uint32_t)(TDSP_PARAM_NULL | TDSP_PARAM_OUTPUT |
                                TDSP_PARAM_STREAM))
        return 0;
    if ((p->flags & TDSP_PARAM_NULL) && (p->flags & TDSP_PARAM_STREAM))
        return 0;
    if (p->name.ptr == NULL && p->name.len != 0)
        return 0;
    if (tdsp_utf16_units(p->name.ptr, p->name.len) > 255)
        return 0;
    if ((p->flags & TDSP_PARAM_STREAM) && p->kind == TDSP_K_TABLE)
        return 0;

    switch (p->kind) {
    case TDSP_K_BIT: case TDSP_K_TINYINT: case TDSP_K_SMALLINT:
    case TDSP_K_INT: case TDSP_K_BIGINT: case TDSP_K_REAL:
    case TDSP_K_FLOAT: case TDSP_K_MONEY:
    case TDSP_K_UNIQUEIDENTIFIER: case TDSP_K_DECIMAL:
    case TDSP_K_DATE: case TDSP_K_TIME:
    case TDSP_K_DATETIME2: case TDSP_K_DATETIMEOFFSET:
        if (p->flags & TDSP_PARAM_STREAM)
            return 0;
        if (p->flags & TDSP_PARAM_NULL)
            return 1;
        return build_fixed_value(p, b, &n);
    case TDSP_K_NVARCHAR:
        if (p->ptr == NULL && p->len != 0)
            return 0;
        if (p->max_len != 0 && p->max_len != 0xFFFF &&
            (p->max_len < 1 || p->max_len > 4000))
            return 0;
        if (p->flags & TDSP_PARAM_STREAM)
            return p->max_len == 0 && p->total_set;
        if (p->flags & TDSP_PARAM_NULL)
            return p->max_len != 0;
        units = text_units(p->ptr, p->len);
        if (units == (uint32_t)-1)
            return 0;
        if (p->max_len != 0 && p->max_len != 0xFFFF && units > p->max_len)
            return 0;
        (void)nvarchar_max_bytes(c, p, units, &max_bytes);
        return 1;
    case TDSP_K_VARBINARY:
        if (p->ptr == NULL && p->len != 0)
            return 0;
        if (p->max_len != 0 && p->max_len != 0xFFFF &&
            (p->max_len < 1 || p->max_len > 8000))
            return 0;
        if (p->flags & TDSP_PARAM_STREAM)
            return p->max_len == 0 && p->total_set;
        if (p->flags & TDSP_PARAM_NULL)
            return p->max_len != 0;
        if (p->max_len != 0 && p->max_len != 0xFFFF && p->len > p->max_len)
            return 0;
        (void)varbinary_max_bytes(p, &max_bytes);
        return 1;
    case TDSP_K_XML:
        if (p->ptr == NULL && p->len != 0)
            return 0;
        if (p->flags & TDSP_PARAM_STREAM)
            return p->total_set;
        if (p->flags & TDSP_PARAM_NULL)
            return 1;
        return tdsp_utf8_valid(p->ptr, p->len);
    case TDSP_K_UDT:
        if (p->type == NULL)
            return 0;
        if (p->type->schema.len == 0 || p->type->type.len == 0)
            return 0;
        if (tdsp_utf16_units(p->type->schema.ptr, p->type->schema.len) > 255 ||
            tdsp_utf16_units(p->type->type.ptr, p->type->type.len) > 255)
            return 0;
        if (p->type->db.len != 0 &&
            tdsp_utf16_units(p->type->db.ptr, p->type->db.len) > 255)
            return 0;
        if (p->ptr == NULL && p->len != 0)
            return 0;
        if (p->flags & TDSP_PARAM_STREAM)
            return p->total_set;
        return 1;
    case TDSP_K_SQL_VARIANT:
        if (p->flags & TDSP_PARAM_STREAM)
            return 0;
        if (p->flags & TDSP_PARAM_NULL)
            return p->variant != NULL;
        return variant_prepare(c, p, &base, props, &prop_len, &n, &mode);
    case TDSP_K_TABLE:
        /* Input only: a table is never NULL and never an OUTPUT. */
        if (p->flags & (TDSP_PARAM_NULL | TDSP_PARAM_OUTPUT))
            return 0;
        return table_validate(p->table);
    default:
        return 0;
    }
}

/* --------------------------------------------------------------- public */

void tdsp_rpc_reset(tdsp_core *c)
{
    c->rp_params = NULL;
    c->rp_nparams = 0;
    c->rp_iparam = 0;
    c->rp_stage = RP_ST_ALL;
    c->rp_sub = 0;
    c->rp_mode = RP_VM_FIXED;
    c->rp_by_id = 0;
    c->rp_proc_id = 0;
    c->rp_proc = NULL;
    c->rp_proc_len = 0;
    c->rp_off = 0;
    c->rp_src = 0;
    c->rp_wire_left = 0;
    c->rp_units = 0;
    c->rp_chunk = NULL;
    c->rp_chunk_len = 0;
    c->rp_more = 0;
    c->rp_have_chunk = 0;
    c->rp_wait = 0;
    c->rp_need_param = 0;
    c->rp_total_known = 0;
    c->rp_total = 0;
    c->rp_pend_len = 0;
    c->rp_spos = 0;
    c->tb_col = 0;
    c->tb_cell = 0;
    c->tb_row = 0;
    c->tb_stage = TB_ST_COUNT;
    c->tb_sub = TC_START;
    c->tb_next = TC_DONE;
    c->tb_part = 0;
    c->tb_plp = 0;
}

static tdsp_rc rpc_start(tdsp_core *c, int by_id, uint16_t proc_id,
                         const void *proc, size_t proc_len,
                         const tdsp_params *params)
{
    uint32_t n = 0, i;

    if (!core_ok(c))
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_READY)
        return (c->phase == TDSP_PHASE_REQUEST_OUT ||
                c->phase == TDSP_PHASE_REQUEST_IN) ? TDSP_BUSY : TDSP_ERR;
    if (c->out_len != 0)
        return TDSP_BUSY;
    if (c->stream_active)
        return TDSP_BUSY;
    if (c->bk_bulk != NULL)
        return TDSP_BUSY;            /* a bulk copy owns the connection */

    if (!by_id) {
        if (proc == NULL || proc_len == 0 || proc_len > 4000)
            return TDSP_ERR;
        if (!tdsp_utf8_valid((const uint8_t *)proc, proc_len))
            return TDSP_ERR;
    }

    if (params != NULL) {
        if (params->magic != TDSP_PARAMS_MAGIC)
            return TDSP_ERR;
        n = params->nparams;
        if (n > TDSP_PARAM_MAX)
            return TDSP_ERR;
        for (i = 0; i < n; i++) {
            if (!validate_param(c, tdsp_params_at_raw(params, i)))
                return TDSP_ERR;
        }
    }

    tdsp_request_begin(c, TDSP_REQ_RPC);
    tdsp_rpc_reset(c);
    c->out_fill = 0;
    c->rp_params = params;
    c->rp_nparams = n;
    c->rp_by_id = (uint8_t)(by_id ? 1 : 0);
    c->rp_proc_id = proc_id;
    c->rp_proc = (const uint8_t *)proc;
    c->rp_proc_len = (uint32_t)proc_len;
    c->rp_stage = RP_ST_ALL;
    return TDSP_OK;
}

tdsp_rc tdsp_rpc(tdsp_core *c, const void *proc, size_t proc_len,
                 const tdsp_params *params)
{
    return rpc_start(c, 0, 0, proc, proc_len, params);
}

tdsp_rc tdsp_rpc_id(tdsp_core *c, uint16_t proc_id, const tdsp_params *params)
{
    return rpc_start(c, 1, proc_id, NULL, 0, params);
}

uint16_t tdsp_param_current(const tdsp_core *c)
{
    if (!core_ok(c) || c->phase != TDSP_PHASE_REQUEST_OUT ||
        c->req_kind != TDSP_REQ_RPC || c->rp_iparam >= c->rp_nparams)
        return 0;
    return (uint16_t)c->rp_iparam;
}

tdsp_rc tdsp_param_supply(tdsp_core *c, const void *ptr, uint32_t len,
                          int more)
{
    if (!core_ok(c))
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_REQUEST_OUT || c->req_kind != TDSP_REQ_RPC ||
        !c->rp_wait)
        return TDSP_BUSY;
    if (ptr == NULL && len != 0)
        return TDSP_ERR;
    c->rp_chunk = (const uint8_t *)ptr;
    c->rp_chunk_len = len;
    c->rp_more = (uint8_t)(more ? 1 : 0);
    c->rp_have_chunk = 1;
    c->rp_spos = 0;                 /* a new chunk starts at its first byte */
    c->rp_wait = 0;
    return TDSP_OK;
}

/* ------------------------------------------------------------- serialization */

static int emit_fixed(tdsp_core *c, uint8_t *dst, uint32_t cap, uint32_t *used,
                      const uint8_t *blob, uint32_t len)
{
    uint32_t n = len - c->rp_off;
    if (n > cap - *used)
        n = cap - *used;
    memcpy(dst + *used, blob + c->rp_off, n);
    *used += n;
    c->rp_off += n;
    if (c->rp_off == len) {
        c->rp_off = 0;
        return 1;
    }
    return 0;
}

/* UTF-8 to UTF-16LE, one code point at a time, leaving at least four bytes of
   room for the next one. `src` is validated, so a unit always consumes. */
static int emit_text(tdsp_core *c, uint8_t *dst, uint32_t cap, uint32_t *used,
                     const uint8_t *src, uint32_t len)
{
    while (c->rp_src < len) {
        uint32_t cp, consumed, n;
        consumed = tdsp_utf8_unit(src + c->rp_src, len - c->rp_src, &cp);
        if (consumed == 0)
            return 0;
        n = cp > 0xFFFF ? 4u : 2u;
        if (cap - *used < n)
            return 0;
        if (n == 2) {
            tdsp_put_le16(dst + *used, (uint16_t)cp);
        } else {
            uint32_t v = cp - 0x10000u;
            tdsp_put_le16(dst + *used, (uint16_t)(0xD800u + (v >> 10)));
            tdsp_put_le16(dst + *used + 2, (uint16_t)(0xDC00u + (v & 0x3FFu)));
        }
        *used += n;
        c->rp_src += consumed;
    }
    return 1;
}

/* One step of a streamed text value. The pending bytes of a split UTF-8
   sequence live in rp_pend; rp_spos is the position in the current chunk.
   Returns 1 with *cp when a code point was produced, 0 at the end of the
   chunk (possibly with a partial sequence parked). */
static int tx_advance(tdsp_core *c, const uint8_t *chunk, uint32_t chunk_len,
                      int final, uint32_t *cp)
{
    uint8_t tmp[4];
    uint32_t pend = c->rp_pend_len;
    uint32_t spos = c->rp_spos;
    uint32_t have = 0, consumed, take_pend, take_chunk, i;

    if (pend == 0 && spos >= chunk_len)
        return 0;

    for (i = 0; i < pend; i++)
        tmp[have++] = c->rp_pend[i];
    for (i = 0; i < chunk_len - spos && have < 4; i++)
        tmp[have++] = chunk[spos + i];

    if (have == 0)
        return 0;

    consumed = tdsp_utf8_unit(tmp, have, cp);
    if (consumed == 0) {
        if (!final) {
            memcpy(c->rp_pend, tmp, have);
            c->rp_pend_len = (uint8_t)have;
            c->rp_spos = chunk_len;
            return 0;
        }
        *cp = 0xFFFDu;
        consumed = 1;
    }

    take_pend = consumed < pend ? consumed : pend;
    take_chunk = consumed - take_pend;
    if (take_pend > 0) {
        memmove(c->rp_pend, c->rp_pend + take_pend, pend - take_pend);
        c->rp_pend_len = (uint8_t)(pend - take_pend);
    }
    if (take_chunk > 0)
        c->rp_spos = spos + take_chunk;
    return 1;
}

/* The UTF-16 byte length of one supplied chunk, without consuming it. */
static uint32_t tx_scan(tdsp_core *c, const uint8_t *chunk, uint32_t chunk_len,
                        int final)
{
    uint8_t pend[4];
    uint8_t pend_len = c->rp_pend_len;
    uint32_t spos = c->rp_spos;
    uint32_t total = 0, cp;

    memcpy(pend, c->rp_pend, pend_len);
    while (tx_advance(c, chunk, chunk_len, final, &cp))
        total += cp > 0xFFFF ? 4u : 2u;
    memcpy(c->rp_pend, pend, pend_len);
    c->rp_pend_len = pend_len;
    c->rp_spos = spos;
    return total;
}

/* Emit a streamed text chunk, exactly `*wire_left` bytes. */
static int tx_emit(tdsp_core *c, uint8_t *dst, uint32_t cap, uint32_t *used,
                   const uint8_t *chunk, uint32_t chunk_len, int final,
                   uint32_t *wire_left)
{
    while (*wire_left > 0) {
        uint8_t pend[4];
        uint8_t pend_len = c->rp_pend_len;
        uint32_t spos = c->rp_spos;
        uint32_t cp, n;

        memcpy(pend, c->rp_pend, pend_len);
        if (!tx_advance(c, chunk, chunk_len, final, &cp))
            return -1;              /* the scan and the emit disagree */
        n = cp > 0xFFFF ? 4u : 2u;
        if (cap - *used < n) {
            /* Put the unit back; the frame sends this packet and resumes. */
            memcpy(c->rp_pend, pend, pend_len);
            c->rp_pend_len = pend_len;
            c->rp_spos = spos;
            return 0;
        }
        if (n == 2) {
            tdsp_put_le16(dst + *used, (uint16_t)cp);
        } else {
            uint32_t v = cp - 0x10000u;
            tdsp_put_le16(dst + *used, (uint16_t)(0xD800u + (v >> 10)));
            tdsp_put_le16(dst + *used + 2, (uint16_t)(0xDC00u + (v & 0x3FFu)));
        }
        *used += n;
        *wire_left -= n;
    }
    return 1;
}

/* Where the current value's text/raw bytes come from. */
static void value_text_src(const tdsp_param *p, const uint8_t **src,
                           uint32_t *len)
{
    if (p->kind == TDSP_K_SQL_VARIANT) {
        *src = p->variant->value.v.ptr;
        *len = p->variant->value.len;
    } else {
        *src = p->ptr;
        *len = p->len;
    }
}

static void value_raw_src(const tdsp_param *p, const uint8_t **src,
                          uint32_t *len)
{
    if (p->kind == TDSP_K_SQL_VARIANT) {
        *src = p->variant->value.v.ptr;
        *len = p->variant->value.len;
    } else {
        *src = p->ptr;
        *len = p->len;
    }
}

/* The fixed bytes that precede the data for the current value mode. */
static int build_value_prefix(tdsp_core *c, const tdsp_param *p, uint8_t *b,
                              uint32_t *len)
{
    uint32_t total;

    switch (c->rp_mode) {
    case RP_VM_FIXED:
        if (p->flags & TDSP_PARAM_NULL)
            return build_null_value(c, p, b, len);
        return build_fixed_value(p, b, len);
    case RP_VM_TEXT:
        tdsp_put_le16(b, (uint16_t)(c->rp_units * 2));
        *len = 2;
        return 1;
    case RP_VM_RAW:
        tdsp_put_le16(b, (uint16_t)p->len);
        *len = 2;
        return 1;
    case RP_VM_PLP_TEXT_KNOWN:
        total = c->rp_units * 2;
        tdsp_put_le64(b, total);
        *len = 8;
        if (total > 0) {
            tdsp_put_le32(b + 8, total);
            *len = 12;
        }
        return 1;
    case RP_VM_PLP_RAW_KNOWN:
        total = p->len;
        tdsp_put_le64(b, total);
        *len = 8;
        if (total > 0) {
            tdsp_put_le32(b + 8, total);
            *len = 12;
        }
        return 1;
    case RP_VM_PLP_TEXT_STREAM:
    case RP_VM_PLP_RAW_STREAM:
        tdsp_put_le64(b, c->rp_total_known ? c->rp_total : RP_UNKNOWN_PLP);
        *len = 8;
        return 1;
    case RP_VM_VARIANT_FIXED:
    case RP_VM_VARIANT_TEXT:
    case RP_VM_VARIANT_RAW:
        return build_variant_prefix(c, p, b, len);
    default:
        return 0;
    }
}

/* The value state machine. Returns 0 (more room), 1 (done) or 2 (need a
   param chunk); *used may be non-zero when 2 is returned. */
static int rpc_value(tdsp_core *c, const tdsp_param *p, uint8_t *dst,
                     uint32_t cap, uint32_t *used)
{
    uint8_t b[48];
    uint32_t n, units;
    uint16_t max_bytes = 0;
    const uint8_t *src;
    uint32_t len;

    for (;;) {
        switch (c->rp_sub) {
        case RP_VS_START:
            c->rp_total_known = 0;
            c->rp_total = 0;
            if (p->flags & TDSP_PARAM_NULL) {
                c->rp_mode = RP_VM_FIXED;
                c->rp_sub = RP_VS_PREFIX;
                break;
            }
            switch (p->kind) {
            case TDSP_K_NVARCHAR:
                units = text_units(p->ptr, p->len);
                c->rp_units = units;
                if (p->flags & TDSP_PARAM_STREAM) {
                    c->rp_mode = RP_VM_PLP_TEXT_STREAM;
                    c->rp_chunk = p->ptr;
                    c->rp_chunk_len = p->len;
                    c->rp_more = 1;
                    c->rp_have_chunk = 1;
                    c->rp_pend_len = 0;
                    c->rp_spos = 0;
                    c->rp_total_known = p->total_set;
                    c->rp_total = p->total * 2;   /* characters -> UTF-16 bytes */
                } else {
                    (void)nvarchar_max_bytes(c, p, units, &max_bytes);
                    c->rp_mode = max_bytes == 0xFFFF ? RP_VM_PLP_TEXT_KNOWN
                                                     : RP_VM_TEXT;
                    if (c->rp_mode == RP_VM_PLP_TEXT_KNOWN)
                        c->rp_units = units;
                }
                c->rp_sub = RP_VS_PREFIX;
                break;
            case TDSP_K_VARBINARY:
                if (p->flags & TDSP_PARAM_STREAM) {
                    c->rp_mode = RP_VM_PLP_RAW_STREAM;
                    c->rp_chunk = p->ptr;
                    c->rp_chunk_len = p->len;
                    c->rp_more = 1;
                    c->rp_have_chunk = 1;
                    c->rp_total_known = p->total_set;
                    c->rp_total = p->total;
                } else {
                    (void)varbinary_max_bytes(p, &max_bytes);
                    c->rp_mode = max_bytes == 0xFFFF ? RP_VM_PLP_RAW_KNOWN
                                                     : RP_VM_RAW;
                }
                c->rp_sub = RP_VS_PREFIX;
                break;
            case TDSP_K_XML:
                units = text_units(p->ptr, p->len);
                c->rp_units = units;
                if (p->flags & TDSP_PARAM_STREAM) {
                    c->rp_mode = RP_VM_PLP_TEXT_STREAM;
                    c->rp_chunk = p->ptr;
                    c->rp_chunk_len = p->len;
                    c->rp_more = 1;
                    c->rp_have_chunk = 1;
                    c->rp_pend_len = 0;
                    c->rp_spos = 0;
                    c->rp_total_known = p->total_set;
                    c->rp_total = p->total * 2;
                } else {
                    c->rp_mode = RP_VM_PLP_TEXT_KNOWN;
                }
                c->rp_sub = RP_VS_PREFIX;
                break;
            case TDSP_K_UDT:
                if (p->flags & TDSP_PARAM_STREAM) {
                    c->rp_mode = RP_VM_PLP_RAW_STREAM;
                    c->rp_chunk = p->ptr;
                    c->rp_chunk_len = p->len;
                    c->rp_more = 1;
                    c->rp_have_chunk = 1;
                    c->rp_total_known = p->total_set;
                    c->rp_total = p->total;
                } else {
                    c->rp_mode = RP_VM_PLP_RAW_KNOWN;
                }
                c->rp_sub = RP_VS_PREFIX;
                break;
            case TDSP_K_SQL_VARIANT: {
                uint8_t base, props[7], prop_len;
                uint32_t data_len;
                uint8_t mode;
                if (!variant_prepare(c, p, &base, props, &prop_len,
                                     &data_len, &mode))
                    return -1;
                c->rp_mode = mode;
                c->rp_sub = RP_VS_PREFIX;
                break;
            }
            default:
                c->rp_mode = RP_VM_FIXED;
                c->rp_sub = RP_VS_PREFIX;
                break;
            }
            break;

        case RP_VS_PREFIX:
            if (!build_value_prefix(c, p, b, &n))
                return -1;
            if (!emit_fixed(c, dst, cap, used, b, n))
                return 0;
            switch (c->rp_mode) {
            case RP_VM_FIXED:
            case RP_VM_VARIANT_FIXED:
                c->rp_sub = RP_VS_DONE;
                break;
            case RP_VM_TEXT:
            case RP_VM_PLP_TEXT_KNOWN:
            case RP_VM_VARIANT_TEXT:
                c->rp_src = 0;
                c->rp_sub = RP_VS_TEXT;
                break;
            case RP_VM_RAW:
            case RP_VM_PLP_RAW_KNOWN:
            case RP_VM_VARIANT_RAW:
                c->rp_src = 0;
                c->rp_sub = RP_VS_RAW;
                break;
            default:
                c->rp_sub = RP_VS_CHUNK_LEN;
                break;
            }
            break;

        case RP_VS_TEXT:
            value_text_src(p, &src, &len);
            if (!emit_text(c, dst, cap, used, src, len))
                return 0;
            c->rp_sub = (c->rp_mode == RP_VM_PLP_TEXT_KNOWN) ? RP_VS_END
                                                             : RP_VS_DONE;
            break;

        case RP_VS_RAW:
            value_raw_src(p, &src, &len);
            while (c->rp_src < len && *used < cap) {
                uint32_t take = len - c->rp_src;
                if (take > cap - *used)
                    take = cap - *used;
                memcpy(dst + *used, src + c->rp_src, take);
                *used += take;
                c->rp_src += take;
            }
            if (c->rp_src < len)
                return 0;
            c->rp_sub = (c->rp_mode == RP_VM_PLP_RAW_KNOWN) ? RP_VS_END
                                                            : RP_VS_DONE;
            break;

        case RP_VS_CHUNK_LEN:
            if (!c->rp_have_chunk) {
                c->rp_wait = 1;
                return 2;
            }
            if (c->rp_mode == RP_VM_PLP_TEXT_STREAM) {
                uint32_t wl = tx_scan(c, c->rp_chunk, c->rp_chunk_len,
                                      !c->rp_more);
                if (wl == 0) {
                    uint32_t cp;
                    while (tx_advance(c, c->rp_chunk, c->rp_chunk_len,
                                      !c->rp_more, &cp)) {
                        /* consumed to the end */
                    }
                    c->rp_have_chunk = 0;
                    if (!c->rp_more) {
                        c->rp_sub = RP_VS_END;
                        break;
                    }
                    break;          /* ask for the next chunk */
                }
                tdsp_put_le32(b, wl);
                if (!emit_fixed(c, dst, cap, used, b, 4))
                    return 0;
                c->rp_wire_left = wl;
            } else {
                if (c->rp_chunk_len == 0) {
                    c->rp_have_chunk = 0;
                    if (!c->rp_more) {
                        c->rp_sub = RP_VS_END;
                        break;
                    }
                    break;
                }
                tdsp_put_le32(b, c->rp_chunk_len);
                if (!emit_fixed(c, dst, cap, used, b, 4))
                    return 0;
                c->rp_wire_left = c->rp_chunk_len;
            }
            c->rp_sub = RP_VS_CHUNK_DATA;
            break;

        case RP_VS_CHUNK_DATA:
            if (c->rp_mode == RP_VM_PLP_TEXT_STREAM) {
                int r = tx_emit(c, dst, cap, used, c->rp_chunk,
                                c->rp_chunk_len, !c->rp_more,
                                &c->rp_wire_left);
                if (r == 0)
                    return 0;
                if (r < 0)
                    return -1;
            } else {
                while (c->rp_wire_left > 0 && *used < cap) {
                    uint32_t off = c->rp_chunk_len - c->rp_wire_left;
                    uint32_t take = c->rp_wire_left;
                    if (take > cap - *used)
                        take = cap - *used;
                    memcpy(dst + *used, c->rp_chunk + off, take);
                    *used += take;
                    c->rp_wire_left -= take;
                }
                if (c->rp_wire_left > 0)
                    return 0;
            }
            c->rp_have_chunk = 0;
            if (!c->rp_more) {
                c->rp_sub = RP_VS_END;
                break;
            }
            c->rp_sub = RP_VS_CHUNK_LEN;
            break;

        case RP_VS_END:
            tdsp_put_le32(b, 0);
            if (!emit_fixed(c, dst, cap, used, b, 4))
                return 0;
            c->rp_sub = RP_VS_DONE;
            break;

        default:
            return 1;
        }
    }
}

/* ------------------------------------------------- table-valued parameters */

/* A fixed-width TVP cell: its one-byte length (DATE has none) and value. */
static int tb_fixed(const struct tdsp_tvp_col *col, uint32_t row, uint8_t *b,
                    uint32_t *len)
{
    uint32_t n;

    switch (col->kind) {
    case TDSP_K_BIT:
        b[0] = 1; b[1] = (uint8_t)(col->values.u8[row] != 0); *len = 2; return 1;
    case TDSP_K_TINYINT:
        b[0] = 1; b[1] = col->values.u8[row]; *len = 2; return 1;
    case TDSP_K_SMALLINT:
        b[0] = 2; tdsp_put_le16(b + 1, (uint16_t)col->values.i16[row]);
        *len = 3; return 1;
    case TDSP_K_INT:
        b[0] = 4; tdsp_put_le32(b + 1, (uint32_t)col->values.i32[row]);
        *len = 5; return 1;
    case TDSP_K_BIGINT:
        b[0] = 8; tdsp_put_le64(b + 1, (uint64_t)col->values.i64[row]);
        *len = 9; return 1;
    case TDSP_K_REAL: {
        uint32_t u;
        float f = col->values.f32[row];
        memcpy(&u, &f, 4);
        b[0] = 4; tdsp_put_le32(b + 1, u); *len = 5; return 1;
    }
    case TDSP_K_FLOAT: {
        uint64_t u;
        double f = col->values.f64[row];
        memcpy(&u, &f, 8);
        b[0] = 8; tdsp_put_le64(b + 1, u); *len = 9; return 1;
    }
    case TDSP_K_MONEY: {
        uint64_t u = (uint64_t)col->values.i64[row];
        b[0] = 8;
        tdsp_put_le32(b + 1, (uint32_t)(u >> 32));
        tdsp_put_le32(b + 5, (uint32_t)u);
        *len = 9;
        return 1;
    }
    case TDSP_K_UNIQUEIDENTIFIER: {
        const uint8_t *u = col->values.uuid[row];
        b[0] = 16;
        b[1] = u[3]; b[2] = u[2]; b[3] = u[1]; b[4] = u[0];
        b[5] = u[5]; b[6] = u[4]; b[7] = u[7]; b[8] = u[6];
        memcpy(b + 9, u + 8, 8);
        *len = 17;
        return 1;
    }
    case TDSP_K_DECIMAL:
        if (!enc_decimal(&col->values.dec[row], col->precision, col->scale,
                         0, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATE:
        /* In a row (and a TVP row) the date carries its own length byte; only
           a parameter's TYPE_INFO names the width. */
        b[0] = 3;
        if (!enc_date(&col->values.date[row], b + 1))
            return 0;
        *len = 4;
        return 1;
    case TDSP_K_TIME:
        if (!enc_time(&col->values.time[row], col->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATETIME2:
        if (!enc_dt2(&col->values.dt2[row], col->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    case TDSP_K_DATETIMEOFFSET:
        if (!enc_dto(&col->values.dto[row], col->scale, b + 1, &n))
            return 0;
        b[0] = (uint8_t)n;
        *len = n + 1;
        return 1;
    default:
        return 0;
    }
}

/* The TYPE_INFO of one column, shared by a TVP's TVP_COLMETADATA entry and a
   bulk stream's COLMETADATA entry. */
static int tb_type_info(const tdsp_core *c, const struct tdsp_tvp_col *col,
                        uint8_t *b, uint32_t *len)
{
    uint32_t n;
    uint16_t max_bytes;

    switch (col->kind) {
    case TDSP_K_BIT:
        b[0] = TDSP_TY_BITN; b[1] = 1; n = 2; break;
    case TDSP_K_TINYINT:
        b[0] = TDSP_TY_INTN; b[1] = 1; n = 2; break;
    case TDSP_K_SMALLINT:
        b[0] = TDSP_TY_INTN; b[1] = 2; n = 2; break;
    case TDSP_K_INT:
        b[0] = TDSP_TY_INTN; b[1] = 4; n = 2; break;
    case TDSP_K_BIGINT:
        b[0] = TDSP_TY_INTN; b[1] = 8; n = 2; break;
    case TDSP_K_REAL:
        b[0] = TDSP_TY_FLTN; b[1] = 4; n = 2; break;
    case TDSP_K_FLOAT:
        b[0] = TDSP_TY_FLTN; b[1] = 8; n = 2; break;
    case TDSP_K_NVARCHAR:
        max_bytes = col->resolved == 0xFFFF
                    ? 0xFFFF : (uint16_t)(col->resolved * 2);
        b[0] = TDSP_TY_NVARCHAR;
        tdsp_put_le16(b + 1, max_bytes);
        memcpy(b + 3, c->session_collation, 5);
        n = 8;
        break;
    case TDSP_K_VARBINARY:
        b[0] = TDSP_TY_BIGVARBINARY;
        tdsp_put_le16(b + 1, col->resolved);
        n = 3;
        break;
    case TDSP_K_UNIQUEIDENTIFIER:
        b[0] = TDSP_TY_GUID; b[1] = 16; n = 2; break;
    case TDSP_K_DECIMAL:
        b[0] = TDSP_TY_DECIMALN;
        b[1] = (uint8_t)(magnitude_width(col->precision) + 1);
        b[2] = col->precision;
        b[3] = col->scale;
        n = 4;
        break;
    case TDSP_K_MONEY:
        b[0] = TDSP_TY_MONEYN; b[1] = 8; n = 2; break;
    case TDSP_K_DATE:
        b[0] = TDSP_TY_DATE; n = 1; break;   /* no length: the cell has it */
    case TDSP_K_TIME:
        b[0] = TDSP_TY_TIME; b[1] = col->scale; n = 2; break;
    case TDSP_K_DATETIME2:
        b[0] = TDSP_TY_DATETIME2; b[1] = col->scale; n = 2; break;
    case TDSP_K_DATETIMEOFFSET:
        b[0] = TDSP_TY_DATETIMEOFFSET; b[1] = col->scale; n = 2; break;
    case TDSP_K_UDT:
        b[0] = TDSP_TY_UDT; n = 1; break;
    default:
        return 0;
    }
    *len = n;
    return 1;
}

/* TVP_COLMETADATA's per-column entry up to (but not including) the UDT names:
   UserType, fNullable, TYPE_INFO. The ColName is appended for every column
   except a UDT, whose names are streamed after this block. */
static int tb_column_head(const tdsp_core *c, const struct tdsp_tvp_col *col,
                          uint8_t *b, uint32_t *len)
{
    uint32_t n;

    b[0] = b[1] = b[2] = b[3] = 0;
    tdsp_put_le16(b + 4, col->nullable ? 1 : 0);
    if (!tb_type_info(c, col, b + 6, &n))
        return 0;
    if (col->kind == TDSP_K_UDT) {
        *len = 6 + n;
    } else {
        b[6 + n] = 0;            /* ColName MUST be zero-length */
        *len = 7 + n;
    }
    return 1;
}

/* A cell's fixed prefix, and what follows it. `tb_plp` says the cell ends with
   a PLP terminator. */
static int table_prefix(tdsp_core *c, const struct tdsp_tvp_col *col,
                        uint32_t row, uint8_t *b, uint32_t *len)
{
    const tdsp_bytes *vals = col->values.bytes;

    c->tb_plp = 0;
    c->rp_src = 0;
    if (tvp_null(col, row)) {
        if (col->kind == TDSP_K_NVARCHAR || col->kind == TDSP_K_VARBINARY) {
            if (col->resolved == 0xFFFF) {
                tdsp_put_le64(b, RP_NULL_PLP); *len = 8;
            } else {
                tdsp_put_le16(b, 0xFFFF); *len = 2;
            }
        } else if (col->kind == TDSP_K_UDT) {
            tdsp_put_le64(b, RP_NULL_PLP); *len = 8;
        } else {
            b[0] = 0; *len = 1;
        }
        c->tb_next = TC_DONE;
        return 1;
    }

    switch (col->kind) {
    case TDSP_K_NVARCHAR: {
        uint32_t units = text_units(vals[row].ptr, vals[row].len);
        if (units == (uint32_t)-1)
            return 0;
        if (col->resolved == 0xFFFF) {
            tdsp_put_le64(b, RP_UNKNOWN_PLP);
            *len = 8;
            if (units > 0) {
                tdsp_put_le32(b + 8, units * 2);
                *len = 12;
            }
            c->tb_plp = 1;
        } else {
            tdsp_put_le16(b, (uint16_t)(units * 2));
            *len = 2;
        }
        c->tb_next = TC_TEXT;
        return 1;
    }
    case TDSP_K_VARBINARY:
        if (col->resolved == 0xFFFF) {
            tdsp_put_le64(b, RP_UNKNOWN_PLP);
            *len = 8;
            if (vals[row].len > 0) {
                tdsp_put_le32(b + 8, vals[row].len);
                *len = 12;
            }
            c->tb_plp = 1;
        } else {
            tdsp_put_le16(b, (uint16_t)vals[row].len);
            *len = 2;
        }
        c->tb_next = TC_RAW;
        return 1;
    case TDSP_K_UDT:
        tdsp_put_le64(b, vals[row].len);      /* the total is known */
        *len = 8;
        if (vals[row].len > 0) {
            tdsp_put_le32(b + 8, vals[row].len);
            *len = 12;
        }
        c->tb_plp = 1;
        c->tb_next = TC_RAW;
        return 1;
    default:
        if (!tb_fixed(col, row, b, len))
            return 0;
        c->tb_next = TC_DONE;
        return 1;
    }
}

/* One cell. Returns 0 (more room), 1 (done) or -1 (a value the validation
   already accepted, which cannot be produced). */
static int table_cell(tdsp_core *c, const struct tdsp_tvp_col *col,
                      uint32_t row, uint8_t *dst, uint32_t cap, uint32_t *used)
{
    const tdsp_bytes *vals = col->values.bytes;
    uint8_t b[20];
    uint32_t n;

    for (;;) {
        switch (c->tb_sub) {
        case TC_START:
            c->tb_sub = TC_PREFIX;
            /* fall through */
        case TC_PREFIX:
            if (!table_prefix(c, col, row, b, &n))
                return -1;
            if (!emit_fixed(c, dst, cap, used, b, n))
                return 0;
            c->tb_sub = c->tb_next;
            break;
        case TC_TEXT:
            if (!emit_text(c, dst, cap, used, vals[row].ptr, vals[row].len))
                return 0;
            c->tb_sub = c->tb_plp ? TC_END : TC_DONE;
            break;
        case TC_RAW:
            while (c->rp_src < vals[row].len && *used < cap) {
                uint32_t take = vals[row].len - c->rp_src;
                if (take > cap - *used)
                    take = cap - *used;
                memcpy(dst + *used, vals[row].ptr + c->rp_src, take);
                *used += take;
                c->rp_src += take;
            }
            if (c->rp_src < vals[row].len)
                return 0;
            c->tb_sub = c->tb_plp ? TC_END : TC_DONE;
            break;
        case TC_END:
            tdsp_put_le32(b, 0);
            if (!emit_fixed(c, dst, cap, used, b, 4))
                return 0;
            c->tb_sub = TC_DONE;
            break;
        default:
            return 1;
        }
    }
}

/* The whole TVP body: column count, TVP_COLMETADATA, the rows and TVP_END.
   There is no outer length; the body follows the parameter's StatusFlags. */
static int table_emit(tdsp_core *c, const tdsp_param *p, uint8_t *dst,
                      uint32_t cap, uint32_t *used)
{
    const tdsp_tvp *t = p->table;
    const struct tdsp_tvp_col *col;
    uint8_t b[20];
    uint32_t n;
    int r;

    for (;;) {
        switch (c->tb_stage) {
        case TB_ST_COUNT:
            tdsp_put_le16(b, t->ncols);
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return 0;
            c->tb_col = 0;
            c->tb_stage = TB_ST_COL;
            break;

        case TB_ST_COL:
            if (c->tb_col >= t->ncols) {
                c->tb_stage = TB_ST_ENDMETA;
                break;
            }
            col = tvp_col_at(t, c->tb_col);
            if (!tb_column_head(c, col, b, &n))
                return -1;
            if (!emit_fixed(c, dst, cap, used, b, n))
                return 0;
            if (col->kind == TDSP_K_UDT) {
                c->tb_part = 0;
                c->tb_stage = TB_ST_COL_UDT_LEN;
            } else {
                c->tb_col++;
            }
            break;

        case TB_ST_COL_UDT_LEN: {
            tdsp_bytes name;
            col = tvp_col_at(t, c->tb_col);
            name = c->tb_part == 0 ? col->udt.db
                 : c->tb_part == 1 ? col->udt.schema
                                   : col->udt.type;
            b[0] = (uint8_t)tdsp_utf16_units(name.ptr, name.len);
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return 0;
            c->rp_src = 0;
            c->tb_stage = TB_ST_COL_UDT_TEXT;
            break;
        }

        case TB_ST_COL_UDT_TEXT: {
            tdsp_bytes name;
            col = tvp_col_at(t, c->tb_col);
            name = c->tb_part == 0 ? col->udt.db
                 : c->tb_part == 1 ? col->udt.schema
                                   : col->udt.type;
            if (!emit_text(c, dst, cap, used, name.ptr, name.len))
                return 0;
            if (c->tb_part < 2) {
                c->tb_part++;
                c->tb_stage = TB_ST_COL_UDT_LEN;
            } else {
                b[0] = 0;                /* ColName MUST be zero-length */
                if (!emit_fixed(c, dst, cap, used, b, 1))
                    return 0;
                c->tb_col++;
                c->tb_stage = TB_ST_COL;
            }
            break;
        }

        case TB_ST_ENDMETA:
            b[0] = 0;
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return 0;
            c->tb_row = 0;
            c->tb_cell = 0;
            c->tb_stage = TB_ST_ROW_TOKEN;
            break;

        case TB_ST_ROW_TOKEN:
            if (c->tb_row >= t->nrows) {
                c->tb_stage = TB_ST_END;
                break;
            }
            b[0] = 1;                    /* TVP_ROW_TOKEN */
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return 0;
            c->tb_cell = 0;
            c->tb_sub = TC_START;
            c->tb_stage = TB_ST_CELL;
            break;

        case TB_ST_CELL:
            if (c->tb_cell >= t->ncols) {
                c->tb_row++;
                c->tb_stage = TB_ST_ROW_TOKEN;
                break;
            }
            col = tvp_col_at(t, c->tb_cell);
            r = table_cell(c, col, c->tb_row, dst, cap, used);
            if (r < 0)
                return -1;
            if (r == 0)
                return 0;
            c->tb_cell++;
            c->tb_sub = TC_START;
            break;

        case TB_ST_END:
            b[0] = 0;                    /* TVP_END_TOKEN */
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return 0;
            c->tb_stage = TB_ST_DONE;
            break;

        default:
            return 1;
        }
    }
}

/* ---------------------------------------------------------------- bulk copy */

static const struct tdsp_bulk_col *bulk_col_at(const struct tdsp_bulk *b,
                                               uint16_t i)
{
    return (const struct tdsp_bulk_col *)((const uint8_t *)b + b->first) + i;
}

/* COLMETADATA's entry for a bulk stream column: UserType, the read/write flags
   (fNullable included above usUpdateable), TYPE_INFO. The name follows. */
static int bk_column_head(const tdsp_core *c, const struct tdsp_tvp_col *col,
                          uint8_t *b, uint32_t *len)
{
    uint32_t n;

    b[0] = b[1] = b[2] = b[3] = 0;
    tdsp_put_le16(b + 4, col->nullable ? 0x0005 : 0x0004);
    if (!tb_type_info(c, col, b + 6, &n))
        return 0;
    *len = 6 + n;
    return 1;
}

/* No byte of the stream may be written before the chunk is known good, so the
   same checks the TVP rows get are run here, against the declared widths (a
   bulk column never derives one). */
int tdsp_bulk_validate_chunk(const struct tdsp_bulk *b, uint32_t nrows)
{
    uint16_t i;
    uint32_t r, n;
    uint8_t scratch[20];

    if (b == NULL || b->magic != TDSP_BULK_MAGIC || nrows == 0)
        return 0;
    for (i = 0; i < b->ncols; i++) {
        const struct tdsp_bulk_col *bc = bulk_col_at(b, i);
        const struct tdsp_tvp_col *col = &bc->shape;
        const tdsp_bytes *vals = col->values.bytes;

        if (!bc->set || col->kind == 0)
            return 0;
        if (col->values.u8 == NULL)
            return 0;
        for (r = 0; r < nrows; r++) {
            if (tvp_null(col, r)) {
                if (!col->nullable)
                    return 0;
                continue;
            }
            switch (col->kind) {
            case TDSP_K_NVARCHAR:
                if (vals[r].ptr == NULL && vals[r].len != 0)
                    return 0;
                n = text_units(vals[r].ptr, vals[r].len);
                if (n == (uint32_t)-1)
                    return 0;
                if (col->max_len != 0xFFFF && n > col->max_len)
                    return 0;
                break;
            case TDSP_K_VARBINARY:
                if (vals[r].ptr == NULL && vals[r].len != 0)
                    return 0;
                if (col->max_len != 0xFFFF && vals[r].len > col->max_len)
                    return 0;
                break;
            case TDSP_K_DECIMAL:
                if (!enc_decimal(&col->values.dec[r], col->precision,
                                 col->scale, 0, scratch, &n))
                    return 0;
                break;
            case TDSP_K_DATE:
                if (!enc_date(&col->values.date[r], scratch))
                    return 0;
                break;
            case TDSP_K_TIME:
                if (!enc_time(&col->values.time[r], col->scale, scratch, &n))
                    return 0;
                break;
            case TDSP_K_DATETIME2:
                if (!enc_dt2(&col->values.dt2[r], col->scale, scratch, &n))
                    return 0;
                break;
            case TDSP_K_DATETIMEOFFSET:
                if (!enc_dto(&col->values.dto[r], col->scale, scratch, &n))
                    return 0;
                break;
            default:
                break;      /* every bit pattern is a value */
            }
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ SQL text */

/* ASCII text as the UTF-16LE bytes a batch carries. The buffer is built from
   scratch on every call, so a spill needs no state. */
static uint32_t bk_put(uint8_t *p, const char *s)
{
    uint32_t n = 0;
    while (*s != 0) {
        tdsp_put_le16(p + n, (uint8_t)*s);
        n += 2;
        s++;
    }
    return n;
}

static uint32_t bk_put_u32(uint8_t *p, uint32_t v)
{
    char digits[10];
    uint32_t n = 0, i;
    do {
        digits[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    for (i = 0; i < n; i++)
        tdsp_put_le16(p + 2 * i, (uint8_t)digits[n - 1 - i]);
    return n * 2;
}

/* The type as INSERT BULK spells it. */
static uint32_t bk_type_text(const struct tdsp_tvp_col *col, uint8_t *p)
{
    uint32_t n = 0;

    switch (col->kind) {
    case TDSP_K_BIT: return bk_put(p, "bit");
    case TDSP_K_TINYINT: return bk_put(p, "tinyint");
    case TDSP_K_SMALLINT: return bk_put(p, "smallint");
    case TDSP_K_INT: return bk_put(p, "int");
    case TDSP_K_BIGINT: return bk_put(p, "bigint");
    case TDSP_K_REAL: return bk_put(p, "real");
    case TDSP_K_FLOAT: return bk_put(p, "float");
    case TDSP_K_UNIQUEIDENTIFIER: return bk_put(p, "uniqueidentifier");
    case TDSP_K_MONEY: return bk_put(p, "money");
    case TDSP_K_DATE: return bk_put(p, "date");
    case TDSP_K_NVARCHAR:
        n = bk_put(p, "nvarchar(");
        n += col->max_len == 0xFFFF ? bk_put(p + n, "max")
                                    : bk_put_u32(p + n, col->max_len);
        return n + bk_put(p + n, ")");
    case TDSP_K_VARBINARY:
        n = bk_put(p, "varbinary(");
        n += col->max_len == 0xFFFF ? bk_put(p + n, "max")
                                    : bk_put_u32(p + n, col->max_len);
        return n + bk_put(p + n, ")");
    case TDSP_K_DECIMAL:
        n = bk_put(p, "decimal(");
        n += bk_put_u32(p + n, col->precision);
        n += bk_put(p + n, ",");
        n += bk_put_u32(p + n, col->scale);
        return n + bk_put(p + n, ")");
    case TDSP_K_TIME:
        n = bk_put(p, "time(");
        n += bk_put_u32(p + n, col->scale);
        return n + bk_put(p + n, ")");
    case TDSP_K_DATETIME2:
        n = bk_put(p, "datetime2(");
        n += bk_put_u32(p + n, col->scale);
        return n + bk_put(p + n, ")");
    case TDSP_K_DATETIMEOFFSET:
        n = bk_put(p, "datetimeoffset(");
        n += bk_put_u32(p + n, col->scale);
        return n + bk_put(p + n, ")");
    default:
        return 0;
    }
}

/* UTF-8 to UTF-16LE with an identifier's `]` doubled, leaving room for the
   largest unit. */
static int emit_quoted_text(tdsp_core *c, uint8_t *dst, uint32_t cap,
                            uint32_t *used, const uint8_t *src, uint32_t len)
{
    while (c->rp_src < len) {
        uint32_t cp, consumed, n;
        consumed = tdsp_utf8_unit(src + c->rp_src, len - c->rp_src, &cp);
        if (consumed == 0)
            return -1;
        n = cp == ']' ? 4u : cp > 0xFFFF ? 4u : 2u;
        if (cap - *used < n)
            return 0;
        if (cp == ']') {
            tdsp_put_le16(dst + *used, ']');
            tdsp_put_le16(dst + *used + 2, ']');
        } else if (cp > 0xFFFF) {
            uint32_t v = cp - 0x10000u;
            tdsp_put_le16(dst + *used, (uint16_t)(0xD800u + (v >> 10)));
            tdsp_put_le16(dst + *used + 2, (uint16_t)(0xDC00u + (v & 0x3FFu)));
        } else {
            tdsp_put_le16(dst + *used, (uint16_t)cp);
        }
        *used += n;
        c->rp_src += consumed;
    }
    return 1;
}

/* One bracketed identifier, resumable across a packet boundary. */
static int emit_quoted_name(tdsp_core *c, uint8_t *dst, uint32_t cap,
                            uint32_t *used, const tdsp_bytes *name)
{
    for (;;) {
        if (c->bk_sql_quote == 0) {
            uint8_t b[2];
            tdsp_put_le16(b, '[');
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return 0;
            c->bk_sql_quote = 1;
            c->rp_src = 0;
        } else if (c->bk_sql_quote == 1) {
            int q = emit_quoted_text(c, dst, cap, used, name->ptr, name->len);
            if (q <= 0)
                return q;
            c->bk_sql_quote = 2;
        } else {
            uint8_t b[2];
            tdsp_put_le16(b, ']');
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return 0;
            c->bk_sql_quote = 0;
            return 1;
        }
    }
}

static int emit_unit(tdsp_core *c, uint8_t *dst, uint32_t cap,
                     uint32_t *used, uint16_t ch)
{
    uint8_t b[2];
    tdsp_put_le16(b, ch);
    return emit_fixed(c, dst, cap, used, b, 2);
}

static uint32_t bk_options_text(const struct tdsp_bulk *b, uint8_t *p)
{
    uint8_t names[128];
    uint32_t n = 0, off;
    int any = 0;

    if (b->options & TDSP_BULK_CHECK_CONSTRAINTS) {
        n += bk_put(names + n, "CHECK_CONSTRAINTS");
        any = 1;
    }
    if (b->options & TDSP_BULK_TABLOCK) {
        if (any)
            n += bk_put(names + n, ", ");
        n += bk_put(names + n, "TABLOCK");
        any = 1;
    }
    if (!(b->options & TDSP_BULK_REPLACE_NULLS)) {
        if (any)
            n += bk_put(names + n, ", ");
        n += bk_put(names + n, "KEEP_NULLS");
        any = 1;
    }
    if (b->options & TDSP_BULK_FIRE_TRIGGERS) {
        if (any)
            n += bk_put(names + n, ", ");
        n += bk_put(names + n, "FIRE_TRIGGERS");
        any = 1;
    }
    if (!any)
        return 0;

    off = bk_put(p, " WITH (");
    memcpy(p + off, names, n);
    off += n;
    off += bk_put(p + off, ")");
    return off;
}

tdsp_rc tdsp_bulk_sql_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                           uint32_t *used, int *done)
{
    const struct tdsp_bulk *b = c->bk_bulk;
    uint8_t tmp[160];
    uint32_t n, opt;

    *used = 0;
    *done = 0;
    if (b == NULL || b->magic != TDSP_BULK_MAGIC)
        return TDSP_ERR;

    for (;;) {
        if (*used >= cap)
            return TDSP_OK;
        switch (c->bk_sql_stage) {
        case BKS_ST_HEADERS: {
            uint8_t ah[22];
            tdsp_put_le32(ah + 0, 22);
            tdsp_put_le32(ah + 4, 18);
            tdsp_put_le16(ah + 8, 2);
            memcpy(ah + 10, c->txn, 8);
            tdsp_put_le32(ah + 18, 1);
            if (!emit_fixed(c, dst, cap, used, ah, 22))
                return TDSP_OK;
            c->bk_sql_stage = BKS_ST_START;
            break;
        }
        case BKS_ST_START:
            if (!emit_text(c, dst, cap, used, (const uint8_t *)"INSERT BULK ",
                           12))
                return TDSP_OK;
            c->bk_sql_col = 0;
            c->bk_sql_part = 0;
            c->bk_sql_stage = BKS_ST_QUAL;
            break;

        case BKS_ST_QUAL: {
            const tdsp_bytes *part;
            /* An empty database part means the session's current database: no
               dot and no empty identifier. */
            if (c->bk_sql_col == 0 && b->table.db.len == 0)
                c->bk_sql_col = 1;
            if (c->bk_sql_col > 2)
                return TDSP_ERR;
            part = c->bk_sql_col == 0 ? &b->table.db
                 : c->bk_sql_col == 1 ? &b->table.schema : &b->table.type;
            if (c->bk_sql_part == 0) {
                int q = emit_quoted_name(c, dst, cap, used, part);
                if (q <= 0)
                    return q < 0 ? TDSP_ERR : TDSP_OK;
                c->bk_sql_part = 1;
            } else if (c->bk_sql_col < 2) {
                if (!emit_unit(c, dst, cap, used, '.'))
                    return TDSP_OK;
                c->bk_sql_col++;
                c->bk_sql_part = 0;
            } else {
                c->bk_sql_col = 0;
                c->bk_sql_part = 0;
                c->bk_sql_stage = BKS_ST_OPEN;
            }
            break;
        }

        case BKS_ST_OPEN:
            if (c->bk_sql_part == 0) {
                if (!emit_unit(c, dst, cap, used, ' '))
                    return TDSP_OK;
                c->bk_sql_part = 1;
            } else {
                if (!emit_unit(c, dst, cap, used, '('))
                    return TDSP_OK;
                c->bk_sql_col = 0;
                c->bk_sql_part = 0;
                c->bk_sql_stage = BKS_ST_COL;
            }
            break;

        case BKS_ST_COL: {
            const struct tdsp_bulk_col *bc;
            if (c->bk_sql_col >= b->ncols) {
                c->bk_sql_stage = BKS_ST_CLOSE;
                break;
            }
            bc = bulk_col_at(b, c->bk_sql_col);
            switch (c->bk_sql_part) {
            case 0:
                if (c->bk_sql_col > 0 && !emit_unit(c, dst, cap, used, ','))
                    return TDSP_OK;
                c->bk_sql_part = 1;
                break;
            case 1:
                if (c->bk_sql_col > 0 && !emit_unit(c, dst, cap, used, ' '))
                    return TDSP_OK;
                c->bk_sql_part = 2;
                break;
            case 2: {
                int q = emit_quoted_name(c, dst, cap, used, &bc->name);
                if (q <= 0)
                    return q < 0 ? TDSP_ERR : TDSP_OK;
                c->bk_sql_part = 3;
                break;
            }
            case 3:
                if (!emit_unit(c, dst, cap, used, ' '))
                    return TDSP_OK;
                c->bk_sql_part = 4;
                break;
            default:
                n = bk_type_text(&bc->shape, tmp);
                if (n == 0 || !emit_fixed(c, dst, cap, used, tmp, n))
                    return n == 0 ? TDSP_ERR : TDSP_OK;
                c->bk_sql_col++;
                c->bk_sql_part = 0;
                break;
            }
            break;
        }

        case BKS_ST_CLOSE:
            if (!emit_unit(c, dst, cap, used, ')'))
                return TDSP_OK;
            c->bk_sql_stage = BKS_ST_OPT;
            break;

        case BKS_ST_OPT:
            opt = bk_options_text(b, tmp);
            if (opt != 0 && !emit_fixed(c, dst, cap, used, tmp, opt))
                return TDSP_OK;
            c->bk_sql_stage = BKS_ST_DONE;
            break;

        default:
            *done = 1;
            return TDSP_OK;
        }
    }
}

/* ------------------------------------------------------------------- stream */

tdsp_rc tdsp_bulk_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                       uint32_t *used, int *done)
{
    struct tdsp_bulk *b = c->bk_bulk;
    uint8_t tmp[20];
    uint32_t n;
    int r;

    *used = 0;
    *done = 0;
    if (b == NULL || b->magic != TDSP_BULK_MAGIC)
        return TDSP_ERR;

    for (;;) {
        if (*used >= cap)
            return TDSP_OK;
        switch (c->bk_stage) {
        case BKF_ST_META:
            if (b->meta_sent) {
                c->bk_stage = BKF_ST_ROW_TOKEN;
                c->tb_row = 0;
                c->tb_cell = 0;
                c->tb_sub = TC_START;
                break;
            }
            switch (c->bk_sub) {
            case 0:
                tmp[0] = TDSP_TOKEN_COLMETADATA;
                tdsp_put_le16(tmp + 1, b->ncols);
                if (!emit_fixed(c, dst, cap, used, tmp, 3))
                    return TDSP_OK;
                c->tb_col = 0;
                c->bk_sub = 1;
                break;
            case 1: {
                const struct tdsp_bulk_col *bc = bulk_col_at(b, c->tb_col);
                if (!bk_column_head(c, &bc->shape, tmp, &n))
                    return TDSP_ERR;
                if (!emit_fixed(c, dst, cap, used, tmp, n))
                    return TDSP_OK;
                c->bk_sub = 2;
                break;
            }
            case 2: {
                const struct tdsp_bulk_col *bc = bulk_col_at(b, c->tb_col);
                tmp[0] = (uint8_t)tdsp_utf16_units(bc->name.ptr, bc->name.len);
                if (!emit_fixed(c, dst, cap, used, tmp, 1))
                    return TDSP_OK;
                c->rp_src = 0;
                c->bk_sub = 3;
                break;
            }
            default: {
                const struct tdsp_bulk_col *bc = bulk_col_at(b, c->tb_col);
                if (!emit_text(c, dst, cap, used, bc->name.ptr, bc->name.len))
                    return TDSP_OK;
                c->tb_col++;
                if (c->tb_col < b->ncols) {
                    c->bk_sub = 1;
                } else {
                    b->meta_sent = 1;
                    c->bk_stage = BKF_ST_ROW_TOKEN;
                    c->tb_row = 0;
                    c->tb_cell = 0;
                    c->tb_sub = TC_START;
                }
                break;
            }
            }
            break;

        case BKF_ST_ROW_TOKEN:
            if (c->tb_row >= b->nrows) {
                c->bk_stage = c->bk_final ? BKF_ST_DONE : BKF_ST_FINISHED;
                break;
            }
            tmp[0] = TDSP_TOKEN_ROW;
            if (!emit_fixed(c, dst, cap, used, tmp, 1))
                return TDSP_OK;
            c->tb_cell = 0;
            c->tb_sub = TC_START;
            c->bk_stage = BKF_ST_CELL;
            break;

        case BKF_ST_CELL: {
            const struct tdsp_bulk_col *bc;
            if (c->tb_cell >= b->ncols) {
                c->tb_row++;
                c->bk_stage = BKF_ST_ROW_TOKEN;
                break;
            }
            bc = bulk_col_at(b, c->tb_cell);
            r = table_cell(c, &bc->shape, c->tb_row, dst, cap, used);
            if (r < 0)
                return TDSP_ERR;
            if (r == 0)
                return TDSP_OK;
            c->tb_cell++;
            c->tb_sub = TC_START;
            break;
        }

        case BKF_ST_DONE:
            tmp[0] = TDSP_TOKEN_DONE;
            tmp[1] = tmp[2] = tmp[3] = tmp[4] = 0;   /* status, CurCmd */
            memset(tmp + 5, 0, 8);                  /* row count */
            if (!emit_fixed(c, dst, cap, used, tmp, 13))
                return TDSP_OK;
            c->bk_stage = BKF_ST_FINISHED;
            break;

        default:
            *done = 1;
            return TDSP_OK;
        }
    }
}

tdsp_rc tdsp_rpc_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                      uint32_t *used, int *need_param, int *done)
{
    const tdsp_param *p;
    uint8_t b[24];

    *used = 0;
    *need_param = 0;
    *done = 0;

    for (;;) {
        if (c->rp_stage == RP_ST_DONE) {
            *done = 1;
            return TDSP_OK;
        }
        if (*used >= cap)
            return TDSP_OK;

        switch (c->rp_stage) {
        case RP_ST_ALL: {
            tdsp_put_le32(b + 0, 22);
            tdsp_put_le32(b + 4, 18);
            tdsp_put_le16(b + 8, 2);
            memcpy(b + 10, c->txn, 8);
            tdsp_put_le32(b + 18, 1);
            if (!emit_fixed(c, dst, cap, used, b, 22))
                return TDSP_OK;
            c->rp_stage = c->rp_by_id ? RP_ST_PROC_SWITCH : RP_ST_PROC_LEN;
            break;
        }
        case RP_ST_PROC_SWITCH:
            b[0] = 0xFF; b[1] = 0xFF;
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return TDSP_OK;
            c->rp_stage = RP_ST_PROC_ID;
            break;
        case RP_ST_PROC_ID:
            tdsp_put_le16(b, c->rp_proc_id);
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return TDSP_OK;
            c->rp_stage = RP_ST_OPTIONS;
            break;
        case RP_ST_PROC_LEN: {
            uint32_t units = text_units(c->rp_proc, c->rp_proc_len);
            tdsp_put_le16(b, (uint16_t)units);
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return TDSP_OK;
            c->rp_src = 0;
            c->rp_stage = RP_ST_PROC_TEXT;
            break;
        }
        case RP_ST_PROC_TEXT:
            if (!emit_text(c, dst, cap, used, c->rp_proc, c->rp_proc_len))
                return TDSP_OK;
            c->rp_stage = RP_ST_OPTIONS;
            break;
        case RP_ST_OPTIONS:
            b[0] = 0; b[1] = 0;
            if (!emit_fixed(c, dst, cap, used, b, 2))
                return TDSP_OK;
            c->rp_stage = RP_ST_PARAM;
            break;
        case RP_ST_PARAM:
            if (c->rp_iparam >= c->rp_nparams) {
                c->rp_stage = RP_ST_DONE;
                break;
            }
            p = param_at(c, c->rp_iparam);
            c->rp_units = (uint32_t)tdsp_utf16_units(p->name.ptr, p->name.len);
            c->rp_stage = RP_ST_NAME_LEN;
            break;
        case RP_ST_NAME_LEN:
            p = param_at(c, c->rp_iparam);
            b[0] = (uint8_t)c->rp_units;
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return TDSP_OK;
            c->rp_src = 0;
            c->rp_stage = RP_ST_NAME_TEXT;
            break;
        case RP_ST_NAME_TEXT:
            p = param_at(c, c->rp_iparam);
            if (!emit_text(c, dst, cap, used, p->name.ptr, p->name.len))
                return TDSP_OK;
            c->rp_stage = RP_ST_STATUS;
            break;
        case RP_ST_STATUS:
            p = param_at(c, c->rp_iparam);
            b[0] = (uint8_t)((p->flags & TDSP_PARAM_OUTPUT) ? 1 : 0);
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return TDSP_OK;
            c->rp_stage = RP_ST_TYPE;
            break;
        case RP_ST_TYPE:
            p = param_at(c, c->rp_iparam);
            if (p->kind == TDSP_K_UDT || p->kind == TDSP_K_TABLE) {
                b[0] = p->kind == TDSP_K_UDT ? TDSP_TY_UDT : TDSP_TY_TVP;
                if (!emit_fixed(c, dst, cap, used, b, 1))
                    return TDSP_OK;
                c->rp_sub = 0;
                c->rp_stage = RP_ST_TYPE_BCOUNT;
            } else {
                uint32_t tn;
                if (!build_type_info(c, p, b, &tn))
                    return TDSP_ERR;
                if (!emit_fixed(c, dst, cap, used, b, tn))
                    return TDSP_OK;
                c->rp_sub = RP_VS_START;
                c->rp_stage = RP_ST_VALUE;
            }
            break;
        case RP_ST_TYPE_BCOUNT:
            p = param_at(c, c->rp_iparam);
            {
                tdsp_bytes part = param_type_part(p, c->rp_sub);
                b[0] = (uint8_t)tdsp_utf16_units(part.ptr, part.len);
            }
            if (!emit_fixed(c, dst, cap, used, b, 1))
                return TDSP_OK;
            c->rp_src = 0;
            c->rp_stage = RP_ST_TYPE_BTEXT;
            break;
        case RP_ST_TYPE_BTEXT:
            p = param_at(c, c->rp_iparam);
            {
                tdsp_bytes part = param_type_part(p, c->rp_sub);
                if (!emit_text(c, dst, cap, used, part.ptr, part.len))
                    return TDSP_OK;
            }
            if (++c->rp_sub < 3) {
                c->rp_stage = RP_ST_TYPE_BCOUNT;
            } else if (p->kind == TDSP_K_TABLE) {
                c->tb_col = 0;
                c->tb_cell = 0;
                c->tb_row = 0;
                c->tb_sub = TC_START;
                c->tb_part = 0;
                c->tb_plp = 0;
                c->tb_stage = TB_ST_COUNT;
                c->rp_stage = RP_ST_VALUE;
            } else {
                c->rp_sub = RP_VS_START;
                c->rp_stage = RP_ST_VALUE;
            }
            break;
        case RP_ST_VALUE: {
            int r;
            p = param_at(c, c->rp_iparam);
            if (p->kind == TDSP_K_TABLE) {
                r = table_emit(c, p, dst, cap, used);
            } else {
                r = rpc_value(c, p, dst, cap, used);
            }
            if (r < 0)
                return TDSP_ERR;
            if (r == 0)
                return TDSP_OK;
            if (r == 2) {
                *need_param = 1;
                return TDSP_OK;
            }
            c->rp_stage = RP_ST_NEXT;
            break;
        }
        case RP_ST_NEXT:
            c->rp_iparam++;
            c->rp_stage = RP_ST_PARAM;
            break;
        default:
            c->rp_stage = RP_ST_DONE;
            break;
        }
    }
}
