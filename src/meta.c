/* COLMETADATA: TYPE_INFO parsing and the opaque column descriptors. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

_Static_assert(sizeof(struct tdsp_col) <= TDSP_COL_BYTES,
               "the column descriptor must fit TDSP_COL_BYTES");

/* A bounds-checked reader over the payload in `in`. A read past the buffered
   bytes sets `need` rather than consuming anything: callers parse one unit into
   locals and commit only when the whole unit is present. */
typedef struct {
    tdsp_core *c;
    uint32_t p;
    int need;
    int bad;
} mrd;

static uint32_t mrd_avail(const mrd *r)
{
    return r->c->in_len - r->p;
}

static int mrd_u8(mrd *r, uint8_t *v)
{
    if (r->need || r->bad)
        return 0;
    if (mrd_avail(r) < 1) {
        r->need = 1;
        return 0;
    }
    *v = r->c->buf[TDSP_BUF_IN][8 + r->p++];
    return 1;
}

static int mrd_u16(mrd *r, uint16_t *v)
{
    const uint8_t *p;
    if (r->need || r->bad)
        return 0;
    if (mrd_avail(r) < 2) {
        r->need = 1;
        return 0;
    }
    p = r->c->buf[TDSP_BUF_IN] + 8 + r->p;
    *v = tdsp_get_le16(p);
    r->p += 2;
    return 1;
}

static int mrd_u32(mrd *r, uint32_t *v)
{
    const uint8_t *p;
    if (r->need || r->bad)
        return 0;
    if (mrd_avail(r) < 4) {
        r->need = 1;
        return 0;
    }
    p = r->c->buf[TDSP_BUF_IN] + 8 + r->p;
    *v = tdsp_get_le32(p);
    r->p += 4;
    return 1;
}

static int mrd_bytes(mrd *r, uint32_t n, uint32_t *off)
{
    if (r->need || r->bad)
        return 0;
    if (mrd_avail(r) < n) {
        r->need = 1;
        return 0;
    }
    *off = 8 + r->p;
    r->p += n;
    return 1;
}

/* B_VARCHAR (u8 count) or US_VARCHAR (u16 count) of UTF-16LE characters.
   Returns the absolute offset and the byte length. */
static int mrd_name(mrd *r, int us, uint32_t *off, uint16_t *len)
{
    uint32_t chars, bytes;
    if (us) {
        uint16_t n;
        if (!mrd_u16(r, &n))
            return 0;
        chars = n;
    } else {
        uint8_t n;
        if (!mrd_u8(r, &n))
            return 0;
        chars = n;
    }
    bytes = chars * 2u;
    if (bytes > 0xFFFFu) {
        r->bad = 1;
        return 0;
    }
    if (!mrd_bytes(r, bytes, off))
        return 0;
    *len = (uint16_t)bytes;
    return 1;
}

static int mrd_collation(mrd *r, uint8_t out[5])
{
    uint32_t off;
    if (!mrd_bytes(r, 5, &off))
        return 0;
    memcpy(out, r->c->buf[TDSP_BUF_IN] + off, 5);
    return 1;
}

static int mrd_xml_info(mrd *r)
{
    uint8_t present;
    uint32_t off;
    uint16_t len;
    if (!mrd_u8(r, &present))
        return 0;
    if (present == 0)
        return 1;
    if (!mrd_name(r, 0, &off, &len))   /* database */
        return 0;
    if (!mrd_name(r, 0, &off, &len))   /* owning schema */
        return 0;
    if (!mrd_name(r, 1, &off, &len))   /* schema collection */
        return 0;
    return 1;
}

static int mrd_udt_info(mrd *r, struct tdsp_col *col)
{
    uint16_t maxlen;
    uint32_t off;
    uint16_t len;
    int i;

    if (!mrd_u16(r, &maxlen))
        return 0;
    col->max_len = maxlen;
    col->flags |= TDSP_COL_F_UDT;

    if (!mrd_name(r, 0, &off, &len))
        return 0;
    col->udt_off = off;
    col->udt_len[0] = len;
    if (!mrd_name(r, 0, &off, &len))
        return 0;
    col->udt_len[1] = len;
    if (!mrd_name(r, 0, &off, &len))
        return 0;
    col->udt_len[2] = len;
    if (!mrd_name(r, 1, &off, &len))
        return 0;
    col->udt_len[3] = len;
    for (i = 0; i < 4; i++)
        if (col->udt_len[i] == 0)
            return 1;   /* empty name is legal; offsets below are computed */
    return 1;
}

/* Widths whose value is not free: a width outside these bounds is a protocol
   error, not something a row can be decoded from. */
static int mrd_width_ok(uint8_t t, uint16_t m)
{
    switch (t) {
    case TDSP_TY_BITN:      return m == 1;
    case TDSP_TY_GUID:      return m == 16;
    case TDSP_TY_INTN:      return m == 1 || m == 2 || m == 4 || m == 8;
    case TDSP_TY_FLTN:      return m == 4 || m == 8;
    case TDSP_TY_MONEYN:    return m == 4 || m == 8;
    case TDSP_TY_DATETIMN:  return m == 4 || m == 8;
    default:                return 1;
    }
}

/* Parses one TYPE_INFO into `col`. Returns 1 on success, 0 when more input is
   needed, -1 when the bytes are not a type this core understands. */
static int mrd_type_info(mrd *r, struct tdsp_col *col)
{
    uint8_t t, fs;
    uint16_t m16;
    uint32_t m32;
    tdsp_wiretype k;

    if (!mrd_u8(r, &t))
        return 0;
    memset(col, 0, sizeof *col);
    col->tds_type = t;
    k = tdsp_wire_kind(t, &fs);
    if (k == TDSP_WT_UNKNOWN)
        return -1;

    switch (k) {
    case TDSP_WT_NULL:
    case TDSP_WT_FIXED:
        break;
    case TDSP_WT_VAR_BYTE: {
        uint8_t m8;
        if (!mrd_u8(r, &m8))
            return 0;
        col->max_len = m8;
        break;
    }
    case TDSP_WT_VAR_USHORT:
        if (!mrd_u16(r, &m16))
            return 0;
        col->max_len = m16;
        break;
    case TDSP_WT_VAR_LONG:
        if (!mrd_u32(r, &m32))
            return 0;
        col->max_len = m32 > 0xFFFFu ? 0xFFFFu : (uint16_t)m32;
        break;
    case TDSP_WT_VAR_USHORT_OR_PLP:
        if (!mrd_u16(r, &m16))
            return 0;
        col->max_len = m16;
        break;
    case TDSP_WT_PART_LEN:
        if (col->tds_type == TDSP_TY_XML) {
            if (!mrd_xml_info(r))
                return r->need ? 0 : -1;
            break;
        }
        if (col->tds_type == TDSP_TY_UDT) {
            int rc = mrd_udt_info(r, col);
            if (rc < 1)
                return rc;
            break;
        }
        return -1;
    case TDSP_WT_DATE:
        col->max_len = 3;
        break;
    case TDSP_WT_SCALED: {
        uint8_t scale;
        uint32_t width;
        if (!mrd_u8(r, &scale))
            return 0;
        if (col->tds_type != TDSP_TY_TIME &&
            col->tds_type != TDSP_TY_DATETIME2 &&
            col->tds_type != TDSP_TY_DATETIMEOFFSET)
            return -1;
        if (scale > 7)
            return -1;
        col->scale = scale;
        width = tdsp_scaled_value_len(col->tds_type, scale);
        col->max_len = (uint16_t)width;
        break;
    }
    case TDSP_WT_DECIMAL: {
        uint8_t len, prec, scale;
        if (!mrd_u8(r, &len))
            return 0;
        if (!mrd_u8(r, &prec))
            return 0;
        if (!mrd_u8(r, &scale))
            return 0;
        if (prec < 1 || prec > 38 || scale > prec)
            return -1;
        col->max_len = len;         /* magnitude width, 4/8/12/16 */
        col->precision = prec;
        col->scale = scale;
        break;
    }
    case TDSP_WT_VARIANT:
        if (!mrd_u32(r, &m32))
            return 0;
        col->max_len = m32 > 0xFFFFu ? 0xFFFFu : (uint16_t)m32;
        break;
    default:
        return -1;
    }

    if (!mrd_width_ok(col->tds_type, col->max_len))
        return -1;

    if (tdsp_type_has_collation(col->tds_type) &&
        !mrd_collation(r, col->collation))
        return 0;
    return 1;
}

int tdsp_col_load(const tdsp_core *c, uint16_t i, struct tdsp_col *out)
{
    if (c == NULL || out == NULL || i >= c->meta_parsed)
        return 0;
    if ((size_t)(i + 1) * TDSP_COL_BYTES > c->cap[TDSP_BUF_META])
        return 0;
    memcpy(out, c->buf[TDSP_BUF_META] + (size_t)i * TDSP_COL_BYTES,
           sizeof *out);
    return 1;
}

int tdsp_col_streamed(const struct tdsp_col *col)
{
    uint8_t fs;
    tdsp_wiretype k = tdsp_wire_kind(col->tds_type, &fs);
    if (k == TDSP_WT_PART_LEN || k == TDSP_WT_VAR_LONG)
        return 1;
    if (k == TDSP_WT_VAR_USHORT_OR_PLP && col->max_len == 0xFFFFu)
        return 1;
    return 0;
}

uint8_t tdsp_col_cell_kind(const struct tdsp_col *col)
{
    uint8_t fs;
    tdsp_wiretype k = tdsp_wire_kind(col->tds_type, &fs);

    switch (col->tds_type) {
    case TDSP_TY_NULL:
    case TDSP_TY_INT1: case TDSP_TY_BIT: case TDSP_TY_INT2:
    case TDSP_TY_INT4: case TDSP_TY_INT8:
    case TDSP_TY_FLT4: case TDSP_TY_FLT8:
    case TDSP_TY_MONEY: case TDSP_TY_MONEY4:
    case TDSP_TY_DATE: case TDSP_TY_TIME:
    case TDSP_TY_DATETIME: case TDSP_TY_DATETIME4:
    case TDSP_TY_DATETIME2: case TDSP_TY_DATETIMEOFFSET:
    case TDSP_TY_DECIMALN: case TDSP_TY_NUMERICN:
    case TDSP_TY_GUID:
        return TDSP_FIXED;
    case TDSP_TY_BITN:
        return TDSP_FIXED;      /* 1 byte */
    case TDSP_TY_INTN:
    case TDSP_TY_FLTN:
    case TDSP_TY_MONEYN:
    case TDSP_TY_DATETIMN:
        return TDSP_FIXED;      /* width from max_len; validated below */
    case TDSP_TY_CHAR: case TDSP_TY_NCHAR: case TDSP_TY_BINARY:
    case TDSP_TY_BIGCHAR: case TDSP_TY_BIGBINARY:
        if (col->max_len >= 1 && col->max_len <= TDSP_FIXED_INLINE_MAX)
            return TDSP_FIXED;
        return TDSP_VAR;
    default:
        (void)k;
        return TDSP_VAR;
    }
}

uint16_t tdsp_col_cell_size(const struct tdsp_col *col)
{
    uint8_t fs;
    tdsp_wiretype k = tdsp_wire_kind(col->tds_type, &fs);

    if (tdsp_col_streamed(col))
        return TDSP_VAR_CELL_BYTES;
    if (tdsp_col_cell_kind(col) == TDSP_VAR)
        return TDSP_VAR_CELL_BYTES;

    switch (col->tds_type) {
    case TDSP_TY_NULL: return 0;
    case TDSP_TY_INT1: case TDSP_TY_BIT: case TDSP_TY_BITN: return 1;
    case TDSP_TY_INT2: return 2;
    case TDSP_TY_INT4: case TDSP_TY_FLT4: case TDSP_TY_MONEY4: return 4;
    case TDSP_TY_INT8: case TDSP_TY_FLT8: case TDSP_TY_MONEY: return 8;
    case TDSP_TY_DATE: return 4;
    case TDSP_TY_TIME: return 8;
    case TDSP_TY_DATETIME: case TDSP_TY_DATETIME4:
    case TDSP_TY_DATETIME2: return 12;
    case TDSP_TY_DATETIMEOFFSET: return 16;
    case TDSP_TY_DECIMALN: case TDSP_TY_NUMERICN: return 16;
    case TDSP_TY_GUID: return 16;
    case TDSP_TY_INTN:
        return (col->max_len == 1 || col->max_len == 2 ||
                col->max_len == 4 || col->max_len == 8)
             ? col->max_len : TDSP_VAR_CELL_BYTES;
    case TDSP_TY_FLTN:
        return (col->max_len == 4 || col->max_len == 8)
             ? col->max_len : TDSP_VAR_CELL_BYTES;
    case TDSP_TY_MONEYN:
        return (col->max_len == 4 || col->max_len == 8)
             ? col->max_len : TDSP_VAR_CELL_BYTES;
    case TDSP_TY_DATETIMN:
        return (col->max_len == 4 || col->max_len == 8)
             ? 12 : TDSP_VAR_CELL_BYTES;
    default:
        if (tdsp_col_cell_kind(col) == TDSP_FIXED)
            return col->max_len;   /* inline char/nchar/binary */
        (void)k;
        return TDSP_VAR_CELL_BYTES;
    }
}

uint32_t tdsp_col_cell_align(const struct tdsp_col *col)
{
    uint16_t e;
    if (tdsp_col_cell_kind(col) == TDSP_VAR)
        return 4;
    e = tdsp_col_cell_size(col);
    if (e == 0)
        return 1;                  /* unused: a null cell consumes no offset */
    return e < sizeof(void *) ? e: (uint32_t)sizeof(void *);
}

static void col_store(tdsp_core *c, uint16_t i, const struct tdsp_col *col)
{
    memcpy(c->buf[TDSP_BUF_META] + (size_t)i * TDSP_COL_BYTES, col,
           sizeof *col);
}

tdsp_rc tdsp_meta_begin(tdsp_core *c, int *stall)
{
    const uint8_t *p;
    uint16_t count;

    *stall = 0;
    if (c->in_len - c->in_pos < 2) {
        *stall = 1;
        return TDSP_OK;
    }
    p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
    count = tdsp_get_le16(p);
    c->in_pos += 2;

    c->ncols = count == 0xFFFFu ? 0 : count;
    c->meta_parsed = 0;
    c->meta_announced = 0;
    c->rs_meta_started = 0;
    c->meta_skip = 0;

    if (c->ncols != 0 &&
        ((uint32_t)c->ncols > TDSP_MAX_COLS ||
         (size_t)c->ncols * TDSP_COL_BYTES > c->cap[TDSP_BUF_META])) {
        c->required = (uint32_t)c->ncols * TDSP_COL_BYTES;
        return TDSP_TOO_SMALL;
    }
    return TDSP_OK;
}

tdsp_rc tdsp_meta_columns(tdsp_core *c, int *stall)
{
    *stall = 0;
    while (c->meta_parsed < c->ncols) {
        mrd r;
        struct tdsp_col col;
        uint32_t start = c->in_pos;
        uint32_t usertype;
        uint16_t flags;
        uint32_t off;
        uint16_t len;
        int rc;

        r.c = c;
        r.p = start;
        r.need = 0;
        r.bad = 0;

        if (!mrd_u32(&r, &usertype)) {
            if (r.need) {
                c->in_pos = start;
                *stall = 1;
                return TDSP_OK;
            }
            return TDSP_ERR;
        }
        if (!mrd_u16(&r, &flags))
            goto need_or_err;

        rc = mrd_type_info(&r, &col);
        if (rc == 0)
            goto need_or_err;
        if (rc < 0)
            return TDSP_ERR;
        col.flags = (uint8_t)((flags & 0x0001u) ? TDSP_COL_F_NULLABLE
                                                : 0u) |
                    (col.flags & TDSP_COL_F_UDT);

        /* text/ntext/image carry a table name: one-byte part count, then
           US_VARCHAR parts ([MS-TDS] 2.2.7.4; SQL Server sends the count as one
           byte, unlike the US_VARCHAR the spec's notation suggests). */
        if (tdsp_type_has_text_pointer(col.tds_type)) {
            uint8_t parts, k;
            if (!mrd_u8(&r, &parts))
                goto need_or_err;
            if (parts > 32)
                return TDSP_ERR;
            for (k = 0; k < parts; k++)
                if (!mrd_name(&r, 1, &off, &len))
                    goto need_or_err;
        }

        if (!mrd_name(&r, 0, &col.name_off, &col.name_len))
            goto need_or_err;

        /* Commit only when the whole descriptor is present. */
        c->in_pos = r.p;
        col_store(c, c->meta_parsed, &col);
        c->meta_parsed++;
        continue;

    need_or_err:
        if (r.need) {
            c->in_pos = start;
            *stall = 1;
            return TDSP_OK;
        }
        return TDSP_ERR;
    }
    return TDSP_OK;
}

int tdsp_type_info_at(tdsp_core *c, uint32_t start, struct tdsp_col *col,
                      uint32_t *end, int *need)
{
    mrd r;
    int rc;

    r.c = c;
    r.p = start;
    r.need = 0;
    r.bad = 0;
    rc = mrd_type_info(&r, col);
    if (rc == 1) {
        *end = r.p;
        *need = 0;
        return 1;
    }
    *need = rc == 0 && r.need;
    return rc == 0 ? 0 : -1;
}
