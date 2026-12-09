/* ROW/NBCROW cell parsing and the fixed-width decoders. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static uint16_t le16(const uint8_t *p) { return tdsp_get_le16(p); }
static uint32_t le32(const uint8_t *p) { return tdsp_get_le32(p); }
static uint64_t le64(const uint8_t *p) { return tdsp_get_le64(p); }

static int64_t fdiv_i64(int64_t a, int64_t b)
{
    int64_t q = a / b;
    if ((a % b) != 0 && ((a < 0) != (b < 0)))
        q--;
    return q;
}

static void civil_from_days(int64_t z, tdsp_date *d)
{
    int64_t era, doe, yoe, y, doy, mp, dd, m, year;
    z += 719468;
    era = fdiv_i64(z, 146097);
    doe = z - era * 146097;
    yoe = fdiv_i64(doe - fdiv_i64(doe, 1460) + fdiv_i64(doe, 36524) -
                       fdiv_i64(doe, 146096), 365);
    y = yoe + era * 400;
    doy = doe - (365 * yoe + fdiv_i64(yoe, 4) - fdiv_i64(yoe, 100));
    mp = fdiv_i64(5 * doy + 2, 153);
    dd = doy - fdiv_i64(153 * mp + 2, 5) + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    year = y + (m <= 2);
    if (year < 1)
        year = 1;
    if (year > 9999)
        year = 9999;
    d->year = (int16_t)year;
    d->month = (uint8_t)m;
    d->day = (uint8_t)dd;
}

static uint64_t pow10u(uint8_t s)
{
    uint64_t v = 1;
    while (s--)
        v *= 10;
    return v;
}

static int decode_time(const uint8_t *v, uint32_t n, uint8_t scale, tdsp_time *t)
{
    uint64_t units = 0, p;
    uint32_t i;
    if (n < 3 || n > 5)
        return 0;
    for (i = 0; i < n; i++)
        units |= (uint64_t)v[i] << (8 * i);
    p = pow10u(scale);
    if (units >= 86400u * p)
        return 0;
    t->seconds = (uint32_t)(units / p);
    t->fraction = (uint32_t)((units % p) * (10000000u / p));
    return 1;
}

static int decode_datetime(const uint8_t *v, tdsp_datetime2 *out)
{
    int32_t days = (int32_t)le32(v);
    uint32_t ticks = le32(v + 4);
    uint32_t rem;
    if (days < -53690 || ticks >= 25920000u)
        return 0;
    civil_from_days((int64_t)days - 25567, &out->date);
    out->time.seconds = ticks / 300u;
    rem = ticks % 300u;
    out->time.fraction = (rem * 10000000u + 150u) / 300u;
    return 1;
}

static int decode_smalldatetime(const uint8_t *v, tdsp_datetime2 *out)
{
    uint16_t days = le16(v);
    uint16_t mins = le16(v + 2);
    if (mins >= 1440)
        return 0;
    civil_from_days((int64_t)days - 25567, &out->date);
    out->time.seconds = (uint32_t)mins * 60u;
    out->time.fraction = 0;
    return 1;
}

static uint32_t magnitude_width(uint8_t precision)
{
    if (precision <= 9) return 4;
    if (precision <= 19) return 8;
    if (precision <= 28) return 12;
    return 16;
}

static int decode_decimal(const uint8_t *v, uint32_t n, uint8_t precision,
                          uint8_t scale, tdsp_decimal *out)
{
    uint32_t width, i;
    uint64_t lo = 0, hi = 0;

    if (n < 1 || scale > precision)
        return 0;
    width = n - 1;
    if (width != 4 && width != 8 && width != 12 && width != 16)
        return 0;
    if (width > magnitude_width(precision))
        return 0;
    for (i = 0; i < width && i < 8; i++)
        lo |= (uint64_t)v[1 + i] << (8 * i);
    for (; i < width; i++)
        hi |= (uint64_t)v[1 + i] << (8 * (i - 8));

    if (v[0] == 0) {           /* negative: two's complement of the magnitude */
        lo = ~lo;
        hi = ~hi;
        lo += 1;
        if (lo == 0)
            hi += 1;
    }
    out->lo = lo;
    out->hi = hi;
    return 1;
}

static uint64_t read_le_n(const uint8_t *v, uint32_t n)
{
    uint64_t x = 0;
    uint32_t i;
    for (i = 0; i < n && i < 8; i++)
        x |= (uint64_t)v[i] << (8 * i);
    return x;
}

static int64_t sign_extend(uint64_t x, uint32_t bytes)
{
    uint32_t bits = bytes * 8;
    if (bits == 64)
        return (int64_t)x;
    if (bits < 64 && (x & (1ull << (bits - 1))) != 0)
        x |= ~0ull << bits;
    return (int64_t)x;
}

/* Decodes a non-streamed value into the cell representation. Returns the
   number of cell bytes written to `r->cell`, or 0 on a bad value. */
static int decode_fixed(const struct tdsp_col *col, const uint8_t *v,
                        uint32_t n, tdsp_cellres *r)
{
    uint8_t t = col->tds_type;
    uint16_t elem = tdsp_col_cell_size(col);
    memset(r->cell, 0, sizeof r->cell);

    switch (t) {
    case TDSP_TY_BIT:
    case TDSP_TY_BITN:
    case TDSP_TY_INT1:
        if (n != 1) return 0;
        r->cell[0] = v[0];
        return 1;
    case TDSP_TY_INT2:
        if (n != 2) return 0;
        { int16_t x = (int16_t)le16(v); memcpy(r->cell, &x, 2); }
        return 2;
    case TDSP_TY_INT4:
        if (n != 4) return 0;
        { int32_t x = (int32_t)le32(v); memcpy(r->cell, &x, 4); }
        return 4;
    case TDSP_TY_INT8:
        if (n != 8) return 0;
        { int64_t x = (int64_t)le64(v); memcpy(r->cell, &x, 8); }
        return 8;
    case TDSP_TY_INTN:
        if (col->max_len != 1 && col->max_len != 2 &&
            col->max_len != 4 && col->max_len != 8)
            return 0;
        if (n < 1 || n > col->max_len)
            return 0;
        if (col->max_len == 1) {
            r->cell[0] = v[0];
        } else if (col->max_len == 2) {
            int16_t x = (int16_t)sign_extend(read_le_n(v, n), n);
            memcpy(r->cell, &x, 2);
        } else if (col->max_len == 4) {
            int32_t x = (int32_t)sign_extend(read_le_n(v, n), n);
            memcpy(r->cell, &x, 4);
        } else {
            int64_t x = sign_extend(read_le_n(v, n), n);
            memcpy(r->cell, &x, 8);
        }
        return (int)elem;
    case TDSP_TY_FLT4:
        if (n != 4) return 0;
        memcpy(r->cell, v, 4);
        return 4;
    case TDSP_TY_FLT8:
        if (n != 8) return 0;
        memcpy(r->cell, v, 8);
        return 8;
    case TDSP_TY_FLTN:
        if (n != 4 && n != 8) return 0;
        if (n != col->max_len) return 0;
        memcpy(r->cell, v, n);
        return (int)n;
    case TDSP_TY_MONEY4:
        if (n != 4) return 0;
        { int32_t x = (int32_t)le32(v); memcpy(r->cell, &x, 4); }
        return 4;
    case TDSP_TY_MONEY: {
        int32_t hi;
        uint32_t lo;
        int64_t x;
        if (n != 8) return 0;
        hi = (int32_t)le32(v);
        lo = le32(v + 4);
        x = (int64_t)hi * 0x100000000ll + (int64_t)lo;
        memcpy(r->cell, &x, 8);
        return 8;
    }
    case TDSP_TY_MONEYN:
        if (n != col->max_len) return 0;
        if (n == 4) {
            int32_t x = (int32_t)le32(v);
            memcpy(r->cell, &x, 4);
            return 4;
        }
        if (n == 8) {
            int64_t x = (int64_t)(int32_t)le32(v) * 0x100000000ll +
                        (int64_t)le32(v + 4);
            memcpy(r->cell, &x, 8);
            return 8;
        }
        return 0;
    case TDSP_TY_DATE: {
        tdsp_date d;
        if (n != 3) return 0;
        civil_from_days((int64_t)read_le_n(v, 3) - 719162, &d);
        memcpy(r->cell, &d, sizeof d);
        return 4;
    }
    case TDSP_TY_TIME: {
        tdsp_time tm;
        if (!decode_time(v, n, col->scale, &tm)) return 0;
        memcpy(r->cell, &tm, sizeof tm);
        return 8;
    }
    case TDSP_TY_DATETIME: {
        tdsp_datetime2 dt;
        if (n != 8 || !decode_datetime(v, &dt)) return 0;
        memcpy(r->cell, &dt, sizeof dt);
        return 12;
    }
    case TDSP_TY_DATETIME4: {
        tdsp_datetime2 dt;
        if (n != 4 || !decode_smalldatetime(v, &dt)) return 0;
        memcpy(r->cell, &dt, sizeof dt);
        return 12;
    }
    case TDSP_TY_DATETIMN: {
        tdsp_datetime2 dt;
        if (n != col->max_len) return 0;
        if (n == 4) {
            if (!decode_smalldatetime(v, &dt)) return 0;
        } else if (n == 8) {
            if (!decode_datetime(v, &dt)) return 0;
        } else {
            return 0;
        }
        memcpy(r->cell, &dt, sizeof dt);
        return 12;
    }
    case TDSP_TY_DATETIME2: {
        tdsp_datetime2 dt;
        uint32_t tw = (uint32_t)n - 3;
        if (n < 6 || tw < 3 || tw > 5) return 0;
        if (!decode_time(v, tw, col->scale, &dt.time)) return 0;
        civil_from_days((int64_t)read_le_n(v + tw, 3) - 719162, &dt.date);
        memcpy(r->cell, &dt, sizeof dt);
        return 12;
    }
    case TDSP_TY_DATETIMEOFFSET: {
        tdsp_datetimeoffset dto;
        uint32_t tw = (uint32_t)n - 5;
        int16_t off;
        if (n < 8 || tw < 3 || tw > 5) return 0;
        if (!decode_time(v, tw, col->scale, &dto.utc.time)) return 0;
        civil_from_days((int64_t)read_le_n(v + tw, 3) - 719162, &dto.utc.date);
        off = (int16_t)le16(v + tw + 3);
        if (off < -840 || off > 840) return 0;
        dto.offset_minutes = off;
        memcpy(r->cell, &dto, sizeof dto);
        return 16;
    }
    case TDSP_TY_DECIMALN:
    case TDSP_TY_NUMERICN: {
        tdsp_decimal dec;
        if (!decode_decimal(v, n, col->precision, col->scale, &dec)) return 0;
        memcpy(r->cell, &dec, sizeof dec);
        return 16;
    }
    case TDSP_TY_GUID: {
        if (n != 16) return 0;
        r->cell[0] = v[3]; r->cell[1] = v[2]; r->cell[2] = v[1];
        r->cell[3] = v[0]; r->cell[4] = v[5]; r->cell[5] = v[4];
        r->cell[6] = v[7]; r->cell[7] = v[6];
        memcpy(r->cell + 8, v + 8, 8);
        return 16;
    }
    default:
        /* A fixed-width character or binary column: the wire value is the
           cell, in the column's encoding. */
        if (tdsp_col_cell_kind(col) == TDSP_FIXED) {
            if (n != col->max_len || n > sizeof r->cell)
                return 0;
            memcpy(r->cell, v, n);
            return (int)n;
        }
        return 0;
    }
    (void)elem;
}

int tdsp_decode_value(const struct tdsp_col *col, const uint8_t *v, uint32_t n,
                      tdsp_cellres *r)
{
    return decode_fixed(col, v, n, r);
}

int tdsp_parse_cell(tdsp_core *c, const struct tdsp_col *col, tdsp_cellres *r)
{
    uint32_t start = c->in_pos;
    uint32_t q = start;
    const uint8_t *p;
    uint8_t t = col->tds_type, fs;
    tdsp_wiretype k = tdsp_wire_kind(t, &fs);
    int cellkind;

    memset(r, 0, sizeof *r);

    /* text/ntext/image carry a text pointer and a timestamp before the value
       ([MS-TDS] 2.2.5.6 and 2.2.7.5). They are unbounded in practice, so the
       length that follows always names a streamed body. */
    if (tdsp_type_has_text_pointer(t)) {
        uint8_t ptr_len;
        if (c->in_len - q < 1)
            goto need;
        ptr_len = c->buf[TDSP_BUF_IN][8 + q++];
        if (c->in_len - q < (uint32_t)ptr_len + 8u)
            goto need;
        q += (uint32_t)ptr_len + 8u;
    }

    if (tdsp_col_streamed(col)) {
        if (k == TDSP_WT_VAR_LONG) {
            uint32_t len;
            if (c->in_len - q < 4)
                goto need;
            len = le32(c->buf[TDSP_BUF_IN] + 8 + q);
            q += 4;
            c->in_pos = q;
            if (len == 0xFFFFFFFFu) {
                r->is_null = 1;
                return 1;
            }
            r->is_stream = 1;
            r->stream_kind = TDSP_STREAM_LONG;
            r->total = len;
            r->total_known = 1;
            return 1;
        }
        {
            uint64_t total;
            if (c->in_len - q < 8)
                goto need;
            total = le64(c->buf[TDSP_BUF_IN] + 8 + q);
            q += 8;
            c->in_pos = q;
            if (total == ~(uint64_t)0) {
                r->is_null = 1;
                return 1;
            }
            r->is_stream = 1;
            r->stream_kind = TDSP_STREAM_PLP;
            r->total = total;
            r->total_known = total != 0xFFFFFFFFFFFFFFFEull;
            return 1;
        }
    }

    cellkind = tdsp_col_cell_kind(col);

    switch (k) {
    case TDSP_WT_NULL:
        r->is_null = 1;
        return 1;
    case TDSP_WT_FIXED: {
        int n;
        if (c->in_len - c->in_pos < fs)
            goto need;
        p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
        n = decode_fixed(col, p, fs, r);
        if (n <= 0)
            return -1;
        c->in_pos += fs;
        r->cell_len = (uint16_t)n;
        return 1;
    }
    case TDSP_WT_VAR_BYTE: {
        uint8_t len;
        if (c->in_len - c->in_pos < 1)
            goto need;
        len = c->buf[TDSP_BUF_IN][8 + c->in_pos++];
        if ((tdsp_type_is_char_binary(t) && len == 0xFF) ||
            (!tdsp_type_is_char_binary(t) && len == 0)) {
            r->is_null = 1;
            return 1;
        }
        if (c->in_len - c->in_pos < len)
            goto need;
        p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
        if (cellkind == TDSP_VAR) {
            r->off = 8 + c->in_pos;
            r->len = len;
            c->in_pos += len;
            return 1;
        }
        {
            int n = decode_fixed(col, p, len, r);
            if (n <= 0)
                return -1;
            c->in_pos += len;
            r->cell_len = (uint16_t)n;
            return 1;
        }
    }
    case TDSP_WT_VAR_USHORT:
    case TDSP_WT_VAR_USHORT_OR_PLP: {
        uint16_t len;
        if (c->in_len - c->in_pos < 2)
            goto need;
        len = le16(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
        c->in_pos += 2;
        if (len == 0xFFFFu) {
            r->is_null = 1;
            return 1;
        }
        if (c->in_len - c->in_pos < len)
            goto need;
        p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
        if (cellkind == TDSP_VAR) {
            r->off = 8 + c->in_pos;
            r->len = len;
            c->in_pos += len;
            return 1;
        }
        {
            int n = decode_fixed(col, p, len, r);
            if (n <= 0)
                return -1;
            c->in_pos += len;
            r->cell_len = (uint16_t)n;
            return 1;
        }
    }
    case TDSP_WT_DATE:
    case TDSP_WT_SCALED: {
        uint8_t len;
        uint32_t width = (k == TDSP_WT_DATE)
                       ? 3u : tdsp_scaled_value_len(t, col->scale);
        if (c->in_len - c->in_pos < 1)
            goto need;
        len = c->buf[TDSP_BUF_IN][8 + c->in_pos++];
        if (len == 0) {
            r->is_null = 1;
            return 1;
        }
        if (len != width)
            return -1;
        if (c->in_len - c->in_pos < width)
            goto need;
        p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
        {
            int n = decode_fixed(col, p, width, r);
            if (n <= 0)
                return -1;
            c->in_pos += width;
            r->cell_len = (uint16_t)n;
            return 1;
        }
    }
    case TDSP_WT_DECIMAL: {
        uint8_t len;
        if (c->in_len - c->in_pos < 1)
            goto need;
        len = c->buf[TDSP_BUF_IN][8 + c->in_pos++];
        if (len == 0) {
            r->is_null = 1;
            return 1;
        }
        if (c->in_len - c->in_pos < len)
            goto need;
        p = c->buf[TDSP_BUF_IN] + 8 + c->in_pos;
        {
            int n = decode_fixed(col, p, len, r);
            if (n <= 0)
                return -1;
            c->in_pos += len;
            r->cell_len = (uint16_t)n;
            return 1;
        }
    }
    case TDSP_WT_VARIANT: {
        uint32_t len;
        if (c->in_len - c->in_pos < 4)
            goto need;
        len = le32(c->buf[TDSP_BUF_IN] + 8 + c->in_pos);
        c->in_pos += 4;
        if (len == 0xFFFFFFFFu) {
            r->is_null = 1;
            return 1;
        }
        if (c->in_len - c->in_pos < len)
            goto need;
        r->off = 8 + c->in_pos;
        r->len = len;
        c->in_pos += len;
        return 1;
    }
    default:
        break;
    }

    return -1;

need:
    c->in_pos = start;
    return 0;
}

/* Writes one cell into the fill. Returns 0 on success, -1 when `values` cannot
   hold it (the caller ends the fill). */
int tdsp_fill_put(tdsp_core *c, const struct tdsp_col *col,
                  const tdsp_cellres *r)
{
    uint32_t k = c->fill.ncells;
    uint32_t align = tdsp_col_cell_align(col);
    uint32_t elem = tdsp_col_cell_size(col);
    uint32_t off = c->fill.nbytes;
    uint32_t need = r->is_null ? 0u : elem;

    if (k >= TDSP_MAX_CELLS)
        return -1;
    if (r->is_null) {
        c->buf[TDSP_BUF_NULLS][k >> 3] |= (uint8_t)(1u << (k & 7));
        c->fill.ncells = k + 1;
        return 0;
    }
    if (align > 1)
        off = (off + align - 1) & ~(align - 1);
    if ((size_t)off + need > c->cap[TDSP_BUF_VALUES])
        return -1;
    c->buf[TDSP_BUF_NULLS][k >> 3] &= (uint8_t)~(1u << (k & 7));

    if (tdsp_col_cell_kind(col) == TDSP_VAR) {
        tdsp_put_le32(c->buf[TDSP_BUF_VALUES] + off,
                      r->is_stream ? 0xFFFFFFFFu : r->off);
        tdsp_put_le32(c->buf[TDSP_BUF_VALUES] + off + 4, r->is_stream ? 0u : r->len);
    } else {
        if (r->cell_len != elem)
            return -1;
        memcpy(c->buf[TDSP_BUF_VALUES] + off, r->cell, elem);
    }
    c->fill.nbytes = off + need;
    c->fill.ncells = k + 1;
    return 0;
}

tdsp_rc tdsp_row_cells(tdsp_core *c, int *stall)
{
    *stall = 0;
    while (c->row_active) {
        struct tdsp_col col;
        tdsp_cellres r;
        uint32_t save;
        int rc, is_null;

        if (c->row_col >= c->ncols) {
            c->row_active = 0;
            break;
        }
        if (!tdsp_col_load(c, c->row_col, &col))
            return TDSP_ERR;

        if (!c->skip_mode && c->fill.ncells >= TDSP_MAX_CELLS)
            break;

        is_null = c->row_nbc &&
                  ((c->row_nulls[c->row_col >> 3] >> (c->row_col & 7)) & 1u);
        if (is_null) {
            if (!c->skip_mode) {
                memset(&r, 0, sizeof r);
                r.is_null = 1;
                if (tdsp_fill_put(c, &col, &r) != 0)
                    break;           /* cannot happen: nulls need no bytes */
            }
            c->row_col++;
            if (c->row_col >= c->ncols)
                c->row_active = 0;
            if (c->skip_mode && !c->skip_to_end && c->skip_cells != 0) {
                if (--c->skip_cells == 0)
                    c->skip_mode = 0;
            }
            continue;
        }

        save = c->in_pos;
        rc = tdsp_parse_cell(c, &col, &r);
        if (rc < 0)
            return TDSP_ERR;
        if (rc == 0) {
            if (c->fill.ncells != 0)
                break;               /* emit a partial fill */
            *stall = 1;
            return TDSP_OK;
        }

        if (c->skip_mode) {
            if (r.is_stream) {
                c->stream_active = 1;
                c->stream_col = 0;
                c->stream_kind = r.stream_kind;
                c->stream_total = r.total;
                c->stream_total_known = r.total_known;
                c->stream_chunk = 0;
                c->stream_skip = 1;
                c->stream_is_return = 0;
                c->stream_column = c->row_col;
            }
            c->row_col++;
            if (c->row_col >= c->ncols)
                c->row_active = 0;
            if (!c->skip_to_end && c->skip_cells != 0) {
                if (--c->skip_cells == 0)
                    c->skip_mode = 0;
            }
            if (r.is_stream)
                break;
            continue;
        }

        if (r.is_stream && c->fill.ncells != 0) {
            /* A fill that ends at a stream marker holds only that marker, so
               the bytes before it are never referenced after this fill. */
            c->in_pos = save;
            break;
        }

        if (tdsp_fill_put(c, &col, &r) != 0) {
            c->in_pos = save;
            if (c->fill.ncells != 0)
                break;
            return TDSP_ERR;
        }

        if (r.is_stream) {
            c->fill.flags |= TDSP_FILL_STREAM;
            c->stream_active = 1;
            c->stream_col = (uint8_t)(c->fill.ncells - 1);
            c->stream_kind = r.stream_kind;
            c->stream_total = r.total;
            c->stream_total_known = r.total_known;
            c->stream_chunk = 0;
            c->stream_is_return = 0;
            c->stream_column = c->row_col;
            c->row_col++;
            if (c->row_col >= c->ncols)
                c->row_active = 0;
            break;
        }

        c->row_col++;
        if (c->row_col >= c->ncols)
            c->row_active = 0;
    }
    return TDSP_OK;
}
