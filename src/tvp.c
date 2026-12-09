/* Table-valued parameter builders: opaque storage and setters.
 *
 * A TVP is an instance of a user-defined table type, so the schema is fixed
 * once and the values are columnar: every column's array holds nrows entries,
 * and a bit in the column's bitmap marks a NULL row. Nothing is copied or
 * allocated; the arrays are borrowed until TDSP_EV_SENT.
 *
 * The setters validate what can be checked without walking every value: the
 * shape, the kind a table column can hold, and the UDT's name. The per-row
 * checks (array presence, lengths against the declared maximum, bitmaps on a
 * non-nullable column, the encoders) belong to tdsp_rpc, which sees the whole
 * call and can still refuse it before a packet is produced.
 */
#include "tdsp_internal.h"

static int tvp_ok(const tdsp_tvp *t)
{
    return t != NULL && t->magic == TDSP_TVP_MAGIC;
}

static struct tdsp_tvp_col *tvp_at(tdsp_tvp *t, uint16_t i)
{
    if (!tvp_ok(t) || i >= t->ncols)
        return NULL;
    return (struct tdsp_tvp_col *)((uint8_t *)t + t->first) + i;
}

/* The kinds a TVP column can carry. XML and SQL_VARIANT have no columnar
   representation here, and a table inside a table is not a thing. */
int tdsp_tvp_kind_ok(int32_t kind)
{
    switch (kind) {
    case TDSP_K_BIT:
    case TDSP_K_TINYINT: case TDSP_K_SMALLINT: case TDSP_K_INT:
    case TDSP_K_BIGINT:
    case TDSP_K_REAL: case TDSP_K_FLOAT:
    case TDSP_K_NVARCHAR: case TDSP_K_VARBINARY:
    case TDSP_K_UNIQUEIDENTIFIER: case TDSP_K_DECIMAL:
    case TDSP_K_MONEY:
    case TDSP_K_DATE: case TDSP_K_TIME:
    case TDSP_K_DATETIME2: case TDSP_K_DATETIMEOFFSET:
    case TDSP_K_UDT:
        return 1;
    default:
        return 0;
    }
}

/* A TVP column's UDT needs the same three non-empty names a parameter does. */
static int tvp_type_ok(const tdsp_type_name *n)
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

size_t tdsp_tvp_size(uint16_t ncols)
{
    return TDSP_ALIGN_UP(sizeof(struct tdsp_tvp)) +
           (size_t)ncols * sizeof(struct tdsp_tvp_col);
}

size_t tdsp_tvp_col_size(void)
{
    return sizeof(struct tdsp_tvp_col);
}

tdsp_tvp *tdsp_tvp_init(void *state, uint16_t ncols, uint32_t nrows)
{
    struct tdsp_tvp *t;

    if (state == NULL || ((uintptr_t)state % TDSP_ALIGN) != 0)
        return NULL;
    t = (struct tdsp_tvp *)state;
    memset(t, 0, tdsp_tvp_size(ncols));
    t->magic = TDSP_TVP_MAGIC;
    t->ncols = ncols;
    t->nrows = nrows;
    t->first = (uint32_t)TDSP_ALIGN_UP(sizeof *t);
    return (tdsp_tvp *)state;
}

tdsp_rc tdsp_tvp_type(tdsp_tvp *t, tdsp_bytes schema, tdsp_bytes type)
{
    if (!tvp_ok(t) || schema.ptr == NULL || type.ptr == NULL)
        return TDSP_ERR;
    if (schema.len == 0 || type.len == 0)
        return TDSP_ERR;
    if (!tdsp_utf8_valid(schema.ptr, schema.len) ||
        !tdsp_utf8_valid(type.ptr, type.len))
        return TDSP_ERR;
    if (tdsp_utf16_units(schema.ptr, schema.len) > 255 ||
        tdsp_utf16_units(type.ptr, type.len) > 255)
        return TDSP_ERR;
    t->schema = schema;
    t->type = type;
    t->type_set = 1;
    return TDSP_OK;
}

tdsp_rc tdsp_tvp_col_shape(tdsp_tvp *t, uint16_t i, int32_t kind,
                           uint8_t nullable, uint8_t precision,
                           uint8_t scale, uint16_t max_len)
{
    struct tdsp_tvp_col *col = tvp_at(t, i);

    if (col == NULL || !tdsp_tvp_kind_ok(kind) || nullable > 1)
        return TDSP_ERR;

    switch (kind) {
    case TDSP_K_DECIMAL:
        if (precision < 1 || precision > 38 || scale > precision)
            return TDSP_ERR;
        break;
    case TDSP_K_TIME: case TDSP_K_DATETIME2: case TDSP_K_DATETIMEOFFSET:
        if (precision != 0 || scale > 7)
            return TDSP_ERR;
        break;
    default:
        if (precision != 0 || scale != 0)
            return TDSP_ERR;
        break;
    }

    switch (kind) {
    case TDSP_K_NVARCHAR:
        if (max_len != 0 && max_len != 0xFFFF && max_len > 4000)
            return TDSP_ERR;
        break;
    case TDSP_K_VARBINARY:
        if (max_len != 0 && max_len != 0xFFFF && max_len > 8000)
            return TDSP_ERR;
        break;
    default:
        if (max_len != 0)
            return TDSP_ERR;
        break;
    }

    /* A shape change invalidates the arrays chosen for the old kind: their
       pointers may not describe entries of the new one. */
    if (col->kind != 0 && col->kind != kind) {
        memset(&col->values, 0, sizeof col->values);
        col->nulls = NULL;
    }
    col->kind = kind;
    col->nullable = nullable;
    col->precision = precision;
    col->scale = scale;
    col->max_len = max_len;
    col->resolved = 0;              /* derived again by tdsp_rpc */
    if (kind != TDSP_K_UDT) {
        memset(&col->udt, 0, sizeof col->udt);
    }
    return TDSP_OK;
}

tdsp_rc tdsp_tvp_col_values(tdsp_tvp *t, uint16_t i, tdsp_value_arrays v)
{
    struct tdsp_tvp_col *col = tvp_at(t, i);

    if (col == NULL || col->kind == 0)
        return TDSP_ERR;
    /* Every member of the union is a pointer to nrows entries; with no row
       there is nothing to point at, so NULL is fine. */
    if (t->nrows > 0 && v.u8 == NULL)
        return TDSP_ERR;
    col->values = v;
    return TDSP_OK;
}

tdsp_rc tdsp_tvp_col_nulls(tdsp_tvp *t, uint16_t i, const uint8_t *nulls)
{
    struct tdsp_tvp_col *col = tvp_at(t, i);

    if (col == NULL || col->kind == 0)
        return TDSP_ERR;
    /* NULL clears the bitmap: a column with no NULL does not need one. */
    col->nulls = nulls;
    return TDSP_OK;
}

tdsp_rc tdsp_tvp_col_udt(tdsp_tvp *t, uint16_t i, const tdsp_type_name *udt)
{
    struct tdsp_tvp_col *col = tvp_at(t, i);

    if (col == NULL || col->kind != TDSP_K_UDT)
        return TDSP_ERR;
    if (udt == NULL || !tvp_type_ok(udt))
        return TDSP_ERR;
    col->udt = *udt;
    return TDSP_OK;
}
