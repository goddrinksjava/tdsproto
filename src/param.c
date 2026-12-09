/* RPC parameter builders: opaque storage, setters, validation.
 *
 * Nothing here writes the wire. A parameter is a description of a value; the
 * serializer in rpc.c turns it into a ParamMetaData/ParamLenData pair when the
 * request is framed, so the caller's slices only have to live until SENT. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

/* The public header promises an exact size no larger than this. */
_Static_assert(sizeof(struct tdsp_type_name) <= TDSP_TYPE_NAME_MAX,
               "tdsp_type_name exceeds TDSP_TYPE_NAME_MAX");

static int params_ok(const tdsp_params *ps)
{
    return ps != NULL && ps->magic == TDSP_PARAMS_MAGIC;
}

static int param_ok(const tdsp_param *p)
{
    return p != NULL && p->magic == TDSP_PARAM_MAGIC;
}

/* The setters below are the only way a kind is chosen, so a rejected kind can
   never reach rpc.c. The fixed-size set is what tdsp_param_set carries; the
   four kinds with a descriptor of their own have dedicated setters. */
static int fixed_kind(int32_t kind)
{
    switch (kind) {
    case TDSP_K_BIT:
    case TDSP_K_TINYINT: case TDSP_K_SMALLINT: case TDSP_K_INT:
    case TDSP_K_BIGINT:
    case TDSP_K_REAL: case TDSP_K_FLOAT:
    case TDSP_K_MONEY:
    case TDSP_K_DATE: case TDSP_K_TIME:
    case TDSP_K_DATETIME2: case TDSP_K_DATETIMEOFFSET:
        return 1;
    default:
        return 0;
    }
}

static int var_kind(int32_t kind)
{
    return kind == TDSP_K_NVARCHAR || kind == TDSP_K_VARBINARY ||
           kind == TDSP_K_XML || kind == TDSP_K_UDT;
}

static void param_clear(tdsp_param *p)
{
    memset(&p->v, 0, sizeof p->v);
    p->ptr = NULL;
    p->len = 0;
    p->max_len = 0;
    p->scale = 0;
    p->precision = 0;
    p->total = 0;
    p->total_set = 0;
    p->type = NULL;
    p->variant = NULL;
    p->table = NULL;
}

size_t tdsp_params_size(size_t nparams)
{
    return TDSP_ALIGN_UP(sizeof(struct tdsp_params)) +
           nparams * sizeof(struct tdsp_param);
}

tdsp_params *tdsp_params_init(void *state, size_t nparams)
{
    struct tdsp_params *ps;
    struct tdsp_param *p;
    uint8_t *base;
    size_t i;

    if (state == NULL || ((uintptr_t)state % TDSP_ALIGN) != 0)
        return NULL;
    ps = (struct tdsp_params *)state;
    memset(ps, 0, tdsp_params_size(nparams));
    ps->magic = TDSP_PARAMS_MAGIC;
    ps->nparams = (uint32_t)nparams;
    ps->first = (uint32_t)TDSP_ALIGN_UP(sizeof *ps);
    base = (uint8_t *)state + ps->first;
    p = (struct tdsp_param *)base;
    for (i = 0; i < nparams; i++)
        p[i].magic = TDSP_PARAM_MAGIC;
    return (tdsp_params *)state;
}

const struct tdsp_param *tdsp_params_at_raw(const tdsp_params *ps, size_t i)
{
    if (!params_ok(ps) || i >= ps->nparams)
        return NULL;
    return (const struct tdsp_param *)
        ((const uint8_t *)ps + ps->first) + i;
}

tdsp_param *tdsp_params_at(tdsp_params *ps, size_t i)
{
    if (!params_ok(ps) || i >= ps->nparams)
        return NULL;
    return (tdsp_param *)((uint8_t *)ps + ps->first) + i;
}

tdsp_rc tdsp_param_name(tdsp_param *p, tdsp_bytes name)
{
    size_t units;

    if (!param_ok(p))
        return TDSP_ERR;
    if (name.ptr == NULL && name.len != 0)
        return TDSP_ERR;
    units = tdsp_utf16_units(name.ptr, name.len);
    if (units == (size_t)-1)
        return TDSP_ERR;
    if (units > 255)
        return TDSP_ERR;
    p->name = name;
    return TDSP_OK;
}

tdsp_rc tdsp_param_flags(tdsp_param *p, uint32_t flags)
{
    if (!param_ok(p))
        return TDSP_ERR;
    if ((flags & ~(uint32_t)(TDSP_PARAM_NULL | TDSP_PARAM_OUTPUT |
                              TDSP_PARAM_STREAM)) != 0)
        return TDSP_ERR;
    if ((flags & TDSP_PARAM_NULL) && (flags & TDSP_PARAM_STREAM))
        return TDSP_ERR;
    if ((flags & TDSP_PARAM_STREAM) && p->kind != 0 && !var_kind(p->kind))
        return TDSP_ERR;
    if ((flags & TDSP_PARAM_STREAM) && p->kind == TDSP_K_TABLE)
        return TDSP_ERR;
    p->flags = flags;
    return TDSP_OK;
}

tdsp_rc tdsp_param_set(tdsp_param *p, int32_t kind, tdsp_value v, uint8_t scale)
{
    if (!param_ok(p) || !fixed_kind(kind))
        return TDSP_ERR;
    if ((kind == TDSP_K_TIME || kind == TDSP_K_DATETIME2 ||
         kind == TDSP_K_DATETIMEOFFSET) && scale > 7)
        return TDSP_ERR;

    param_clear(p);
    p->kind = kind;
    p->v = v;
    p->scale = scale;
    return TDSP_OK;
}

tdsp_rc tdsp_param_decimal(tdsp_param *p, const tdsp_decimal *v,
                           uint8_t precision, uint8_t scale)
{
    if (!param_ok(p) || v == NULL)
        return TDSP_ERR;
    if (precision < 1 || precision > 38 || scale > precision)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_DECIMAL;
    p->v.dec = *v;
    p->precision = precision;
    p->scale = scale;
    return TDSP_OK;
}

tdsp_rc tdsp_param_uniqueidentifier(tdsp_param *p, const uint8_t uuid[16])
{
    if (!param_ok(p) || uuid == NULL)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_UNIQUEIDENTIFIER;
    memcpy(p->v.uuid, uuid, 16);
    return TDSP_OK;
}

tdsp_rc tdsp_param_nvarchar(tdsp_param *p, const void *ptr, uint32_t len,
                            uint16_t max_len)
{
    if (!param_ok(p))
        return TDSP_ERR;
    if (ptr == NULL && len != 0)
        return TDSP_ERR;
    if (max_len != 0 && max_len != 0xFFFF && (max_len < 1 || max_len > 4000))
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_NVARCHAR;
    p->ptr = (const uint8_t *)ptr;
    p->len = len;
    p->max_len = max_len;
    return TDSP_OK;
}

tdsp_rc tdsp_param_varbinary(tdsp_param *p, const void *ptr, uint32_t len,
                             uint16_t max_len)
{
    if (!param_ok(p))
        return TDSP_ERR;
    if (ptr == NULL && len != 0)
        return TDSP_ERR;
    if (max_len != 0 && max_len != 0xFFFF && (max_len < 1 || max_len > 8000))
        return TDSP_ERR;
    if (max_len != 0 && max_len != 0xFFFF && len > max_len)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_VARBINARY;
    p->ptr = (const uint8_t *)ptr;
    p->len = len;
    p->max_len = max_len;
    return TDSP_OK;
}

tdsp_rc tdsp_param_xml(tdsp_param *p, const void *ptr, uint32_t len)
{
    if (!param_ok(p))
        return TDSP_ERR;
    if (ptr == NULL && len != 0)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_XML;
    p->ptr = (const uint8_t *)ptr;
    p->len = len;
    return TDSP_OK;
}

tdsp_rc tdsp_param_total(tdsp_param *p, uint64_t total)
{
    if (!param_ok(p))
        return TDSP_ERR;
    /* Only a value that can stream has a total. Text is counted in UTF-16
       characters, binary/UDT in bytes; the wire total is written before any
       chunk, so the caller has to know it up front (SQL Server rejects the
       unknown-total sentinel for a parameter). */
    switch (p->kind) {
    case TDSP_K_NVARCHAR: case TDSP_K_VARBINARY:
    case TDSP_K_XML: case TDSP_K_UDT:
        break;
    default:
        return TDSP_ERR;
    }
    if (total > 0x7FFFFFFFFFFFFFFFull)
        return TDSP_TOO_LONG;
    p->total = total;
    p->total_set = 1;
    return TDSP_OK;
}

tdsp_rc tdsp_param_udt(tdsp_param *p, const tdsp_type_name *type, tdsp_bytes value)
{
    if (!param_ok(p) || type == NULL)
        return TDSP_ERR;
    if (value.ptr == NULL && value.len != 0)
        return TDSP_ERR;
    if (type->schema.len == 0 || type->type.len == 0)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_UDT;
    p->type = type;
    p->ptr = value.ptr;
    p->len = value.len;
    return TDSP_OK;
}

tdsp_rc tdsp_param_sql_variant(tdsp_param *p, const tdsp_sql_variant *v)
{
    if (!param_ok(p) || v == NULL)
        return TDSP_ERR;

    param_clear(p);
    p->kind = TDSP_K_SQL_VARIANT;
    p->variant = v;
    return TDSP_OK;
}

tdsp_rc tdsp_param_table(tdsp_param *p, const tdsp_tvp *t)
{
    if (!param_ok(p) || t == NULL || t->magic != TDSP_TVP_MAGIC)
        return TDSP_ERR;
    /* A TVP is input only and never NULL; the setters that could say
       otherwise are overwritten here. The per-row checks happen in
       tdsp_rpc, which can still refuse the call before framing it. */
    if (t->ncols == 0 || !t->type_set)
        return TDSP_ERR;
    if (t->schema.len == 0 || t->type.len == 0)
        return TDSP_ERR;

    param_clear(p);
    p->flags = 0;                  /* a table is input only */
    p->kind = TDSP_K_TABLE;
    p->table = t;
    return TDSP_OK;
}

size_t tdsp_type_name_size(void)
{
    return sizeof(struct tdsp_type_name);
}

tdsp_type_name *tdsp_type_name_init(void *state)
{
    struct tdsp_type_name *n;

    if (state == NULL || ((uintptr_t)state % TDSP_ALIGN) != 0)
        return NULL;
    n = (struct tdsp_type_name *)state;
    memset(n, 0, sizeof *n);
    return (tdsp_type_name *)state;
}

tdsp_rc tdsp_type_name_set(tdsp_type_name *n, tdsp_bytes db,
                           tdsp_bytes schema, tdsp_bytes type)
{
    if (n == NULL)
        return TDSP_ERR;
    if (schema.len == 0 || type.len == 0)
        return TDSP_ERR;
    if ((db.len != 0 && db.ptr == NULL) ||
        schema.ptr == NULL || type.ptr == NULL)
        return TDSP_ERR;
    /* The database part may be empty: a TVP forbids it outright, and an empty
       one means the session's current database. Schema and type are required. */
    if ((db.len != 0 && !tdsp_utf8_valid(db.ptr, db.len)) ||
        !tdsp_utf8_valid(schema.ptr, schema.len) ||
        !tdsp_utf8_valid(type.ptr, type.len))
        return TDSP_ERR;
    /* A B_VARCHAR counts UTF-16 characters in one byte. */
    if ((db.len != 0 && tdsp_utf16_units(db.ptr, db.len) > 255) ||
        tdsp_utf16_units(schema.ptr, schema.len) > 255 ||
        tdsp_utf16_units(type.ptr, type.len) > 255)
        return TDSP_ERR;

    n->db = db;
    n->schema = schema;
    n->type = type;
    return TDSP_OK;
}

tdsp_rc tdsp_type_name_get(const tdsp_type_name *n, tdsp_bytes *db,
                           tdsp_bytes *schema, tdsp_bytes *type)
{
    if (n == NULL)
        return TDSP_ERR;
    if (db != NULL)
        *db = n->db;
    if (schema != NULL)
        *schema = n->schema;
    if (type != NULL)
        *type = n->type;
    return TDSP_OK;
}
