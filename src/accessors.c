/* The public accessors over core state: sizes, the fill record, event data,
   column descriptors, names and return values. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int tdsp_core_ok(const tdsp_core *c)
{
    return c != NULL && c->magic == TDSP_CORE_MAGIC &&
           c->version == TDSP_VERSION_MAJOR;
}

static int tdsp_fill_ok(const tdsp_fill *f)
{
    return f != NULL && f->magic == TDSP_FILL_MAGIC;
}

size_t tdsp_col_size(void)
{
    return TDSP_COL_BYTES;
}

size_t tdsp_meta_size(uint16_t max_cols)
{
    return (size_t)max_cols * TDSP_COL_BYTES;
}

tdsp_ev tdsp_fill_ev(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? (tdsp_ev)f->ev : TDSP_EV_NONE;
}

uint32_t tdsp_fill_ncells(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? f->ncells : 0;
}

uint32_t tdsp_fill_nbytes(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? f->nbytes : 0;
}

uint16_t tdsp_fill_flags(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? f->flags : 0;
}

uint16_t tdsp_fill_first(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? f->first : 0;
}

uint16_t tdsp_fill_count(const tdsp_fill *f)
{
    return tdsp_fill_ok(f) ? f->count : 0;
}

int32_t tdsp_error_number(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->err_number : 0;
}

uint8_t tdsp_error_class(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->err_class : 0;
}

uint8_t tdsp_error_state(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->err_state : 0;
}

void tdsp_error_text(const tdsp_core *c, uint32_t *off, uint32_t *len)
{
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_core_ok(c))
        return;
    if (off != NULL)
        *off = c->err_off;
    if (len != NULL)
        *len = c->err_len;
}

uint32_t tdsp_required(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->required : 0;
}

void tdsp_auth_token(const tdsp_core *c, uint32_t *off, uint32_t *len)
{
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_core_ok(c))
        return;
    if (off != NULL)
        *off = c->sspi_off;
    if (len != NULL)
        *len = c->sspi_len;
}

uint64_t tdsp_done_affected(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->done_affected : 0;
}

uint16_t tdsp_done_flags(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->done_flags : 0;
}

void tdsp_envchange(const tdsp_core *c, uint8_t *kind, uint32_t *off,
                    uint32_t *len, uint16_t *packet_size)
{
    if (kind != NULL)
        *kind = 0;
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (packet_size != NULL)
        *packet_size = 0;
    if (!tdsp_core_ok(c))
        return;
    if (kind != NULL)
        *kind = c->env_kind;
    if (off != NULL)
        *off = c->env_off;
    if (len != NULL)
        *len = c->env_len;
    if (packet_size != NULL)
        *packet_size = c->env_packet_size;
}

void tdsp_login(const tdsp_core *c, uint32_t *tds, uint16_t *major,
                uint16_t *minor, uint16_t *build)
{
    if (tds != NULL)
        *tds = 0;
    if (major != NULL)
        *major = 0;
    if (minor != NULL)
        *minor = 0;
    if (build != NULL)
        *build = 0;
    if (!tdsp_core_ok(c))
        return;
    if (tds != NULL)
        *tds = c->server_tds;
    if (major != NULL)
        *major = c->server_major;
    if (minor != NULL)
        *minor = c->server_minor;
    if (build != NULL)
        *build = c->server_build;
}

void tdsp_routing(const tdsp_core *c, uint32_t *off, uint32_t *len,
                  uint16_t *port)
{
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (port != NULL)
        *port = 0;
    if (!tdsp_core_ok(c))
        return;
    if (off != NULL)
        *off = c->routing_off;
    if (len != NULL)
        *len = c->routing_len;
    if (port != NULL)
        *port = c->routing_port;
}

/* ------------------------------------------------------------- result set */

uint16_t tdsp_ncols(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ncols : 0;
}

uint8_t tdsp_col_kind(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return tdsp_col_cell_kind(&col);
}

uint8_t tdsp_col_tds_type(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return col.tds_type;
}

uint16_t tdsp_col_elem(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return tdsp_col_cell_size(&col);
}

uint16_t tdsp_col_max_len(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return tdsp_col_streamed(&col) ? 0 : col.max_len;
}

uint8_t tdsp_col_scale(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return col.scale;
}

uint8_t tdsp_col_precision(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return col.precision;
}

uint8_t tdsp_col_nullable(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return (col.flags & TDSP_COL_F_NULLABLE) ? 1 : 0;
}

uint8_t tdsp_col_encoding(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return TDSP_ENC_BINARY;
    return tdsp_wire_encoding(&col);
}

uint16_t tdsp_col_codepage(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    return tdsp_wire_codepage(&col);
}

void tdsp_col_collation(const tdsp_core *c, uint16_t i, uint8_t out[5])
{
    struct tdsp_col col;
    if (out == NULL)
        return;
    if (!tdsp_col_load(c, i, &col)) {
        memset(out, 0, 5);
        return;
    }
    memcpy(out, col.collation, 5);
}

static int tdsp_name_bytes(const tdsp_core *c, const struct tdsp_col *col,
                           const uint8_t **p)
{
    if (col->name_len == 0) {
        *p = NULL;
        return 0;
    }
    if ((size_t)col->name_off + col->name_len > c->cap[TDSP_BUF_IN])
        return -1;
    *p = c->buf[TDSP_BUF_IN] + col->name_off;
    return 1;
}

uint32_t tdsp_col_name_utf8_size(const tdsp_core *c, uint16_t i)
{
    struct tdsp_col col;
    const uint8_t *p;
    int have;
    if (!tdsp_col_load(c, i, &col))
        return 0;
    have = tdsp_name_bytes(c, &col, &p);
    if (have <= 0)
        return 0;
    return (uint32_t)tdsp_utf16le_to_utf8_size(p, col.name_len);
}

tdsp_rc tdsp_col_name_utf8(const tdsp_core *c, uint16_t i, char *dst,
                           size_t cap, size_t *used)
{
    struct tdsp_col col;
    const uint8_t *p;
    int have;

    if (used != NULL)
        *used = 0;
    if (!tdsp_col_load(c, i, &col))
        return TDSP_ERR;
    have = tdsp_name_bytes(c, &col, &p);
    if (have < 0)
        return TDSP_ERR;
    if (have == 0)
        return TDSP_OK;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    return tdsp_utf16le_to_utf8(p, col.name_len, (uint8_t *)dst, cap, used, 0);
}

void tdsp_col_name_ref(const tdsp_core *c, uint16_t i, uint32_t *off,
                       uint16_t *len)
{
    struct tdsp_col col;
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_col_load(c, i, &col))
        return;
    if (off != NULL)
        *off = col.name_len != 0 ? col.name_off : 0;
    if (len != NULL)
        *len = col.name_len;
}

tdsp_rc tdsp_name_utf8(const void *src, uint32_t len, char *dst, size_t cap,
                       size_t *used)
{
    if (used != NULL)
        *used = 0;
    if (src == NULL && len != 0)
        return TDSP_ERR;
    if (dst == NULL && cap != 0)
        return TDSP_ERR;
    return tdsp_utf16le_to_utf8((const uint8_t *)src, len, (uint8_t *)dst, cap,
                                used, 0);
}

static int tdsp_udt_at(const struct tdsp_col *col, int which, uint32_t *off,
                       uint16_t *len)
{
    uint32_t o;
    int i;
    if ((col->flags & TDSP_COL_F_UDT) == 0) {
        *off = 0;
        *len = 0;
        return 0;
    }
    o = col->udt_off;
    for (i = 0; i < which; i++)
        o += (uint32_t)col->udt_len[i] + ((i == 2) ? 2u : 1u);
    *off = o;
    *len = col->udt_len[which];
    return 1;
}

static void tdsp_col_udt(const tdsp_core *c, uint16_t i, int which,
                         uint32_t *off, uint16_t *len)
{
    struct tdsp_col col;
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_col_load(c, i, &col))
        return;
    (void)tdsp_udt_at(&col, which, off, len);
}

void tdsp_col_udt_db(const tdsp_core *c, uint16_t i, uint32_t *off, uint16_t *len)
{
    tdsp_col_udt(c, i, 0, off, len);
}

void tdsp_col_udt_schema(const tdsp_core *c, uint16_t i, uint32_t *off,
                         uint16_t *len)
{
    tdsp_col_udt(c, i, 1, off, len);
}

void tdsp_col_udt_type(const tdsp_core *c, uint16_t i, uint32_t *off,
                       uint16_t *len)
{
    tdsp_col_udt(c, i, 2, off, len);
}

void tdsp_col_udt_assembly(const tdsp_core *c, uint16_t i, uint32_t *off,
                           uint16_t *len)
{
    tdsp_col_udt(c, i, 3, off, len);
}

static void tdsp_ret_descriptor(const tdsp_core *c, struct tdsp_col *col)
{
    memset(col, 0, sizeof *col);
    col->tds_type = c->ret_tds_type;
    col->max_len = c->ret_max_len;
    col->scale = c->ret_scale;
    col->precision = c->ret_precision;
    memcpy(col->collation, c->ret_collation, 5);
}

uint16_t tdsp_return_ordinal(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ret_ordinal : 0;
}

uint8_t tdsp_return_status(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ret_status : 0;
}

void tdsp_return_name(const tdsp_core *c, uint32_t *off, uint16_t *len)
{
    if (off != NULL)
        *off = 0;
    if (len != NULL)
        *len = 0;
    if (!tdsp_core_ok(c))
        return;
    if (off != NULL)
        *off = c->ret_name_len != 0 ? c->ret_name_off : 0;
    if (len != NULL)
        *len = c->ret_name_len;
}

uint8_t tdsp_return_kind(const tdsp_core *c)
{
    struct tdsp_col col;
    if (!tdsp_core_ok(c))
        return 0;
    tdsp_ret_descriptor(c, &col);
    return tdsp_col_cell_kind(&col);
}

uint8_t tdsp_return_tds_type(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ret_tds_type : 0;
}

uint16_t tdsp_return_elem(const tdsp_core *c)
{
    struct tdsp_col col;
    if (!tdsp_core_ok(c))
        return 0;
    tdsp_ret_descriptor(c, &col);
    return tdsp_col_cell_size(&col);
}

uint8_t tdsp_return_scale(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ret_scale : 0;
}

uint8_t tdsp_return_precision(const tdsp_core *c)
{
    return tdsp_core_ok(c) ? c->ret_precision : 0;
}

uint8_t tdsp_return_encoding(const tdsp_core *c)
{
    struct tdsp_col col;
    if (!tdsp_core_ok(c))
        return TDSP_ENC_BINARY;
    tdsp_ret_descriptor(c, &col);
    return tdsp_wire_encoding(&col);
}
