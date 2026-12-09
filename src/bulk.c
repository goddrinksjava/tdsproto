/* Bulk copy: opaque builder, lifecycle and the checks the stream relies on.
 *
 * A copy is two messages: an ordinary `INSERT BULK ...` batch, whose DONE the
 * server sends before it accepts any row, and then the BulkLoadBCP stream
 * (packet type 0x07) of COLMETADATA, one ROW per row and a closing DONE. The
 * caller pumps `tdsp_bulk_begin` to TDSP_EV_DONE, hands over chunks through
 * `tdsp_bulk_values` / `tdsp_bulk_nulls` / `tdsp_bulk_rows`, and finishes with
 * `tdsp_bulk_end`. Nothing is allocated or copied: names and arrays are
 * borrowed until the chunk's TDSP_EV_SENT (names until the copy's last SENT).
 *
 * The wire side is in rpc.c with the RPC serializer, so both share the cell
 * encoders and the packet framing.
 */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static int bulk_ok(const tdsp_bulk *b)
{
    return b != NULL && b->magic == TDSP_BULK_MAGIC;
}

static int has_nul(const uint8_t *p, uint32_t len)
{
    return p != NULL && memchr(p, 0, len) != NULL;
}

/* An identifier the batch can carry: non-empty, no NUL, UTF-8, and 1..255
   UTF-16 units because B_VARCHAR counts them in one byte. */
static int ident_ok(tdsp_bytes s)
{
    if (s.ptr == NULL || s.len == 0 || has_nul(s.ptr, s.len))
        return 0;
    if (!tdsp_utf8_valid(s.ptr, s.len))
        return 0;
    return tdsp_utf16_units(s.ptr, s.len) <= 255;
}

static struct tdsp_bulk_col *bulk_col(tdsp_bulk *b, uint16_t i)
{
    if (!bulk_ok(b) || i >= b->ncols)
        return NULL;
    return (struct tdsp_bulk_col *)((uint8_t *)b + b->first) + i;
}

/* The kinds a stream column can carry. A UDT is refused (send its bytes as
   VARBINARY), and XML, SQL_VARIANT and TABLE have no bulk encoding here. */
static int bulk_kind(int32_t kind)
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
        return 1;
    default:
        return 0;
    }
}

size_t tdsp_bulk_size(uint16_t ncols)
{
    return TDSP_ALIGN_UP(sizeof(struct tdsp_bulk)) +
           (size_t)ncols * sizeof(struct tdsp_bulk_col);
}

tdsp_bulk *tdsp_bulk_init(void *state, uint16_t ncols)
{
    struct tdsp_bulk *b;

    if (state == NULL || ((uintptr_t)state % TDSP_ALIGN) != 0)
        return NULL;
    b = (struct tdsp_bulk *)state;
    memset(b, 0, tdsp_bulk_size(ncols));
    b->magic = TDSP_BULK_MAGIC;
    b->ncols = ncols;
    b->first = (uint32_t)TDSP_ALIGN_UP(sizeof *b);
    b->state = TDSP_BULK_BUILD;
    return (tdsp_bulk *)state;
}

tdsp_rc tdsp_bulk_table(tdsp_bulk *b, const tdsp_type_name *table)
{
    if (!bulk_ok(b) || b->state != TDSP_BULK_BUILD)
        return TDSP_ERR;
    if (table == NULL ||
        (table->db.len != 0 && !ident_ok(table->db)) ||
        !ident_ok(table->schema) || !ident_ok(table->type))
        return TDSP_ERR;
    b->table = *table;
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_col(tdsp_bulk *b, uint16_t i, tdsp_bytes name,
                      int32_t kind, uint8_t nullable, uint8_t precision,
                      uint8_t scale, uint16_t max_len)
{
    struct tdsp_bulk_col *col = bulk_col(b, i);

    if (col == NULL || b->state != TDSP_BULK_BUILD)
        return TDSP_ERR;
    if (!ident_ok(name) || !bulk_kind(kind) || nullable > 1)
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
        if (max_len == 0 || (max_len != 0xFFFF && max_len > 4000))
            return TDSP_ERR;
        break;
    case TDSP_K_VARBINARY:
        if (max_len == 0 || (max_len != 0xFFFF && max_len > 8000))
            return TDSP_ERR;
        break;
    default:
        if (max_len != 0)
            return TDSP_ERR;
        break;
    }

    col->name = name;
    memset(&col->shape.values, 0, sizeof col->shape.values);
    col->shape.nulls = NULL;
    col->shape.kind = kind;
    col->shape.nullable = nullable;
    col->shape.precision = precision;
    col->shape.scale = scale;
    col->shape.max_len = max_len;
    /* A bulk column always declares its width; the cell encoder needs the
       resolved form the TVP row shares. */
    col->shape.resolved = max_len;
    memset(&col->shape.udt, 0, sizeof col->shape.udt);
    col->set = 0;
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_options(tdsp_bulk *b, uint32_t flags)
{
    if (!bulk_ok(b) || b->state != TDSP_BULK_BUILD)
        return TDSP_ERR;
    if ((flags & ~(uint32_t)(TDSP_BULK_CHECK_CONSTRAINTS | TDSP_BULK_TABLOCK |
                             TDSP_BULK_FIRE_TRIGGERS |
                             TDSP_BULK_REPLACE_NULLS)) != 0)
        return TDSP_ERR;
    b->options = flags;
    return TDSP_OK;
}

/* The batch's DONE decided whether the stream may open. Called only when the
   phase is READY, so the reply has been consumed. */
static tdsp_rc bulk_gate(const tdsp_core *c, tdsp_bulk *b)
{
    if (b->state != TDSP_BULK_AWAIT)
        return b->state == TDSP_BULK_OPEN ? TDSP_OK : TDSP_BUSY;
    if (!c->batch_done || (c->done_flags & TDSP_DONE_ERR)) {
        b->state = TDSP_BULK_FAILED;
        return TDSP_ERR;
    }
    b->state = TDSP_BULK_OPEN;
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_begin(tdsp_core *c, tdsp_bulk *b)
{
    uint16_t i;

    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR || !bulk_ok(b))
        return TDSP_ERR;
    if (b->state != TDSP_BULK_BUILD || b->core != NULL)
        return TDSP_ERR;
    if (c->phase != TDSP_PHASE_READY)
        return (c->phase == TDSP_PHASE_REQUEST_OUT ||
                c->phase == TDSP_PHASE_REQUEST_IN) ? TDSP_BUSY : TDSP_ERR;
    if (c->out_len != 0 || c->stream_active)
        return TDSP_BUSY;
    /* One stream per connection until it is finished. */
    if (c->bk_bulk != NULL)
        return TDSP_BUSY;
    if (b->ncols == 0)
        return TDSP_ERR;
    if ((b->table.db.len != 0 && !ident_ok(b->table.db)) ||
        !ident_ok(b->table.schema) || !ident_ok(b->table.type))
        return TDSP_ERR;
    for (i = 0; i < b->ncols; i++) {
        if (bulk_col(b, i)->shape.kind == 0)
            return TDSP_ERR;
    }

    b->core = c;
    b->state = TDSP_BULK_AWAIT;
    b->meta_sent = 0;
    b->nrows = 0;
    c->bk_bulk = b;
    c->bk_sql_stage = BKS_ST_HEADERS;
    c->bk_sql_quote = 0;
    c->bk_sql_part = 0;
    c->bk_sql_col = 0;
    c->out_fill = 0;
    tdsp_request_begin(c, TDSP_REQ_BULK_SQL);
    return TDSP_OK;
}

/* The setters describe the next chunk, so they are refused while one is
   queued or draining. */
static tdsp_rc bulk_chunk_check(tdsp_core *c, const tdsp_bulk *b, uint16_t i,
                                struct tdsp_bulk_col **out)
{
    struct tdsp_bulk_col *col;

    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR || !bulk_ok(b))
        return TDSP_ERR;
    if (b->core != c || i >= b->ncols)
        return TDSP_ERR;
    if (b->state == TDSP_BULK_FAILED)
        return TDSP_ERR;
    if (b->state != TDSP_BULK_AWAIT && b->state != TDSP_BULK_OPEN)
        return TDSP_BUSY;
    if (c->phase != TDSP_PHASE_READY || c->out_len != 0 || c->stream_active)
        return TDSP_BUSY;
    col = bulk_col((tdsp_bulk *)(uintptr_t)b, i);
    if (col == NULL)
        return TDSP_ERR;
    if (out != NULL)
        *out = col;
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_values(tdsp_core *c, tdsp_bulk *b, uint16_t i,
                         tdsp_value_arrays v)
{
    struct tdsp_bulk_col *col;
    tdsp_rc rc = bulk_chunk_check(c, b, i, &col);

    if (rc != TDSP_OK)
        return rc;
    col->shape.values = v;
    col->set = 1;
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_nulls(tdsp_core *c, tdsp_bulk *b, uint16_t i,
                        const uint8_t *nulls)
{
    struct tdsp_bulk_col *col;
    tdsp_rc rc = bulk_chunk_check(c, b, i, &col);

    if (rc != TDSP_OK)
        return rc;
    col->shape.nulls = nulls;      /* NULL clears: no row of the chunk is NULL */
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_rows(tdsp_core *c, tdsp_bulk *b, uint32_t nrows)
{
    tdsp_rc rc;

    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR || !bulk_ok(b))
        return TDSP_ERR;
    if (b->core != c)
        return TDSP_ERR;
    if (b->state == TDSP_BULK_FAILED)
        return TDSP_ERR;
    if (b->state != TDSP_BULK_AWAIT && b->state != TDSP_BULK_OPEN)
        return TDSP_BUSY;
    if (c->phase != TDSP_PHASE_READY || c->out_len != 0 || c->stream_active)
        return TDSP_BUSY;
    rc = bulk_gate(c, b);
    if (rc != TDSP_OK)
        return rc;
    if (nrows == 0)
        return TDSP_OK;
    if (!tdsp_bulk_validate_chunk(b, nrows))
        return TDSP_ERR;

    b->nrows = nrows;
    b->state = TDSP_BULK_CHUNK;
    c->bk_bulk = b;
    c->bk_final = 0;
    c->bk_chunk_done = 0;
    c->bk_stage = b->meta_sent ? (uint8_t)BKF_ST_ROW_TOKEN
                              : (uint8_t)BKF_ST_META;
    c->bk_sub = 0;
    c->tb_col = 0;
    c->tb_cell = 0;
    c->tb_row = 0;
    c->tb_sub = 0;                        /* TC_START */
    /* The stream continues the INSERT BULK exchange's packet ids: the server
       expects them to keep counting, not to restart at 1 for each chunk. */
    {
        uint8_t pid = c->pkt_id;
        tdsp_request_begin(c, TDSP_REQ_BULK);
        c->pkt_id = pid;
    }
    return TDSP_OK;
}

tdsp_rc tdsp_bulk_end(tdsp_core *c, tdsp_bulk *b)
{
    tdsp_rc rc;

    if (c == NULL || c->magic != TDSP_CORE_MAGIC ||
        c->version != TDSP_VERSION_MAJOR || !bulk_ok(b))
        return TDSP_ERR;
    if (b->core != c)
        return TDSP_ERR;
    if (b->state == TDSP_BULK_FAILED)
        return TDSP_ERR;
    if (b->state != TDSP_BULK_AWAIT && b->state != TDSP_BULK_OPEN)
        return TDSP_BUSY;
    if (c->phase != TDSP_PHASE_READY || c->out_len != 0 || c->stream_active)
        return TDSP_BUSY;
    rc = bulk_gate(c, b);
    if (rc != TDSP_OK)
        return rc;

    b->nrows = 0;
    b->state = TDSP_BULK_END;
    c->bk_bulk = b;
    c->bk_final = 1;
    c->bk_chunk_done = 0;
    c->bk_stage = b->meta_sent ? (uint8_t)BKF_ST_ROW_TOKEN
                              : (uint8_t)BKF_ST_META;
    c->bk_sub = 0;
    c->tb_col = 0;
    c->tb_cell = 0;
    c->tb_row = 0;
    c->tb_sub = 0;
    {
        uint8_t pid = c->pkt_id;
        tdsp_request_begin(c, TDSP_REQ_BULK);
        c->pkt_id = pid;
    }
    return TDSP_OK;
}
