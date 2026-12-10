/* Private state and helpers. Not installed. */
#ifndef TDSP_INTERNAL_H
#define TDSP_INTERNAL_H

#include "tdsproto.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TDSP_CORE_MAGIC 0x54445350u   /* "TDSP" */
#define TDSP_FILL_MAGIC 0x5444464Cu   /* "TDFL" */
#define TDSP_PARAM_MAGIC  0x54445041u /* "TDPA" */
#define TDSP_PARAMS_MAGIC 0x54485041u /* "THPA" */
#define TDSP_TVP_MAGIC    0x54565031u /* "TVP1" */
#define TDSP_BULK_MAGIC   0x424b4c31u /* "BKL1" */

/* The wire's limit on parameters in one RPC call ("MAX 2100"). */
#define TDSP_PARAM_MAX 2100

/* How many server SSPI requests a login may answer before giving up. */
#define TDSP_SSPI_MAX_ROUNDS 8

#define TDSP_ALIGN_UP(n) (((n) + (TDSP_ALIGN - 1)) & ~((size_t)TDSP_ALIGN - 1))

/* LOGIN7's fixed part and its extension block. The record is built once into
   `l7_head`/`l7_ext` and streamed across packets, so these sizes live here. */
#define TDSP_LOGIN7_HEADER 94u
#define TDSP_LOGIN7_EXT    11u   /* 4-byte extension offset + 7-byte feature block */

enum {
    TDSP_CORE_F_POISONED = 1u << 0,
    TDSP_CORE_F_INPUT_CLOSED = 1u << 1,
    TDSP_CORE_F_LOGIN_DONE = 1u << 2
};

typedef enum {
    TDSP_PHASE_INIT = 0,
    TDSP_PHASE_TLS_BEFORE_PRELOGIN,
    TDSP_PHASE_PRELOGIN_OUT,
    TDSP_PHASE_PRELOGIN_IN,
    TDSP_PHASE_TLS_LOGIN,
    TDSP_PHASE_AUTH,
    TDSP_PHASE_LOGIN7_OUT,
    TDSP_PHASE_LOGIN_IN,
    TDSP_PHASE_SSPI_OUT,
    TDSP_PHASE_TLS_STOP,      /* login-only: Login7 sent, waiting for the driver to detach */
    TDSP_PHASE_READY,
    TDSP_PHASE_REQUEST_OUT,
    TDSP_PHASE_REQUEST_IN,
    TDSP_PHASE_FAILED
} tdsp_phase;

enum {
    TDSP_REQ_NONE = 0,
    TDSP_REQ_EXEC,
    TDSP_REQ_RPC,
    TDSP_REQ_BULK_SQL,   /* the INSERT BULK batch */
    TDSP_REQ_BULK        /* a BulkLoadBCP stream chunk, or its closing DONE */
};

enum {
    TDSP_STREAM_NONE = 0,
    TDSP_STREAM_PLP,
    TDSP_STREAM_LONG
};

/* One column descriptor, stored in `meta`. Exactly TDSP_COL_BYTES. */
struct tdsp_col {
    uint32_t name_off;        /* absolute offset of the UTF-16LE name in `in` */
    uint32_t udt_off;         /* absolute offset of the db name bytes, 0 = not UDT */
    uint16_t udt_len[4];      /* db, schema, type, assembly, in bytes */
    uint16_t max_len;         /* declared maximum, 0 for fixed/streamed */
    uint16_t name_len;        /* bytes of UTF-16LE */
    uint8_t  tds_type;
    uint8_t  flags;           /* TDSP_COL_F_* */
    uint8_t  scale;
    uint8_t  precision;
    uint8_t  collation[5];
};

enum { TDSP_COL_F_NULLABLE = 1u, TDSP_COL_F_UDT = 2u };

/* A builder's storage is opaque in the public header. The layouts live here
   so the request serializer can walk a parameter without a call per field.
   tdsp_type_name is exactly three borrowed slices, because TDSP_TYPE_NAME_MAX
   is 48 (three 16-byte tdsp_bytes on a 64-bit target): no tag field fits. */
struct tdsp_type_name {
    tdsp_bytes db, schema, type;   /* borrowed UTF-8, in wire order */
};

struct tdsp_param {
    uint32_t magic;
    int32_t  kind;             /* TDSP_K_* */
    uint32_t flags;            /* TDSP_PARAM_* */
    uint8_t  scale;
    uint8_t  precision;
    uint16_t max_len;          /* NVARCHAR chars / VARBINARY bytes; 0 or 0xFFFF */
    uint64_t total;            /* STREAM: declared size (chars for text, bytes otherwise) */
    uint8_t  total_set;
    tdsp_value v;              /* fixed kinds */
    const uint8_t *ptr;        /* NVARCHAR/VARBINARY/XML/UDT first chunk */
    uint32_t len;
    tdsp_bytes name;           /* borrowed UTF-8, empty = positional */
    const tdsp_type_name *type;
    const tdsp_sql_variant *variant;
    const tdsp_tvp *table;
};

struct tdsp_params {
    uint32_t magic;
    uint32_t nparams;
    uint32_t first;            /* byte offset of the tdsp_param array */
};

/* One table-valued parameter's column. The arrays are borrowed and hold
   exactly nrows entries; `nulls` is a (nrows + 7) / 8 bitmap or NULL.
   `resolved` is private: the declared maximum, or the widest non-NULL value
   when max_len is 0. It is recomputed by tdsp_rpc so the serializer never has
   to scan a column twice. */
struct tdsp_tvp_col {
    tdsp_type_name     udt;      /* TDSP_K_UDT only */
    tdsp_value_arrays  values;
    const uint8_t     *nulls;
    int32_t            kind;
    uint16_t           max_len;
    uint16_t           resolved;
    uint8_t            nullable;
    uint8_t            precision;
    uint8_t            scale;
};

struct tdsp_tvp {
    uint32_t       magic;
    uint16_t       ncols;
    uint8_t        type_set;
    uint32_t       nrows;
    uint32_t       first;       /* byte offset of the tdsp_tvp_col array */
    tdsp_bytes     schema;      /* the type's schema and name; no database */
    tdsp_bytes     type;
};

/* A bulk copy. The schema is fixed before the INSERT BULK batch is sent; the
   values and bitmaps are re-supplied for every chunk. `meta_sent` survives the
   chunks, because COLMETADATA is written once, with the first rows or with the
   final DONE. */
enum {
    TDSP_BULK_BUILD = 0,   /* setters only */
    TDSP_BULK_AWAIT,       /* INSERT BULK sent, its DONE not yet read */
    TDSP_BULK_OPEN,        /* the stream accepts a chunk */
    TDSP_BULK_CHUNK,       /* a chunk is queued or being drained */
    TDSP_BULK_END,         /* the final DONE is queued or being drained */
    TDSP_BULK_DONE,        /* final packet sent; the reply is being read */
    TDSP_BULK_FAILED
};

struct tdsp_bulk_col {
    tdsp_bytes          name;    /* borrowed UTF-8 identifier */
    struct tdsp_tvp_col shape;   /* values/nulls of the next chunk */
    uint8_t             set;     /* values supplied for the next chunk */
};

struct tdsp_bulk {
    uint32_t       magic;
    uint16_t       ncols;
    uint8_t        state;       /* TDSP_BULK_* */
    uint8_t        meta_sent;
    uint32_t       options;
    uint32_t       first;       /* byte offset of the tdsp_bulk_col array */
    uint32_t       nrows;       /* rows of the chunk being framed */
    tdsp_core     *core;
    tdsp_type_name table;
};

/* The bulk stream cursor (core.bk_stage). */
enum {
    BKF_ST_META = 0,
    BKF_ST_ROW_TOKEN,
    BKF_ST_CELL,
    BKF_ST_DONE,
    BKF_ST_FINISHED
};

/* The INSERT BULK text builder cursor (core.bk_sql_stage). */
enum {
    BKS_ST_HEADERS = 0,
    BKS_ST_START,
    BKS_ST_QUAL,
    BKS_ST_OPEN,
    BKS_ST_COL,
    BKS_ST_CLOSE,
    BKS_ST_OPT,
    BKS_ST_DONE
};

/* One parsed cell, built before it is committed to a fill. */
typedef struct {
    uint8_t  is_null;
    uint8_t  is_stream;
    uint8_t  stream_kind;      /* TDSP_STREAM_* */
    uint8_t  total_known;
    uint64_t total;            /* stream bytes left, when known */
    uint16_t cell_len;         /* FIXED: bytes written to `cell` */
    uint32_t off;              /* VAR: absolute offset into `in` */
    uint32_t len;              /* VAR: bytes */
    uint8_t  cell[TDSP_FIXED_INLINE_MAX];
} tdsp_cellres;

struct tdsp_fill {
    uint32_t magic;
    uint16_t ev;
    uint16_t flags;
    uint32_t ncells;
    uint32_t nbytes;
    uint16_t first;
    uint16_t count;
};

struct tdsp_core {
    uint32_t magic;
    uint32_t version;      /* the library's major, == TDSP_VERSION_MAJOR */
    uint32_t caller_minor; /* judged a minimum at init, then kept for later use */
    uint32_t flags;
    tdsp_phase phase;
    tdsp_fill fill;

    uint8_t *buf[7];
    size_t cap[7];

    /* Configuration, stored as UTF-8 and converted when LOGIN7 is built. */
    uint8_t host[256];
    uint8_t user[128];
    uint8_t password[128];
    uint8_t database[128];
    uint8_t appname[128];
    size_t host_len, user_len, password_len, database_len, appname_len;
    uint32_t port;
    uint32_t encrypt;
    uint32_t auth;
    uint32_t packet_size;

    uint32_t effective_encrypt;
    uint16_t effective_packet_size;
    uint32_t required;

    /* Output packet under construction / waiting to be written. */
    uint32_t out_len;
    uint32_t out_sent;
    uint32_t out_fill;         /* bulk stream: bytes staged in the open packet */

    /* Input: payload starts at buf[IN] + 8; the first 8 bytes stage a header. */
    uint32_t in_len;
    uint32_t in_pos;
    uint8_t hdr_used;
    uint8_t pkt_active;
    uint32_t pkt_remaining;
    uint8_t pkt_eom;
    uint8_t msg_eom;
    uint8_t pkt_type;           /* type byte of the packet being assembled */

    /* Login state learned from PRELOGIN/LOGINACK. */
    uint16_t prelogin_major, prelogin_minor, prelogin_build;
    uint32_t server_tds;
    uint16_t server_major, server_minor, server_build;
    uint8_t session_collation[5];
    uint8_t txn[8];
    int in_txn;

    /* External authentication token, borrowed until LOGIN7 is fully written. */
    const uint8_t *auth_token;
    uint32_t auth_len;
    uint8_t auth_ready;

    /* LOGIN7 resumable build: stage, source offset within it, and the two fixed
       blocks. `l7_active` is 0 once the last byte has been framed. */
    uint8_t l7_active;
    uint8_t l7_stage;
    uint32_t l7_src;
    uint8_t l7_head[TDSP_LOGIN7_HEADER];
    uint8_t l7_ext[TDSP_LOGIN7_EXT];
    const uint8_t *l7_token;
    uint32_t l7_token_len;

    /* Login SSPI exchange. `sspi_off/len` describe the server's token in `in`
       (absolute offset, valid until the next poll), `sspi_reply` is the
       caller's answer (valid until its last 0x11 packet is written), and
       `sspi_packet` says the token arrived as a whole 0x11 message. */
    uint8_t login_sent;
    uint8_t sspi_rounds;
    uint8_t sspi_packet;
    uint32_t sspi_off, sspi_len;
    const uint8_t *sspi_reply;
    uint32_t sspi_reply_len, sspi_reply_off;

    /* Last diagnostic / event data. */
    int32_t err_number;
    uint8_t err_class;
    uint8_t err_state;
    uint32_t err_off, err_len;
    uint8_t env_kind;
    uint32_t env_off, env_len;
    uint16_t env_packet_size;
    uint16_t done_flags;
    uint64_t done_affected;

    /* Routing ENVCHANGE, stored as UTF-8 in `env`. */
    uint32_t routing_off;
    uint16_t routing_len;
    uint16_t routing_port;

    /* Login message cursor. */
    uint8_t login_ack_seen;
    uint8_t login_done_seen;
    uint8_t login_error;

    /* ------------------------------------------------------- result parser */
    uint8_t  rs_state;          /* TDSP_RS_* */
    uint8_t  batch_done;        /* the batch's final DONE was consumed */
    uint8_t  rs_meta_started;   /* METADATA event emitted for this collection */
    uint16_t ncols;             /* columns announced by COLMETADATA */
    uint16_t meta_parsed;       /* descriptors written to `meta` */
    uint16_t meta_announced;    /* descriptors announced in COLUMNS batches */
    uint8_t  meta_skip;         /* metadata did not fit: TOO_SMALL then skip */

    uint8_t  skip_mode;         /* parse and discard cells */
    uint8_t  skip_to_end;       /* skip to the batch's DONE */
    uint64_t skip_cells;        /* cells left to skip when !skip_to_end */

    uint8_t  row_active;
    uint8_t  row_nbc;
    uint16_t row_col;
    uint8_t  row_nulls[TDSP_NULLS_BYTES];

    /* ATTENTION was sent: the result parser discards tokens until the DONE
       that carries DONE_ATTN, then the connection is idle again. */
    uint8_t  cancel_drain;

    uint8_t  stream_active;
    uint8_t  stream_col;        /* the cell's index in the fill */
    uint8_t  stream_kind;       /* TDSP_STREAM_* */
    uint8_t  stream_skip;       /* being drained by tdsp_skip */
    uint8_t  stream_is_return;  /* the streamed cell is a RETURN value */
    uint16_t stream_column;     /* the column's descriptor, for the encoding */
    uint8_t  stream_total_known;
    uint64_t stream_total;      /* bytes left of the whole value, when known */
    uint64_t stream_chunk;      /* bytes left in the current PLP chunk */

    /* Transcode carry state. `str_pend` holds source bytes (at most one UTF-8
       code point or UTF-16 unit) that were consumed from `in` but not yet
       decoded, because a PLP chunk ended mid-unit. */
    uint8_t  str_pend[4];
    uint8_t  str_pend_len;
    uint8_t  str_end;           /* the wire ended; flush pending, then finish */
    uint8_t  str_hi_valid;      /* high surrogate read, low one still owed */
    uint16_t str_hi;
    uint8_t  str_cp_valid;      /* decoded code point not yet written */
    uint32_t str_cp;

    uint16_t ret_ordinal;
    uint8_t  ret_status;
    uint32_t ret_name_off;
    uint16_t ret_name_len;
    uint8_t  ret_tds_type;
    uint8_t  ret_flags;
    uint8_t  ret_scale;
    uint8_t  ret_precision;
    uint16_t ret_max_len;
    uint8_t  ret_collation[5];

    /* Request framing. */
    uint8_t  req_kind;          /* TDSP_REQ_* */
    uint8_t  req_started;       /* prologue copied into the current packet */
    uint8_t  req_sent;          /* TDSP_EV_SENT emitted */
    uint8_t  req_eom;           /* last packet produced */
    uint8_t  pkt_id;
    const uint8_t *req_src;
    uint32_t req_len;           /* bytes of source (UTF-8 for EXEC) */
    uint32_t req_pos;           /* source bytes consumed */

    /* RPC payload serializer. One parameter at a time; the cursor lives here,
       not in a stage buffer, so a request is framed straight into `out`. */
    const tdsp_params *rp_params;
    uint32_t rp_nparams;
    uint32_t rp_iparam;
    uint8_t  rp_stage;          /* RP_ST_* */
    uint8_t  rp_sub;            /* value sub-stage, or UDT name part */
    uint8_t  rp_mode;           /* RP_VM_* */
    uint8_t  rp_by_id;
    uint16_t rp_proc_id;
    const uint8_t *rp_proc;     /* UTF-8 procedure name */
    uint32_t rp_proc_len;
    uint32_t rp_off;            /* bytes of the current fixed blob emitted */
    uint32_t rp_src;            /* non-streamed text/raw source position */
    uint32_t rp_wire_left;      /* streamed PLP chunk bytes still to emit */
    uint32_t rp_units;          /* UTF-16 units of the current text value */
    const uint8_t *rp_chunk;    /* supplied chunk, valid until the next event */
    uint32_t rp_chunk_len;
    uint8_t  rp_more;           /* the supplied chunk is not the last */
    uint8_t  rp_have_chunk;
    uint8_t  rp_wait;           /* a chunk is needed to continue */
    uint8_t  rp_need_param;     /* poll reports TDSP_EV_NEED_PARAM */
    uint8_t  rp_total_known;    /* a STREAM value declared its size */
    uint64_t rp_total;          /* that size, in wire bytes */
    uint8_t  rp_pend[4];        /* partial UTF-8 sequence across chunks */
    uint8_t  rp_pend_len;
    uint32_t rp_spos;           /* position in rp_chunk */

    /* Table-valued parameter body serializer (rpc.c). */
    uint16_t tb_col;
    uint16_t tb_cell;
    uint32_t tb_row;
    uint8_t  tb_stage;
    uint8_t  tb_sub;
    uint8_t  tb_next;
    uint8_t  tb_part;
    uint8_t  tb_plp;

    /* Bulk copy serializer (rpc.c). `bk_bulk` is also the copy-in-progress
       marker every other request consults. */
    struct tdsp_bulk *bk_bulk;
    uint8_t  bk_stage;
    uint8_t  bk_sub;
    uint8_t  bk_final;         /* the stream's DONE token belongs to this request */
    uint8_t  bk_chunk_done;    /* every payload byte of this request is framed */
    uint8_t  bk_sql_stage;
    uint8_t  bk_sql_quote;     /* inside a quoted identifier: 0 '[', 1 name, 2 ']' */
    uint8_t  bk_sql_part;
    uint16_t bk_sql_col;
};

/* Result parser states. */
enum {
    TDSP_RS_TOKEN = 0,
    TDSP_RS_COLMETA,
    TDSP_RS_ROW
};

/* UTF-8 <-> UTF-16 utilities. */
int tdsp_utf8_valid(const uint8_t *s, size_t len);
size_t tdsp_utf16_units(const uint8_t *s, size_t len);
tdsp_rc tdsp_utf8_to_utf16le(const uint8_t *s, size_t len,
                             uint8_t *dst, size_t cap, size_t *used);
size_t tdsp_utf16le_to_utf8_size(const uint8_t *s, size_t len);
tdsp_rc tdsp_utf16le_to_utf8(const uint8_t *s, size_t len, uint8_t *dst,
                             size_t cap, size_t *used, int truncate);
/* Decode one UTF-8 code point for a streaming caller. Returns bytes consumed
   (1..4), or 0 when `avail` holds only a valid prefix. An invalid sequence
   yields U+FFFD and consumes one byte. */
uint32_t tdsp_utf8_unit(const uint8_t *s, uint32_t avail, uint32_t *cp);

/* Core helpers. */
void tdsp_poison(tdsp_core *c, tdsp_rc rc);
void tdsp_fill_set(tdsp_core *c, tdsp_ev ev);
void tdsp_reset_session(tdsp_core *c, int keep_config);

/* Framing. */
tdsp_rc tdsp_out_packet(tdsp_core *c, uint8_t type, uint8_t status,
                        const void *payload, size_t len);
void tdsp_in_parse_header(tdsp_core *c);
void tdsp_input_reset(tdsp_core *c);
int tdsp_in_message_ready(const tdsp_core *c);

/* Login. `tdsp_login7_begin` lays the record out and frames the first packet;
   `tdsp_login7_next` frames the next one and reports whether it produced any,
   so LOGIN7 can span as many packets as the negotiated size requires. */
tdsp_rc tdsp_build_prelogin(tdsp_core *c);
tdsp_rc tdsp_parse_prelogin(tdsp_core *c);
tdsp_rc tdsp_login7_begin(tdsp_core *c);
tdsp_rc tdsp_login7_next(tdsp_core *c, int *produced);
tdsp_rc tdsp_start_login(tdsp_core *c);
tdsp_ev tdsp_parse_login_message(tdsp_core *c, tdsp_rc *rc);
/* One SSPI reply message, packet type 0x11: a raw payload split across packets,
   EOM on the last. */
tdsp_rc tdsp_sspi_frame(tdsp_core *c, int *produced);

/* Results. Each returns 0 on success and sets *stall when the unit needs more
   input; on stall the core's cursor is left where it was. */
tdsp_rc tdsp_result_step(tdsp_core *c, tdsp_ev *ev, int *stall);
tdsp_rc tdsp_meta_begin(tdsp_core *c, int *stall);
tdsp_rc tdsp_meta_columns(tdsp_core *c, int *stall);
tdsp_rc tdsp_row_cells(tdsp_core *c, int *stall);
tdsp_rc tdsp_token_done(tdsp_core *c, int *stall);
tdsp_rc tdsp_token_envchange(tdsp_core *c, int *stall);
tdsp_rc tdsp_token_error(tdsp_core *c, int is_error, int *stall);
tdsp_rc tdsp_token_return(tdsp_core *c, int *stall);
tdsp_rc tdsp_token_return_status(tdsp_core *c, int *stall);

/* A value at c->in_pos: 1 parsed, 0 needs input (cursor restored), -1 bad. */
int tdsp_parse_cell(tdsp_core *c, const struct tdsp_col *col, tdsp_cellres *r);
int tdsp_decode_value(const struct tdsp_col *col, const uint8_t *v, uint32_t n,
                      tdsp_cellres *r);
int tdsp_fill_put(tdsp_core *c, const struct tdsp_col *col,
                  const tdsp_cellres *r);
int tdsp_type_info_at(tdsp_core *c, uint32_t start, struct tdsp_col *col,
                      uint32_t *end, int *need);

/* Meta accessor helpers. Descriptors live unaligned in `meta`, so they are
   copied out rather than cast. */
int tdsp_col_load(const tdsp_core *c, uint16_t i, struct tdsp_col *out);
uint8_t tdsp_wire_encoding(const struct tdsp_col *col);
uint16_t tdsp_wire_codepage(const struct tdsp_col *col);
int tdsp_col_streamed(const struct tdsp_col *col);
uint8_t tdsp_col_cell_kind(const struct tdsp_col *col);
uint16_t tdsp_col_cell_size(const struct tdsp_col *col);
uint32_t tdsp_col_cell_align(const struct tdsp_col *col);

/* Collation tables. */
uint16_t tdsp_codepage_for_sortid(uint8_t id);
uint16_t tdsp_codepage_for_lcid(uint32_t lcid);

/* One code page's decode tables (codepage_tables.c). `single` always has 256
   entries; a lead byte's entry there is unused. The lead arrays are NULL for a
   single-byte page. `0xFFFD` marks a byte or pair with no mapping. */
struct tdsp_cp_table {
    uint16_t codepage;
    const uint16_t *single;
    const uint8_t  *lead_first;
    const uint8_t  *lead_last;
    const uint16_t *lead_off;
    const uint16_t *values;
    uint32_t values_len;
};

extern const struct tdsp_cp_table tdsp_cp_437;
extern const struct tdsp_cp_table tdsp_cp_850;
extern const struct tdsp_cp_table tdsp_cp_874;
extern const struct tdsp_cp_table tdsp_cp_932;
extern const struct tdsp_cp_table tdsp_cp_936;
extern const struct tdsp_cp_table tdsp_cp_949;
extern const struct tdsp_cp_table tdsp_cp_950;
extern const struct tdsp_cp_table tdsp_cp_1250;
extern const struct tdsp_cp_table tdsp_cp_1251;
extern const struct tdsp_cp_table tdsp_cp_1252;
extern const struct tdsp_cp_table tdsp_cp_1253;
extern const struct tdsp_cp_table tdsp_cp_1254;
extern const struct tdsp_cp_table tdsp_cp_1255;
extern const struct tdsp_cp_table tdsp_cp_1256;
extern const struct tdsp_cp_table tdsp_cp_1257;
extern const struct tdsp_cp_table tdsp_cp_1258;

/* The decode table for a code page, NULL when this build has none. */
const struct tdsp_cp_table *tdsp_cp_find(uint16_t codepage);
/* The code page a collation names, 0 when it names none. */
uint16_t tdsp_collation_codepage(const uint8_t c[5]);

/* Whole-value code-page transcoders. *used receives the required size on
   TDSP_TOO_SMALL; an unmapped byte becomes U+FFFD. */
tdsp_rc tdsp_cp_to_utf8 (uint16_t codepage, const uint8_t *src, size_t len,
                          uint8_t *dst, size_t cap, size_t *used);
tdsp_rc tdsp_cp_to_utf16(uint16_t codepage, const uint8_t *src, size_t len,
                          uint8_t *dst, size_t cap, size_t *used);
/* Decode one unit. Returns bytes consumed (1 or 2) or 0 when more input is
   needed, and fills *cp (u16, U+FFFD when unmapped). */
uint32_t tdsp_cp_unit(const struct tdsp_cp_table *t, const uint8_t *p,
                      uint32_t avail, uint16_t *cp);

/* Streams. */
tdsp_rc tdsp_stream_read(tdsp_core *c, void *dst, size_t cap, size_t *used,
                         int *more);
tdsp_rc tdsp_stream_skip_inner(tdsp_core *c, int *more);

/* Requests. frame() builds one packet into `out`; *produced is 0 once the
   payload is exhausted. */
tdsp_rc tdsp_request_frame(tdsp_core *c, int *produced);

/* The RPC half of framing (rpc.c). Fills at most `cap` payload bytes. *done is
   set when the whole body has been written; *need_param when a streamed value
   waits for tdsp_param_supply. */
tdsp_rc tdsp_rpc_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                      uint32_t *used, int *need_param, int *done);

/* Builder helpers shared by rpc.c and param.c. */
const struct tdsp_param *tdsp_params_at_raw(const tdsp_params *ps, size_t i);
void tdsp_rpc_reset(tdsp_core *c);

/* The kinds a table-valued parameter's column can carry. */
int tdsp_tvp_kind_ok(int32_t kind);

/* Bulk copy wire side (rpc.c). `tdsp_bulk_sql_fill` builds the INSERT BULK
   batch, `tdsp_bulk_fill` the stream (COLMETADATA, rows, DONE). */
tdsp_rc tdsp_bulk_sql_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                          uint32_t *used, int *done);
tdsp_rc tdsp_bulk_fill(tdsp_core *c, uint8_t *dst, uint32_t cap,
                       uint32_t *used, int *done);
/* Every check that could otherwise fail after the first stream byte. */
int tdsp_bulk_validate_chunk(const struct tdsp_bulk *b, uint32_t nrows);

/* Common request setup: reset the result parser and open the output phase. */
void tdsp_request_begin(tdsp_core *c, uint8_t kind);

/* Drops the consumed prefix of `in`, moving the live tail to offset 0. Safe at
   the start of a poll, when the previous fill has been consumed. */
void tdsp_result_compact(tdsp_core *c);

#endif
