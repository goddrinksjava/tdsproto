/* tdsproto — a sans-I/O TDS 7.4 (SQL Server) protocol core in C11.
 *
 * You feed it bytes; it hands you bytes back. Sockets, TLS, timeouts, threads
 * and allocation are the driver's business. Concretely, the core performs no
 * I/O, allocates nothing, starts no threads and installs no signals; every
 * buffer is caller-provided at init and never grows.
 *
 * The whole protocol is strictly sequential — one request in flight, one open
 * stream, one row cursor (no MARS) — and it moves in one shape:
 *
 *      drain `out`  ->  tdsp_poll  ->  consume cells  ->  act on the event
 *
 * On TDSP_EV_NEED_IN the driver reads straight into tdsp_in_slot() and
 * acknowledges the count with tdsp_in_advance(); the core owns that buffer and
 * rebases it, so no bytes are ever moved twice.
 *
 * Data crosses as offsets, never pointers. Columns are identified by position
 * and nulls live in a bitmap, so a cell carries no tag of its own; hot-path
 * crossings happen once per fill, not once per cell.
 *
 * Handles (tdsp_core), the fill record and column descriptors are opaque. The
 * `values` buffer format is not a public struct either: fixed cells are `elem`
 * bytes at the alignment rule below, a variable-length cell is
 * TDSP_VAR_CELL_BYTES bytes (u32 off, u32 len), and nulls live in the
 * bitmap. There is no record type in this header that no function uses.
 *
 * This header is the contract: every type, constant and function below is
 * documented at its declaration.
 */

#ifndef TDSPROTO_H
#define TDSPROTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared-library builds may redefine this to a visibility attribute. */
#ifndef TDSP_API
#define TDSP_API
#endif

/* Version handshake. The public version is semantic:
     - patch: compatible fixes only;
     - minor: backward-compatible additions, no existing signature or layout
       changes;
     - major: anything that can break an existing caller.
   tdsp_init judges both numbers. The major must be equal; the minor is a
   minimum: a caller built for a newer minor needs a newer library, because the
   additions it may use are not there, and that is not a configuration this
   library supports. A caller built for an older minor works, since minors only
   add. The library's own minor and patch are exposed so a caller can log or
   require them explicitly. */
#define TDSP_VERSION_MAJOR 1
#define TDSP_VERSION_MINOR 0
#define TDSP_VERSION_PATCH 0

/* ------------------------------------------------------------------ limits */

/* Declared fixed-width cells (char/nchar/binary) inline up to this many bytes;
   a larger one uses the variable-length ref instead. Measured crossover is
   ~28 B, so 24 is the last multiple of 8 below it. Nothing else inlines:
   varchar/nvarchar/nvarchar(5) are always refs. */
#define TDSP_FIXED_INLINE_MAX 24

/* Minimum `in` capacity. 8 KiB holds the largest unit a conforming server
   makes the parser keep whole — an ERROR/INFO token, a UDT column descriptor,
   or a sql_variant cell — so a NEED_IN slot is never empty. A non-conforming
   ERROR/INFO or ENVCHANGE body whose 16-bit length exceeds the buffer is a
   protocol error: the connection fails rather than buffering it. */
#define TDSP_IN_MIN (8 * 1024)

/* The null bitmap is a fixed buffer: one bit per cell of a fill. 512 B is
   4096 cells, the SQL Server maximum columns per result set, so a fill holds
   at most TDSP_MAX_CELLS cells whatever the other buffers could hold. */
#define TDSP_NULLS_BYTES 512
#define TDSP_MAX_CELLS   (8 * TDSP_NULLS_BYTES)

/* One opaque column descriptor occupies exactly this many bytes of `meta`.
   The library static-asserts that its descriptor fits, so this is a
   compile-time constant rather than a compiler-padding detail of some struct.
   32 holds the whole descriptor, including a UDT's four borrowed name slices. */
#define TDSP_COL_BYTES 32
#define TDSP_MAX_COLS  4096                          /* SQL Server max columns */
#define TDSP_META_MAX  (TDSP_MAX_COLS * TDSP_COL_BYTES)   /* 128 KiB */

/* The most a tdsp_type_name can occupy: three borrowed slices, in wire order
   (db, schema, type). It is a target-dependent size — 48 where a pointer is 8
   bytes, 24 where it is 4 — so this is an upper bound for static allocation;
   tdsp_type_name_size() is exact. */
#define TDSP_TYPE_NAME_MAX 48

/* Alignment every caller-provided `void *state` must have: tdsp_core,
   tdsp_params, tdsp_type_name, tdsp_tvp and tdsp_bulk. 8 covers every scalar
   the core stores (int64_t, double) on every target; over-aligning is fine.
   The state itself is opaque and sized by the corresponding size() function.
   There is no fixed maximum: reserve the exact size in an arena, or use a
   caller-chosen backing array and pass its capacity to the init function. */
#define TDSP_ALIGN 8

/* ----------------------------------------------------------------- results */

typedef enum {
    TDSP_OK = 0,
    TDSP_NEED_IN,     /* feed more input */
    TDSP_NEED_OUT,    /* drain `out` */
    TDSP_IDLE,        /* waiting for a request */
    TDSP_BUSY,        /* a request, stream or fill is open */
    TDSP_TOO_SMALL,   /* *used = bytes required */
    TDSP_TOO_LONG,    /* an input string exceeds the field capacity */
    TDSP_NOT_TEXT,    /* binary/varbinary/image: no text encoding */
    TDSP_ENCODING,    /* collation names no encoding the core knows */
    TDSP_ERR,
    TDSP_VERSION_MISMATCH /* the caller needs a different library version */
} tdsp_rc;

/* Return codes. Unless a declaration says otherwise, a function returning
   tdsp_rc answers TDSP_OK on success or TDSP_ERR for a fault it can see: a
   NULL or foreign handle, an index or selector out of range, a call in a phase
   the operation does not accept, a description that does not hold together.
   Any other code — TDSP_BUSY, TDSP_TOO_SMALL, TDSP_TOO_LONG, TDSP_NOT_TEXT,
   TDSP_ENCODING, TDSP_NEED_IN, TDSP_VERSION_MISMATCH — is named at the
   declaration that can return it, and no function returns a code its
   declaration does not list. */

typedef enum {
    TDSP_EV_NONE = 0,
    TDSP_EV_NEED_IN, TDSP_EV_NEED_OUT, TDSP_EV_NEED_PARAM,
    TDSP_EV_IDLE, TDSP_EV_BUSY,
    TDSP_EV_SENT, TDSP_EV_CLOSED,
    TDSP_EV_METADATA, TDSP_EV_COLUMNS, TDSP_EV_DONE, TDSP_EV_RETURN,
    TDSP_EV_TOO_SMALL,
    TDSP_EV_ERROR, TDSP_EV_INFO, TDSP_EV_ENVCHANGE,
    TDSP_EV_TLS_START, TDSP_EV_TLS_STOP, TDSP_EV_AUTH, TDSP_EV_LOGIN_OK,
    TDSP_EV_ROUTING, TDSP_EV_ERR
} tdsp_ev;

/* What one tdsp_poll() found. Opaque and core-owned: the core hands out a
   pointer that is valid until the next poll (never NULL). It is a handle to
   the core's record, not a value to copy — which also keeps a by-value struct
   out of every foreign-function binding. Read it with the tdsp_fill_*
   accessors; they are called a handful of times per fill, never per cell. */
typedef struct tdsp_fill tdsp_fill;

enum { TDSP_FILL_STREAM = 1 };   /* the fill ends at a stream marker */

/* A TDSP_VAR cell: TDSP_VAR_CELL_BYTES bytes of `values`, holding u32 off (into
   `in`; UINT32_MAX == the value is streamed, drain it with tdsp_stream_*) then
   u32 len (payload bytes). Nothing is copied; the bytes stay valid until the
   next poll.

   The layout is documented here rather than typed because no function takes or
   returns it: the core writes those 8 bytes into `values` and the caller reads
   them while walking, with two 4-byte loads of its own. There is deliberately no
   helper in this header — an out-of-line one would cost a call per
   variable-length cell (measured ~0.3 ns/cell, 7-16% of the walk) and an inline
   one would put code in a header that otherwise only declares. */
#define TDSP_VAR_CELL_BYTES 8

/* --------------------------------------------------------- cell layouts

   A TDSP_FIXED cell is exactly sizeof(T) bytes of `values` — the struct as laid
   out below, with no holes — at the alignment min(sizeof(T), sizeof(void*)).
   A null cell consumes no offset at all: the null bit is tested before any
   alignment, which is what makes a NULLTYPE (0x1F) column's elem 0 harmless —
   that type has no non-null representation, so its cells are always null and
   the zero never reaches align_up.
   The core zeroes the slot before writing it, so every byte of a fill is
   defined. Read a cell with memcpy, not by casting: on a 32-bit target a
   16-byte cell sits at a 4-byte-aligned offset.

     bit, tinyint                    1   uint8 (tinyint is unsigned, 0..255)
     smallint                        2   int16
     int                             4   int32
     bigint                          8   int64
     real                            4   float
     float                           8   double
     money4, money                   4/8 int32/int64, scaled by 1e-4
     date                            4   tdsp_date
     time(n)                         8   tdsp_time
     datetime, smalldatetime,
       datetime2(n)                 12   tdsp_datetime2
     datetimeoffset(n)              16   tdsp_datetimeoffset
     decimal, numeric               16   tdsp_decimal, scale from the column
     uniqueidentifier               16   16 bytes in RFC 4122 order
     char/nchar/binary(n), n <= 24   n   as the wire carries them, in the
                                          column's encoding
     null (NULLTYPE, 0x1F)           0   no bytes; the cell is always NULL
     everything else                     TDSP_VAR_CELL_BYTES

   `elem` is the size of the *cell*, not of the wire value: a legacy datetime
   is 8 bytes on the wire and 12 here. */

/* TDS stores days since 0001-01-01; the core converts to calendar fields. */
typedef struct {
    int16_t year;             /* 1..9999 */
    uint8_t month;            /* 1..12 */
    uint8_t day;              /* 1..31 */
} tdsp_date;                  /* 4 bytes */

/* A time of day, exact to 100 ns. TDS time(n) is 10^-scale seconds (scale
   0..7); the core scales it to 10^-7. */
typedef struct {
    uint32_t seconds;         /* since midnight, 0..86399 */
    uint32_t fraction;        /* 0..9999999, units of 100 ns */
} tdsp_time;                  /* 8 bytes */

/* datetime2(n), and legacy datetime/smalldatetime normalized into it. The
   legacy 1/300 s grid has no exact 100 ns representation; those cells carry
   the nearest 100 ns, at most 50 ns away. */
typedef struct {
    tdsp_date date;
    tdsp_time time;
} tdsp_datetime2;             /* 12 bytes */

/* `utc` is the instant the wire carries; add `offset_minutes` for local time. */
typedef struct {
    tdsp_datetime2 utc;
    int32_t offset_minutes;   /* minutes east of UTC */
} tdsp_datetimeoffset;        /* 16 bytes */

/* decimal/numeric as a 128-bit two's-complement integer: sign and magnitude in
   one, no separate negative flag. The value is (int128)(hi:lo) * 10^-scale,
   with `scale` from the column descriptor. 38 digits always fit (10^38-1 is
   below 2^127), and no __int128 is needed to name the type. */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} tdsp_decimal;               /* 16 bytes */

#if !defined(__cplusplus)
/* The cell layouts are fixed: a binding that mirrors them mirrors this exactly. */
_Static_assert(sizeof(tdsp_date) == 4, "tdsp_date is a 4-byte cell");
_Static_assert(offsetof(tdsp_date, month) == 2 && offsetof(tdsp_date, day) == 3,
               "tdsp_date has no holes");
_Static_assert(sizeof(tdsp_time) == 8, "tdsp_time is an 8-byte cell");
_Static_assert(offsetof(tdsp_time, fraction) == 4, "tdsp_time has no holes");
_Static_assert(sizeof(tdsp_datetime2) == 12, "tdsp_datetime2 is a 12-byte cell");
_Static_assert(offsetof(tdsp_datetime2, time) == 4, "tdsp_datetime2 has no holes");
_Static_assert(sizeof(tdsp_datetimeoffset) == 16,
               "tdsp_datetimeoffset is a 16-byte cell");
_Static_assert(offsetof(tdsp_datetimeoffset, offset_minutes) == 12,
               "tdsp_datetimeoffset has no holes");
_Static_assert(sizeof(tdsp_decimal) == 16, "tdsp_decimal is a 16-byte cell");
_Static_assert(offsetof(tdsp_decimal, hi) == 8, "tdsp_decimal has no holes");
#endif

/* --------------------------------------------------------- RPC parameters

   The kinds a parameter can carry. The field is int32_t, like every API-level
   selector in this header; wire-level codes (tdsp_col_tds_type) are uint8_t.
   A zeroed descriptor has kind 0, which is not a kind, so a forgotten field
   surfaces as an error instead of silently behaving like a default. */
enum {
    TDSP_K_BIT = 1,
    TDSP_K_TINYINT, TDSP_K_SMALLINT, TDSP_K_INT, TDSP_K_BIGINT,
    TDSP_K_REAL, TDSP_K_FLOAT,
    TDSP_K_NVARCHAR, TDSP_K_VARBINARY,
    TDSP_K_UNIQUEIDENTIFIER, TDSP_K_DECIMAL, TDSP_K_MONEY,
    TDSP_K_DATE, TDSP_K_TIME, TDSP_K_DATETIME2, TDSP_K_DATETIMEOFFSET,
    TDSP_K_XML,
    TDSP_K_UDT, TDSP_K_SQL_VARIANT, TDSP_K_TABLE
};

enum { TDSP_PARAM_NULL = 1, TDSP_PARAM_OUTPUT = 2, TDSP_PARAM_STREAM = 4 };

/* Borrowed bytes: the pointer and its length always travel together. */
typedef struct { const uint8_t *ptr; uint32_t len; } tdsp_bytes;

typedef struct tdsp_sql_variant   tdsp_sql_variant;
typedef struct tdsp_tvp       tdsp_tvp;
typedef struct tdsp_bulk      tdsp_bulk;
typedef struct tdsp_core      tdsp_core;

/* The value, chosen by `kind`, for every kind `tdsp_param_set` carries; a
   variant's inner value uses it too. NVARCHAR/VARBINARY/XML hold a pointer because
   only they can be large. UNIQUEIDENTIFIER, DECIMAL, UDT, SQL_VARIANT and TABLE are not
   reachable through tdsp_param_set — they have setters of their own. */
typedef union tdsp_value {
    const uint8_t *ptr;   /* NVARCHAR/VARBINARY/XML: the first chunk, `len` bytes */
    uint8_t  u8;  int16_t i16;  int32_t i32;  int64_t i64;
    float    f32;  double  f64;
    tdsp_date           date;
    tdsp_time           time;
    tdsp_datetime2      dt2;
    tdsp_datetimeoffset dto;
    tdsp_decimal        dec;
    uint8_t             uuid[16];   /* RFC 4122 order; reversed on the wire */
} tdsp_value;

/* The three-part name a CLR type is resolved by. Opaque: three UTF-8 slices in
   wire order (db, schema, type), built with tdsp_type_name_set. Schema and type
   are required; db may be empty (the session's current database). A TVP's type
   is not this shape: SQL Server forbids a database part there, so
   tdsp_tvp_type takes schema and type alone. */
typedef struct tdsp_type_name tdsp_type_name;

/* A variant's inner value, canonical in both directions. `len` counts the
   bytes at v.ptr: UTF-8 for NVARCHAR when writing, the wire bytes when reading.
   `max_len` is the envelope's byte maximum for NVARCHAR and VARBINARY alike (0 =
   derive) — not tdsp_param's characters-for-NVARCHAR rule. */
typedef struct tdsp_sql_variant_value {
    int32_t    kind;      /* scalar kinds: BIT, TINYINT..BIGINT, REAL, FLOAT, NVARCHAR,
                             VARBINARY, UNIQUEIDENTIFIER, DECIMAL, MONEY, DATE, TIME,
                             DATETIME2, DATETIMEOFFSET */
    tdsp_value v;
    uint32_t   len;
    uint8_t    precision, scale;
    uint16_t   max_len;
} tdsp_sql_variant_value;

/* A sql_variant, direction-neutral: the caller fills it to write one, and
   tdsp_sql_variant_decode fills it to read one. The core derives the base type and
   the properties from `value` and writes the variant's own encoding, which is
   neither a cell's nor a parameter's. `collation` is the session's when zeros. */
struct tdsp_sql_variant {
    tdsp_sql_variant_value value;
    uint8_t collation[5];
};

/* A TVP's columnar values: one array of `nrows` elements, the member named by
   the column's kind; the element types are the same tdsp_value uses. This one
   stays public: it is a pointer-sized value handed to a setter. */
typedef union tdsp_value_arrays {
    const uint8_t    *u8;      /* BIT, TINYINT */
    const int16_t    *i16;     /* SMALLINT */
    const int32_t    *i32;     /* INT */
    const int64_t    *i64;     /* BIGINT, MONEY */
    const float      *f32;     /* REAL */
    const double     *f64;     /* FLOAT */
    const tdsp_bytes *bytes;   /* NVARCHAR, VARBINARY, UDT */
    const tdsp_decimal *dec;   /* DECIMAL */
    const tdsp_date    *date;
    const tdsp_time    *time;
    const tdsp_datetime2      *dt2;
    const tdsp_datetimeoffset *dto;
    const uint8_t (*uuid)[16];
} tdsp_value_arrays;

/* One RPC parameter and the list that holds one. Opaque: a parameter is built
   once per call with the setters below, never read per cell, so hiding the
   layout costs nothing and keeps it out of every language binding. */
typedef struct tdsp_param  tdsp_param;
typedef struct tdsp_params tdsp_params;

/* ---------------------------------------------------------------- builders

   A parameter list, a type name, a table-valued parameter and a bulk copy are
   opaque: they are built once per call or per column, so a call per field costs
   nothing there, and a binding does not have to mirror their layout. The core
   allocates nothing: the caller passes storage sized by the corresponding
   size() function and aligned to TDSP_ALIGN. */

/* The parameter list: `nparams` descriptors in one caller-provided block.
   tdsp_params_size() is the exact storage for that count and
   tdsp_params_init() zeroes it. Neither the list nor a parameter stores a
   value: the setters below only point at the caller's data. */
TDSP_API size_t       tdsp_params_size(size_t nparams);
TDSP_API tdsp_params *tdsp_params_init(void *state, size_t nparams);
TDSP_API tdsp_param  *tdsp_params_at(tdsp_params *ps, size_t i);  /* NULL if out of range */

TDSP_API tdsp_rc tdsp_param_name (tdsp_param *p, tdsp_bytes name);  /* empty = positional */
/* TDSP_PARAM_NULL | TDSP_PARAM_OUTPUT | TDSP_PARAM_STREAM, replacing all flags.
   A NULL still names its type: call one of the value setters first — for
   NVARCHAR/VARBINARY its max_len is the part the NULL needs. A TVP cannot be
   NULL. */
TDSP_API tdsp_rc tdsp_param_flags(tdsp_param *p, uint32_t flags);

/* The fixed-size kinds: BIT, TINYINT..BIGINT, REAL, FLOAT, MONEY, DATE, TIME,
   DATETIME2, DATETIMEOFFSET. `scale` matters for the three temporal kinds that
   have one and is ignored otherwise. UNIQUEIDENTIFIER and DECIMAL have their
   own setters: the union's uuid is an array that cannot be initialized through
   it, and a decimal needs a precision as well as a scale. */
TDSP_API tdsp_rc tdsp_param_set             (tdsp_param *p, int32_t kind,
                                             tdsp_value v, uint8_t scale);
TDSP_API tdsp_rc tdsp_param_decimal         (tdsp_param *p, const tdsp_decimal *v,
                                             uint8_t precision, uint8_t scale);
TDSP_API tdsp_rc tdsp_param_uniqueidentifier(tdsp_param *p, const uint8_t uuid[16]);

/* NVARCHAR, VARBINARY, XML: `ptr` is the first chunk, and TDSP_PARAM_STREAM
   continues it. max_len: NVARCHAR characters, VARBINARY bytes, 0 = derive,
   0xFFFF = MAX; XML has no declared width. */
TDSP_API tdsp_rc tdsp_param_nvarchar (tdsp_param *p, const void *ptr, uint32_t len,
                                      uint16_t max_len);
TDSP_API tdsp_rc tdsp_param_varbinary(tdsp_param *p, const void *ptr, uint32_t len,
                                      uint16_t max_len);
TDSP_API tdsp_rc tdsp_param_xml      (tdsp_param *p, const void *ptr, uint32_t len);

/* The declared size of a streamed value: NVARCHAR/XML in UTF-16 characters,
   VARBINARY/UDT in bytes. Required (after the value's setter) for a parameter
   with TDSP_PARAM_STREAM: SQL Server rejects the unknown-PLP sentinel for a
   parameter, so the total is written before the first chunk. A total above
   INT64_MAX is TDSP_TOO_LONG. */
TDSP_API tdsp_rc tdsp_param_total    (tdsp_param *p, uint64_t total);

/* A UDT: the type, and the value in the type's own serialization. `value` is
   the first chunk; TDSP_PARAM_STREAM continues it through tdsp_param_supply,
   because a UDT value is PLP on the wire. */
TDSP_API tdsp_rc tdsp_param_udt        (tdsp_param *p, const tdsp_type_name *type,
                                        tdsp_bytes value);
/* A sql_variant parameter. `v` is borrowed until TDSP_EV_SENT; the core
   derives the base type and its properties from `value` and writes the
   variant's own encoding. */
TDSP_API tdsp_rc tdsp_param_sql_variant(tdsp_param *p, const tdsp_sql_variant *v);
/* A table-valued parameter, input only and never NULL. The TVP needs its type
   and at least one column (tdsp_tvp_type, tdsp_tvp_col_shape) and is borrowed
   until TDSP_EV_SENT; tdsp_rpc validates every value before framing. */
TDSP_API tdsp_rc tdsp_param_table      (tdsp_param *p, const tdsp_tvp *t);

TDSP_API size_t          tdsp_type_name_size(void);       /* exact; <= TDSP_TYPE_NAME_MAX */
TDSP_API tdsp_type_name *tdsp_type_name_init(void *state); /* zeroes; size() bytes */

/* Schema and type are UTF-8 and both are required; an empty db means the
   session's current database. The slices are borrowed, not copied. */
TDSP_API tdsp_rc tdsp_type_name_set(tdsp_type_name *n, tdsp_bytes db,
                                    tdsp_bytes schema, tdsp_bytes type);

/* Any out pointer may be NULL. The slices are borrowed from the name. */
TDSP_API tdsp_rc tdsp_type_name_get(const tdsp_type_name *n, tdsp_bytes *db,
                                    tdsp_bytes *schema, tdsp_bytes *type);

/* A table-valued parameter. Input only (never NULL, never OUTPUT); zero rows is
   an empty table. `state` holds the header and `ncols` column descriptors.

   Every column array holds exactly `nrows` entries and every bitmap holds at
   least (nrows + 7) / 8 bytes, LSB-first; with nrows == 0 the arrays may be
   NULL. `max_len` is the declared maximum (NVARCHAR in characters, VARBINARY in
   bytes), 0 to derive it from the widest non-NULL value, or 0xFFFF for MAX; it
   is 0 for every other kind. A column that is not nullable must not have a bit
   set in its bitmap. XML, SQL_VARIANT and TABLE are not TVP column kinds. The
   values are borrowed until TDSP_EV_SENT; tdsp_rpc refuses the call before any
   packet is framed if a value does not fit, is not UTF-8, or a date, time or
   decimal cannot be encoded. */
TDSP_API size_t    tdsp_tvp_size(uint16_t ncols);
TDSP_API size_t    tdsp_tvp_col_size(void);
TDSP_API tdsp_tvp *tdsp_tvp_init(void *state, uint16_t ncols, uint32_t nrows);

/* The table type's two legal parts. SQL Server refuses a TVP whose TYPE_INFO
   carries a database name (error 8047), so this takes no db and the wire always
   sends an empty one. */
TDSP_API tdsp_rc tdsp_tvp_type      (tdsp_tvp *t, tdsp_bytes schema,
                                     tdsp_bytes type);
/* One column, by position: `col_shape` names its type and declared
   properties, `col_values` the `nrows`-entry array (the member its kind
   selects), `col_nulls` the bitmap (NULL = no NULLs), and `col_udt` the CLR
   type of a UDT column, which the shape cannot carry. All of it is borrowed
   until TDSP_EV_SENT. */
TDSP_API tdsp_rc tdsp_tvp_col_shape (tdsp_tvp *t, uint16_t i, int32_t kind,
                                     uint8_t nullable, uint8_t precision,
                                     uint8_t scale, uint16_t max_len);
TDSP_API tdsp_rc tdsp_tvp_col_values(tdsp_tvp *t, uint16_t i, tdsp_value_arrays v);
TDSP_API tdsp_rc tdsp_tvp_col_nulls (tdsp_tvp *t, uint16_t i, const uint8_t *nulls);
TDSP_API tdsp_rc tdsp_tvp_col_udt   (tdsp_tvp *t, uint16_t i, const tdsp_type_name *udt);

/* Bulk copy: `INSERT BULK` plus the BulkLoadBCP stream, packet type 0x07. A
   copy is two messages: the statement (an ordinary batch, drained first) and
   then the stream — COLMETADATA, one ROW per row, DONE. The stream's column
   types are the caller's declaration; the server converts them into the
   target's. Opaque, built once per copy, storage sized by tdsp_bulk_size().

   The open packet is held across chunks: a chunk's tail waits there and
   tdsp_bulk_end appends the closing DONE to it, so a small copy is one packet
   (SQL Server refused a DONE-only packet in the live suite). The packet ids
   continue after the INSERT BULK batch. */

/* KEEP_NULLS is implied (a NULL you encoded is stored as NULL). Add the other
   options explicitly; REPLACE_NULLS drops KEEP_NULLS so the server applies the
   column defaults instead. */
enum {
    TDSP_BULK_CHECK_CONSTRAINTS = 1,
    TDSP_BULK_TABLOCK          = 2,
    TDSP_BULK_FIRE_TRIGGERS    = 4,
    TDSP_BULK_REPLACE_NULLS    = 8
};

TDSP_API size_t     tdsp_bulk_size(uint16_t ncols);              /* exact storage */
TDSP_API tdsp_bulk *tdsp_bulk_init(void *state, uint16_t ncols); /* zeroes */
/* The destination's three-part name; the INSERT BULK statement is generated
   from it and the columns. Borrowed until TDSP_EV_SENT. */
TDSP_API tdsp_rc    tdsp_bulk_table(tdsp_bulk *b, const tdsp_type_name *table);

/* `max_len`: NVARCHAR in characters, VARBINARY in bytes; 0xFFFF means MAX.
   There is no value to derive a width from, so 0 is refused — the wire's own
   2-byte MAXLEN uses 0xFFFF for MAX, and no legal declared length reaches it
   (4000 and 8000 are the ceilings). UDT, SQL_VARIANT, TABLE and XML columns
   are refused: send a UDT's bytes as VARBINARY, an XML column as NVARCHAR. */
TDSP_API tdsp_rc tdsp_bulk_col(tdsp_bulk *b, uint16_t i, tdsp_bytes name,
                               int32_t kind, uint8_t nullable,
                               uint8_t precision, uint8_t scale, uint16_t max_len);
TDSP_API tdsp_rc tdsp_bulk_options(tdsp_bulk *b, uint32_t flags);

/* Frames the INSERT BULK batch. The caller pumps to TDSP_EV_DONE, which is
   when the stream opens: tdsp_bulk_rows before that is TDSP_BUSY, because the
   request's response must be consumed before the next request may be sent.
   TDSP_BUSY also while a request, stream or bulk copy is still open. `begin`
   records `c` in `b`; the operational calls below reject a different core with
   TDSP_ERR. */
TDSP_API tdsp_rc tdsp_bulk_begin(tdsp_core *c, tdsp_bulk *b);

/* One chunk's data, set per column rather than through a struct. The values and
   the bitmap describe the NEXT chunk and stay valid until TDSP_EV_SENT; while a
   chunk is outstanding every setter answers TDSP_BUSY, and tdsp_bulk_rows
   requires all ncols columns to be set. */
TDSP_API tdsp_rc tdsp_bulk_values(tdsp_core *c, tdsp_bulk *b, uint16_t i, tdsp_value_arrays v);
TDSP_API tdsp_rc tdsp_bulk_nulls (tdsp_core *c, tdsp_bulk *b, uint16_t i, const uint8_t *nulls);
TDSP_API tdsp_rc tdsp_bulk_rows  (tdsp_core *c, tdsp_bulk *b, uint32_t nrows);

/* Writes DONE and the final packet; the server's reply follows as ordinary
   events, with the row count in tdsp_done_affected. TDSP_BUSY until the last
   chunk is drained. Abandoning a copy without this condemns the connection. */
TDSP_API tdsp_rc tdsp_bulk_end(tdsp_core *c, tdsp_bulk *b);

/* ------------------------------------------------------------------- setup */

/* Exact storage for tdsp_init, aligned to TDSP_ALIGN. There is no maximum:
   reserve that size (or more) in an arena or a static array. */
TDSP_API size_t     tdsp_state_size(void);
TDSP_API size_t     tdsp_col_size(void);              /* == TDSP_COL_BYTES */
TDSP_API size_t     tdsp_meta_size(uint16_t max_cols);/* == max_cols * TDSP_COL_BYTES */

/* The library's exact semantic version. A caller compiled against a different
   major, or against a newer minor, gets TDSP_VERSION_MISMATCH from tdsp_init;
   these return the library's own numbers, so a caller can compare or log the two
   halves of a rejected handshake. */
TDSP_API uint32_t tdsp_version_major(void);
TDSP_API uint32_t tdsp_version_minor(void);
TDSP_API uint32_t tdsp_version_patch(void);

/* Validates the caller's versions, the state capacity and its alignment, then
   zeroes `state` and returns the handle. `state_cap` must be at least
   tdsp_state_size(); a smaller value returns TDSP_TOO_SMALL. A NULL `state` or
   `out`, or a `state` not aligned to TDSP_ALIGN, returns TDSP_ERR. On any
   failure *out is NULL (when `out` is non-NULL) and `state` is untouched. No
   I/O, no allocation. A dangling `state` cannot be detected here or anywhere
   else; neither can a `state_cap` larger than the object actually behind
   `state`.

   `version_major` and `version_minor` are the caller's own header's constants.
   A different major, or a minor newer than the library's, returns
   TDSP_VERSION_MISMATCH; a caller built for an older minor is accepted, since
   minors only add. The minor is kept on the core, so a later library can still
   tell how old a caller's expectations are.

   Returns TDSP_OK, TDSP_TOO_SMALL, TDSP_VERSION_MISMATCH or TDSP_ERR, and no
   other code. */
TDSP_API tdsp_rc tdsp_init(void *state, size_t state_cap, uint32_t version_major,
                           uint32_t version_minor, tdsp_core **out);

enum { TDSP_BUF_IN, TDSP_BUF_VALUES, TDSP_BUF_NULLS,
       TDSP_BUF_META, TDSP_BUF_DIAG, TDSP_BUF_ENV, TDSP_BUF_OUT };
enum { TDSP_OPT_PORT = 1, TDSP_OPT_ENCRYPT, TDSP_OPT_AUTH, TDSP_OPT_PACKET_SIZE };
enum { TDSP_STR_HOST = 1, TDSP_STR_USER, TDSP_STR_PASSWORD,
       TDSP_STR_DATABASE, TDSP_STR_APPNAME };

/* TDSP_OPT_ENCRYPT values. OPTIONAL is the default: use TLS only when the
   server requires it. NONE refuses TLS and fails if the server requires it. */
enum {
    TDSP_ENCRYPT_OPTIONAL   = 0,
    TDSP_ENCRYPT_REQUIRED   = 1,   /* full session */
    TDSP_ENCRYPT_LOGIN_ONLY = 2,   /* TLS for LOGIN7 only, then detach */
    TDSP_ENCRYPT_STRICT     = 3,   /* TLS 1.3 before PRELOGIN, ALPN "tds/8.0" (TDS 8.0) */
    TDSP_ENCRYPT_NONE       = 4    /* no TLS */
};

/* TDSP_OPT_AUTH values. EXTERNAL means the driver supplies every token at
   TDSP_EV_AUTH; the core generates none. The first token goes in LOGIN7, each
   later one answers the server's token in a 0x11 packet. */
enum {
    TDSP_AUTH_SQL      = 0,       /* LOGIN7 carries user + obfuscated password */
    TDSP_AUTH_EXTERNAL = 1
};

/* Every buffer is required: `in` (bytes received, and the refs/streams into
   it), `values` (packed cells, aligned to sizeof(void*)), `nulls` (fixed
   TDSP_NULLS_BYTES), `meta` (column descriptors), `diag`/`env` (decoded UTF-8
   strings of the latest ERROR/INFO and ENVCHANGE/routing), `out` (framed
   packets). Capacities are checked by tdsp_connect(), where the minimum of
   each and the out/packet-size relation are known: `diag` and `env` have no
   minimum beyond non-empty and truncate a longer string. */
TDSP_API tdsp_rc tdsp_set_buf(tdsp_core *c, uint32_t which, void *p, size_t cap);

/* Copied into fixed fields: host <= 255 bytes, the rest <= 127, else
   TDSP_TOO_LONG. */
TDSP_API tdsp_rc tdsp_set_str(tdsp_core *c, uint32_t which, const char *s, size_t len);

/* TDSP_OPT_PACKET_SIZE is the TDS packet size in bytes, header included
   (512..32767, default 4096); a packet payload is at most that minus 8. */
TDSP_API tdsp_rc tdsp_set_u32(tdsp_core *c, uint32_t which, uint32_t v);

/* Validates the buffers and options, queues PRELOGIN (or the TLS start) and
   performs no I/O. A required buffer below its minimum is TDSP_TOO_SMALL (in
   < TDSP_IN_MIN, values < TDSP_FIXED_INLINE_MAX, nulls < TDSP_NULLS_BYTES,
   meta < TDSP_COL_BYTES, out < packet_size). LOGIN7 is built later, during
   polling, and framed across as many packets as the negotiated size needs, so
   the record does not have to fit `out`. */
TDSP_API tdsp_rc tdsp_connect(tdsp_core *c);

/* Same buffers and options, new session. */
TDSP_API void tdsp_reset(tdsp_core *c);

/* Effective outbound packet size: min(negotiated, configured, out capacity). */
TDSP_API uint16_t tdsp_packet_size(const tdsp_core *c);

/* Configured encryption mode before PRELOGIN, the effective mode after it.
   OPTIONAL resolves to NONE or REQUIRED; LOGIN_ONLY and STRICT stay as
   requested; REQUIRED never resolves to NONE. TDSP_EV_TLS_START carries no
   event payload, so a driver reads the handshake mode here. */
TDSP_API uint32_t tdsp_encrypt_mode(const tdsp_core *c);

/* Connection state the core learned from the server and echoes back: the
   transaction descriptor (ALL_HEADERS, every request) and the session collation
   (every nvarchar parameter). Neither is settable; both are zero until the
   server announces them. */
TDSP_API int  tdsp_in_transaction    (const tdsp_core *c);
TDSP_API void tdsp_session_collation (const tdsp_core *c, uint8_t out[5]);

/* Pure capability query: can this build decode this code page? No core needed. */
TDSP_API int  tdsp_codepage_supported(uint16_t codepage);

/* ----------------------------------------------------------------- driving */

/* The core owns `in` and rebases it between fills; the driver never moves
   bytes. Call only in response to TDSP_EV_NEED_IN: with in_cap >= TDSP_IN_MIN
   the run is non-empty, so there is no failure result. */
TDSP_API void tdsp_in_slot(const tdsp_core *c, uint32_t *off, uint32_t *len);
TDSP_API void tdsp_in_advance(tdsp_core *c, uint32_t received);
/* No more bytes will arrive: EOF or a local socket error. The next poll that
   would otherwise ask for input reports TDSP_EV_CLOSED instead; output already
   queued is still drained first. */
TDSP_API void tdsp_input_closed(tdsp_core *c);

/* Bytes to hand to the socket / TLS layer, as an (off,len) run into `out`.
   pending() returns 1 with the contiguous pending run; advance(written) marks
   the first `written` bytes sent, so a short write advances only those. */
TDSP_API int  tdsp_out_pending(const tdsp_core *c, uint32_t *off, uint32_t *len);
TDSP_API void tdsp_out_advance(tdsp_core *c, uint32_t written);

/* Advance the protocol and fill `values`/`nulls`. The fill holds at most
   TDSP_MAX_CELLS cells, may end mid-row (the cursor continues in the next
   fill) and, when its flags include TDSP_FILL_STREAM, ends at a stream marker.
   TDSP_EV_METADATA, TDSP_EV_COLUMNS, TDSP_EV_NEED_IN, TDSP_EV_NEED_OUT,
   TDSP_EV_NEED_PARAM, TDSP_EV_IDLE, TDSP_EV_BUSY, TDSP_EV_SENT,
   TDSP_EV_TOO_SMALL and TDSP_EV_CLOSED always report 0 cells; every other
   event may be preceded by cells, so consume them before handling it.
   TDSP_EV_RETURN is the exception on the other side: it carries exactly one
   cell, the returned value itself, and no row. */
TDSP_API const tdsp_fill *tdsp_poll(tdsp_core *c);

/* The fill record's fields, in the order a driver reads them. */
TDSP_API tdsp_ev  tdsp_fill_ev    (const tdsp_fill *f);
TDSP_API uint32_t tdsp_fill_ncells(const tdsp_fill *f);  /* cells in `values` */
TDSP_API uint32_t tdsp_fill_nbytes(const tdsp_fill *f);  /* bytes used in `values` */
TDSP_API uint16_t tdsp_fill_flags (const tdsp_fill *f);  /* TDSP_FILL_STREAM */
TDSP_API uint16_t tdsp_fill_first (const tdsp_fill *f);  /* COLUMNS: first column */
TDSP_API uint16_t tdsp_fill_count (const tdsp_fill *f);  /* COLUMNS: columns */

/* ---------------------------------------------------------------- requests */

/* No stage buffer and no submit queue: the core keeps the caller's pointers and
   copies from them into `out` as space appears. The payload — `sql`, and for
   rpc the proc name, the parameter list and every slice its setters were handed
   — must stay valid and unmodified until TDSP_EV_SENT, or a terminal
   TDSP_EV_ERR / TDSP_EV_CLOSED. A TDSP_PARAM_STREAM value is the exception: its
   first chunk follows the same rule, and each chunk supplied afterwards is
   valid until the next event. TDSP_EV_SENT is emitted once, after the last
   payload byte reached `out` (it says nothing about the socket); skip/cancel/
   close carry no payload and emit none.

   A request larger than `out` is normal: it is framed in packet_size chunks
   across as many drains as needed. Returns TDSP_OK when accepted, TDSP_BUSY
   while a request/stream/fill is open, TDSP_TOO_LONG when a payload does not
   fit the wire's 32-bit length (exec/rpc only), TDSP_ERR for a bad state or
   argument. skip answers TDSP_BUSY while the request is still being sent, a
   stream is open, or a bulk copy owns the connection; cancel adds
   TDSP_TOO_SMALL when `out` cannot hold its 8-byte ATTENTION packet; close
   adds nothing.

   tdsp_skip(c, n) discards the next n cells (a streamed value included) and
   tdsp_skip(c, 0) discards the rest of the result set; both are valid at any
   point, including right after TDSP_EV_TOO_SMALL. tdsp_close marks the input
   side closed (the state tdsp_input_closed sets) and is otherwise a no-op: it
   sends nothing. */
TDSP_API tdsp_rc tdsp_exec  (tdsp_core *c, const void *sql, size_t len);
TDSP_API tdsp_rc tdsp_rpc   (tdsp_core *c, const void *proc, size_t proc_len,
                             const tdsp_params *params);
/* Calls a procedure by its number ([MS-TDS] 2.2.6.6); the name is not sent. */
TDSP_API tdsp_rc tdsp_rpc_id(tdsp_core *c, uint16_t proc_id,
                             const tdsp_params *params);
TDSP_API tdsp_rc tdsp_skip  (tdsp_core *c, uint32_t cells);
TDSP_API tdsp_rc tdsp_cancel(tdsp_core *c);   /* ATTENTION, then drain to DONE_ATTN */
TDSP_API tdsp_rc tdsp_close (tdsp_core *c);

/* TDSP_EV_NEED_PARAM reports which parameter wants the next chunk of its
   value; the event repeats while the need is outstanding, like NEED_IN. */
TDSP_API uint16_t tdsp_param_current(const tdsp_core *c);

/* Answers TDSP_EV_NEED_PARAM with the next chunk: the bytes are valid until
   the next event, and `more == 0` ends the value (a zero-length chunk with
   more == 0 is an empty value). Valid only while the need is outstanding;
   otherwise TDSP_BUSY. A streamed parameter must have declared its total with
   tdsp_param_total. Abandoning a stream mid-value condemns the connection. */
TDSP_API tdsp_rc tdsp_param_supply(tdsp_core *c, const void *ptr,
                                   uint32_t len, int more);

/* ------------------------------------------------------------------ result */

enum { TDSP_FIXED = 0, TDSP_VAR = 1 };   /* cell representation */

/* Metadata arrives as TDSP_EV_METADATA { ncols }, then one or more
   TDSP_EV_COLUMNS { first, count } batches, then rows. Descriptors are opaque
   and live in `meta`; these accessors are the only way to read them. */
TDSP_API uint16_t tdsp_ncols       (const tdsp_core *c);
/* TDSP_FIXED | TDSP_VAR: how the cell's bytes are laid out in `values`. */
TDSP_API uint8_t  tdsp_col_kind    (const tdsp_core *c, uint16_t i);
/* The wire type code (TDS TYPE_INFO), for display and diagnostics. */
TDSP_API uint8_t  tdsp_col_tds_type(const tdsp_core *c, uint16_t i);
TDSP_API uint16_t tdsp_col_elem    (const tdsp_core *c, uint16_t i); /* FIXED: cell bytes (0 for NULLTYPE); VAR: TDSP_VAR_CELL_BYTES */
/* The declared maximum: characters for nchar/nvarchar, bytes for binary and
   varbinary, 0xFFFF for a MAX type; a fixed-width type reports its own size. */
TDSP_API uint16_t tdsp_col_max_len (const tdsp_core *c, uint16_t i);

/* decimal/numeric: `scale` is the number the cell's 10^-scale needs, and
   `precision` the declared digit count (0 for every other type). Both are
   reported as the column declares them, including for temporal columns whose
   cell is already normalized to 100 ns. */
TDSP_API uint8_t  tdsp_col_scale    (const tdsp_core *c, uint16_t i);
TDSP_API uint8_t  tdsp_col_precision(const tdsp_core *c, uint16_t i);

/* COLMETADATA's nullable flag, for schema display and diagnostics; the per-row
   nulls bitmap is the answer for data. */
TDSP_API uint8_t  tdsp_col_nullable (const tdsp_core *c, uint16_t i);

/* How to read a character or binary column's bytes, derived from the column's
   own collation. TDSP_ENC_BINARY is every non-character type. */
enum { TDSP_ENC_BINARY = 0, TDSP_ENC_UTF8 = 1, TDSP_ENC_UCS2 = 2, TDSP_ENC_CODEPAGE = 3 };

TDSP_API uint8_t  tdsp_col_encoding (const tdsp_core *c, uint16_t i);
TDSP_API uint16_t tdsp_col_codepage (const tdsp_core *c, uint16_t i); /* 0 unless CODEPAGE */

/* The raw five collation bytes the server sent for column i, zeros when the
   type carries none. Decoding still goes through the column index, so a caller
   only needs these to display or forward what the server said. */
TDSP_API void     tdsp_col_collation(const tdsp_core *c, uint16_t i, uint8_t out[5]);

/* Names are never stored: each is a borrowed UTF-16LE slice of `in`, valid
   during the TDSP_EV_COLUMNS batch that includes column i and until the next
   poll. A conforming name is at most 128 UTF-16 units, so a 384-byte output
   buffer always fits; a smaller one is TDSP_TOO_SMALL, with *used the size
   needed. `_size` is that size in UTF-8 (0 when the column has no name),
   `_utf8` transcodes, and `_ref` hands out the raw UTF-16LE (off,len) without
   copying. */
TDSP_API uint32_t tdsp_col_name_utf8_size(const tdsp_core *c, uint16_t i);
TDSP_API tdsp_rc  tdsp_col_name_utf8     (const tdsp_core *c, uint16_t i,
                                          char *dst, size_t cap, size_t *used);
TDSP_API void     tdsp_col_name_ref      (const tdsp_core *c, uint16_t i,
                                          uint32_t *off, uint16_t *len);

/* Pure UTF-16LE -> UTF-8 helper, usable on a name or on any inline cell. A
   short destination is TDSP_TOO_SMALL, with *used the size needed. */
TDSP_API tdsp_rc  tdsp_name_utf8         (const void *src, uint32_t len,
                                          char *dst, size_t cap, size_t *used);

/* The CLR type of a UDT column: its three-part name plus the assembly the type
   is implemented in, which is what a wrapper needs to pick a deserializer.
   All four are borrowed UTF-16LE slices of `in`, valid during the
   TDSP_EV_COLUMNS batch that includes the column (nothing variable-length is
   stored in `meta`). For any other column the lengths are 0. */
TDSP_API void tdsp_col_udt_db      (const tdsp_core *c, uint16_t i, uint32_t *off, uint16_t *len);
TDSP_API void tdsp_col_udt_schema  (const tdsp_core *c, uint16_t i, uint32_t *off, uint16_t *len);
TDSP_API void tdsp_col_udt_type    (const tdsp_core *c, uint16_t i, uint32_t *off, uint16_t *len);
TDSP_API void tdsp_col_udt_assembly(const tdsp_core *c, uint16_t i, uint32_t *off, uint16_t *len);

/* Decodes a sql_variant cell: `src` is the cell's bytes (in + off from the
   variable-length cell's two-load view), which start at the base type — the
   4-byte outer length is already past. Fills `out` with the canonical value: fixed bases decoded into
   the union, NVARCHAR/VARBINARY with v.ptr pointing into `src` and its length. `encoding`
   (may be NULL) receives how to read that pointer — TDSP_ENC_* — since the
   canonical kind no longer says whether the text was UCS-2 or a code page.
   Pure: no core, no state. TDSP_ERR on a malformed envelope or a base type a
   variant cannot hold. */
TDSP_API tdsp_rc tdsp_sql_variant_decode(const void *src, uint32_t len,
                                    tdsp_sql_variant *out, uint8_t *encoding);

/* --------------------------------------------------------- streamed values */

/* For a cell whose var-cell `off` is UINT32_MAX (see TDSP_VAR_CELL_BYTES).
   view() and raw() never decode;
   utf8()/utf16() derive the source encoding from the column and carry state
   across a split code unit or DBCS byte. Returns TDSP_OK (bytes produced, *more
   says continue), TDSP_NEED_IN (feed and call again), TDSP_BUSY, TDSP_NOT_TEXT,
   TDSP_ENCODING, TDSP_TOO_SMALL or TDSP_ERR. */
TDSP_API tdsp_rc tdsp_stream_view (tdsp_core *c, uint32_t *off, uint32_t *len, int *more);
TDSP_API tdsp_rc tdsp_stream_raw  (tdsp_core *c, void *dst, size_t cap, size_t *used, int *more);
TDSP_API tdsp_rc tdsp_stream_utf8 (tdsp_core *c, void *dst, size_t cap, size_t *used, int *more);
TDSP_API tdsp_rc tdsp_stream_utf16(tdsp_core *c, void *dst, size_t cap, size_t *used, int *more);
TDSP_API tdsp_rc tdsp_stream_skip (tdsp_core *c);

/* Transcode an inline (non-streamed) cell; no core state is involved. Targets
   are UTF-8 and UTF-16LE. nchar/nvarchar/ntext are UTF-16LE; char/varchar/text
   are UTF-8 when the collation has the UTF-8 bit and its code page otherwise;
   binary/varbinary/image (and every non-character type) are TDSP_NOT_TEXT; an
   unmapped collation is TDSP_ENCODING. A source already in the target encoding
   is a plain copy. TDSP_TOO_SMALL means *used is the required size. */
TDSP_API tdsp_rc tdsp_utf8 (const tdsp_core *c, uint16_t col,
                            const void *src, uint32_t len, void *dst,
                            size_t cap, size_t *used);
TDSP_API tdsp_rc tdsp_utf16(const tdsp_core *c, uint16_t col,
                            const void *src, uint32_t len, void *dst,
                            size_t cap, size_t *used);

/* The same two transcoders for a value that arrives without a column — a
   variant's text is the case today. `encoding` is TDSP_ENC_* and `collation`
   supplies the code page when it is CODEPAGE; the column-indexed pair above
   are wrappers over these. */
TDSP_API tdsp_rc tdsp_text_utf8 (uint8_t encoding, const uint8_t collation[5],
                                 const void *src, uint32_t len, char *dst,
                                 size_t cap, size_t *used);
TDSP_API tdsp_rc tdsp_text_utf16(uint8_t encoding, const uint8_t collation[5],
                                 const void *src, uint32_t len, void *dst,
                                 size_t cap, size_t *used);

/* -------------------------------------------------------------- auth / TLS */

/* TDSP_EV_AUTH carries no fill. The server's token for this round is an
   (off,len) into `in`, valid until the next poll or tdsp_auth; the first round
   has 0/0 (there is no server token yet). The bytes are the SSPI token exactly
   as the server framed it (0xED, or the whole payload of a 0x11 message). */
TDSP_API void tdsp_auth_token(const tdsp_core *c, uint32_t *off, uint32_t *len);

/* Answers TDSP_EV_AUTH with the driver's token for that round. The first call
   (off/len were 0/0) fills LOGIN7's SSPI field; each later call is answered
   with a packet of type 0x11. An empty token is refused: the exchange cannot
   continue without a reply. The bytes must stay valid until the login message
   is fully written (the last TDSP_EV_NEED_OUT the login produces, and the next
   poll); a later round's token is valid until its 0x11 packet is written.
   TDSP_BUSY when no token is due; building the first token's LOGIN7 can also
   answer TDSP_TOO_LONG or TDSP_TOO_SMALL. */
TDSP_API tdsp_rc tdsp_auth(tdsp_core *c, const void *token, size_t len);

/* Phase acknowledgements, not a change of encoding: the core only ever sees
   plaintext TDS and the driver terminates TLS on both sides. started(): the
   handshake finished — the driver now encrypts `out` and decrypts `in`.
   stopped(): the driver detached after the login-only Login7 message (the only
   encrypted bytes). A login-only connection returns TDSP_EV_TLS_STOP once the
   last packet of that message is on the wire, before the plaintext login
   response is read.

   started() is TDSP_BUSY when no handshake is pending, and building PRELOGIN
   or LOGIN7 can answer TDSP_TOO_SMALL or TDSP_TOO_LONG. stopped() is
   TDSP_BUSY unless the login-only Login7 message has been written. */
TDSP_API tdsp_rc tdsp_tls_started(tdsp_core *c);
TDSP_API tdsp_rc tdsp_tls_stopped(tdsp_core *c);

/* ------------------------------------------------------ event data (cold) */

/* Call only for the corresponding event, never in the cell loop. `diag` and
   `env` strings are (off,len) into those buffers and stay valid until the next
   poll; a string longer than its buffer is truncated to fit. A token body
   whose 16-bit length does not fit in `in` fails the connection. */

/* ENVCHANGE kinds ([MS-TDS] 2.2.7.9). The ones marked `core` are connection
   state: the core consumes them and they never reach TDSP_EV_ENVCHANGE — read
   them with tdsp_session_collation() and tdsp_in_transaction() instead. */
enum {
    TDSP_ENV_DATABASE = 1,
    TDSP_ENV_LANGUAGE = 2,
    TDSP_ENV_CHARSET = 3,
    TDSP_ENV_PACKET_SIZE = 4,
    TDSP_ENV_COLLATION = 7,      /* core: five bytes, see tdsp_session_collation */
    TDSP_ENV_BEGIN_TXN = 8,      /* core: descriptor assigned */
    TDSP_ENV_COMMIT_TXN = 9,     /* core: descriptor cleared */
    TDSP_ENV_ROLLBACK_TXN = 10,  /* core: descriptor cleared */
    TDSP_ENV_ENLIST_DTC = 11,    /* core: descriptor assigned */
    TDSP_ENV_DEFECT_TXN = 12,    /* core: descriptor cleared */
    TDSP_ENV_TXN_ENDED = 17,     /* core: descriptor cleared */
    TDSP_ENV_ROUTING = 20
};

/* The latest ERROR or INFO token: `number` is SQL Server's error number (e.g.
   18456), `class` its severity, `state` its state byte, and the message is
   UTF-8 in `diag` as (off,len) — valid until the next poll, truncated to the
   `diag` capacity, never NUL-terminated. Read them in the TDSP_EV_ERROR /
   TDSP_EV_INFO callback: the next token overwrites them. */
TDSP_API int32_t  tdsp_error_number (const tdsp_core *c);
TDSP_API uint8_t  tdsp_error_class  (const tdsp_core *c);
TDSP_API uint8_t  tdsp_error_state  (const tdsp_core *c);
TDSP_API void     tdsp_error_text   (const tdsp_core *c, uint32_t *off, uint32_t *len);

/* Bytes needed for the last TDSP_EV_TOO_SMALL: the `meta` size for a result
   set with too many column descriptors. It is 0 when the fill was not a
   metadata overflow. */
TDSP_API uint32_t tdsp_required     (const tdsp_core *c);

/* The last DONE token: `affected` is its row count when DONE_COUNT was set
   (0 otherwise), and `flags` is the raw TDS status word — 0x0001 MORE,
   0x0002 ERROR, 0x0004 INXACT, 0x0010 COUNT, 0x0020 ATTN, 0x0100 SRVERROR.
   Every DONE overwrites both; a batch of several statements leaves the last
   one's, so sum `affected` yourself when each statement reports one. */
TDSP_API uint64_t tdsp_done_affected(const tdsp_core *c);
TDSP_API uint16_t tdsp_done_flags   (const tdsp_core *c);

/* TDSP_EV_RETURN: one OUTPUT parameter or the procedure's return status. The
   event is a one-cell fill (the cell at values[0], nbytes its size, the nulls
   bit 0, a stream marker for a MAX value); these accessors describe that cell
   and its identity, not a result column. Nothing is stored: the name and the
   cell are borrowed until the next poll, and the core keeps no table of
   returns. */
TDSP_API uint16_t tdsp_return_ordinal  (const tdsp_core *c); /* 1-based, among the RETURNVALUEs */
TDSP_API uint8_t  tdsp_return_status   (const tdsp_core *c); /* 1 = fByRefValue (OUTPUT) */
TDSP_API void     tdsp_return_name     (const tdsp_core *c, uint32_t *off, uint16_t *len);
TDSP_API uint8_t  tdsp_return_kind     (const tdsp_core *c); /* TDSP_FIXED | TDSP_VAR */
TDSP_API uint8_t  tdsp_return_tds_type (const tdsp_core *c);
TDSP_API uint16_t tdsp_return_elem     (const tdsp_core *c);
TDSP_API uint8_t  tdsp_return_scale    (const tdsp_core *c); /* DECIMAL only */
TDSP_API uint8_t  tdsp_return_precision(const tdsp_core *c); /* DECIMAL only */
TDSP_API uint8_t  tdsp_return_encoding (const tdsp_core *c);

/* TDSP_EV_ENVCHANGE: `kind` is a TDSP_ENV_* value, the changed value (when it
   has one) is UTF-8 in `env` as (off,len), and `packet_size` is set only for
   TDSP_ENV_PACKET_SIZE. Any out pointer may be NULL. */
TDSP_API void     tdsp_envchange    (const tdsp_core *c, uint8_t *kind,
                                     uint32_t *off, uint32_t *len,
                                     uint16_t *packet_size);
/* TDSP_EV_LOGIN_OK: the server's TDS version as LOGINACK carries it (e.g.
   0x74000004 for 7.4) and its major/minor/build. Any out pointer may be NULL. */
TDSP_API void     tdsp_login        (const tdsp_core *c, uint32_t *tds,
                                     uint16_t *major, uint16_t *minor,
                                     uint16_t *build);
/* TDSP_EV_ROUTING: the alternate host, UTF-8 in `env` as (off,len), and the
   port to dial. Any out pointer may be NULL. */
TDSP_API void     tdsp_routing      (const tdsp_core *c, uint32_t *off,
                                     uint32_t *len, uint16_t *port);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* TDSPROTO_H */
