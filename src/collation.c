/* Column encoding derived from the type and the 5-byte collation. */
#include "tdsp_internal.h"
#include "tdsp_wire.h"

static uint32_t tdsp_coll_lcid(const uint8_t c[5])
{
    return (uint32_t)c[0] | ((uint32_t)c[1] << 8) |
           ((uint32_t)(c[2] & 0x0Fu) << 16);
}

static uint8_t tdsp_coll_flags(const uint8_t c[5])
{
    return (uint8_t)((c[2] >> 4) | ((c[3] & 0x0Fu) << 4));
}

static int tdsp_coll_raw(const uint8_t c[5])
{
    return (c[0] | c[1] | c[2] | c[3] | c[4]) == 0;
}

uint16_t tdsp_collation_codepage(const uint8_t c[5])
{
    if (tdsp_coll_raw(c))
        return 0;
    if ((tdsp_coll_flags(c) & 0x40u) != 0)
        return 65001;     /* fUTF8 */
    if (c[4] != 0)
        return tdsp_codepage_for_sortid(c[4]);
    return tdsp_codepage_for_lcid(tdsp_coll_lcid(c));
}

uint8_t tdsp_wire_encoding(const struct tdsp_col *col)
{
    switch (col->tds_type) {
    case TDSP_TY_NVARCHAR:
    case TDSP_TY_NCHAR:
    case TDSP_TY_NTEXT:
    case TDSP_TY_XML:
        return TDSP_ENC_UCS2;
    case TDSP_TY_BINARY:
    case TDSP_TY_VARBINARY:
    case TDSP_TY_IMAGE:
    case TDSP_TY_BIGBINARY:
    case TDSP_TY_BIGVARBINARY:
    case TDSP_TY_UDT:
        return TDSP_ENC_BINARY;
    default:
        break;
    }
    if (!tdsp_type_has_collation(col->tds_type))
        return TDSP_ENC_BINARY;   /* legacy char/varchar carry no collation */

    if (tdsp_coll_raw(col->collation))
        return TDSP_ENC_BINARY;
    if ((tdsp_coll_flags(col->collation) & 0x40u) != 0)
        return TDSP_ENC_UTF8;     /* fUTF8 */
    return TDSP_ENC_CODEPAGE;     /* known or not; tdsp_col_codepage says which */
}

uint16_t tdsp_wire_codepage(const struct tdsp_col *col)
{
    if (tdsp_wire_encoding(col) != TDSP_ENC_CODEPAGE)
        return 0;
    return tdsp_collation_codepage(col->collation);
}
