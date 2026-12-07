/* Standalone test client. Leave _PG_init undefined to exercise GP6's
 * dependency lookup when this module is loaded in a running SQL backend. */
#include "sdp_authz.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "access/xact.h"

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(probe_check);

Datum
probe_check(PG_FUNCTION_ARGS)
{
    char *batch = psprintf("{\"version\":1,\"backendPid\":%d,\"statementId\":" INT64_FORMAT
        ",\"checks\":[{\"user\":\"alice\",\"userGroups\":[],\"accessType\":\"%s\","
        "\"resource\":{\"ownerUser\":\"gpadmin\",\"elements\":{"
        "\"database\":\"analytics\",\"schema\":\"public\",\"table\":\"orders\"}}}]}",
        MyProcPid, GetCurrentStatementStartTimestamp(), PG_GETARG_BOOL(0) ? "select" : "insert");
    PG_RETURN_BOOL(sdp_authz_check(batch, PG_GETARG_BOOL(1)));
}
