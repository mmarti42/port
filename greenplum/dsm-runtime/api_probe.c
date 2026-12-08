/* Standalone test client. Leave _PG_init undefined to exercise GP6's
 * dependency lookup when this module is loaded in a running SQL backend. */
#include "sdp_authz.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "utils/guc.h"

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(probe_check);
PG_FUNCTION_INFO_V1(probe_resource);
PG_FUNCTION_INFO_V1(probe_audit_config);

/* Validate the file setting as a reload would, without modifying the server. */
Datum
probe_audit_config(PG_FUNCTION_ARGS)
{
    set_config_option("gp_pdp.audit_enabled", "on", PGC_SIGHUP, PGC_S_FILE,
                      GUC_ACTION_SET, false, ERROR);
    PG_RETURN_VOID();
}

Datum
probe_check(PG_FUNCTION_ARGS)
{
    const char *columns[] = {"id"};
    SdpAuthzResource resources[2] = {{
        .type = SDP_AUTHZ_RESOURCE_TABLE,
        .operation = PG_GETARG_BOOL(0) ? SDP_AUTHZ_OP_SELECT : SDP_AUTHZ_OP_INSERT,
        .schema = "public", .name = "orders", .owner = "gpadmin",
        .columns = columns, .n_columns = 1
    }};
    SdpAuthzRequestContext context = {
        .database = "analytics", .current_role = "alice",
        .cluster = "gp6-test", .client_ip = "127.0.0.1",
        .application_name = "sdp_authz probe", .has_session_id = true, .session_id = 1,
        .has_seg_id = true, .seg_id = -1
    };
    SdpAuthzRangerRequest request = {
        .request_id = "probe", .context = &context, .resources = resources, .n_resources = 1
    };

    if (PG_NARGS() == 3)
    {
        const char *scenario = text_to_cstring(PG_GETARG_TEXT_PP(2));
        if (strcmp(scenario, "second_denied") == 0)
        {
            resources[1] = resources[0];
            resources[1].operation = SDP_AUTHZ_OP_INSERT;
            request.n_resources = 2;
        }
        else if (strcmp(scenario, "unknown_operation") == 0)
            resources[0].operation = 9999;
        else if (strcmp(scenario, "unknown_type") == 0)
            resources[0].type = 9999;
        else if (strcmp(scenario, "unknown_role") == 0)
            context.current_role = "sdp_authz_probe_missing_role";
        else if (strcmp(scenario, "executor_bob") == 0)
            resources[0].executor = "bob";
        else if (strcmp(scenario, "executor_alice") == 0)
        {
            context.current_role = "bob";
            resources[0].executor = "alice";
        }
        else if (strcmp(scenario, "combined") == 0)
            resources[0].operation = SDP_AUTHZ_OP_SELECT | SDP_AUTHZ_OP_INSERT;
        else if (strcmp(scenario, "no_operation") == 0)
            resources[0].operation = SDP_AUTHZ_OP_NONE;
        else if (strcmp(scenario, "no_type") == 0)
            resources[0].type = SDP_AUTHZ_RESOURCE_UNKNOWN;
        else if (strcmp(scenario, "view") == 0)
            resources[0].type = SDP_AUTHZ_RESOURCE_VIEW;
        else if (strcmp(scenario, "session_role") == 0)
            context.current_role = NULL;
        else if (strcmp(scenario, "epoch") == 0)
        {
            request.has_timestamp = true;
            request.timestamp = 0;
        }
        else if (strcmp(scenario, "empty_resources") == 0)
            request.n_resources = 0;
        else
            elog(ERROR, "unknown sdp_authz probe scenario: %s", scenario);
    }
    PG_RETURN_BOOL(sdp_authz_check(&request, PG_GETARG_BOOL(1)));
}

/* Deliberately pass the protocol's numeric values across the public ABI. */
Datum
probe_resource(PG_FUNCTION_ARGS)
{
    if (PG_ARGISNULL(0) || PG_ARGISNULL(1) || PG_ARGISNULL(2) || PG_ARGISNULL(4))
        PG_RETURN_NULL();
    const SdpAuthzResource resource = {
        .type = PG_GETARG_INT32(0),
        .operation = PG_GETARG_INT32(1),
        .schema = text_to_cstring(PG_GETARG_TEXT_PP(2)),
        .name = PG_ARGISNULL(3) ? NULL : text_to_cstring(PG_GETARG_TEXT_PP(3))
    };
    const SdpAuthzRequestContext context = {
        .database = "analytics", .current_role = text_to_cstring(PG_GETARG_TEXT_PP(4))
    };
    SdpAuthzRangerRequest request = {.context = &context, .resources = &resource, .n_resources = 1};
    if (PG_NARGS() == 6 && !PG_ARGISNULL(5))
    {
        request.has_timestamp = true;
        request.timestamp = PG_GETARG_INT64(5);
    }
    PG_RETURN_BOOL(sdp_authz_check(&request, false));
}
