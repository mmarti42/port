#include "postgres.h"

#include "utils/guc.h"
#include "pg_audit.h"

static bool audit_enabled;

static bool
check_audit_enabled(bool *enabled, void **extra, GucSource source)
{
    if (*enabled)
    {
        GUC_check_errcode(ERRCODE_FEATURE_NOT_SUPPORTED);
        GUC_check_errmsg("Kafka audit support is not built into sdp_authz");
        return false;
    }
    return true;
}

void
gp_audit_register(void)
{
    DefineCustomBoolVariable("gp_pdp.audit_enabled", "Enable Kafka audit delivery in a Kafka-enabled build.",
                             NULL, &audit_enabled, false, PGC_SIGHUP, 0, check_audit_enabled, NULL, NULL);
}

void
gp_audit_status(StringInfo out)
{
    appendStringInfoString(out, ",\"audit_sent\":0,\"audit_errors\":0,\"audit_last_error\":\"\"");
}
