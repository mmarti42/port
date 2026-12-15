#include "postgres.h"

#include "fmgr.h"
#include "miscadmin.h"
#include "utils/guc.h"
#include "utils/memutils.h"

#include "sdp_authz_settings.h"
#include "snapshots.h"
#include "cdb/cdbvars.h"
#include "postmaster/bgworker.h"
#include "pg_dsm.h"

PG_MODULE_MAGIC;
void _PG_init(void);
void sdp_authz_worker_main(Datum arg);

#ifdef SDP_AUTHZ_TEST_PROBES
extern void sdp_test_hook_register(void);
#endif

static SdpAuthzSettings settings;
static const struct config_enum_entry group_sources[] = {
    {"ranger", GP_GROUPS_RANGER, false},
    {"merge", GP_GROUPS_MERGE, false},
    {"greenplum", GP_GROUPS_GREENPLUM, false},
    {NULL, 0, false}
};

static bool
check_service_def(char **value, void **extra, GucSource source)
{
    (void) extra;
    (void) source;
    return *value && (*value)[strspn(*value, " \t\r\n\v\f")] != '\0';
}

const SdpAuthzSettings *
sdp_authz_register_gucs(void)
{
    DefineCustomStringVariable("sdp_authz.service", "Ranger service instance.", NULL,
                               &settings.service, "gpdb_dev", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.service_def", "Expected Ranger serviceDef.name for Greenplum.", NULL,
                               &settings.service_def, "greenplum", PGC_POSTMASTER, 0, check_service_def, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_url", "Base URL of Ranger Admin.", NULL,
                               &settings.ranger_url, "", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_auth", "Ranger HTTP authentication.", NULL,
                               &settings.ranger_auth, "none", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_user", "Ranger HTTP user.", NULL,
                               &settings.ranger_user, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_password", "Ranger HTTP password.", NULL,
                               &settings.ranger_password, "", PGC_SIGHUP, GUC_SUPERUSER_ONLY, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_principal", "Kerberos client principal for the Ranger keytab.", NULL,
                               &settings.ranger_principal, "", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_keytab", "Absolute path to the Ranger client keytab.", NULL,
                               &settings.ranger_keytab, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_ca_file", "Ranger HTTPS CA file.", NULL,
                               &settings.ranger_ca_file, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomBoolVariable("sdp_authz.ranger_roles", "Download Ranger role memberships.", NULL,
                             &settings.ranger_roles, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomBoolVariable("sdp_authz.ranger_tags", "Download Ranger tag assignments.", NULL,
                             &settings.ranger_tags, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomBoolVariable("sdp_authz.ranger_userstore", "Download Ranger UserStore.", NULL,
                             &settings.ranger_userstore, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomEnumVariable("sdp_authz.group_source", "Group membership source when UserStore is enabled.", NULL,
                             &settings.group_source, GP_GROUPS_RANGER, group_sources, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.refresh_ms", "Pause between Ranger refresh cycles in milliseconds.", NULL,
                            &settings.refresh_ms, 1000, 20, 3600000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.ranger_timeout_ms", "Ranger HTTP timeout in milliseconds.", NULL,
                            &settings.ranger_timeout_ms, 5000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.ranger_max_bytes", "Maximum size of the HTTP snapshot.", NULL,
                            &settings.ranger_max_bytes, 64 * 1024 * 1024, 1024, MaxAllocSize, PGC_SIGHUP, 0, NULL, NULL, NULL);

    return &settings;
}

void
_PG_init(void)
{
    static bool registered = false;
    BackgroundWorker worker = {0};

    /* GP6 can resolve a client's missing _PG_init through its DT_NEEDED
     * libraries. A forked backend already inherited this registration. */
    if (registered || Gp_role != GP_ROLE_DISPATCH)
        return;
    if (!process_shared_preload_libraries_in_progress)
        ereport(ERROR, (errmsg("sdp_authz must be loaded at server start")));

    sdp_authz_register_gucs();
    gp_dsm_register();
#ifdef SDP_AUTHZ_TEST_PROBES
    sdp_test_hook_register();
#endif
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time = 2;
    strlcpy(worker.bgw_name, "sdp_authz", BGW_MAXLEN);
    strlcpy(worker.bgw_library_name, "sdpgp-author1", BGW_MAXLEN);
    strlcpy(worker.bgw_function_name, "sdp_authz_worker_main", BGW_MAXLEN);
    RegisterBackgroundWorker(&worker);
    registered = true;
}

void
sdp_authz_worker_main(Datum arg)
{
    gp_dsm_publisher(&settings);
}

bool
sdp_authz_check(const SdpAuthzRangerRequest *request, bool report_error)
{
    MemoryContext caller = CurrentMemoryContext;
    MemoryContext scratch = AllocSetContextCreate(caller, "sdp_authz check",
                        ALLOCSET_DEFAULT_MINSIZE, ALLOCSET_DEFAULT_INITSIZE, ALLOCSET_DEFAULT_MAXSIZE);
    bool permitted;

    MemoryContextSwitchTo(scratch);
    PG_TRY();
    {
        permitted = gp_dsm_check(request, report_error);
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(caller);
        MemoryContextDelete(scratch);
        PG_RE_THROW();
    }
    PG_END_TRY();
    MemoryContextSwitchTo(caller);
    MemoryContextDelete(scratch);
    return permitted;
}
