#include "postgres.h"

#include "fmgr.h"
#include "miscadmin.h"
#include "utils/guc.h"
#include "utils/memutils.h"

#include "sdp_authz.h"

PG_MODULE_MAGIC;
void _PG_init(void);

static SdpAuthzSettings settings;

void
_PG_init(void)
{
    if (!process_shared_preload_libraries_in_progress)
        ereport(ERROR, (errmsg("sdp_authz must be loaded at server start")));

    DefineCustomStringVariable("sdp_authz.service", "Ranger service instance.", NULL,
                               &settings.service, "gpdb_dev", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_url", "Base URL of Ranger Admin.", NULL,
                               &settings.ranger_url, "", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_auth", "Ranger HTTP authentication.", NULL,
                               &settings.ranger_auth, "none", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_user", "Ranger HTTP user.", NULL,
                               &settings.ranger_user, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_password", "Ranger HTTP password.", NULL,
                               &settings.ranger_password, "", PGC_SIGHUP, GUC_SUPERUSER_ONLY, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_principal", "Kerberos client principal for the Ranger keytab.", NULL,
                               &settings.ranger_principal, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_keytab", "Absolute path to the Ranger client keytab.", NULL,
                               &settings.ranger_keytab, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("sdp_authz.ranger_ca_file", "Ranger HTTPS CA file.", NULL,
                               &settings.ranger_ca_file, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.refresh_ms", "Interval between policy requests in milliseconds.", NULL,
                            &settings.refresh_ms, 1000, 20, 3600000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.ranger_timeout_ms", "Ranger HTTP timeout in milliseconds.", NULL,
                            &settings.ranger_timeout_ms, 5000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("sdp_authz.ranger_max_bytes", "Maximum size of the HTTP snapshot.", NULL,
                            &settings.ranger_max_bytes, 64 * 1024 * 1024, 1024, MaxAllocSize, PGC_SIGHUP, 0, NULL, NULL, NULL);

    *find_rendezvous_variable(SDP_AUTHZ_SETTINGS_RENDEZVOUS) = &settings;
}
