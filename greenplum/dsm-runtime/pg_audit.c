#include "postgres.h"

#include <time.h>

#include "miscadmin.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lwlock.h"
#include "storage/proc.h"
#include "storage/shmem.h"
#include "utils/guc.h"
#include "utils/json.h"
#include "pg_audit.h"

/* Only statistics are shared. Each SQL backend owns its Kafka client. */
typedef struct AuditState
{
    LWLock *lock;
    uint64 sent, errors;
    char last_error[256];
} AuditState;

static AuditState *state;
static char *brokers, *topic, *protocol, *mechanism, *principal, *keytab;
static char *service_name, *ca_file, *username, *password;
static int timeout_ms;
static bool audit_enabled;
static const GpAuditTransport *backend_transport;

static int64
now_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        elog(ERROR, "cannot read Kafka audit deadline clock: %m");
    return (int64) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void
string_setting(const char *name, const char *description, char **value, const char *initial, int flags)
{
    DefineCustomStringVariable(name, description, NULL, value, initial, PGC_SIGHUP, flags, NULL, NULL, NULL);
}

/* Installed lazily by the SQL backend after fork. */
static void
close_on_exit(int code, Datum argument)
{
    if (backend_transport)
        backend_transport->shutdown();
}

static void
assign_audit_enabled(bool enabled, void *extra)
{
    if (!enabled && backend_transport)
        backend_transport->close();
}

void
gp_audit_register(void)
{
    RequestAddinShmemSpace(MAXALIGN(sizeof(AuditState)));
    RequestAddinLWLocks(1);
    DefineCustomBoolVariable("gp_pdp.audit_enabled", "Generate and require Kafka confirmation for access audit events.",
                             NULL, &audit_enabled, false, PGC_SIGHUP, 0, NULL, assign_audit_enabled, NULL);
    string_setting("gp_pdp.audit_kafka_brokers", "Kafka bootstrap servers for access audits.", &brokers, "", 0);
    string_setting("gp_pdp.audit_kafka_topic", "Kafka topic for newly generated audit events.", &topic, "ranger_audits", 0);
    string_setting("gp_pdp.audit_kafka_security_protocol", "Kafka security.protocol.", &protocol, "PLAINTEXT", 0);
    string_setting("gp_pdp.audit_kafka_sasl_mechanism", "Kafka SASL mechanism.", &mechanism, "GSSAPI", 0);
    string_setting("gp_pdp.audit_kafka_principal", "Kerberos client principal for Kafka.", &principal, "", 0);
    string_setting("gp_pdp.audit_kafka_keytab", "Absolute path to the Kafka client keytab.", &keytab, "", 0);
    string_setting("gp_pdp.audit_kafka_service_name", "Kerberos service name of the Kafka broker.", &service_name, "kafka", 0);
    string_setting("gp_pdp.audit_kafka_ca_file", "CA certificate file for Kafka TLS.", &ca_file, "", 0);
    string_setting("gp_pdp.audit_kafka_user", "Kafka SASL user for PLAIN or SCRAM.", &username, "", 0);
    string_setting("gp_pdp.audit_kafka_password", "Kafka SASL password for PLAIN or SCRAM.", &password, "", GUC_SUPERUSER_ONLY);
    DefineCustomIntVariable("gp_pdp.audit_kafka_timeout_ms", "SQL deadline for Kafka confirmation of every audit event, in milliseconds.",
                            NULL, &timeout_ms, 2000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
}

/* Called under AddinShmemInitLock at postmaster start. */
void
gp_audit_start(void)
{
    bool found;
    state = ShmemInitStruct("Ranger Kafka audit statistics", sizeof(*state), &found);
    if (!found)
    {
        memset(state, 0, sizeof(*state));
        state->lock = LWLockAssign();
    }
}

bool
gp_audit_enabled(void)
{
    return audit_enabled;
}

static bool
valid_topic(const char *value)
{
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
    size_t n = strlen(value);
    return n > 0 && n <= 249 && n == strspn(value, chars) && strcmp(value, ".") && strcmp(value, "..");
}

static void
fail_wait(const char *detail)
{
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->errors++;
    strlcpy(state->last_error, detail, sizeof(state->last_error));
    LWLockRelease(state->lock);
    ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE),
                    errmsg("Kafka audit acknowledgment required; access blocked"), errdetail("%s", detail)));
}

void
gp_audit_wait_for_ack(const GpDsmAuditEvents *events, const GpAuditTransport *transport)
{
    int64 deadline;
    char detail[256] = "";

    if (events->error[0]) fail_wait(events->error);
    if (!events->count) return;
    if (!brokers || !*brokers) fail_wait("Kafka audit brokers are not configured");
    if (!valid_topic(topic)) fail_wait("invalid Kafka audit topic");
    if (!events->documents || !events->length) fail_wait("empty Kafka audit payload");

    if (!backend_transport)
    {
        on_proc_exit(close_on_exit, (Datum) 0);
        backend_transport = transport;
    }
    deadline = now_ms() + timeout_ms;
    PG_TRY();
    {
        for (;;)
        {
            int result;
            int64 remaining;
            GpAuditKafkaConfig config;
            ResetLatch(&MyProc->procLatch);
            CHECK_FOR_INTERRUPTS();
            if (!audit_enabled)
                fail_wait("Kafka audit was disabled while awaiting acknowledgment");
            if (now_ms() >= deadline)
                fail_wait("Kafka audit acknowledgment timed out");

            config = (GpAuditKafkaConfig) {
                .brokers = brokers, .topic = topic, .security_protocol = protocol,
                .sasl_mechanism = mechanism, .principal = principal, .keytab = keytab,
                .service_name = service_name, .ca_file = ca_file, .username = username,
                .password = password, .timeout_ms = timeout_ms
            };
            result = transport->send(&config, events->documents, events->length, detail, sizeof(detail));
            if (result < 0) fail_wait(detail[0] ? detail : "Kafka audit delivery failed");
            remaining = deadline - now_ms();
            if (remaining <= 0) fail_wait("Kafka audit acknowledgment timed out");
            if (result == 0) break;

            /* Delivery reports are collected on this backend's transport threads.
             * Wake promptly for SQL cancellation as well as for the next poll. */
            if (WaitLatch(&MyProc->procLatch, WL_LATCH_SET | WL_TIMEOUT | WL_POSTMASTER_DEATH,
                          Min(remaining, 10)) & WL_POSTMASTER_DEATH)
                proc_exit(1);
        }
    }
    PG_CATCH();
    {
        transport->close();
        PG_RE_THROW();
    }
    PG_END_TRY();

    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->sent += events->count;
    LWLockRelease(state->lock);
}

void
gp_audit_status(StringInfo out)
{
    AuditState snapshot;
    LWLockAcquire(state->lock, LW_SHARED);
    snapshot = *state;
    LWLockRelease(state->lock);
    appendStringInfo(out, ",\"audit_sent\":" UINT64_FORMAT ",\"audit_errors\":" UINT64_FORMAT
                     ",\"audit_last_error\":", snapshot.sent, snapshot.errors);
    escape_json(out, snapshot.last_error);
}
