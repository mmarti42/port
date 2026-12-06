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

#define AUDIT_SLOTS 32
#define AUDIT_BATCH_BYTES (256 * 1024)
#define AUDIT_RETRY_MS 1000

typedef enum { SLOT_FREE, SLOT_QUEUED, SLOT_SENDING, SLOT_ACKED } SlotStatus;

typedef struct AuditSlot
{
    SlotStatus status;
    uint64 ticket;
    PGPROC *waiter;
    int64 deadline;
    int64 retry_at;
    Size count, length;
    char topic[250];
    char error[256];
    char documents[AUDIT_BATCH_BYTES];
} AuditSlot;

typedef struct AuditCounters
{
    uint64 pending, bytes, enqueued, sent, errors, wait_failures;
    char last_error[256];
} AuditCounters;

typedef struct AuditState
{
    LWLock *lock;
    PGPROC *publisher;
    uint64 next_ticket;
    int active, cursor;
    AuditCounters counters;
    AuditSlot slots[AUDIT_SLOTS];
} AuditState;

static AuditState *state;
static char *brokers, *topic, *protocol, *mechanism, *principal, *keytab;
static char *service_name, *ca_file, *username, *password;
static int timeout_ms;
static bool audit_enabled;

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

void
gp_audit_register(void)
{
    RequestAddinShmemSpace(MAXALIGN(sizeof(AuditState)));
    RequestAddinLWLocks(1);
    DefineCustomBoolVariable("gp_pdp.audit_enabled", "Generate and require Kafka confirmation for access audit events.",
                             NULL, &audit_enabled, false, PGC_SIGHUP, 0, NULL, NULL, NULL);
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
    DefineCustomIntVariable("gp_pdp.audit_kafka_timeout_ms", "SQL deadline for queue admission and confirmation of every audit event, in milliseconds.",
                            NULL, &timeout_ms, 2000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
}

/* Called under AddinShmemInitLock at postmaster start. */
void
gp_audit_start(void)
{
    bool found;
    state = ShmemInitStruct("Ranger Kafka audit delivery", sizeof(*state), &found);
    if (!found)
    {
        memset(state, 0, sizeof(*state));
        state->lock = LWLockAssign();
        state->active = -1;
    }
}

bool
gp_audit_enabled(void)
{
    return audit_enabled;
}

bool
gp_audit_can_deliver(void)
{
    return audit_enabled && brokers && *brokers;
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
    state->counters.wait_failures++;
    strlcpy(state->counters.last_error, detail, sizeof(state->counters.last_error));
    LWLockRelease(state->lock);
    ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE),
                    errmsg("Kafka audit acknowledgment required; access blocked"), errdetail("%s", detail)));
}

/* Called with lock held. An abandoned ACK is reclaimable even if a FATAL exit
 * bypassed the backend's PG_CATCH. A queued or in-flight batch stays intact. */
static AuditSlot *
reserve_slot(const GpDsmAuditEvents *events, int64 now, int64 deadline)
{
    int i;
    AuditSlot *slot;
    for (i = 0; i < AUDIT_SLOTS; i++)
    {
        slot = &state->slots[i];
        if (slot->status != SLOT_FREE && !(slot->status == SLOT_ACKED && now >= slot->deadline))
            continue;
        slot->status = SLOT_QUEUED;
        slot->ticket = ++state->next_ticket;
        slot->waiter = MyProc;
        slot->deadline = deadline;
        slot->retry_at = 0;
        slot->length = events->length;
        slot->count = events->count;
        slot->error[0] = '\0';
        strlcpy(slot->topic, topic, sizeof(slot->topic));
        memcpy(slot->documents, events->documents, events->length);
        state->counters.pending++;
        state->counters.bytes += events->length;
        state->counters.enqueued += events->count;
        if (state->publisher)
            SetLatch(&state->publisher->procLatch);
        return slot;
    }
    return NULL;
}

void
gp_audit_wait_for_ack(const GpDsmAuditEvents *events)
{
    AuditSlot *volatile slot = NULL;
    volatile uint64 ticket = 0;
    int64 deadline;
    char detail[256] = "";

    if (events->error[0]) fail_wait(events->error);
    if (!events->count) return;
    if (!valid_topic(topic)) fail_wait("invalid Kafka audit topic");
    if (!events->documents || !events->length || events->length > AUDIT_BATCH_BYTES)
        fail_wait("invalid or oversized audit batch (maximum 256 KiB)");

    deadline = now_ms() + timeout_ms;
    PG_TRY();
    {
        for (;;)
        {
            int64 now, delay;
            bool confirmed = false;
            ResetLatch(&MyProc->procLatch);
            CHECK_FOR_INTERRUPTS();
            now = now_ms();
            LWLockAcquire(state->lock, LW_EXCLUSIVE);
            if (!slot && now < deadline)
            {
                slot = reserve_slot(events, now, deadline);
                if (slot) ticket = slot->ticket;
            }
            if (slot && (!brokers || !*brokers))
                /* Retain the admitted batch for delivery after a reload. */
                strlcpy(detail, "Kafka audit brokers are not configured", sizeof(detail));
            else if (slot && slot->ticket == ticket && slot->status == SLOT_ACKED)
            {
                /* The worker records ACKED only for an unexpired waiter. */
                slot->status = SLOT_FREE;
                slot->waiter = NULL;
                confirmed = true;
            }
            else if (now >= deadline)
            {
                if (!slot)
                    strlcpy(detail, "Kafka audit queue is full; admission timed out", sizeof(detail));
                else if (slot->ticket == ticket && slot->error[0])
                    strlcpy(detail, slot->error, sizeof(detail));
                else
                    strlcpy(detail, "Kafka audit acknowledgment timed out", sizeof(detail));
            }
            LWLockRelease(state->lock);
            if (confirmed || detail[0]) break;
            delay = deadline - now;
            /* The publisher wakes the owner on delivery; contenders for a
             * free slot have no slot latch and briefly poll for admission. */
            if (!slot) delay = Min(delay, 10);
            if (WaitLatch(&MyProc->procLatch, WL_LATCH_SET | WL_TIMEOUT | WL_POSTMASTER_DEATH, delay)
                & WL_POSTMASTER_DEATH)
                proc_exit(1);
        }
        if (detail[0]) fail_wait(detail);
    }
    PG_CATCH();
    {
        LWLockAcquire(state->lock, LW_EXCLUSIVE);
        if (slot && slot->ticket == ticket)
        {
            slot->waiter = NULL;
            if (slot->status == SLOT_ACKED) slot->status = SLOT_FREE;
        }
        LWLockRelease(state->lock);
        PG_RE_THROW();
    }
    PG_END_TRY();
}

/* Only the publisher takes a queued slot for sending. It owns the bytes until
 * Kafka has completed the entire batch, independently of SQL cancellation. */
int
gp_audit_deliver(GpAuditSend send)
{
    int i, result;
    int delay = AUDIT_RETRY_MS;
    int64 now = now_ms();
    char message[256] = "";
    AuditSlot *slot;
    GpAuditKafkaConfig config = {
        .brokers = brokers, .security_protocol = protocol, .sasl_mechanism = mechanism,
        .principal = principal, .keytab = keytab, .service_name = service_name, .ca_file = ca_file,
        .username = username, .password = password, .timeout_ms = timeout_ms
    };

    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->publisher = MyProc;
    if (state->active < 0)
    {
        /* Rotate after every attempt. A failed destination has its own retry
         * clock, so other queries and topics can still make progress. */
        for (i = 0; i < AUDIT_SLOTS; i++)
        {
            int index = (state->cursor + i) % AUDIT_SLOTS;
            slot = &state->slots[index];
            if (slot->status != SLOT_QUEUED) continue;
            if (slot->retry_at > now)
            {
                delay = Min(delay, slot->retry_at - now);
                continue;
            }
            state->active = index;
            state->cursor = (index + 1) % AUDIT_SLOTS;
            slot->status = SLOT_SENDING;
            break;
        }
        if (state->active < 0)
        {
            LWLockRelease(state->lock);
            return delay;
        }
    }
    slot = &state->slots[state->active];
    LWLockRelease(state->lock);
    config.topic = slot->topic;
    result = send(&config, slot->documents, slot->length, message, sizeof(message));
    if (result > 0) return 10;

    now = now_ms();
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->active = -1;
    if (result == 0)
    {
        state->counters.sent += slot->count;
        state->counters.bytes -= slot->length;
        state->counters.pending--;
        slot->status = slot->waiter && now < slot->deadline ? SLOT_ACKED : SLOT_FREE;
        slot->error[0] = '\0';
    }
    else
    {
        slot->status = SLOT_QUEUED;
        slot->retry_at = now + AUDIT_RETRY_MS;
        strlcpy(slot->error, message[0] ? message : "Kafka audit delivery failed", sizeof(slot->error));
        strlcpy(state->counters.last_error, slot->error, sizeof(state->counters.last_error));
        state->counters.errors++;
    }
    if (slot->waiter) SetLatch(&slot->waiter->procLatch);
    LWLockRelease(state->lock);
    return 0;
}

void
gp_audit_stop(void)
{
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    if (state->active >= 0)
    {
        state->slots[state->active].status = SLOT_QUEUED;
        state->active = -1;
    }
    state->publisher = NULL;
    LWLockRelease(state->lock);
}

void
gp_audit_status(StringInfo out)
{
    AuditCounters c;
    bool inflight;
    LWLockAcquire(state->lock, LW_SHARED);
    c = state->counters;
    inflight = state->active >= 0;
    LWLockRelease(state->lock);
    appendStringInfo(out, ",\"audit_enqueued\":" UINT64_FORMAT ",\"audit_sent\":" UINT64_FORMAT
                     ",\"audit_wait_failures\":" UINT64_FORMAT ",\"audit_errors\":" UINT64_FORMAT
                     ",\"audit_pending_batches\":" UINT64_FORMAT ",\"audit_queue_bytes\":" UINT64_FORMAT
                     ",\"audit_inflight\":%s,\"audit_last_error\":", c.enqueued, c.sent, c.wait_failures,
                     c.errors, c.pending, c.bytes, inflight ? "true" : "false");
    escape_json(out, c.last_error);
}
