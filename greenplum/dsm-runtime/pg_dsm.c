#include "postgres.h"

#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <time.h>

#include "access/xact.h"
#include "fmgr.h"
#include "lib/stringinfo.h"
#include "libpq/pqsignal.h"
#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "storage/dsm.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lwlock.h"
#include "storage/proc.h"
#include "storage/shmem.h"
#include "utils/builtins.h"
#include "utils/guc.h"
#include "utils/json.h"
#include "utils/memutils.h"
#include "utils/resowner.h"
#include "utils/timestamp.h"

#include "fetch.h"
#include "gp_pdp_abi.h"
#include "gp_pdp_worker.h"
#include "pg_dsm.h"
#include "pg_audit.h"

PG_FUNCTION_INFO_V1(gp_pdp_dsm_status);
PG_FUNCTION_INFO_V1(gp_pdp_dsm_hold);
PG_FUNCTION_INFO_V1(gp_pdp_dsm_resize_probe);

#define PDP_DSO "/opt/gp-pdp/libgp_pdp_dsm.so"
#define PG_EPOCH_MS INT64CONST(946684800000)

/* The control block is inherited at fork in main shared memory. The image
 * itself may map at different virtual addresses in different backends. */
typedef struct PolicyImage
{
    dsm_handle handle;
    Size size;
    int64 version;
} PolicyImage;

typedef struct PolicyControl
{
    LWLock *lock;
    PolicyImage current;
    int64 last_version;
    uint64 generation;
    uint64 polls;
    uint64 not_modified;
    uint64 refresh_errors;
    uint64 invalidation_epoch;
    bool refresh_blocked;
    int worker_pid;
    int active_holds;
    long last_http_status;
    char last_error[256];
} PolicyControl;

typedef struct PublisherAPI
{
    int (*fetch)(const GpRangerFetchConfig *, int64_t, int64_t, char **,
                 size_t *, long *, char *, size_t);
    int (*compile)(const char *, size_t, const char *, void **, size_t *,
                   int64_t *, char *, size_t);
    void (*release)(void *);
} PublisherAPI;

static PolicyControl *control;
static shmem_startup_hook_type previous_startup;
static char *ranger_url, *ranger_auth, *ranger_user, *ranger_password, *ranger_ca;
static char *ranger_keytab, *ranger_principal;
static int ranger_timeout_ms, refresh_ms, ranger_max_bytes;
static volatile sig_atomic_t stopping, reloading;
static dsm_segment *published_mapping;
static int64 activation_ms;
static uint64 local_evals;
static int (*evaluate_image)(const void *, size_t, const char *, size_t,
                             int32_t, gp_pdp_result_v1 *);
static int (*evaluate_audited)(const void *, size_t, const char *, size_t, int32_t,
                               gp_pdp_result_v1 *, const char *, GpDsmAuditEvents *);
static void (*blocked_audit)(const char *, size_t, const char *, const char *, GpDsmAuditEvents *);
static void (*release_audit)(void *);

static void *
load_symbol(const char *name)
{
    static void *library;
    void *symbol;

    if (!library)
        library = dlopen(PDP_DSO, RTLD_NOW | RTLD_LOCAL);
    if (!library)
        elog(ERROR, "could not load " GP_PDP_NAME ": %s", dlerror());
    symbol = dlsym(library, name);
    if (!symbol)
        elog(ERROR, "could not resolve " GP_PDP_NAME " function %s: %s", name, dlerror());
    return symbol;
}

static void
start_control(void)
{
    bool found;
    if (previous_startup)
        previous_startup();
    LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
    control = ShmemInitStruct("Ranger compiled policy generations", sizeof(*control), &found);
    if (!found)
    {
        memset(control, 0, sizeof(*control));
        control->lock = LWLockAssign();
        control->current.version = control->last_version = -1;
        control->refresh_blocked = true;
        strlcpy(control->last_error, "no policy snapshot has been published", sizeof(control->last_error));
    }
    gp_audit_start();
    LWLockRelease(AddinShmemInitLock);
}

void
gp_dsm_register(void)
{
    gp_audit_register();
    RequestAddinShmemSpace(MAXALIGN(sizeof(*control)));
    RequestAddinLWLocks(1);
    previous_startup = shmem_startup_hook;
    shmem_startup_hook = start_control;
    DefineCustomStringVariable("gp_pdp.ranger_url", "Base URL of Ranger Admin.", NULL,
                               &ranger_url, "", PGC_POSTMASTER, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_auth", "Ranger HTTP authentication.", NULL,
                               &ranger_auth, "none", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_keytab", "Absolute path to the Ranger client keytab.", NULL,
                               &ranger_keytab, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_principal", "Kerberos client principal for the Ranger keytab.", NULL,
                               &ranger_principal, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_user", "Ranger HTTP user.", NULL,
                               &ranger_user, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_password", "Ranger HTTP password.", NULL,
                               &ranger_password, "", PGC_SIGHUP, GUC_SUPERUSER_ONLY, NULL, NULL, NULL);
    DefineCustomStringVariable("gp_pdp.ranger_ca_file", "Ranger HTTPS CA file.", NULL,
                               &ranger_ca, "", PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("gp_pdp.ranger_timeout_ms", "Ranger HTTP timeout in milliseconds.", NULL,
                            &ranger_timeout_ms, 5000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("gp_pdp.refresh_ms", "Interval between policy requests in milliseconds.", NULL,
                            &refresh_ms, 1000, 20, 3600000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("gp_pdp.ranger_max_bytes", "Maximum size of the HTTP snapshot.", NULL,
                            &ranger_max_bytes, 64 * 1024 * 1024, 1024, MaxAllocSize, PGC_SIGHUP, 0, NULL, NULL, NULL);
}

static PolicyControl
read_control(void)
{
    PolicyControl snapshot;
    if (!control)
        elog(ERROR, "Ranger DSM control block is unavailable");
    LWLockAcquire(control->lock, LW_SHARED);
    snapshot = *control;
    LWLockRelease(control->lock);
    return snapshot;
}

static void
publisher_signal(SIGNAL_ARGS)
{
    int saved_errno = errno;
    if (postgres_signal_arg == SIGHUP)
        reloading = true;
    else
        stopping = true;
    SetLatch(&MyProc->procLatch);
    errno = saved_errno;
}

static void
unpublish(int code, Datum argument)
{
    /* A clean exit unpublishes before PG's DSM shutdown drops our reference.
     * Already attached statements retain their own references until detach. */
    LWLockAcquire(control->lock, LW_EXCLUSIVE);
    if (control->worker_pid == MyProcPid)
    {
        control->worker_pid = 0;
        control->current.handle = DSM_HANDLE_INVALID;
        control->current.size = 0;
        control->current.version = -1;
        control->refresh_blocked = true;
        control->invalidation_epoch++;
        strlcpy(control->last_error, "policy publisher stopped", sizeof(control->last_error));
    }
    LWLockRelease(control->lock);
    gp_audit_stop();
}

/* dsm_create can raise ERROR (e.g. /dev/shm exhausted). Give an incomplete
 * allocation its own ResourceOwner, just as a transaction would have. Only
 * the completed mapping outlives this call. dsm_pin_mapping doesn't pin the
 * underlying segment forever: detaching its last live reader still reaps it. */
static dsm_segment *
create_image(const void *image, Size size, char *error, Size error_cap)
{
    ResourceOwner previous = CurrentResourceOwner;
    ResourceOwner owner = ResourceOwnerCreate(previous, "Ranger DSM allocation");
    MemoryContext context = CurrentMemoryContext;
    dsm_segment *volatile segment = NULL;

    CurrentResourceOwner = owner;
    PG_TRY();
    {
        dsm_segment *candidate = dsm_create(size);
        memcpy(dsm_segment_address(candidate), image, size);
        dsm_pin_mapping(candidate);
        segment = candidate;
    }
    PG_CATCH();
    {
        ErrorData *details;
        MemoryContextSwitchTo(context);
        details = CopyErrorData();
        FlushErrorState();
        strlcpy(error, details->message, error_cap);
        FreeErrorData(details);
    }
    PG_END_TRY();
    CurrentResourceOwner = previous;
    ResourceOwnerRelease(owner, RESOURCE_RELEASE_BEFORE_LOCKS, false, previous == NULL);
    ResourceOwnerRelease(owner, RESOURCE_RELEASE_LOCKS, false, previous == NULL);
    ResourceOwnerRelease(owner, RESOURCE_RELEASE_AFTER_LOCKS, false, previous == NULL);
    ResourceOwnerDelete(owner);
    return segment;
}

static void
record_response(long http_status, const char *error, bool unchanged, const PolicyImage *next)
{
    bool log_failure = false;

    LWLockAcquire(control->lock, LW_EXCLUSIVE);
    control->polls++;
    control->last_http_status = http_status;
    if (error[0])
    {
        log_failure = strcmp(control->last_error, error) != 0;
        strlcpy(control->last_error, error, sizeof(control->last_error));
        control->refresh_blocked = true;
        control->invalidation_epoch++;
        control->refresh_errors++;
    }
    else if (next)
    {
        control->current = *next;
        control->last_version = next->version;
        control->generation++;
        control->refresh_blocked = false;
        control->last_error[0] = '\0';
    }
    else if (unchanged)
        control->not_modified++;
    LWLockRelease(control->lock);
    if (log_failure)
        elog(LOG, "Ranger policy refresh failed: %s", error);
}

static void
refresh(const PublisherAPI *api, const char *service)
{
    PolicyControl before = read_control();
    GpRangerFetchConfig config = {
        .base_url = ranger_url, .service = service, .username = ranger_user,
        .password = ranger_password, .ca_file = ranger_ca, .auth = ranger_auth,
        .timeout_ms = ranger_timeout_ms, .max_bytes = (size_t) ranger_max_bytes,
        .keytab = ranger_keytab, .principal = ranger_principal
    };
    char *body = NULL;
    size_t body_size = 0, image_size = 0;
    int64_t version = -1;
    long http_status = 0;
    char error[256] = "";
    void *image = NULL;
    int result = api->fetch(&config, before.refresh_blocked ? -1 : before.current.version,
                            before.refresh_blocked ? 0 : activation_ms, &body,
                            &body_size, &http_status, error, sizeof(error));
    dsm_segment *candidate = NULL;

    if (result > 0)
    {
        if (api->compile(body, body_size, service, &image, &image_size, &version, error, sizeof(error)) != 0)
        {
            if (!error[0]) strlcpy(error, "snapshot compilation failed", sizeof(error));
        }
        else if (!image || !image_size || version < 0 || version < before.last_version)
            strlcpy(error, "invalid or regressing compiled policy generation", sizeof(error));
        else if (before.refresh_blocked || version != before.current.version)
            candidate = create_image(image, image_size, error, sizeof(error));
    }
    else if (result < 0 && !error[0])
        strlcpy(error, "policy download failed", sizeof(error));
    else if (result == 0 && before.refresh_blocked)
        strlcpy(error, "full policy snapshot required after refresh failure", sizeof(error));

    free(body);
    if (image)
        api->release(image);
    if (candidate)
    {
        dsm_segment *prior = published_mapping;
        PolicyImage next = { dsm_segment_handle(candidate), image_size, version };
        record_response(http_status, "", false, &next);
        published_mapping = candidate;
        activation_ms = GetCurrentTimestamp() / 1000 + PG_EPOCH_MS;
        if (prior)
            dsm_detach(prior);
        elog(LOG, "Ranger DSM published version " INT64_FORMAT " (%zu bytes, handle %u)",
             (int64) version, image_size, next.handle);
    }
    else
        record_response(http_status, error, result == 0, NULL);
}

static int64
monotonic_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void
gp_dsm_publisher(const char *service)
{
    PublisherAPI api;
    GpAuditSend send_audit = NULL;
    void (*close_audit)(void) = NULL;
    int64 next_refresh = 0, next_audit = 0;
    MemoryContext refresh_context;
    pqsignal(SIGTERM, publisher_signal);
    pqsignal(SIGHUP, publisher_signal);
    before_shmem_exit(unpublish, (Datum) 0);
    BackgroundWorkerUnblockSignals();
    api.fetch = load_symbol("gp_dsm_fetch_v2");
    api.compile = load_symbol("gp_dsm_compile");
    api.release = load_symbol("gp_dsm_free");
    refresh_context = AllocSetContextCreate(TopMemoryContext, "Ranger policy refresh",
                          ALLOCSET_DEFAULT_MINSIZE, ALLOCSET_DEFAULT_INITSIZE, ALLOCSET_DEFAULT_MAXSIZE);
    LWLockAcquire(control->lock, LW_EXCLUSIVE);
    control->worker_pid = MyProcPid;
    LWLockRelease(control->lock);
    while (!stopping)
    {
        int events;
        int64 now, delay;
        MemoryContext previous;
        ResetLatch(&MyProc->procLatch);
        if (reloading)
        {
            reloading = false;
            ProcessConfigFile(PGC_SIGHUP);
            next_refresh = next_audit = 0;
            if (!gp_audit_can_deliver())
            {
                if (close_audit) close_audit();
                gp_audit_stop();
            }
        }
        previous = MemoryContextSwitchTo(refresh_context);
        if (monotonic_ms() >= next_refresh)
        {
            refresh(&api, service);
            next_refresh = monotonic_ms() + refresh_ms;
        }
        if (!stopping && gp_audit_can_deliver())
        {
            int interval;
            if (!send_audit)
            {
                send_audit = load_symbol("gp_dsm_audit_kafka_send");
                close_audit = load_symbol("gp_dsm_audit_kafka_close");
            }
            interval = gp_audit_deliver(send_audit);
            next_audit = monotonic_ms() + interval;
        }
        MemoryContextSwitchTo(previous);
        MemoryContextReset(refresh_context);
        if (stopping)
            break;
        now = monotonic_ms();
        delay = gp_audit_can_deliver() ? Min(next_refresh, next_audit) - now : next_refresh - now;
        events = WaitLatch(&MyProc->procLatch, WL_LATCH_SET | WL_TIMEOUT | WL_POSTMASTER_DEATH, Max(delay, 0));
        if (events & WL_POSTMASTER_DEATH)
            proc_exit(1);
    }
    /* Code 1 requests a restart in this registered GP6 worker; before_shmem_exit
     * clears the handle before the publisher mapping is automatically detached. */
    if (close_audit) close_audit();
    proc_exit(1);
}

int
gp_dsm_publisher_pid(void)
{
    PolicyControl snapshot = read_control();
    if (!snapshot.current.handle)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("compiled Ranger policy image is unavailable")));
    return snapshot.worker_pid;
}

/* A reference to the old mapping survives an ordinary publication. A failed
 * poll or publisher shutdown invalidates every decision still in progress,
 * even if a full new image becomes available before the reader finishes. */
static bool
refresh_allows(const PolicyControl *s, uint64 epoch, gp_pdp_result_v1 *result)
{
    const char *reason;

    if (!s->refresh_blocked && s->current.handle && epoch == s->invalidation_epoch)
        return true;
    reason = s->refresh_blocked ? s->last_error : "refresh failure or publisher shutdown during evaluation";
    result->decision = GP_PDP_DENY;
    result->policy_id = result->policy_version = -1;
    result->text_len = snprintf(result->text, sizeof(result->text),
                                "Ranger policy refresh blocked: %s", reason);
    return false;
}

static dsm_segment *
attach_current(PolicyImage *image, uint64 *epoch, gp_pdp_result_v1 *result)
{
    dsm_segment *segment = NULL;
    if (!control)
        elog(ERROR, "Ranger DSM control block is unavailable");
    LWLockAcquire(control->lock, LW_SHARED);
    *image = control->current;
    *epoch = control->invalidation_epoch;
    if (!refresh_allows(control, *epoch, result))
    {
        LWLockRelease(control->lock);
        image->version = -1;
        return NULL;
    }
    /* Attach while publication is excluded. Once attached, the backend owns a
     * DSM reference and evaluation proceeds without the publication lock. */
    segment = dsm_attach(image->handle);
    LWLockRelease(control->lock);
    if (!segment)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("compiled Ranger policy image is unavailable")));
    if (dsm_segment_map_length(segment) < image->size)
        elog(ERROR, "truncated Ranger DSM generation");
    return segment;
}

static void
evaluate_and_detach(dsm_segment *segment, PolicyImage *image, uint64 epoch, const char *batch,
                    gp_pdp_result_v1 *result, const char *service, GpDsmAuditEvents *events)
{
    int status;
    bool allowed;
    local_evals++;
    if (events)
    {
        if (!evaluate_audited) evaluate_audited = load_symbol("gp_dsm_evaluate_audited");
        status = evaluate_audited(dsm_segment_address(segment), image->size, batch, strlen(batch),
                                  MyProcPid, result, service, events);
    }
    else
    {
        if (!evaluate_image) evaluate_image = load_symbol("gp_dsm_evaluate");
        status = evaluate_image(dsm_segment_address(segment), image->size, batch, strlen(batch), MyProcPid, result);
    }
    dsm_detach(segment);
    LWLockAcquire(control->lock, LW_SHARED);
    allowed = refresh_allows(control, epoch, result);
    LWLockRelease(control->lock);
    if (!allowed)
    {
        image->version = -1;
        return;
    }
    if (result->text_len > GP_PDP_MAX_TEXT)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg(GP_PDP_NAME " evaluation failed")));
    if (status != 0)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg(GP_PDP_NAME " evaluation failed"),
                        result->text_len ? errdetail("%.*s", (int) result->text_len, result->text) : 0));
}

static void
audit_refresh_denial(const char *batch, const char *service, const char *reason, GpDsmAuditEvents *events)
{
    release_audit(events->documents);
    memset(events, 0, sizeof(*events));
    if (!blocked_audit) blocked_audit = load_symbol("gp_dsm_blocked_audit");
    blocked_audit(batch, strlen(batch), service, reason, events);
    gp_audit_wait_for_ack(events);
}

static void
check_with_audit(dsm_segment *segment, PolicyImage *image, uint64 epoch, const char *batch,
                 const char *service, gp_pdp_result_v1 *result)
{
    /* A SQL ERROR releases the DSM via the transaction ResourceOwner. Audit
     * candidates have DSO-owned storage until the final health gate is known. */
    GpDsmAuditEvents *events = palloc0(sizeof(*events));
    if (!release_audit) release_audit = load_symbol("gp_dsm_free");
    PG_TRY();
    {
        if (segment)
            evaluate_and_detach(segment, image, epoch, batch, result, service, events);
        if (image->version < 0)
            audit_refresh_denial(batch, service, result->text, events);
        else
        {
            gp_audit_wait_for_ack(events);
            if (events->count && result->decision == GP_PDP_PERMIT)
            {
                PolicyControl current = read_control();
                if (!refresh_allows(&current, epoch, result))
                    audit_refresh_denial(batch, service, result->text, events);
                else if (current.current.version != image->version)
                    ereport(ERROR, (errcode(ERRCODE_T_R_SERIALIZATION_FAILURE),
                                    errmsg("Ranger policy changed while waiting for Kafka audit acknowledgment"),
                                    errhint("Retry the statement against the current policy.")));
            }
        }
    }
    PG_CATCH();
    {
        release_audit(events->documents);
        PG_RE_THROW();
    }
    PG_END_TRY();
    release_audit(events->documents);
    pfree(events);
}

int
gp_dsm_backend_check(const char *batch, const char *service, uint32 *decision, int64 *policy, uint32 *pid, char **reason)
{
    PolicyImage image;
    uint64 epoch;
    gp_pdp_result_v1 result = {0};
    dsm_segment *segment = attach_current(&image, &epoch, &result);
    if (gp_audit_enabled())
        check_with_audit(segment, &image, epoch, batch, service, &result);
    else if (segment)
        evaluate_and_detach(segment, &image, epoch, batch, &result, service, NULL);
    *decision = result.decision;
    *policy = result.policy_id;
    *pid = MyProcPid;
    if (reason)
        *reason = pnstrdup(result.text, result.text_len);
    return 0;
}

Datum
gp_pdp_dsm_status(PG_FUNCTION_ARGS)
{
    PolicyControl s = read_control();
    StringInfoData out;
    initStringInfo(&out);
    appendStringInfo(&out, "{\"generation\":" UINT64_FORMAT ",\"version\":" INT64_FORMAT
                     ",\"handle\":%u,\"bytes\":%zu,\"worker_pid\":%d,\"polls\":" UINT64_FORMAT
                     ",\"not_modified\":" UINT64_FORMAT ",\"refresh_errors\":" UINT64_FORMAT
                     ",\"refresh_blocked\":%s,\"last_http_status\":%ld,\"eval_count\":" UINT64_FORMAT
                     ",\"eval_pid\":%d,\"active_holds\":%d,\"last_error\":",
                     s.generation, s.current.version, s.current.handle, s.current.size, s.worker_pid,
                     s.polls, s.not_modified, s.refresh_errors, s.refresh_blocked ? "true" : "false",
                     s.last_http_status, local_evals,
                     local_evals ? MyProcPid : 0, s.active_holds);
    escape_json(&out, s.last_error);
    gp_audit_status(&out);
    appendStringInfoChar(&out, '}');
    PG_RETURN_TEXT_P(cstring_to_text_with_len(out.data, out.len));
}

static void
release_hold(dsm_segment *segment, Datum unused)
{
    LWLockAcquire(control->lock, LW_EXCLUSIVE);
    control->active_holds--;
    LWLockRelease(control->lock);
}

static void
wait_for_version(int64 target, int timeout)
{
    TimestampTz started = GetCurrentTimestamp();

    while (read_control().current.version < target)
    {
        CHECK_FOR_INTERRUPTS();
        if (TimestampDifferenceExceeds(started, GetCurrentTimestamp(), timeout))
            elog(ERROR, "timed out waiting for Ranger DSM policy version");
        pg_usleep(10000L);
    }
}

Datum
gp_pdp_dsm_hold(PG_FUNCTION_ARGS)
{
    int64 target = PG_GETARG_INT64(0);
    int timeout = PG_GETARG_INT32(1);
    PolicyImage image;
    uint64 epoch;
    gp_pdp_result_v1 result = {0};
    dsm_segment *segment;
    StringInfoData out;

    if (timeout <= 0 || timeout > 120000)
        elog(ERROR, "DSM probe timeout must be between 1 and 120000 milliseconds");
    segment = attach_current(&image, &epoch, &result);
    if (segment)
    {
        char *batch;
        on_dsm_detach(segment, release_hold, (Datum) 0);
        LWLockAcquire(control->lock, LW_EXCLUSIVE);
        control->active_holds++;
        LWLockRelease(control->lock);
        wait_for_version(target, timeout);
        batch = psprintf("{\"version\":1,\"backendPid\":%d,\"statementId\":" INT64_FORMAT
                     ",\"checks\":[{\"user\":\"alice\",\"userGroups\":[],\"accessType\":\"select\","
                     "\"resource\":{\"elements\":{\"database\":\"analytics\",\"schema\":\"public\","
                     "\"table\":\"orders\"}}}]}", MyProcPid, GetCurrentStatementStartTimestamp());
        evaluate_and_detach(segment, &image, epoch, batch, &result, NULL, NULL);
    }
    if (result.decision != GP_PDP_PERMIT && result.decision != GP_PDP_DENY)
        elog(ERROR, "old Ranger DSM generation evaluation failed: %s", result.text);
    initStringInfo(&out);
    appendStringInfo(&out, "{\"version\":" INT64_FORMAT ",\"handle\":%u,"
                     "\"decision\":\"%s\",\"policy_id\":" INT64_FORMAT ",\"pid\":%d,\"reason\":",
                     image.version, image.handle, result.decision == GP_PDP_PERMIT ? "PERMIT" : "DENY",
                     (int64) result.policy_id, MyProcPid);
    result.text[result.text_len] = '\0';
    escape_json(&out, result.text);
    appendStringInfoChar(&out, '}');
    PG_RETURN_TEXT_P(cstring_to_text_with_len(out.data, out.len));
}

/* Exercise GP6's physical resize on a private test handle. dsm_resize can
 * move this backend's mapping; other attached backends must dsm_remap before
 * using the larger extent. Production publications use independent immutable
 * mappings, so no reader has to invalidate pointers during evaluation. */
Datum
gp_pdp_dsm_resize_probe(PG_FUNCTION_ARGS)
{
    int initial = PG_GETARG_INT32(0);
    int expanded = PG_GETARG_INT32(1);
    dsm_segment *segment;
    dsm_handle handle;
    volatile unsigned char *p;
    if (initial < 2 || expanded <= initial || expanded > 64 * 1024 * 1024)
        elog(ERROR, "resize probe needs 2 <= initial < expanded <= 64 MiB");
    segment = dsm_create(initial);
    handle = dsm_segment_handle(segment);
    p = dsm_segment_address(segment);
    p[0] = 0x31;
    p[initial - 1] = 0xa5;
    p = dsm_resize(segment, expanded);
    if (dsm_segment_map_length(segment) != (Size) expanded ||
        p[0] != 0x31 || p[initial - 1] != 0xa5)
        elog(ERROR, "DSM expansion did not preserve the original extent");
    p[expanded - 1] = 0xc7;
    if (p[expanded - 1] != 0xc7)
        elog(ERROR, "expanded DSM extent is inaccessible");
    p = dsm_resize(segment, initial);
    if (dsm_segment_map_length(segment) != (Size) initial ||
        p[0] != 0x31 || p[initial - 1] != 0xa5 || dsm_segment_handle(segment) != handle)
        elog(ERROR, "DSM shrink did not preserve the original handle and bytes");
    dsm_detach(segment);
    PG_RETURN_TEXT_P(cstring_to_text(psprintf("{\"handle\":%u,\"initial_bytes\":%d,"
                   "\"expanded_bytes\":%d,\"final_bytes\":%d,\"preserved\":true,"
                   "\"expanded_last_byte\":199}", handle, initial, expanded, initial)));
}
