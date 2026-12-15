#include "postgres.h"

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

#include "refresh.h"
#include "image.h"
#include "pg_dsm.h"
#include "sdp_authz_request.h"

#ifdef SDP_AUTHZ_TEST_PROBES
PG_FUNCTION_INFO_V1(gp_pdp_pid);
PG_FUNCTION_INFO_V1(gp_pdp_dsm_status);
PG_FUNCTION_INFO_V1(gp_pdp_dsm_hold);
PG_FUNCTION_INFO_V1(gp_pdp_dsm_resize_probe);
#endif

#define PG_EPOCH_MS INT64CONST(946684800000)

/* The control block is inherited at fork in main shared memory. The image
 * itself may map at different virtual addresses in different backends. */
typedef struct PolicyImage
{
    dsm_handle handle;
    Size size;
    int64 version;
    bool catalog_groups;
} PolicyImage;

typedef struct PolicyControl
{
    LWLock *lock;
    PolicyImage current;
    GpVersions versions;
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

static PolicyControl *control;
static shmem_startup_hook_type previous_startup;
static volatile sig_atomic_t stopping, reloading;
static dsm_segment *published_mapping;
static GpRangerCache cache;
static uint64 local_evals;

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
        control->current.version = -1;
        for (int i = 0; i < GP_SNAPSHOT_COUNT; ++i)
            control->versions.value[i] = -1;
        control->refresh_blocked = true;
        strlcpy(control->last_error, "no policy snapshot has been published", sizeof(control->last_error));
    }
    LWLockRelease(AddinShmemInitLock);
}

void
gp_dsm_register(void)
{
    RequestAddinShmemSpace(MAXALIGN(sizeof(*control)));
    RequestAddinLWLocks(1);
    previous_startup = shmem_startup_hook;
    shmem_startup_hook = start_control;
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
    gp_ranger_clear(&cache);
    gp_dsm_fetch_shutdown();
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
record_response(long http_status, const char *error, bool unchanged, const PolicyImage *next,
                const GpVersions *versions)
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
        control->versions = *versions;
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

/* True requests one immediate reconnect. The failure must already be visible
 * to SQL backends before the next request can block on network I/O. */
static bool
refresh(const SdpAuthzSettings *settings)
{
    PolicyControl before = read_control();
    GpRangerFetchConfig config = {
        .base_url = settings->ranger_url, .service = settings->service, .username = settings->ranger_user,
        .password = settings->ranger_password, .ca_file = settings->ranger_ca_file,
        .auth = settings->ranger_auth, .timeout_ms = settings->ranger_timeout_ms,
        .max_bytes = (size_t) settings->ranger_max_bytes, .keytab = settings->ranger_keytab,
        .principal = settings->ranger_principal
    };
    const int enabled[GP_SNAPSHOT_COUNT] = {
        [GP_POLICIES] = true, [GP_ROLES] = settings->ranger_roles,
        [GP_TAGS] = settings->ranger_tags, [GP_USERSTORE] = settings->ranger_userstore
    };
    GpRangerUpdate update;
    char error[256] = "";
    int result = gp_ranger_prepare(&cache, &config, settings->service_def, enabled, settings->group_source,
                                   &before.versions, before.refresh_blocked, &update, error, sizeof(error));
    dsm_segment *candidate = NULL;

    if (result > 0)
    {
        candidate = create_image(update.image, update.size, error, sizeof(error));
        if (!candidate && !error[0])
            strlcpy(error, "failed to publish Ranger snapshots", sizeof(error));
    }

    if (candidate)
    {
        dsm_segment *prior = published_mapping;
        PolicyImage next = { dsm_segment_handle(candidate), update.size, update.versions.value[GP_POLICIES],
                             update.group_source != GP_GROUPS_RANGER };
        GpVersions versions = update.versions;
        record_response(update.http_status, "", false, &next, &versions);
        published_mapping = candidate;
        gp_ranger_finish(&cache, &update, GetCurrentTimestamp() / 1000 + PG_EPOCH_MS);
        if (prior)
            dsm_detach(prior);
        elog(LOG, "Ranger DSM published version " INT64_FORMAT " (%zu bytes, handle %u)"
             " roles=" INT64_FORMAT " tags=" INT64_FORMAT " userstore=" INT64_FORMAT,
             next.version, next.size, next.handle, (int64) versions.value[GP_ROLES],
             (int64) versions.value[GP_TAGS], (int64) versions.value[GP_USERSTORE]);
    }
    else
    {
        record_response(update.http_status, error, result == 0 && update.http_status == 304, NULL, NULL);
        gp_ranger_finish(&cache, &update, 0);
        if (error[0])
            gp_ranger_clear(&cache);
    }
    return result == GP_RANGER_DISCONNECTED;
}

static int64
monotonic_ms(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void
gp_dsm_publisher(const SdpAuthzSettings *settings)
{
    int64 next_refresh = 0;
    MemoryContext refresh_context;
    pqsignal(SIGTERM, publisher_signal);
    pqsignal(SIGHUP, publisher_signal);
    pqsignal(SIGPIPE, SIG_IGN);
    before_shmem_exit(unpublish, (Datum) 0);
    BackgroundWorkerUnblockSignals();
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
            /* Do not reuse a session negotiated with older credentials or CA. */
            gp_dsm_http_disconnect();
            next_refresh = 0;
        }
        previous = MemoryContextSwitchTo(refresh_context);
        if (monotonic_ms() >= next_refresh)
        {
            if (refresh(settings) && !stopping && !reloading)
                refresh(settings); /* blocked: full download on a fresh socket */
            next_refresh = monotonic_ms() + settings->refresh_ms;
        }
        MemoryContextSwitchTo(previous);
        MemoryContextReset(refresh_context);
        if (stopping)
            break;
        now = monotonic_ms();
        delay = next_refresh - now;
        events = WaitLatch(&MyProc->procLatch, WL_LATCH_SET | WL_TIMEOUT | WL_POSTMASTER_DEATH, Max(delay, 0));
        if (events & WL_POSTMASTER_DEATH)
            proc_exit(1);
    }
    /* Code 1 requests a restart in this registered GP6 worker; before_shmem_exit
     * clears the handle before the publisher mapping is automatically detached. */
    proc_exit(1);
}

#ifdef SDP_AUTHZ_TEST_PROBES
Datum
gp_pdp_pid(PG_FUNCTION_ARGS)
{
    PolicyControl snapshot = read_control();
    if (!snapshot.current.handle)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("compiled Ranger policy image is unavailable")));
    PG_RETURN_INT32(snapshot.worker_pid);
}
#endif

/* A reference to the old mapping survives an ordinary publication. A failed
 * poll or publisher shutdown invalidates every decision still in progress,
 * even if a full new image becomes available before the reader finishes. */
static bool
refresh_allows(const PolicyControl *s, uint64 epoch, SdpAuthzResult *result)
{
    const char *reason;

    if (!s->refresh_blocked && s->current.handle && epoch == s->invalidation_epoch)
        return true;
    reason = s->refresh_blocked ? s->last_error : "refresh failure or publisher shutdown during evaluation";
    result->decision = SDP_AUTHZ_DENY;
    result->policy_id = result->policy_version = -1;
    result->text_len = snprintf(result->text, sizeof(result->text),
                                "Ranger policy refresh blocked: %s", reason);
    return false;
}

static dsm_segment *
attach_current(PolicyImage *image, uint64 *epoch, SdpAuthzResult *result)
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
                    SdpAuthzResult *result)
{
    int status;
    bool allowed;
    local_evals++;
    status = gp_dsm_evaluate(dsm_segment_address(segment), image->size, batch, strlen(batch), MyProcPid, result);
    dsm_detach(segment);
    LWLockAcquire(control->lock, LW_SHARED);
    allowed = refresh_allows(control, epoch, result);
    LWLockRelease(control->lock);
    if (!allowed)
    {
        image->version = -1;
        return;
    }
    if (result->text_len > SDP_AUTHZ_MAX_TEXT)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("sdp_authz evaluation failed")));
    if (status != 0)
        ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("sdp_authz evaluation failed"),
                        result->text_len ? errdetail("%.*s", (int) result->text_len, result->text) : 0));
}

bool
gp_dsm_check(const SdpAuthzRangerRequest *request, bool report_error)
{
    PolicyImage image;
    uint64 epoch;
    SdpAuthzResult result = {0};
    const char *subject = NULL;
    dsm_segment *segment = attach_current(&image, &epoch, &result);
    if (segment)
    {
        const char *batch;
        /* SIGHUP can arrive before the next image. Use the group source
         * published with this handle, never the backend's local GUC. */
        PG_TRY();
        {
            batch = sdp_authz_build_batch(request, image.catalog_groups, &subject);
        }
        PG_CATCH();
        {
            dsm_detach(segment);
            PG_RE_THROW();
        }
        PG_END_TRY();
        evaluate_and_detach(segment, &image, epoch, batch, &result);
    }
    if (result.decision == SDP_AUTHZ_PERMIT)
        return true;
    if (!report_error)
        return false;
    switch (result.decision)
    {
        case SDP_AUTHZ_DENY:
            ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
                            subject ? errmsg("sdp_authz denied access for role %s", subject) :
                                      errmsg("sdp_authz denied access to the requested resources"),
                            errdetail("Policy ID " INT64_FORMAT "%s%s", result.policy_id,
                                      result.text_len ? ". " : "", result.text)));
            break;
        case SDP_AUTHZ_OBLIGATION:
            ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                            errmsg("sdp_authz requires masking or row filtering; SQL execution blocked"),
                            errdetail("Policy ID " INT64_FORMAT " requires query rewrite enforcement.", result.policy_id)));
            break;
        case SDP_AUTHZ_STALE_PLAN:
            ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                            errmsg("sdp_authz snapshot changed since SQL planning; replan required")));
            break;
        default:
            ereport(ERROR, (errcode(ERRCODE_CONNECTION_FAILURE), errmsg("sdp_authz evaluation failed"),
                            result.text_len ? errdetail("%s", result.text) : 0));
    }
    return false;
}

#ifdef SDP_AUTHZ_TEST_PROBES
Datum
gp_pdp_dsm_status(PG_FUNCTION_ARGS)
{
    PolicyControl s = read_control();
    StringInfoData out;
    initStringInfo(&out);
    appendStringInfo(&out, "{\"generation\":" UINT64_FORMAT ",\"version\":" INT64_FORMAT
                     ",\"role_version\":" INT64_FORMAT ",\"tag_version\":" INT64_FORMAT
                     ",\"user_store_version\":" INT64_FORMAT
                     ",\"handle\":%u,\"bytes\":%zu,\"worker_pid\":%d,\"polls\":" UINT64_FORMAT
                     ",\"not_modified\":" UINT64_FORMAT ",\"refresh_errors\":" UINT64_FORMAT
                     ",\"refresh_blocked\":%s,\"last_http_status\":%ld,\"eval_count\":" UINT64_FORMAT
                     ",\"eval_pid\":%d,\"active_holds\":%d,\"last_error\":",
                     s.generation, s.current.version, (int64) s.versions.value[GP_ROLES],
                     (int64) s.versions.value[GP_TAGS], (int64) s.versions.value[GP_USERSTORE],
                     s.current.handle, s.current.size, s.worker_pid,
                     s.polls, s.not_modified, s.refresh_errors, s.refresh_blocked ? "true" : "false",
                     s.last_http_status, local_evals,
                     local_evals ? MyProcPid : 0, s.active_holds);
    escape_json(&out, s.last_error);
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
    SdpAuthzResult result = {0};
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
        evaluate_and_detach(segment, &image, epoch, batch, &result);
    }
    if (result.decision != SDP_AUTHZ_PERMIT && result.decision != SDP_AUTHZ_DENY)
        elog(ERROR, "old Ranger DSM generation evaluation failed: %s", result.text);
    initStringInfo(&out);
    appendStringInfo(&out, "{\"version\":" INT64_FORMAT ",\"handle\":%u,"
                     "\"decision\":\"%s\",\"policy_id\":" INT64_FORMAT ",\"pid\":%d,\"reason\":",
                     image.version, image.handle, result.decision == SDP_AUTHZ_PERMIT ? "PERMIT" : "DENY",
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
#endif
