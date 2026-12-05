#include "postgres.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include "miscadmin.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/guc.h"
#include "utils/json.h"
#include "utils/memutils.h"
#include "pg_audit.h"

/* Access checks can raise ERROR or run in a transaction that rolls back.
 * Publish each checked batch independently of its SQL transaction. Only the
 * existing policy publisher talks to Kafka. Its ACK retires the disk file. */
typedef struct AuditState
{
    LWLock *lock;
    bool scanned, inflight;
    uint64 pending, charged, enqueued, sent, dropped, errors;
    char last_error[256];
} AuditState;

static AuditState *state;
static char *brokers, *topic, *protocol, *mechanism, *principal, *keytab;
static char *service_name, *ca_file, *username, *password;
static int timeout_ms, spool_mb;
static int directory_fd = -1;
static bool spool_ready;
static DIR *delivery_scan;
static char directory[MAXPGPATH];
/* Only the publisher owns this buffer. Keep its file and bytes stable across
 * polls until every Kafka delivery report for this batch has arrived. */
static struct
{
    char name[NAME_MAX + 1];
    unsigned count;
    size_t size;
    char *file;
    char *documents;
} active;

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
    string_setting("gp_pdp.audit_kafka_brokers", "Kafka bootstrap servers for access audits; empty disables audit.", &brokers, "", 0);
    string_setting("gp_pdp.audit_kafka_topic", "Kafka topic for newly generated audit events.", &topic, "ranger_audits", 0);
    string_setting("gp_pdp.audit_kafka_security_protocol", "Kafka security.protocol.", &protocol, "PLAINTEXT", 0);
    string_setting("gp_pdp.audit_kafka_sasl_mechanism", "Kafka SASL mechanism.", &mechanism, "GSSAPI", 0);
    string_setting("gp_pdp.audit_kafka_principal", "Kerberos client principal for Kafka.", &principal, "", 0);
    string_setting("gp_pdp.audit_kafka_keytab", "Absolute path to the Kafka client keytab.", &keytab, "", 0);
    string_setting("gp_pdp.audit_kafka_service_name", "Kerberos service name of the Kafka broker.", &service_name, "kafka", 0);
    string_setting("gp_pdp.audit_kafka_ca_file", "CA certificate file for Kafka TLS.", &ca_file, "", 0);
    string_setting("gp_pdp.audit_kafka_user", "Kafka SASL user for PLAIN or SCRAM.", &username, "", 0);
    string_setting("gp_pdp.audit_kafka_password", "Kafka SASL password for PLAIN or SCRAM.", &password, "", GUC_SUPERUSER_ONLY);
    DefineCustomIntVariable("gp_pdp.audit_kafka_timeout_ms", "Deadline to acknowledge an audit batch, in milliseconds.",
                            NULL, &timeout_ms, 2000, 100, 120000, PGC_SIGHUP, 0, NULL, NULL, NULL);
    DefineCustomIntVariable("gp_pdp.audit_spool_max_mb", "Maximum on-disk backlog in MiB, charging at least 4 KiB per batch.",
                            NULL, &spool_mb, 64, 1, 16384, PGC_SIGHUP, 0, NULL, NULL, NULL);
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
    }
}

bool
gp_audit_enabled(void)
{
    return brokers && *brokers;
}

static uint64
charge(off_t size)
{
    return ((uint64) size + 4095) / 4096 * 4096;
}

static void
audit_failure(const char *message, uint64 lost)
{
    bool changed;
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    changed = strcmp(state->last_error, message) != 0;
    strlcpy(state->last_error, message, sizeof(state->last_error));
    state->dropped += lost;
    state->errors++;
    LWLockRelease(state->lock);
    if (changed)
        elog(LOG, "Ranger Kafka audit: %s", message);
}

static void
io_failure(const char *action, int err, uint64 lost)
{
    char message[256];
    snprintf(message, sizeof(message), "cannot %s audit spool: %s", action, strerror(err));
    audit_failure(message, lost);
}

static DIR *
open_scan(void)
{
    int fd = openat(directory_fd, ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    DIR *scan;
    if (fd < 0)
        return NULL;
    scan = fdopendir(fd);
    if (!scan)
        close(fd);
    return scan;
}

/* Names are internal and never contain request data or configuration. */
static unsigned
document_count(const char *name)
{
    char *end;
    unsigned long count;
    if (strncmp(name, "batch-", 6) != 0 || name[6] < '1' || name[6] > '9')
        return 0;
    count = strtoul(name + 6, &end, 10);
    if (count > UINT_MAX || *end != '-' || !end[1])
        return 0;
    return (unsigned) count;
}

static int
prepare_spool(void)
{
    struct stat st;
    DIR *scan;
    struct dirent *entry;
    uint64 pending = 0, bytes = 0;
    int err = 0;
    if (spool_ready) return 0;
    if (directory_fd < 0)
    {
        if (snprintf(directory, sizeof(directory), "%s/gp_pdp_audit", DataDir) >= sizeof(directory))
            return ENAMETOOLONG;
        if (mkdir(directory, 0700) == 0)
        {
            int parent = open(DataDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (parent < 0) return errno;
            if (fsync(parent)) err = errno;
            close(parent);
            if (err) return err;
        }
        else if (errno != EEXIST)
            return errno;
        directory_fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (directory_fd < 0)
            return errno;
        if (fstat(directory_fd, &st) < 0 || st.st_uid != geteuid() || (st.st_mode & 0077))
        {
            close(directory_fd);
            directory_fd = -1;
            return EACCES;
        }
    }
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    if (!state->scanned)
    {
        scan = open_scan();
        if (!scan)
            err = errno;
        else
        {
            /* The first process here owns recovery before any writer is admitted. */
            for (;;)
            {
                errno = 0;
                entry = readdir(scan);
                if (!entry) { err = errno; break; }
                if (!strncmp(entry->d_name, "tmp-", 4) && strlen(entry->d_name) == 10)
                {
                    if (unlinkat(directory_fd, entry->d_name, 0) < 0) { err = errno; break; }
                }
                else if (document_count(entry->d_name))
                {
                    if (fstatat(directory_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW)) { err = errno; break; }
                    if (!S_ISREG(st.st_mode)) { err = EINVAL; break; }
                    pending++;
                    bytes += charge(st.st_size);
                }
            }
            closedir(scan);
        }
        if (!err)
        {
            state->pending = pending;
            state->charged = bytes;
            state->scanned = true;
        }
    }
    LWLockRelease(state->lock);
    spool_ready = !err;
    return err;
}

static int
transfer_file(int fd, void *data, size_t length, bool writing)
{
    char *p = data;
    while (length)
    {
        ssize_t n = writing ? write(fd, p, length) : read(fd, p, length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n == 0 ? EIO : errno;
        p += n;
        length -= n;
    }
    return 0;
}

static bool
valid_topic(const char *value)
{
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
    size_t n = strlen(value);
    return n > 0 && n <= 249 && n == strspn(value, chars) && strcmp(value, ".") && strcmp(value, "..");
}

void
gp_audit_enqueue(const GpDsmAuditEvents *events)
{
    char temp[MAXPGPATH], final[64];
    const char *base;
    size_t topic_len;
    uint64 bytes;
    int fd, err, sync_err = 0;
    if (events->error[0]) { audit_failure(events->error, Max(events->count, 1)); return; }
    if (!events->count) return;
    if (!valid_topic(topic)) { audit_failure("invalid Kafka audit topic", events->count); return; }
    topic_len = strlen(topic);
    if (!events->documents || events->count > UINT_MAX || events->length >= MaxAllocSize - 251)
    {
        audit_failure("audit batch exceeds the spool file limit", events->count);
        return;
    }
    err = prepare_spool();
    if (err) { io_failure("open", err, events->count); return; }
    bytes = charge(topic_len + 1 + events->length);
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    if (state->charged + bytes > (uint64) spool_mb * 1024 * 1024)
    {
        LWLockRelease(state->lock);
        audit_failure("audit spool capacity exceeded", events->count);
        return;
    }
    state->charged += bytes;
    state->pending++;
    LWLockRelease(state->lock);

    if (snprintf(temp, sizeof(temp), "%s/tmp-XXXXXX", directory) >= sizeof(temp))
        err = ENAMETOOLONG;
    else if ((fd = mkstemp(temp)) < 0)
        err = errno;
    else
    {
        unsigned collision = 0;
        base = strrchr(temp, '/') + 1;
        err = transfer_file(fd, topic, topic_len, true);
        if (!err) err = transfer_file(fd, "\n", 1, true);
        if (!err) err = transfer_file(fd, events->documents, events->length, true);
        if (!err && fsync(fd)) err = errno;
        if (close(fd) && !err) err = errno;
        /* mkstemp reserved the staging name, but a long backlog may still
         * contain its final name from an earlier writer. Never overwrite it. */
        while (!err)
        {
            snprintf(final, sizeof(final), "batch-%u-%s-%u", (unsigned) events->count, base + 4, collision++);
            if (linkat(directory_fd, base, directory_fd, final, 0) == 0) break;
            if (errno != EEXIST) err = errno;
        }
        if (unlinkat(directory_fd, base, 0)) sync_err = errno;
        if (fsync(directory_fd)) sync_err = errno;
    }
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    if (err) { state->charged -= bytes; state->pending--; }
    else state->enqueued += events->count;
    LWLockRelease(state->lock);
    if (err) io_failure("write", err, events->count);
    else if (sync_err) io_failure("finalize", sync_err, 0);
}

static int
load_batch(const char *name, unsigned count)
{
    struct stat st;
    char *file = NULL, *newline;
    int fd = openat(directory_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int err = 0;
    if (fd < 0) err = errno;
    else
    {
        if (fstat(fd, &st)) err = errno;
        else if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > MaxAllocSize) err = EINVAL;
        else if (!(file = malloc(st.st_size))) err = ENOMEM;
        else err = transfer_file(fd, file, st.st_size, false);
        close(fd);
    }
    if (!err)
    {
        newline = memchr(file, '\n', Min(st.st_size, 250));
        if (!newline) err = EINVAL;
        else
        {
            *newline++ = '\0';
            if (!valid_topic(file)) err = EINVAL;
        }
    }
    if (err) { free(file); return err; }
    strlcpy(active.name, name, sizeof(active.name));
    active.file = file;
    active.documents = newline;
    active.size = st.st_size;
    active.count = count;
    return 0;
}

static void
release_batch(void)
{
    free(active.file);
    memset(&active, 0, sizeof(active));
}

static int
poll_batch(GpAuditSend send)
{
    char message[256] = "";
    GpAuditKafkaConfig config = {
        .brokers = brokers, .topic = active.file, .security_protocol = protocol, .sasl_mechanism = mechanism,
        .principal = principal, .keytab = keytab, .service_name = service_name, .ca_file = ca_file,
        .username = username, .password = password, .timeout_ms = timeout_ms
    };
    int result = send(&config, active.documents, active.size - (active.documents - active.file),
                      message, sizeof(message));
    int err = 0;
    if (result > 0)
    {
        LWLockAcquire(state->lock, LW_EXCLUSIVE);
        state->inflight = true;
        LWLockRelease(state->lock);
        return 20;
    }
    if (result == 0 && unlinkat(directory_fd, active.name, 0)) err = errno;
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->inflight = false;
    if (!result && !err)
    {
        state->pending--;
        state->charged -= charge(active.size);
        state->sent += active.count;
        state->last_error[0] = '\0';
    }
    LWLockRelease(state->lock);
    release_batch();
    if (result < 0) { audit_failure(message[0] ? message : "Kafka delivery failed", 0); return 1000; }
    if (err) { io_failure("retire", err, 0); return 1000; }
    if (fsync(directory_fd)) io_failure("sync", errno, 0);
    return 0;
}

/* Revisit outstanding delivery reports between Ranger policy polls. */
int
gp_audit_deliver(GpAuditSend send)
{
    struct dirent *entry;
    unsigned count;
    int err;
    uint64 pending;
    if (active.file) return poll_batch(send);
    err = prepare_spool();
    if (err) { io_failure("open", err, 0); return 1000; }
    LWLockAcquire(state->lock, LW_SHARED);
    pending = state->pending;
    LWLockRelease(state->lock);
    if (!pending && !delivery_scan) return 100;
    if (!delivery_scan) delivery_scan = open_scan();
    if (!delivery_scan) { io_failure("list", errno, 0); return 1000; }
    for (;;)
    {
        errno = 0;
        entry = readdir(delivery_scan);
        if (!entry)
        {
            err = errno;
            closedir(delivery_scan);
            delivery_scan = NULL;
            if (err) io_failure("list", err, 0);
            return err ? 1000 : 100;
        }
        count = document_count(entry->d_name);
        if (count)
        {
            err = load_batch(entry->d_name, count);
            if (err) { io_failure("read", err, 0); return 1000; }
            return poll_batch(send);
        }
    }
}

void
gp_audit_stop(void)
{
    release_batch();
    LWLockAcquire(state->lock, LW_EXCLUSIVE);
    state->inflight = false;
    LWLockRelease(state->lock);
    if (delivery_scan) { closedir(delivery_scan); delivery_scan = NULL; }
    if (directory_fd >= 0) { close(directory_fd); directory_fd = -1; }
    spool_ready = false;
}

void
gp_audit_status(StringInfo out)
{
    AuditState s;
    LWLockAcquire(state->lock, LW_SHARED);
    s = *state;
    LWLockRelease(state->lock);
    appendStringInfo(out, ",\"audit_enqueued\":" UINT64_FORMAT ",\"audit_sent\":" UINT64_FORMAT
                     ",\"audit_dropped\":" UINT64_FORMAT ",\"audit_errors\":" UINT64_FORMAT
                     ",\"audit_pending_batches\":" UINT64_FORMAT ",\"audit_spool_bytes\":" UINT64_FORMAT
                     ",\"audit_inflight\":%s,\"audit_last_error\":", s.enqueued, s.sent, s.dropped, s.errors,
                     s.pending, s.charged, s.inflight ? "true" : "false");
    escape_json(out, s.last_error);
}
