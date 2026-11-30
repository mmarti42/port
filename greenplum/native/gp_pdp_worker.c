#include "postgres.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <endian.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/pmsignal.h"

#include "gp_pdp_go.h"
#include "gp_pdp_worker.h"

#define GP_PDP_LIBRARY "/opt/gp-pdp/libgp_pdp_go.so"
#define GP_PDP_POLL_MS 200

/* All of this state belongs to the forked worker. SQL backends only use the
 * address and I/O helpers, with normal PostgreSQL query cancellation. */
static bool in_worker;
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t reload_requested;
static int listener = -1;
static struct sockaddr_un worker_address;
static gp_pdp_evaluate_fn evaluate;
static gp_pdp_reload_fn reload;
static int64 next_reload;
static bool was_healthy = true;

bool
gp_pdp_address(struct sockaddr_un *address)
{
    int length;

    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    length = snprintf(address->sun_path, sizeof(address->sun_path), "%s/.gp_pdp.sock", DataDir);
    if (length < 0 || length >= sizeof(address->sun_path))
    {
        errno = ENAMETOOLONG;
        return false;
    }
    return true;
}

int64
gp_pdp_now_ms(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        elog(ERROR, "gp_pdp clock failed: %m");
    return (int64) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

bool
gp_pdp_wait_io(int fd, short events, int64 deadline)
{
    struct pollfd pfd = {.fd = fd, .events = events};

    for (;;)
    {
        int64 remaining = deadline - gp_pdp_now_ms();
        int status;

        if (in_worker)
        {
            if (stopping || !PostmasterIsAlive())
            {
                errno = EINTR;
                return false;
            }
        }
        else
            CHECK_FOR_INTERRUPTS();
        if (remaining <= 0)
        {
            errno = ETIMEDOUT;
            return false;
        }
        status = poll(&pfd, 1, (int) Min(remaining, 100));
        if (status > 0)
            return true;
        if (status < 0 && errno != EINTR)
            return false;
    }
}

bool
gp_pdp_transfer(int fd, void *buffer, size_t size, bool writing, int64 deadline)
{
    char *next = buffer;

    while (size > 0)
    {
        ssize_t count;

        if (!gp_pdp_wait_io(fd, writing ? POLLOUT : POLLIN, deadline))
            return false;
        count = writing ? send(fd, next, size, MSG_NOSIGNAL) : recv(fd, next, size, 0);
        if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (count <= 0)
        {
            if (count == 0)
                errno = ECONNRESET;
            return false;
        }
        next += count;
        size -= count;
    }
    return true;
}

static void
worker_signal(int sig)
{
    /* GP6 bgworker_quickdie uses _exit(2) for immediate shutdown. This
     * remains async-signal-safe even when the main thread is in Go. */
    if (sig == SIGQUIT)
        _exit(2);
    if (sig == SIGHUP)
        reload_requested = 1;
    else
        stopping = 1;
}

static void
set_worker_signal(int sig, void (*handler)(int))
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_ONSTACK;
    if (sigaction(sig, &action, NULL) == -1)
        elog(ERROR, "gp_pdp could not configure signal %d: %m", sig);
}

static void *
load_symbol(void *library, const char *name)
{
    void *symbol = dlsym(library, name);

    if (symbol == NULL)
        elog(ERROR, "gp_pdp could not load %s: %s", name, dlerror());
    return symbol;
}

static void
init_go(const GpPdpFiles *files)
{
    char error[512] = {0};
    void *library = dlopen(GP_PDP_LIBRARY, RTLD_NOW | RTLD_LOCAL);
    gp_pdp_open_fn open_store;

    if (library == NULL)
        elog(ERROR, "gp_pdp could not load %s: %s", GP_PDP_LIBRARY, dlerror());
    open_store = (gp_pdp_open_fn) load_symbol(library, "gp_pdp_open_v1");
    reload = (gp_pdp_reload_fn) load_symbol(library, "gp_pdp_reload_v1");
    evaluate = (gp_pdp_evaluate_fn) load_symbol(library, "gp_pdp_evaluate_v1");
    /* The library constructor started the Go runtime with worker signals
     * blocked. Allow the C thread to receive shutdown during snapshot I/O. */
    BackgroundWorkerUnblockSignals();
    if (open_store(files->service, files->policies, files->roles, files->tags,
                   files->userstore, error, sizeof(error)) != 0)
        elog(ERROR, "gp_pdp could not open policy store: %s", error);
    /* Go runtime threads live until process exit. Never dlclose this handle. */
}

static void
reload_if_due(void)
{
    char error[512] = {0};
    bool healthy;
    int status;

    if (!reload_requested && gp_pdp_now_ms() < next_reload)
        return;
    reload_requested = 0;
    status = reload(error, sizeof(error));
    if (status == -2)
        elog(ERROR, "gp_pdp Go reload panicked; restarting worker");
    healthy = status == 0;
    if (!healthy && was_healthy)
        elog(LOG, "gp_pdp snapshot unavailable: %s", error);
    if (healthy && !was_healthy)
        elog(LOG, "gp_pdp snapshot available again");
    was_healthy = healthy;
    next_reload = gp_pdp_now_ms() + GP_PDP_POLL_MS;
}

static void
cleanup_socket(int code, Datum argument)
{
    if (listener >= 0)
    {
        close(listener);
        listener = -1;
        unlink(worker_address.sun_path);
    }
}

static void
open_listener(void)
{
    struct stat old;
    int fd;

    if (!gp_pdp_address(&worker_address))
        elog(ERROR, "gp_pdp socket path is too long");
    if (lstat(worker_address.sun_path, &old) == 0)
    {
        if (!S_ISSOCK(old.st_mode) || old.st_uid != geteuid())
            elog(ERROR, "gp_pdp refuses to replace %s", worker_address.sun_path);
        if (unlink(worker_address.sun_path) != 0)
            elog(ERROR, "gp_pdp could not remove old socket: %m");
    }
    else if (errno != ENOENT)
        elog(ERROR, "gp_pdp could not inspect socket: %m");

    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *) &worker_address, sizeof(worker_address)) != 0)
        elog(ERROR, "gp_pdp could not bind socket: %m");
    listener = fd;
    on_proc_exit(cleanup_socket, (Datum) 0);
    if (chmod(worker_address.sun_path, S_IRUSR | S_IWUSR) != 0 || listen(fd, 128) != 0)
        elog(ERROR, "gp_pdp could not listen on socket: %m");
}

static void
reply_to_backend(int fd, gp_pdp_result_v1 *result, int64 deadline)
{
    unsigned char header[32];
    uint32 version = htonl(1);
    uint32 decision = htonl(result->decision);
    uint64 policy = htobe64((uint64) result->policy_id);
    uint64 policy_version = htobe64((uint64) result->policy_version);
    uint32 pid = htonl((uint32) MyProcPid);
    uint32 length = htonl(result->text_len);

    memcpy(header, &version, 4);
    memcpy(header + 4, &decision, 4);
    memcpy(header + 8, &policy, 8);
    memcpy(header + 16, &policy_version, 8);
    memcpy(header + 24, &pid, 4);
    memcpy(header + 28, &length, 4);
    if (gp_pdp_transfer(fd, header, sizeof(header), true, deadline))
        gp_pdp_transfer(fd, result->text, result->text_len, true, deadline);
}

static void
serve_client(int fd, char *request, gp_pdp_result_v1 *result, int timeout_ms)
{
    int64 deadline = gp_pdp_now_ms() + timeout_ms;
    struct ucred peer;
    socklen_t cred_size = sizeof(peer);
    uint32 length;
    int status;

    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &cred_size) < 0 ||
        peer.uid != geteuid() || peer.pid <= 0)
        return;
    if (!gp_pdp_transfer(fd, &length, sizeof(length), false, deadline))
        return;
    length = ntohl(length);
    if (length == 0 || length > GP_PDP_MAX_REQUEST ||
        !gp_pdp_transfer(fd, request, length, false, deadline))
        return;
    /* Reading a fragmented request may have outlasted the poll interval. */
    reload_if_due();
    status = evaluate(request, length, peer.pid, result);
    if (status == -2)
        elog(ERROR, "gp_pdp Go evaluation panicked; restarting worker");
    if (status != 0 || result->text_len > GP_PDP_MAX_TEXT)
    {
        result->decision = GP_PDP_ERROR;
        result->policy_id = -1;
        result->policy_version = -1;
        result->text_len = 0;
    }
    reply_to_backend(fd, result, deadline);
}

void
gp_pdp_serve(const GpPdpFiles *files, int timeout_ms)
{
    char *request = palloc(GP_PDP_MAX_REQUEST);
    gp_pdp_result_v1 *result = palloc(sizeof(*result));

    in_worker = true;
    /* Go-created threads inherit the blocked mask. Cooperative control signals
     * only set flags, immediate shutdown uses _exit. Neither calls into GP. */
    BackgroundWorkerBlockSignals();
    set_worker_signal(SIGTERM, worker_signal);
    set_worker_signal(SIGQUIT, worker_signal);
    set_worker_signal(SIGINT, worker_signal);
    set_worker_signal(SIGHUP, worker_signal);
    set_worker_signal(SIGUSR1, SIG_IGN);
    set_worker_signal(SIGUSR2, SIG_IGN);
    set_worker_signal(SIGALRM, SIG_IGN);
    /* A blocked policy file read cannot poll the postmaster-alive pipe.
     * Arrange an immediate shutdown on supervisor death, even inside Go. */
    if (prctl(PR_SET_PDEATHSIG, SIGQUIT) < 0)
        elog(ERROR, "gp_pdp could not monitor postmaster death: %m");
    if (getppid() != PostmasterPid)
        _exit(2);
    init_go(files);
    open_listener();
    elog(LOG, "gp_pdp in-process Go PDP ready (worker PID %d)", MyProcPid);
    next_reload = gp_pdp_now_ms() + GP_PDP_POLL_MS;
    while (!stopping && PostmasterIsAlive())
    {
        int fd;

        reload_if_due();
        if (!gp_pdp_wait_io(listener, POLLIN, next_reload))
        {
            if (errno == ETIMEDOUT || errno == EINTR)
                continue;
            elog(ERROR, "gp_pdp socket poll failed: %m");
        }
        fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0)
        {
            if (errno == EAGAIN || errno == EINTR || errno == ECONNABORTED)
                continue;
            elog(ERROR, "gp_pdp accept failed: %m");
        }
        serve_client(fd, request, result, timeout_ms);
        close(fd);
    }
    /* On individual SIGTERM the postmaster restarts the isolated worker.
     * During cluster shutdown the supervisor suppresses restarts. */
    proc_exit(PostmasterIsAlive() ? 1 : 0);
}
