// SPDX-License-Identifier: MIT
// Copyright (c) 2026 WG Tunnel contributors
//
// wgt-roothelper: the parts of WG Tunnel's root mode that need native code. It runs as root
// through su, one subcommand per call:
//
//   tun <ifname> <socket-name> <token> <cleanup-command>
//     Creates the TUN interface <ifname> and hands its fd to the app over the abstract unix
//     socket <socket-name>: connection 1 carries <token> with the fd in SCM_RIGHTS. Then forks a
//     watchdog that keeps connection 2 open (it sends <token> "W"). If that connection ends
//     before the app writes "done", the app died, and the watchdog runs
//     /system/bin/sh -c <cleanup-command>. The command is held in memory, so it still runs when
//     the app's files were deleted as it was killed (uninstall, cleared storage). Exits once the
//     fd is sent and the watchdog is connected.
//
//   dns <netid> <servers-csv> <domains-csv>
//     Sets the DNS servers and search domains of netd network <netid> through the dnsresolver
//     binder service (netd no longer has resolver commands). Empty list items are skipped.
//
// Exit code 0 on success, 2 on bad arguments (with the usage text), 1 on any other error. Each
// error is one line on stderr.

#define _GNU_SOURCE // pipe2

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define PROGRAM "wgt-roothelper"
#define EXIT_USAGE 2

#define MAX_TOKEN_LEN 64
#define NET_ID_MAX 65535
#define SOCKET_TIMEOUT_SEC 5

#define WATCHDOG_HELLO_SUFFIX "W"
#define WATCHDOG_DONE "done"
#define ROOT_CGROUP_PROCS "/sys/fs/cgroup/cgroup.procs"
#define SHELL_PATH "/system/bin/sh"

// The watchdog reports to the parent over a pipe: one WATCHDOG_READY byte once it is connected,
// or WATCHDOG_FAILED followed by an error text before it exits.
#define WATCHDOG_READY '\0'
#define WATCHDOG_FAILED '\1'

static void __attribute__((format(printf, 1, 2)))
print_error(const char *fmt, ...)
{
    char msg[512];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    fprintf(stderr, PROGRAM ": %s\n", msg);
}

static int
usage(void)
{
    fprintf(stderr,
            "usage: " PROGRAM " tun <ifname> <socket-name> <token> <cleanup-command>\n"
            "       " PROGRAM " dns <netid> <servers-csv> <domains-csv>\n");
    return EXIT_USAGE;
}

// Fills fds 0-2 if any is closed, so no descriptor opened later lands on them and gets replaced
// when the watchdog points its stdio at /dev/null.
static int
ensure_stdio(void)
{
    int fd;

    for (;;) {
        fd = open("/dev/null", O_RDWR);
        if (fd < 0) {
            return -1;
        }
        if (fd > STDERR_FILENO) {
            return close(fd);
        }
    }
}

// Linux releases the descriptor even when close() fails, so this only reports.
static int
close_fd(int fd, const char *what)
{
    if (close(fd) < 0 && errno != EINTR) {
        print_error("close %s: %s", what, strerror(errno));
        return -1;
    }
    return 0;
}

static int
write_all(int fd, const char *buf, size_t len)
{
    ssize_t n;

    while (len > 0) {
        n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int
send_all(int sock, const char *buf, size_t len)
{
    ssize_t n;

    while (len > 0) {
        n = send(sock, buf, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

// ---------------------------------------------------------------------------------------------
// tun
// ---------------------------------------------------------------------------------------------

// Same rule as the app's RootArgs.isValidInterfaceName: ^[A-Za-z0-9._-]{1,15}$.
static bool
valid_ifname(const char *name)
{
    size_t len = strlen(name);
    size_t i;
    char c;

    if (len == 0 || len >= IFNAMSIZ) {
        return false;
    }
    for (i = 0; i < len; i++) {
        c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

// Abstract address "\0<name>". The length covers the name exactly, the same as Android's
// LocalServerSocket, because abstract names are matched on their full length.
static int
make_abstract_addr(const char *name, struct sockaddr_un *addr, socklen_t *addr_len)
{
    size_t len = strlen(name);

    if (len == 0 || len > sizeof(addr->sun_path) - 1) {
        return -1;
    }
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    memcpy(addr->sun_path + 1, name, len);
    *addr_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + len);
    return 0;
}

// Returns a connected socket, or -1 with errno set. SO_SNDTIMEO also bounds connect() on a unix
// socket, so a full backlog cannot hang the helper.
static int
connect_app(const struct sockaddr_un *addr, socklen_t addr_len)
{
    struct timeval tv = { .tv_sec = SOCKET_TIMEOUT_SEC, .tv_usec = 0 };
    int sock;
    int saved;

    sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        return -1;
    }
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        goto fail;
    }
    while (connect(sock, (const struct sockaddr *)addr, addr_len) < 0) {
        if (errno != EINTR) {
            goto fail;
        }
    }
    return sock;

fail:
    saved = errno;
    (void)close(sock);
    errno = saved;
    return -1;
}

// Sends data with fd attached as SCM_RIGHTS. The fd rides with the first chunk; whatever
// sendmsg() leaves unsent follows as plain data.
static int
send_with_fd(int sock, const char *data, size_t len, int fd)
{
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr msg;
    struct iovec iov;
    struct cmsghdr *cmsg;
    ssize_t n;

    memset(&control, 0, sizeof(control));
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = (void *)data;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.buf;
    msg.msg_controllen = sizeof(control.buf);
    cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));

    do {
        n = sendmsg(sock, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n <= 0) {
        if (n == 0) {
            errno = EIO;
        }
        return -1;
    }
    return send_all(sock, data + n, len - (size_t)n);
}

// Opens a TUN device named ifname. Returns the fd, or -1 after printing the error.
static int
open_tun(const char *ifname)
{
    struct ifreq ifr;
    int fd;
    int tun_errno;

    fd = open("/dev/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        tun_errno = errno;
        fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            print_error("open /dev/tun: %s; /dev/net/tun: %s", strerror(tun_errno),
                        strerror(errno));
            return -1;
        }
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    memcpy(ifr.ifr_name, ifname, strlen(ifname)); // valid_ifname() keeps it below IFNAMSIZ
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        print_error("TUNSETIFF %s: %s", ifname, strerror(errno));
        (void)close(fd);
        return -1;
    }
    return fd;
}

static void __attribute__((noreturn))
watchdog_fail(int report_fd, const char *step, int err)
{
    char msg[160];
    int len;

    len = snprintf(msg, sizeof(msg), "%c%s: %s", WATCHDOG_FAILED, step, strerror(err));
    if (len > 0) {
        if (len >= (int)sizeof(msg)) {
            len = (int)sizeof(msg) - 1;
        }
        if (write_all(report_fd, msg, (size_t)len) < 0) {
            // The parent then sees EOF and reports a generic failure.
        }
    }
    _exit(1);
}

// Android's force-stop kills every process in the app's cgroup, root children included, and the
// cached-app freezer freezes them. Moving to the root cgroup keeps the watchdog alive for the
// cleanup. Best effort: without cgroup v2 there is nothing to leave.
static void
leave_app_cgroup(void)
{
    char pid[24];
    int fd;
    int len;

    fd = open(ROOT_CGROUP_PROCS, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    len = snprintf(pid, sizeof(pid), "%d\n", (int)getpid());
    if (len > 0 && write_all(fd, pid, (size_t)len) < 0) {
        // Ignored, see above.
    }
    (void)close(fd);
}

// Blocks until the app writes "done" (returns true) or the connection ends (returns false).
static bool
wait_for_done(int sock)
{
    static const char done[] = WATCHDOG_DONE;
    char buf[64];
    size_t matched = 0;
    ssize_t n;
    ssize_t i;

    for (;;) {
        n = read(sock, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false; // ECONNRESET and friends: the app is gone
        }
        if (n == 0) {
            return false;
        }
        for (i = 0; i < n; i++) {
            if (buf[i] == done[matched]) {
                matched++;
            } else {
                matched = buf[i] == done[0] ? 1 : 0;
            }
            if (matched == sizeof(done) - 1) {
                return true;
            }
        }
    }
}

// The forked watchdog. Never returns. Holds no TUN fd (the parent closed it before forking), so
// the interface still dies with the app.
static void __attribute__((noreturn))
run_watchdog(const struct sockaddr_un *addr, socklen_t addr_len, const char *token,
             const char *script, int report_fd)
{
    char hello[MAX_TOKEN_LEN + sizeof(WATCHDOG_HELLO_SUFFIX)];
    const char ready = WATCHDOG_READY;
    size_t token_len = strlen(token);
    size_t hello_len = token_len + sizeof(WATCHDOG_HELLO_SUFFIX) - 1;
    int devnull;
    int sock;

    // A session of its own, out of the root shell's process group.
    if (setsid() < 0) {
        watchdog_fail(report_fd, "setsid", errno);
    }

    // Holding libsu's stdio pipes would keep the root shell's job from ever finishing.
    devnull = open("/dev/null", O_RDWR);
    if (devnull < 0) {
        watchdog_fail(report_fd, "open /dev/null", errno);
    }
    if (dup2(devnull, STDIN_FILENO) < 0 || dup2(devnull, STDOUT_FILENO) < 0 ||
        dup2(devnull, STDERR_FILENO) < 0) {
        watchdog_fail(report_fd, "dup2 /dev/null", errno);
    }
    if (devnull > STDERR_FILENO) {
        (void)close(devnull);
    }
    if (chdir("/") < 0) {
        watchdog_fail(report_fd, "chdir /", errno);
    }

    leave_app_cgroup();

    sock = connect_app(addr, addr_len);
    if (sock < 0) {
        watchdog_fail(report_fd, "connect", errno);
    }
    memcpy(hello, token, token_len);
    memcpy(hello + token_len, WATCHDOG_HELLO_SUFFIX, sizeof(WATCHDOG_HELLO_SUFFIX) - 1);
    if (send_all(sock, hello, hello_len) < 0) {
        watchdog_fail(report_fd, "send", errno);
    }

    // If the parent is already gone the app treats the start as failed and either says "done"
    // or drops the connection, so keep watching either way.
    if (write_all(report_fd, &ready, 1) < 0) {
        // Nothing to report to.
    }
    (void)close(report_fd);

    if (wait_for_done(sock)) {
        _exit(0);
    }

    // The app died without tearing down.
    (void)close(sock);
    if (signal(SIGPIPE, SIG_DFL) == SIG_ERR) {
        // Only the script's SIGPIPE behaviour differs; run it anyway.
    }
    execl(SHELL_PATH, "sh", "-c", script, (char *)NULL);
    _exit(127);
}

// Waits for the watchdog's report. Returns 0 once it is connected, 1 after printing why not.
static int
await_watchdog(int report_fd)
{
    char msg[160];
    size_t got = 0;
    ssize_t n;

    while (got < sizeof(msg) - 1) {
        n = read(report_fd, msg + got, sizeof(msg) - 1 - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            print_error("watchdog: read status: %s", strerror(errno));
            return 1;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
        if (msg[0] == WATCHDOG_READY) {
            return 0;
        }
    }
    if (got == 0) {
        print_error("watchdog exited before connecting");
        return 1;
    }
    msg[got] = '\0';
    print_error("watchdog %s", msg + 1);
    return 1;
}

static int
cmd_tun(int argc, char **argv)
{
    const char *ifname, *socket_name, *token, *script;
    struct sockaddr_un addr;
    socklen_t addr_len;
    size_t token_len;
    int report[2];
    int tun, sock, ret;
    pid_t pid;

    if (argc != 5) {
        return usage();
    }
    ifname = argv[1];
    socket_name = argv[2];
    token = argv[3];
    script = argv[4];

    if (!valid_ifname(ifname)) {
        print_error("invalid interface name '%s'", ifname);
        return usage();
    }
    if (make_abstract_addr(socket_name, &addr, &addr_len) < 0) {
        print_error("socket name must be 1 to %zu bytes", sizeof(addr.sun_path) - 1);
        return usage();
    }
    token_len = strlen(token);
    if (token_len == 0 || token_len > MAX_TOKEN_LEN) {
        print_error("token must be 1 to %d bytes", MAX_TOKEN_LEN);
        return usage();
    }
    if (script[0] == '\0') {
        print_error("cleanup command must not be empty");
        return usage();
    }

    tun = open_tun(ifname);
    if (tun < 0) {
        return 1;
    }

    sock = connect_app(&addr, addr_len);
    if (sock < 0) {
        print_error("connect to app socket: %s", strerror(errno));
        (void)close(tun);
        return 1;
    }
    if (send_with_fd(sock, token, token_len, tun) < 0) {
        print_error("send tun fd: %s", strerror(errno));
        (void)close(sock);
        (void)close(tun);
        return 1;
    }

    // The app holds the TUN now. Drop both before forking so the watchdog never keeps the
    // interface alive after the app dies.
    ret = close_fd(sock, "app socket");
    if (close_fd(tun, "tun") < 0 || ret < 0) {
        return 1;
    }

    if (pipe2(report, O_CLOEXEC) < 0) {
        print_error("pipe: %s", strerror(errno));
        return 1;
    }
    pid = fork();
    if (pid < 0) {
        print_error("fork: %s", strerror(errno));
        (void)close(report[0]);
        (void)close(report[1]);
        return 1;
    }
    if (pid == 0) {
        (void)close(report[0]);
        run_watchdog(&addr, addr_len, token, script, report[1]);
    }

    // Our copy of the write end must go, or a failed watchdog would never produce EOF.
    if (close_fd(report[1], "status pipe") < 0) {
        (void)close(report[0]);
        return 1;
    }
    ret = await_watchdog(report[0]);
    (void)close(report[0]);
    return ret;
}

// ---------------------------------------------------------------------------------------------
// dns
// ---------------------------------------------------------------------------------------------

// libbinder_ndk is resolved at run time: this module's minSdk is below the API level that
// exports it, and the helper only runs on Android 12+ anyway.
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef struct AStatus AStatus;
typedef int32_t binder_status_t;

#define BINDER_STATUS_OK 0
#define BINDER_STATUS_UNKNOWN_TRANSACTION (-EBADMSG)
#define BINDER_EX_SERVICE_SPECIFIC (-8)
#define BINDER_FIRST_CALL_TRANSACTION 1

#define DNSRESOLVER_SERVICE "dnsresolver"
#define DNSRESOLVER_DESCRIPTOR "android.net.IDnsResolver"
#define DNSRESOLVER_SET_RESOLVER_CONFIGURATION (BINDER_FIRST_CALL_TRANSACTION + 2)
#define DNSRESOLVER_CREATE_NETWORK_CACHE (BINDER_FIRST_CALL_TRANSACTION + 7)

typedef const char *(*string_array_getter)(const void *data, size_t index, int32_t *len);

struct binder_api {
    AIBinder *(*getService)(const char *instance);
    AIBinder_Class *(*classDefine)(const char *descriptor, void *(*on_create)(void *),
                                   void (*on_destroy)(void *),
                                   binder_status_t (*on_transact)(AIBinder *, uint32_t,
                                                                  const AParcel *, AParcel *));
    bool (*associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
    void (*decStrong)(AIBinder *binder);
    binder_status_t (*prepareTransaction)(AIBinder *binder, AParcel **in);
    binder_status_t (*transact)(AIBinder *binder, uint32_t code, AParcel **in, AParcel **out,
                                uint32_t flags);
    void (*parcelDelete)(AParcel *parcel);
    int32_t (*getDataPosition)(const AParcel *parcel);
    binder_status_t (*setDataPosition)(const AParcel *parcel, int32_t position);
    binder_status_t (*writeInt32)(AParcel *parcel, int32_t value);
    binder_status_t (*writeString)(AParcel *parcel, const char *string, int32_t len);
    binder_status_t (*writeStringArray)(AParcel *parcel, const void *data, int32_t len,
                                        string_array_getter getter);
    binder_status_t (*readStatusHeader)(const AParcel *parcel, AStatus **status);
    bool (*statusIsOk)(const AStatus *status);
    int32_t (*statusGetExceptionCode)(const AStatus *status);
    int32_t (*statusGetServiceSpecificError)(const AStatus *status);
    binder_status_t (*statusGetStatus)(const AStatus *status);
    const char *(*statusGetMessage)(const AStatus *status);
    void (*statusDelete)(AStatus *status);
};

struct str_list {
    char *buf; // copy of the argument, split in place
    const char **items;
    int32_t count;
};

static int
parse_net_id(const char *s, int32_t *net_id)
{
    char *end;
    long value;

    if (*s < '0' || *s > '9') {
        return -1; // also rejects "", signs and leading spaces
    }
    errno = 0;
    value = strtol(s, &end, 10);
    if (errno != 0 || *end != '\0' || value <= 0 || value > NET_ID_MAX) {
        return -1;
    }
    *net_id = (int32_t)value;
    return 0;
}

static int
split_csv(const char *csv, struct str_list *list)
{
    size_t max_items = 1;
    const char *p;
    char *item, *save = NULL;

    for (p = csv; *p != '\0'; p++) {
        if (*p == ',') {
            max_items++;
        }
    }
    list->buf = strdup(csv);
    list->items = calloc(max_items, sizeof(*list->items));
    list->count = 0;
    if (list->buf == NULL || list->items == NULL) {
        return -1;
    }
    // strtok_r skips empty items.
    for (item = strtok_r(list->buf, ",", &save); item != NULL; item = strtok_r(NULL, ",", &save)) {
        list->items[list->count++] = item;
    }
    return 0;
}

static void
free_str_list(struct str_list *list)
{
    free(list->buf);
    free(list->items);
    list->buf = NULL;
    list->items = NULL;
    list->count = 0;
}

static const char *
str_list_get(const void *data, size_t index, int32_t *len)
{
    const struct str_list *list = data;
    const char *item = list->items[index];

    *len = (int32_t)strlen(item);
    return item;
}

#define BINDER_SYM(field, name)                                                 \
    do {                                                                        \
        api->field = (__typeof__(api->field))dlsym(lib, name);                  \
        if (api->field == NULL) {                                               \
            print_error("libbinder_ndk.so has no %s", name);                    \
            return -1;                                                          \
        }                                                                       \
    } while (0)

static int
load_binder_api(struct binder_api *api)
{
    void *lib;

    lib = dlopen("libbinder_ndk.so", RTLD_NOW);
    if (lib == NULL) {
        print_error("dlopen libbinder_ndk.so: %s", dlerror());
        return -1;
    }

    api->getService = (__typeof__(api->getService))dlsym(lib, "AServiceManager_getService");
    if (api->getService == NULL) {
        BINDER_SYM(getService, "AServiceManager_checkService");
    }
    BINDER_SYM(classDefine, "AIBinder_Class_define");
    BINDER_SYM(associateClass, "AIBinder_associateClass");
    BINDER_SYM(decStrong, "AIBinder_decStrong");
    BINDER_SYM(prepareTransaction, "AIBinder_prepareTransaction");
    BINDER_SYM(transact, "AIBinder_transact");
    BINDER_SYM(parcelDelete, "AParcel_delete");
    BINDER_SYM(getDataPosition, "AParcel_getDataPosition");
    BINDER_SYM(setDataPosition, "AParcel_setDataPosition");
    BINDER_SYM(writeInt32, "AParcel_writeInt32");
    BINDER_SYM(writeString, "AParcel_writeString");
    BINDER_SYM(writeStringArray, "AParcel_writeStringArray");
    BINDER_SYM(readStatusHeader, "AParcel_readStatusHeader");
    BINDER_SYM(statusIsOk, "AStatus_isOk");
    BINDER_SYM(statusGetExceptionCode, "AStatus_getExceptionCode");
    BINDER_SYM(statusGetServiceSpecificError, "AStatus_getServiceSpecificError");
    BINDER_SYM(statusGetStatus, "AStatus_getStatus");
    BINDER_SYM(statusGetMessage, "AStatus_getMessage");
    BINDER_SYM(statusDelete, "AStatus_delete");
    return 0;
}

// Client-side class for the remote dnsresolver binder. It is never instantiated locally, so the
// callbacks only satisfy AIBinder_Class_define.
static void *
dnsresolver_on_create(void *args)
{
    return args;
}

static void
dnsresolver_on_destroy(void *user_data)
{
    (void)user_data;
}

static binder_status_t
dnsresolver_on_transact(AIBinder *binder, uint32_t code, const AParcel *in, AParcel *out)
{
    (void)binder;
    (void)code;
    (void)in;
    (void)out;
    return BINDER_STATUS_UNKNOWN_TRANSACTION;
}

static int
begin_call(const struct binder_api *api, AIBinder *binder, const char *call, AParcel **in)
{
    binder_status_t rc;

    rc = api->prepareTransaction(binder, in);
    if (rc != BINDER_STATUS_OK) {
        print_error("%s: prepare transaction: status %d", call, (int)rc);
        return -1;
    }
    return 0;
}

// Sends `in` (AIBinder_transact always takes it) and checks the AIDL status in the reply. A
// service-specific error equal to `allowed_error`, when non-zero, counts as success.
static int
finish_call(const struct binder_api *api, AIBinder *binder, uint32_t code, const char *call,
            AParcel *in, int32_t allowed_error)
{
    AParcel *out = NULL;
    AStatus *status = NULL;
    const char *message;
    binder_status_t rc;
    bool ok;

    rc = api->transact(binder, code, &in, &out, 0);
    if (rc != BINDER_STATUS_OK) {
        print_error("%s: transaction failed: status %d", call, (int)rc);
        if (out != NULL) {
            api->parcelDelete(out);
        }
        return -1;
    }
    rc = api->readStatusHeader(out, &status);
    api->parcelDelete(out);
    if (rc != BINDER_STATUS_OK || status == NULL) {
        print_error("%s: read reply status: status %d", call, (int)rc);
        if (status != NULL) {
            api->statusDelete(status);
        }
        return -1;
    }

    ok = api->statusIsOk(status) ||
         (allowed_error != 0 &&
          api->statusGetExceptionCode(status) == BINDER_EX_SERVICE_SPECIFIC &&
          api->statusGetServiceSpecificError(status) == allowed_error);
    if (!ok) {
        message = api->statusGetMessage(status);
        print_error("%s failed: exception %d, error %d, status %d: %s", call,
                    (int)api->statusGetExceptionCode(status),
                    (int)api->statusGetServiceSpecificError(status),
                    (int)api->statusGetStatus(status), message != NULL ? message : "");
    }
    api->statusDelete(status);
    return ok ? 0 : -1;
}

// IDnsResolver.createNetworkCache(int netId). EEXIST means netd already made the cache.
static int
create_network_cache(const struct binder_api *api, AIBinder *binder, int32_t net_id)
{
    const char *call = "createNetworkCache";
    AParcel *in = NULL;
    binder_status_t rc;

    if (begin_call(api, binder, call, &in) < 0) {
        return -1;
    }
    rc = api->writeInt32(in, net_id);
    if (rc != BINDER_STATUS_OK) {
        print_error("%s: write arguments: status %d", call, (int)rc);
        api->parcelDelete(in);
        return -1;
    }
    return finish_call(api, binder, DNSRESOLVER_CREATE_NETWORK_CACHE, call, in, EEXIST);
}

// ResolverParamsParcel as a non-null AIDL parcelable: marker 1, then its size, then the fields
// in declaration order. Fields after tlsFingerprints are left out; the size tells the reader
// where the parcelable ends, so they keep their defaults.
static binder_status_t
write_resolver_params(const struct binder_api *api, AParcel *p, int32_t net_id,
                      const struct str_list *servers, const struct str_list *domains)
{
    // sampleValiditySeconds, successThreshold, minSamples, maxSamples, baseTimeoutMsec,
    // retryCount
    static const int32_t sampling[] = { 1800, 25, 8, 8, 5000, 2 };
    const struct str_list empty = { NULL, NULL, 0 };
    int32_t start, end;
    binder_status_t rc;
    size_t i;

    if ((rc = api->writeInt32(p, 1)) != BINDER_STATUS_OK) {
        return rc;
    }
    start = api->getDataPosition(p);
    if ((rc = api->writeInt32(p, 0)) != BINDER_STATUS_OK) {
        return rc;
    }
    if ((rc = api->writeInt32(p, net_id)) != BINDER_STATUS_OK) {
        return rc;
    }
    for (i = 0; i < sizeof(sampling) / sizeof(sampling[0]); i++) {
        if ((rc = api->writeInt32(p, sampling[i])) != BINDER_STATUS_OK) {
            return rc;
        }
    }
    if ((rc = api->writeStringArray(p, servers, servers->count, str_list_get)) !=
        BINDER_STATUS_OK) {
        return rc;
    }
    if ((rc = api->writeStringArray(p, domains, domains->count, str_list_get)) !=
        BINDER_STATUS_OK) {
        return rc;
    }
    if ((rc = api->writeString(p, "", 0)) != BINDER_STATUS_OK) { // tlsName
        return rc;
    }
    if ((rc = api->writeStringArray(p, &empty, 0, str_list_get)) != BINDER_STATUS_OK) {
        return rc; // tlsServers
    }
    if ((rc = api->writeStringArray(p, &empty, 0, str_list_get)) != BINDER_STATUS_OK) {
        return rc; // tlsFingerprints
    }

    end = api->getDataPosition(p);
    if ((rc = api->setDataPosition(p, start)) != BINDER_STATUS_OK) {
        return rc;
    }
    if ((rc = api->writeInt32(p, end - start)) != BINDER_STATUS_OK) {
        return rc;
    }
    return api->setDataPosition(p, end);
}

// IDnsResolver.setResolverConfiguration(in ResolverParamsParcel).
static int
set_resolver_configuration(const struct binder_api *api, AIBinder *binder, int32_t net_id,
                           const struct str_list *servers, const struct str_list *domains)
{
    const char *call = "setResolverConfiguration";
    AParcel *in = NULL;
    binder_status_t rc;

    if (begin_call(api, binder, call, &in) < 0) {
        return -1;
    }
    rc = write_resolver_params(api, in, net_id, servers, domains);
    if (rc != BINDER_STATUS_OK) {
        print_error("%s: write arguments: status %d", call, (int)rc);
        api->parcelDelete(in);
        return -1;
    }
    return finish_call(api, binder, DNSRESOLVER_SET_RESOLVER_CONFIGURATION, call, in, 0);
}

static int
cmd_dns(int argc, char **argv)
{
    struct binder_api api;
    struct str_list servers = { NULL, NULL, 0 };
    struct str_list domains = { NULL, NULL, 0 };
    AIBinder *binder = NULL;
    AIBinder_Class *clazz;
    int32_t net_id;
    int ret = 1;

    if (argc != 4) {
        return usage();
    }
    if (parse_net_id(argv[1], &net_id) < 0) {
        print_error("invalid netid '%s' (1 to %d)", argv[1], NET_ID_MAX);
        return usage();
    }
    if (split_csv(argv[2], &servers) < 0 || split_csv(argv[3], &domains) < 0) {
        print_error("out of memory");
        goto out;
    }

    memset(&api, 0, sizeof(api));
    if (load_binder_api(&api) < 0) {
        goto out;
    }
    binder = api.getService(DNSRESOLVER_SERVICE);
    if (binder == NULL) {
        print_error("binder service %s not found", DNSRESOLVER_SERVICE);
        goto out;
    }
    clazz = api.classDefine(DNSRESOLVER_DESCRIPTOR, dnsresolver_on_create,
                            dnsresolver_on_destroy, dnsresolver_on_transact);
    if (clazz == NULL) {
        print_error("AIBinder_Class_define %s failed", DNSRESOLVER_DESCRIPTOR);
        goto out;
    }
    if (!api.associateClass(binder, clazz)) {
        print_error("service %s is not %s", DNSRESOLVER_SERVICE, DNSRESOLVER_DESCRIPTOR);
        goto out;
    }

    if (create_network_cache(&api, binder, net_id) < 0) {
        goto out;
    }
    if (set_resolver_configuration(&api, binder, net_id, &servers, &domains) < 0) {
        goto out;
    }
    ret = 0;

out:
    if (binder != NULL) {
        api.decStrong(binder);
    }
    free_str_list(&servers);
    free_str_list(&domains);
    return ret;
}

int
main(int argc, char **argv)
{
    if (ensure_stdio() < 0) {
        return 1; // nowhere to report
    }
    // Writes to a closed app socket must fail with EPIPE, not kill the helper or the watchdog.
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        print_error("ignore SIGPIPE: %s", strerror(errno));
        return 1;
    }
    if (argc < 2) {
        return usage();
    }
    if (strcmp(argv[1], "tun") == 0) {
        return cmd_tun(argc - 1, argv + 1);
    }
    if (strcmp(argv[1], "dns") == 0) {
        return cmd_dns(argc - 1, argv + 1);
    }
    print_error("unknown command '%s'", argv[1]);
    return usage();
}
