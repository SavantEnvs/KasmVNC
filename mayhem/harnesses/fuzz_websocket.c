/*
 * Fuzz KasmVNC's built-in web/websocket server the way a remote browser reaches it:
 * the input is the raw byte stream a client sends on its TCP connection.
 *
 *   do_handshake()  (common/network/websocket.c)  HTTP request parsing, X-Forwarded-For,
 *                   BasicAuth (+ .kasmpasswd lookup), owner /api/ endpoints, static files,
 *                   websocket upgrade (parse_handshake, gen_sha1)
 *   proxy_handler() (common/network/websockify.c) HyBi frame decode/encode and the
 *                   partial-frame buffering in do_proxy(), towards the in-process VNC socket
 *
 * Built twice from this file:
 *   default            BasicAuth disabled (the -disableBasicAuth deployment)
 *   -DFUZZ_WITH_AUTH   BasicAuth on with a passwd file holding one owner user
 *                      ("owner" / "pass") and one plain user ("user" / "pass"), an httpdir,
 *                      and stubs for every owner-API callback.
 *
 * State kept across inputs, on purpose: the listening VNC socket and (auth build) the
 * httpdir and the precomputed password hashes. The passwd file is rewritten before every
 * input, because the owner API (/api/create_user etc.) edits it.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <poll.h>
#include <pthread.h>

#include "websocket.h"
#include "kasmpasswd.h"

extern settings_t settings;

/* Normally defined by the X server side (unix/xserver/hw/vnc/vncExtInit.cc). */
int wakeuppipe[2] = {-1, -1};
char *extra_headers = NULL;
unsigned extra_headers_len = 0;

/* common/network/Blacklist.cxx pulls in librfb; the blacklist is per-process state that
 * would make one input's result depend on earlier ones, so it is stubbed out. */
unsigned char bl_isBlacklisted(const char *addr) { (void)addr; return 0; }
void bl_addFailure(const char *addr) { (void)addr; }

/* Not declared in websocket.h. */
ws_ctx_t *do_handshake(int sock, char *const ip);
void proxy_handler(ws_ctx_t *ws_ctx);
void free_ws_ctx(ws_ctx_t *ctx);

static int lsock = -1;

#ifdef FUZZ_WITH_AUTH
static char passwdpath[512];
static char httpdir[512];
static struct kasmpasswd_entry_t users[2];

static uint8_t *cb_screenshot(void *m, uint16_t w, uint16_t h, const uint8_t q,
                              const uint8_t dedup, uint32_t *len) {
    (void)m; (void)w; (void)h; (void)q;
    uint8_t *p = malloc(64);
    memset(p, 0xab, 64);
    *len = dedup ? 16 : 64;
    return p;
}
static uint8_t cb_adduser(void *m, const char n[], const char pw[], const uint8_t r,
                          const uint8_t w, const uint8_t o) {
    (void)m; (void)n; (void)pw; (void)r; (void)w; (void)o; return 1;
}
static uint8_t cb_remove(void *m, const char n[]) { (void)m; (void)n; return 1; }
static uint8_t cb_updateuser(void *m, const char n[], const uint64_t mask, const char pw[],
                             const uint8_t r, const uint8_t w, const uint8_t o) {
    (void)m; (void)n; (void)mask; (void)pw; (void)r; (void)w; (void)o; return 1;
}
static uint8_t cb_addorupdate(void *m, const struct kasmpasswd_entry_t *e) { (void)m; (void)e; return 1; }
static void cb_stats(void *m, char *buf, uint32_t len) { (void)m; snprintf(buf, len, "{\"stats\":1}"); }
static void cb_void(void *m) { (void)m; }
static uint8_t cb_one(void *m) { (void)m; return 1; }
static uint8_t cb_one_client(void *m, const char *c) { (void)m; (void)c; return 1; }
static void cb_getusers(void *m, const char **buf) { (void)m; *buf = strdup("[{\"user\":\"owner\"}]"); }
static void cb_getsessions(void *m, char **buf) { (void)m; *buf = strdup("{\"sessions\":[]}"); }
static void cb_sysstats(void *m, const char **ptr, uint32_t *len) {
    static const char s[] = "{\"cpu\":1}";
    (void)m; *ptr = s; *len = sizeof(s) - 1;
}

static void write_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); abort(); }
    fputs(content, f);
    fclose(f);
}

static void setup_auth(void) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    char tmpl[512];
    snprintf(tmpl, sizeof(tmpl), "%s/kasmfuzz.XXXXXX", tmp);
    if (!mkdtemp(tmpl)) { perror("mkdtemp"); abort(); }
    snprintf(passwdpath, sizeof(passwdpath), "%s/kasmpasswd", tmpl);
    snprintf(httpdir, sizeof(httpdir), "%s/www", tmpl);
    mkdir(httpdir, 0700);
    char p[700];
    snprintf(p, sizeof(p), "%s/index.html", httpdir);
    write_file(p, "<html>KasmVNC</html>\n");
    snprintf(p, sizeof(p), "%s/sub", httpdir);
    mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/sub/app.js", httpdir);
    write_file(p, "var a = 1;\n");
    snprintf(p, sizeof(p), "%s/Downloads", httpdir);
    mkdir(p, 0700);
    snprintf(p, sizeof(p), "%s/Downloads/file.txt", httpdir);
    write_file(p, "download\n");

    memset(users, 0, sizeof(users));
    strcpy(users[0].user, "owner");
    kasmpasswd_hash("pass", users[0].password);
    users[0].read = users[0].write = users[0].owner = 1;
    strcpy(users[1].user, "user");
    kasmpasswd_hash("pass", users[1].password);
    users[1].read = 1;

    settings.disablebasicauth = 0;
    settings.passwdfile = passwdpath;
    settings.httpdir = httpdir;
    settings.messager = NULL;
    settings.screenshotCb = cb_screenshot;
    settings.adduserCb = cb_adduser;
    settings.removeCb = cb_remove;
    settings.updateUserCb = cb_updateuser;
    settings.addOrUpdateUserCb = cb_addorupdate;
    settings.bottleneckStatsCb = cb_stats;
    settings.frameStatsCb = cb_stats;
    settings.resetFrameStatsCb = cb_void;
    settings.requestFrameStatsNoneCb = cb_one;
    settings.requestFrameStatsOwnerCb = cb_one;
    settings.requestFrameStatsAllCb = cb_one;
    settings.requestFrameStatsOneCb = cb_one_client;
    settings.ownerConnectedCb = cb_one;
    settings.numActiveUsersCb = cb_one;
    settings.getUsersCb = cb_getusers;
    settings.getClientFrameStatsNumCb = cb_one;
    settings.serverFrameStatsReadyCb = cb_one;
    settings.clearClipboardCb = cb_void;
    settings.getSessionsCb = cb_getsessions;
    settings.get_system_stats_cb = cb_sysstats;
}

static void reset_passwd(void) {
    struct kasmpasswd_t set = { users, 2 };
    if (write_kasm_passwd(passwdpath, &set) < 0) { perror(passwdpath); abort(); }
}
#endif

static void setup(void) {
    struct sockaddr_un a;
    char n[32];
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    snprintf(n, sizeof(n), ".KasmVNCSock%u", getpid());
    strcpy(a.sun_path, n);
    a.sun_path[0] = '\0';
    lsock = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (lsock < 0 || bind(lsock, (struct sockaddr *)&a, sizeof(sa_family_t) + strlen(n)) ||
        listen(lsock, 16)) {
        perror("vnc listener");
        abort();
    }
    settings.verbose = 0;
    settings.ssl_only = 0;
    settings.cert = NULL;
    settings.key = NULL;
#ifdef FUZZ_WITH_AUTH
    setup_auth();
#else
    settings.disablebasicauth = 1;
    settings.passwdfile = NULL;
    settings.httpdir = "";
#endif
}

struct feed { const uint8_t *data; size_t size; int fd; };

/* The remote client: send the input, half-close, then read every reply until the
 * server closes its end. */
static void *client(void *p) {
    struct feed *f = p;
    const uint8_t *d = f->data;
    size_t n = f->size;
    while (n) {
        ssize_t r = send(f->fd, d, n, MSG_NOSIGNAL);
        if (r <= 0) break;
        d += r;
        n -= r;
    }
    shutdown(f->fd, SHUT_WR);
    char buf[4096];
    while (recv(f->fd, buf, sizeof(buf), 0) > 0) {}
    return NULL;
}

/* The VNC server end of the internal socket: greet like an RFB server, then drain.
 * The listener is non-blocking, so wait for a connection with poll() first. */
static void *vncserver(void *p) {
    (void)p;
    struct pollfd pfd = { lsock, POLLIN, 0 };
    if (poll(&pfd, 1, -1) != 1) return NULL;
    int s = accept4(lsock, NULL, NULL, SOCK_CLOEXEC);
    if (s < 0) return NULL;
    static const char greeting[] = "RFB 003.008\n";
    send(s, greeting, sizeof(greeting) - 1, MSG_NOSIGNAL);
    char buf[4096];
    while (recv(s, buf, sizeof(buf), 0) > 0) {}
    close(s);
    return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (lsock < 0) setup();
    if (!size) return 0;
#ifdef FUZZ_WITH_AUTH
    reset_passwd();
#endif

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { perror("socketpair"); abort(); }
    struct feed f = { data, size, sv[1] };
    pthread_t t;
    pthread_create(&t, NULL, client, &f);

    char ip[64] = "127.0.0.1";
    ws_ctx_t *c = do_handshake(sv[0], ip);
    if (c) {
        memcpy(c->ip, ip, sizeof(ip));
        pthread_t v;
        pthread_create(&v, NULL, vncserver, NULL);
        proxy_handler(c);
        /* proxy_handler returns without connecting when the internal socket name is too
         * long; unblock the accept() then. */
        int k = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a;
        char n[32];
        memset(&a, 0, sizeof(a));
        a.sun_family = AF_UNIX;
        snprintf(n, sizeof(n), ".KasmVNCSock%u", getpid());
        strcpy(a.sun_path, n);
        a.sun_path[0] = '\0';
        (void)connect(k, (struct sockaddr *)&a, sizeof(sa_family_t) + strlen(n));
        close(k);
        pthread_join(v, NULL);
        /* Drain the extra connection if the server thread took the real one. */
        int s;
        while ((s = accept4(lsock, NULL, NULL, SOCK_CLOEXEC)) >= 0) close(s);
        free_ws_ctx(c);
    }
    shutdown(sv[0], SHUT_RDWR);
    close(sv[0]);
    pthread_join(t, NULL);
    close(sv[1]);
    return 0;
}
