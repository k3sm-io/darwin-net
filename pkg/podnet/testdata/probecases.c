/*
 * Copyright The k3sm Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * probecases: both ends of TestLoopbackProbeConcurrentDials. The Go test opens
 * no socket; it runs this program in two roles.
 *
 * The DIALLER runs with the shim injected and K3SM_POD_IP=127.0.0.1, and dials
 * [::1]:<port> from dual-stack sockets. The SERVER runs without the shim and
 * listens on [::1]:<port>, so a dial the shim leaves alone reaches it there, and
 * a dial the shim moves goes to 127.0.0.1:<port>, where nothing listens unless a
 * case puts something there. The two are told apart by getpeername(): ::1 or
 * ::ffff:127.0.0.1.
 *
 * usage: probecases serve <tcp|udp> <port> <none|plain|reuseport> <guard-port>
 *   port        0 picks one that is free on ::1 and on 127.0.0.1
 *   none|...    what else listens, on 127.0.0.1:<port>: nothing, a listener, or
 *               one with SO_REUSEPORT
 *   guard-port  held on 127.0.0.1 over udp until the end; 0 holds nothing
 * It prints "READY <port>" and serves until end-of-file on stdin.
 *
 * usage: probecases <tcp|udp> <port> <threads> <rounds> <maxfail> <forks> <guard-port> [<own> <address>]
 *   maxfail     a thread stops once more dials than this failed, so a broken
 *               shim ends the run instead of waiting out every dial
 *   forks       children forked one by one while the threads dial. Each dials
 *               once, reports, and then stays alive until the run is over
 *   guard-port  the shim's guard port, for the LEAK check when forks is not 0;
 *               0 leaves it out, for a case where the server holds that port
 *   own         a listener this process opens at <address>:<port> first: plain,
 *               or reuseport (SO_REUSEPORT set)
 *   address     a v4 or v6 literal; a wildcard is moved by the shim's bind rung
 *
 * It prints READY, waits for end-of-file on stdin, releases its threads from a
 * barrier, and prints one line:
 *
 *   RESULT DIALS=<planned> LOOP=<n> POD=<n> FAILED=<n> ERRNO=<first failure> LEAK=<0..3>
 *
 * A dial counts for LOOP or POD only when it connected, its peer was read, and
 * the listener answered (tcp: it accepted and closed; udp: it echoed a byte).
 * LEAK names what was still bound on 127.0.0.1 when every dial was over but the
 * children were still alive, so a fork copied it into one of them: 1 for the
 * guard, 2 for a probe of <port>, 3 for both.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_THREADS 64
#define GUARD_TRIES 1000 /* 10 ms apart: another run on this host may hold the guard */
#define WAIT_MS 5000 /* the bound on one poll; a good dial needs microseconds */

enum { DIAL_FAIL = 0, DIAL_LOOP, DIAL_POD };

static int g_type;
static int g_port;
static int g_rounds;
static int g_maxfail;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_waiting;
static int g_go;

typedef struct {
    int loop, pod, failed, err;
} tally_t;

static void die(const char *what) {
    fprintf(stderr, "probecases: %s: %s\n", what, strerror(errno));
    exit(2);
}

static int shim_loaded(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name != NULL && strstr(name, "libk3sm_getaddrinfo_shim") != NULL) {
            return 1;
        }
    }
    return 0;
}

/* wait_for returns 0 once fd has one of events (or an error to read), else an errno. */
static int wait_for(int fd, short events) {
    struct pollfd p = {.fd = fd, .events = events};
    int n;
    do {
        n = poll(&p, 1, WAIT_MS);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return errno;
    }
    return n == 0 ? ETIMEDOUT : 0;
}

/* dial_on runs one dial on the non-blocking socket c and returns DIAL_*. */
static int dial_on(int c, int *err) {
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_len = sizeof sa;
    sa.sin6_port = htons((unsigned short)g_port);
    sa.sin6_addr = in6addr_loopback;
    if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (errno != EINPROGRESS) {
            *err = errno;
            return DIAL_FAIL;
        }
        if ((*err = wait_for(c, POLLOUT)) != 0) {
            return DIAL_FAIL;
        }
    }
    int soerr = 0;
    socklen_t sl = sizeof soerr;
    if (getsockopt(c, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0) {
        soerr = errno;
    }
    if (soerr != 0) {
        *err = soerr;
        return DIAL_FAIL;
    }
    struct sockaddr_in6 peer;
    socklen_t pl = sizeof peer;
    memset(&peer, 0, sizeof peer);
    if (getpeername(c, (struct sockaddr *)&peer, &pl) != 0) {
        *err = errno;
        return DIAL_FAIL;
    }
    char b = 'x';
    if (g_type == SOCK_DGRAM && send(c, &b, 1, 0) != 1) {
        *err = errno;
        return DIAL_FAIL;
    }
    if ((*err = wait_for(c, POLLIN)) != 0) {
        return DIAL_FAIL;
    }
    if (recv(c, &b, 1, 0) != (g_type == SOCK_DGRAM ? 1 : 0)) {
        *err = errno != 0 ? errno : EPROTO;
        return DIAL_FAIL;
    }
    if (IN6_IS_ADDR_LOOPBACK(&peer.sin6_addr)) {
        return DIAL_LOOP;
    }
    if (IN6_IS_ADDR_V4MAPPED(&peer.sin6_addr)) {
        return DIAL_POD;
    }
    *err = EADDRNOTAVAIL;
    return DIAL_FAIL;
}

static int dial(int *err) {
    int c = socket(AF_INET6, g_type, 0);
    if (c < 0) {
        *err = errno;
        return DIAL_FAIL;
    }
    int zero = 0;
    struct linger now = {.l_onoff = 1, .l_linger = 0}; /* reset on close: no TIME_WAIT pile-up */
    int fl = fcntl(c, F_GETFL);
    int got = DIAL_FAIL;
    if (setsockopt(c, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0 ||
        setsockopt(c, SOL_SOCKET, SO_LINGER, &now, sizeof now) != 0 || fl < 0 ||
        fcntl(c, F_SETFL, fl | O_NONBLOCK) != 0) {
        *err = errno;
    } else {
        errno = 0;
        got = dial_on(c, err);
    }
    close(c);
    return got;
}

static void *dialler(void *arg) {
    tally_t *t = arg;
    pthread_mutex_lock(&g_mu);
    g_waiting++;
    pthread_cond_broadcast(&g_cv);
    while (!g_go) {
        pthread_cond_wait(&g_cv, &g_mu);
    }
    pthread_mutex_unlock(&g_mu);
    for (int i = 0; i < g_rounds; i++) {
        int err = 0;
        switch (dial(&err)) {
        case DIAL_LOOP:
            t->loop++;
            break;
        case DIAL_POD:
            t->pod++;
            break;
        default:
            t->failed++;
            if (t->err == 0) {
                t->err = err;
            }
            if (t->failed > g_maxfail) {
                return NULL;
            }
            break;
        }
    }
    return NULL;
}

/* serve answers on the listener *arg until the process exits. */
static void *serve(void *arg) {
    int s = *(int *)arg;
    for (;;) {
        if (g_type == SOCK_STREAM) {
            int a = accept(s, NULL, NULL);
            if (a >= 0) {
                close(a);
            } else if (errno != ECONNABORTED && errno != EINTR) {
                die("accept");
            }
            continue;
        }
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        char b;
        ssize_t n = recvfrom(s, &b, 1, 0, (struct sockaddr *)&from, &fl);
        if (n == 1) {
            (void)sendto(s, &b, 1, 0, (struct sockaddr *)&from, fl);
        } else if (n < 0 && errno != EINTR && errno != ECONNREFUSED) {
            die("recvfrom");
        }
    }
    return NULL;
}

/* answer serves the bound socket *fd on a thread of its own. */
static void answer(int *fd) {
    if (g_type == SOCK_STREAM && listen(*fd, 128) != 0) {
        die("listen");
    }
    pthread_t t;
    if (pthread_create(&t, NULL, serve, fd) != 0) {
        die("pthread_create");
    }
}

/* open_at binds a socket of type to addr:port. It returns -1 and the errno of
 * bind() when that fails; any other failure ends the process. */
static int open_at(int type, const char *addr, int port, int reuseport) {
    int v6 = strchr(addr, ':') != NULL;
    int s = socket(v6 ? AF_INET6 : AF_INET, type, 0);
    if (s < 0) {
        die("socket");
    }
    int one = 1, zero = 0;
    if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
        (reuseport && setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0) ||
        (v6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0)) {
        die("setsockopt");
    }
    int rc;
    if (v6) {
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_len = sizeof sa;
        sa.sin6_port = htons((unsigned short)port);
        if (inet_pton(AF_INET6, addr, &sa.sin6_addr) != 1) {
            die("address");
        }
        rc = bind(s, (struct sockaddr *)&sa, sizeof sa);
    } else {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_len = sizeof sa;
        sa.sin_port = htons((unsigned short)port);
        if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
            die("address");
        }
        rc = bind(s, (struct sockaddr *)&sa, sizeof sa);
    }
    if (rc != 0) {
        int err = errno;
        close(s);
        errno = err;
        return -1;
    }
    return s;
}

/* wait_for_eof returns at end-of-file on stdin. */
static void wait_for_eof(void) {
    char b;
    ssize_t n;
    do {
        n = read(STDIN_FILENO, &b, 1);
    } while (n > 0 || (n < 0 && errno == EINTR));
}

/* open_loopback binds [::1] at a kernel-assigned port that is free on 127.0.0.1
 * too, and stores the port. */
static int open_loopback(int *port) {
    for (int i = 0; i < 50; i++) {
        int s = open_at(g_type, "::1", 0, 0);
        struct sockaddr_in6 sa;
        socklen_t sl = sizeof sa;
        if (s < 0 || getsockname(s, (struct sockaddr *)&sa, &sl) != 0) {
            die("listen on ::1");
        }
        *port = ntohs(sa.sin6_port);
        int f = open_at(g_type, "127.0.0.1", *port, 0);
        if (f >= 0) {
            close(f);
            return s;
        }
        close(s);
    }
    die("no port is free on both ::1 and 127.0.0.1");
    return -1;
}

/* serve_main is the SERVER role; see the top of the file for its arguments. */
static int serve_main(char **argv) {
    static int loop_fd, pod_fd;
    if (shim_loaded()) {
        fprintf(stderr, "probecases: the server must run without the shim\n");
        return 2;
    }
    g_type = strcmp(argv[2], "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;
    int port = atoi(argv[3]), guard_port = atoi(argv[5]);
    if (guard_port != 0) {
        for (int i = 0; open_at(SOCK_DGRAM, "127.0.0.1", guard_port, 0) < 0; i++) {
            if (errno != EADDRINUSE || i >= GUARD_TRIES) {
                die("hold the guard port");
            }
            (void)poll(NULL, 0, 10);
        }
    }
    loop_fd = port == 0 ? open_loopback(&port) : open_at(g_type, "::1", port, 0);
    if (loop_fd < 0) {
        die("listen on ::1");
    }
    answer(&loop_fd);
    if (strcmp(argv[4], "none") != 0) {
        pod_fd = open_at(g_type, "127.0.0.1", port, strcmp(argv[4], "reuseport") == 0);
        if (pod_fd < 0) {
            die("listen on 127.0.0.1");
        }
        answer(&pod_fd);
    }
    printf("READY %d\n", port);
    fflush(stdout);
    wait_for_eof();
    return 0;
}

/* fork_children forks n children while the threads dial. Each dials once, writes
 * its DIAL_* as one byte to results, and then lives until hold is closed. */
static void fork_children(int n, int results, const int hold[2]) {
    for (int i = 0; i < n; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            die("fork");
        }
        if (pid == 0) {
            close(hold[1]);
            int err = 0;
            char got = (char)dial(&err), b;
            (void)write(results, &got, 1);
            while (read(hold[0], &b, 1) < 0 && errno == EINTR) {
            }
            _exit(0);
        }
    }
}

/* still_bound reports whether 127.0.0.1:port stays bound although nothing dials. */
static int still_bound(int type, int port) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = sizeof sa;
    sa.sin_port = htons((unsigned short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    for (int i = 0; i < WAIT_MS / 10; i++) {
        int s = socket(AF_INET, type, 0);
        if (s < 0) {
            die("socket");
        }
        int rc = bind(s, (struct sockaddr *)&sa, sizeof sa);
        close(s);
        if (rc == 0) {
            return 0;
        }
        (void)poll(NULL, 0, 10); /* another test on this host may hold it briefly */
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "serve") == 0) {
        return serve_main(argv);
    }
    if (argc != 8 && argc != 10) {
        fprintf(stderr, "usage: probecases <tcp|udp> <port> <threads> <rounds> <maxfail> <forks> "
                        "<guard-port> [<own> <address>]\n"
                        "       probecases serve <tcp|udp> <port> <none|plain|reuseport> <guard-port>\n");
        return 2;
    }
    if (!shim_loaded()) {
        fprintf(stderr, "probecases: the shim is not loaded, so no case would mean anything\n");
        return 2;
    }
    g_type = strcmp(argv[1], "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;
    g_port = atoi(argv[2]);
    int threads = atoi(argv[3]);
    g_rounds = atoi(argv[4]);
    g_maxfail = atoi(argv[5]);
    int forks = atoi(argv[6]), guard_port = atoi(argv[7]);
    if (g_port < 1024 || g_port > 65535 || threads < 1 || threads > MAX_THREADS || g_rounds < 1 ||
        g_maxfail < 0 || forks < 0) {
        fprintf(stderr, "probecases: an argument is out of range\n");
        return 2;
    }

    static int own_fd;
    if (argc == 10) {
        own_fd = open_at(g_type, argv[9], g_port, strcmp(argv[8], "reuseport") == 0);
        if (own_fd < 0) {
            die("bind");
        }
        answer(&own_fd);
    }
    int hold[2], results[2];
    if (pipe(hold) != 0 || pipe(results) != 0) {
        die("pipe");
    }

    pthread_t tids[MAX_THREADS];
    static tally_t tallies[MAX_THREADS];
    for (int i = 0; i < threads; i++) {
        if (pthread_create(&tids[i], NULL, dialler, &tallies[i]) != 0) {
            die("pthread_create");
        }
    }
    pthread_mutex_lock(&g_mu);
    while (g_waiting < threads) {
        pthread_cond_wait(&g_cv, &g_mu);
    }
    pthread_mutex_unlock(&g_mu);

    printf("READY\n");
    fflush(stdout);
    wait_for_eof();

    pthread_mutex_lock(&g_mu);
    g_go = 1;
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);
    fork_children(forks, results[1], hold);

    tally_t sum = {0, 0, 0, 0};
    for (int i = 0; i < threads; i++) {
        pthread_join(tids[i], NULL);
        sum.loop += tallies[i].loop;
        sum.pod += tallies[i].pod;
        sum.failed += tallies[i].failed;
        if (sum.err == 0) {
            sum.err = tallies[i].err;
        }
    }
    for (int i = 0; i < forks; i++) {
        struct pollfd p = {.fd = results[0], .events = POLLIN};
        char got = DIAL_FAIL;
        /* A child's dial waits for two polls at most. */
        if (poll(&p, 1, 3 * WAIT_MS) == 1) {
            (void)read(results[0], &got, 1);
        }
        sum.loop += got == DIAL_LOOP;
        sum.pod += got == DIAL_POD;
        sum.failed += got == DIAL_FAIL;
    }
    int leak = 0;
    if (forks > 0) {
        leak = (guard_port != 0 && still_bound(SOCK_DGRAM, guard_port)) + 2 * still_bound(g_type, g_port);
    }
    printf("RESULT DIALS=%d LOOP=%d POD=%d FAILED=%d ERRNO=%d LEAK=%d\n",
           threads * g_rounds + forks, sum.loop, sum.pod, sum.failed, sum.err, leak);
    fflush(stdout);
    close(hold[1]); /* lets the children go */
    for (int i = 0; i < forks; i++) {
        (void)wait(NULL);
    }
    return 0;
}
