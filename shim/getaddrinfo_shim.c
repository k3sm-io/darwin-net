/*
 * k3sm pod DYLD interpose shim — getaddrinfo(), bind(), connect() AND sendto().
 *
 * SCOPE BANNER (widened as the bind() discipline, then the connect()
 * source-pinning rung, were added). This file started life as the getaddrinfo
 * interposer and now owns FOUR interposes in ONE dylib: the
 * cluster-DNS getaddrinfo() below, the per-pod bind() discipline, the
 * destination-scoped connect() source pinning, and sendto() — the last three at
 * the bottom of the file, sharing one config and one pthread_once. The loopback
 * rung (a connect() or sendto() to 127.0.0.0/8 or ::1 reaching the pod's OWN
 * listener) rides the same config; sendto() is interposed for that rung alone.
 * The interposes share nothing else but the __DATA,__interpose table and the environment-configured,
 * transparent-passthrough idiom; each reads its own K3SM_* env and is
 * independently inert when that env is absent. The artifact is still named
 * libk3sm_getaddrinfo_shim.dylib because the name is coupled to the install path
 * and to the k3sm.io/dyld-insert-libraries annotation that injects it; renaming
 * it is a deliberate non-goal here, so this banner carries the truth instead.
 *
 * IPv6 SCOPE (v1). The connect() rung handles AF_INET ONLY: k3sm's pod and
 * Service CIDRs are IPv4 (../pkg/podnet's lo0-alias IPAM is v4-only and
 * K3SM_POD_IP is parsed with inet_pton(AF_INET, …)), so there is no v6 cluster
 * destination for a v6 dial to fall inside and no v6 source to pin it to. An
 * AF_INET6 connect() is therefore passed through untouched, traced as such. The
 * bind() rung's v6 arm is unaffected — it rewrites Go's in6addr_any dual-stack
 * LISTENER to the v4-mapped pod address and keeps doing so.
 *
 * macOS getaddrinfo() routes through mDNSResponder/configd and ignores
 * /etc/resolv.conf, so a pod cannot be pointed at the cluster resolver the
 * normal way (k3sm/docs/DESIGN.md §3). This dylib, loaded via
 * DYLD_INSERT_LIBRARIES, interposes getaddrinfo() and resolves cluster names by
 * querying CoreDNS over the cluster DNS VIP itself, applying resolv.conf-style
 * ndots/search expansion. Its algorithm mirrors the Go reference resolver in
 * ../pkg/dns (expand.go + resolver.go); keep the two in lockstep.
 *
 * It is plain C built with clang (see ../hack/build-shim.sh), NOT Go cgo:
 * darwin-net's Go stays CGO_ENABLED=0, and a DYLD interposer must be a C dylib
 * with a __DATA,__interpose section regardless.
 *
 * Configuration comes from the environment (the runtime sets these per pod;
 * ../pkg/dns/env.go is the Go side of this ABI and documents each name):
 *   K3SM_DNS_SERVER    - cluster DNS VIP (IPv4), e.g. "10.43.0.10" (ClusterFirst)
 *   K3SM_DNS_SERVERS   - space-separated nameserver list, at most K3SM_MAX_NS
 *                        usable tokens, each "ipv4" or "ipv4:port" (dnsPolicy
 *                        None); when set and non-empty it wins over
 *                        K3SM_DNS_SERVER
 *   K3SM_DNS_EXCLUSIVE - "1" selects exclusive mode: no host-resolver
 *                        fall-through for any name
 *   K3SM_DNS_PORT      - DNS port (optional, default 53) for every server
 *                        without its own ":port"
 *   K3SM_DNS_DOMAIN    - cluster domain, e.g. "cluster.local"
 *   K3SM_DNS_SEARCH    - space-separated search list
 *   K3SM_DNS_NDOTS     - ndots (optional, default 5)
 *   K3SM_DNS_DEBUG     - any value enables the stderr trace
 *
 * With no usable server and K3SM_DNS_EXCLUSIVE not "1", the shim transparently
 * defers to the real getaddrinfo for every call, so a non-pod process loading it
 * is unaffected. With K3SM_DNS_EXCLUSIVE "1" and no usable server it fails every
 * name lookup closed (EAI_AGAIN) instead.
 *
 * HOST CHOKEPOINT. Every consult of the host resolver for a node goes through
 * k3sm_host_getaddrinfo, which traces "k3sm-dns: HOST <reason> node=..." under
 * K3SM_DNS_DEBUG; the only other call to the real getaddrinfo is the
 * service-only lookup in k3sm_service_port (a NULL node, no name resolution).
 * ../pkg/dns TestShimHostCallsUseChokepoint pins both facts, so a test that sees
 * no HOST line has seen every host path.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <os/log.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* -------- DYLD interpose plumbing -------- */

/*
 * DYLD-strip ceiling (detection deferred — documented, not enforced here):
 * DYLD_INSERT_LIBRARIES (hence this interposer) is IGNORED for a process whose
 * main executable is an Apple-platform binary, runs under the hardened runtime,
 * or enables library validation. In those cases the shim silently never loads
 * and getaddrinfo() takes its normal mDNSResponder path, so a cluster name gets
 * an NXDOMAIN instead of being resolved. runtimed spawns pods via its
 * NON-platform exec-shim precisely so the injection survives (see
 * ../pkg/dns/doc.go); a workload that re-execs into a platform/hardened binary
 * loses cluster DNS. Auto-detecting that condition from inside the shim is a
 * future item; for now it is a known operational boundary, not a runtime error.
 */

typedef struct interpose_s {
    const void *replacement;
    const void *original;
} interpose_t;

int k3sm_getaddrinfo(const char *node, const char *service,
                     const struct addrinfo *hints, struct addrinfo **res);
int k3sm_bind(int fd, const struct sockaddr *addr, socklen_t len);
int k3sm_connect(int fd, const struct sockaddr *addr, socklen_t len);
ssize_t k3sm_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr,
                    socklen_t len);

__attribute__((used)) static const interpose_t k3sm_interposers[]
    __attribute__((section("__DATA,__interpose"))) = {
        {(const void *)k3sm_getaddrinfo, (const void *)getaddrinfo},
        {(const void *)k3sm_bind, (const void *)bind},
        {(const void *)k3sm_connect, (const void *)connect},
        {(const void *)k3sm_sendto, (const void *)sendto},
};

/* -------- config from environment -------- */

#define K3SM_MAX_SEARCH 8

/*
 * The most nameservers the shim keeps from K3SM_DNS_SERVERS (extra tokens are
 * ignored). It equals the upstream kubelet's MaxDNSNameservers;
 * ../pkg/dns TestShimMaxNameserversMatchesC binds it to netv1.MaxNameservers.
 */
#define K3SM_MAX_NS 3

/*
 * K3SM_DNS_MAX_NAME_LEN is the ONE shared boundary for how long a candidate name
 * may be, measured as this shim stores it: PRESENTATION form, dotted labels, NO
 * trailing dot, no NUL. Every length check in this file compares against it. The
 * buffer capacities nearby (K3SM_MAX_NAME below, the 500-byte wire budget in
 * k3sm_build_query) are incidental sizes and must NEVER be used as the boundary
 * — that conflation is exactly the bug this constant closes.
 *
 * DERIVED FROM THE GO REFERENCE (pkg/dns/resolver.go queryA), not from RFC
 * memory, because the two engines must accept and reject the SAME names:
 *   - queryA encodes ensureFQDN(candidate) — the candidate WITH a trailing dot
 *     appended — through dnsmessage.NewName then Message.Pack.
 *   - dnsmessage.Name.pack rejects Length > nonEncodedNameMax == 254, so the
 *     dotted form is encodable iff it is <= 254 bytes. (NewName alone only
 *     bounds <= 255, so a 255-byte dotted name gets past it and dies in Pack;
 *     either way the Go side yields a definitive miss with zero wire I/O.)
 *   - candidate + '.'  <= 254   <=>   candidate <= 253.
 * So a name of exactly 253 bytes is encodable on BOTH sides and 254 is rejected
 * on BOTH. Independently confirmed by the wire arithmetic: a presentation name
 * of L bytes with k labels encodes to L + 2 octets (each of the k-1 dots becomes
 * a length byte, plus one leading length byte and the root label), so L = 253 is
 * exactly the RFC 1035 255-octet wire ceiling, and by dnsmessage's unpack guard,
 * which refuses a decoded name once it would reach 254 bytes.
 *
 * pkg/dns/env_test.go TestShimMaxNameLenMatchesGo binds this value to the Go
 * encoder behaviourally (it must be the largest length the reference resolver
 * still puts on the wire), and the wire differential pins the boundary and
 * boundary+1 cases on both engines.
 */
#define K3SM_DNS_MAX_NAME_LEN 253

/*
 * Storage capacity for one presentation name: the boundary, plus its NUL, plus
 * slack. This is a BUFFER SIZE, never a policy: a candidate is judged against
 * K3SM_DNS_MAX_NAME_LEN *before* it is written here, so bumping this number can
 * never widen what the shim will encode or put on the wire. Shrinking it below
 * K3SM_DNS_MAX_NAME_LEN + 1 would silently truncate a LEGAL name, which the
 * assertion below refuses at compile time.
 */
#define K3SM_MAX_NAME 256

_Static_assert(K3SM_MAX_NAME >= K3SM_DNS_MAX_NAME_LEN + 1,
               "candidate buffer must hold a boundary-length name plus its NUL");

typedef struct {
    /* enabled: at least one server is configured (nservers > 0). */
    int enabled;
    /* exclusive: K3SM_DNS_EXCLUSIVE == "1" — never fall through to the host
     * resolver for a name, even with no usable server. */
    int exclusive;
    /* servers[i]/ports[i]: nameserver i and its port, in query order. */
    char servers[K3SM_MAX_NS][64];
    char ports[K3SM_MAX_NS][8];
    int nservers;
    /* port: the K3SM_DNS_PORT default for a server without its own ":port". */
    char port[8];
    char domain[K3SM_MAX_NAME];
    char search[K3SM_MAX_SEARCH][K3SM_MAX_NAME];
    int nsearch;
    int ndots;
} k3sm_cfg_t;

/*
 * Parse one K3SM_DNS_SERVERS token, "ipv4" or "ipv4:port", into server/port
 * (defport when the token carries no port). The list is IPv4-only, so a single
 * ':' is unambiguous. Returns 0 for a usable token and -1 to skip it: a token of
 * 64 bytes or more, an address inet_pton(AF_INET) rejects, or a port that is not
 * 1..5 decimal digits in 1..65535.
 */
static int k3sm_parse_server_token(const char *tok, const char *defport,
                                   char server[64], char port[8]) {
    size_t n = strlen(tok);
    if (n == 0 || n >= 64) {
        return -1;
    }
    char buf[64];
    memcpy(buf, tok, n + 1);
    const char *p = defport;
    char *colon = strchr(buf, ':');
    if (colon != NULL) {
        *colon = '\0';
        const char *ps = colon + 1;
        size_t pl = strlen(ps);
        if (pl == 0 || pl > 5) {
            return -1;
        }
        long v = 0;
        for (size_t i = 0; i < pl; i++) {
            if (ps[i] < '0' || ps[i] > '9') {
                return -1;
            }
            v = v * 10 + (ps[i] - '0');
        }
        if (v < 1 || v > 65535) {
            return -1;
        }
        p = ps;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) {
        return -1;
    }
    snprintf(server, 64, "%s", buf);
    snprintf(port, 8, "%s", p);
    return 0;
}

/*
 * Fill c->servers from a K3SM_DNS_SERVERS value: split on " \t" over a bounded
 * copy, keep the first K3SM_MAX_NS usable tokens, skip unusable ones. A value
 * longer than the copy is cut at its last separator, so a token truncated by
 * the copy is dropped rather than read as a different (shorter) address.
 */
static void k3sm_load_servers(k3sm_cfg_t *c, const char *list) {
    char buf[512];
    size_t n = strlen(list);
    snprintf(buf, sizeof(buf), "%s", list);
    if (n >= sizeof(buf)) {
        char *cut = strrchr(buf, ' ');
        char *tab = strrchr(buf, '\t');
        if (tab != NULL && (cut == NULL || tab > cut)) {
            cut = tab;
        }
        if (cut == NULL) {
            return; /* one over-long token: unusable */
        }
        *cut = '\0';
    }
    char *save = NULL;
    for (char *tok = strtok_r(buf, " \t", &save);
         tok != NULL && c->nservers < K3SM_MAX_NS;
         tok = strtok_r(NULL, " \t", &save)) {
        if (k3sm_parse_server_token(tok, c->port, c->servers[c->nservers],
                                    c->ports[c->nservers]) == 0) {
            c->nservers++;
        }
    }
}

static void k3sm_load_cfg(k3sm_cfg_t *c) {
    memset(c, 0, sizeof(*c));

    const char *port = getenv("K3SM_DNS_PORT");
    if (port == NULL || port[0] == '\0') {
        port = "53";
    }
    snprintf(c->port, sizeof(c->port), "%s", port);

    const char *servers = getenv("K3SM_DNS_SERVERS");
    if (servers != NULL && servers[0] != '\0') {
        k3sm_load_servers(c, servers);
    } else {
        /*
         * The single-server key. It is how every ClusterFirst pod is configured,
         * and it is also a pod-lifetime skew reader: a pod created before
         * K3SM_DNS_SERVERS existed keeps only this key in its environment for
         * its whole life, and new processes in it load this dylib. The value is
         * taken verbatim (inet_pton happens at query time), exactly as before.
         */
        const char *server = getenv("K3SM_DNS_SERVER");
        if (server != NULL && server[0] != '\0') {
            snprintf(c->servers[0], sizeof(c->servers[0]), "%s", server);
            snprintf(c->ports[0], sizeof(c->ports[0]), "%s", c->port);
            c->nservers = 1;
        }
    }
    c->enabled = c->nservers > 0;

    const char *exclusive = getenv("K3SM_DNS_EXCLUSIVE");
    c->exclusive = exclusive != NULL && strcmp(exclusive, "1") == 0;

    const char *domain = getenv("K3SM_DNS_DOMAIN");
    if (domain != NULL) {
        snprintf(c->domain, sizeof(c->domain), "%s", domain);
    }

    const char *ndots = getenv("K3SM_DNS_NDOTS");
    c->ndots = (ndots != NULL && ndots[0] != '\0') ? atoi(ndots) : 5;
    if (c->ndots < 0) {
        c->ndots = 5;
    }

    const char *search = getenv("K3SM_DNS_SEARCH");
    c->nsearch = 0;
    if (search != NULL && search[0] != '\0') {
        char buf[K3SM_MAX_SEARCH * K3SM_MAX_NAME];
        snprintf(buf, sizeof(buf), "%s", search);
        char *save = NULL;
        for (char *tok = strtok_r(buf, " \t", &save);
             tok != NULL && c->nsearch < K3SM_MAX_SEARCH;
             tok = strtok_r(NULL, " \t", &save)) {
            /* strip a single trailing dot */
            size_t l = strlen(tok);
            if (l > 0 && tok[l - 1] == '.') {
                tok[l - 1] = '\0';
            }
            if (tok[0] == '\0') {
                continue;
            }
            snprintf(c->search[c->nsearch], K3SM_MAX_NAME, "%s", tok);
            c->nsearch++;
        }
    }
}

/* count interior dots, ignoring a single trailing dot */
static int k3sm_count_dots(const char *name) {
    int dots = 0;
    size_t n = strlen(name);
    if (n > 0 && name[n - 1] == '.') {
        n--; /* ignore trailing dot */
    }
    for (size_t i = 0; i < n; i++) {
        if (name[i] == '.') {
            dots++;
        }
    }
    return dots;
}

/*
 * Build the ordered candidate FQDN list for name, mirroring
 * pkg/dns/expand.go: absolute (trailing dot) -> just the name; dots >= ndots ->
 * absolute first then search; else search first then absolute. Returns the
 * count; candidates are written into out (each up to K3SM_MAX_NAME).
 *
 * bad[i] is set when candidate i's would-be PRESENTATION length exceeds
 * K3SM_DNS_MAX_NAME_LEN — precisely the names the Go reference refuses to
 * encode. The length is computed from the INPUTS, before the snprintf, because
 * afterwards the stored bytes are truncated to K3SM_MAX_NAME and strlen(out[i])
 * can no longer tell an over-long name from a merely long one.
 *
 * An over-long candidate KEEPS ITS SLOT: out[i] holds the truncated bytes and
 * the returned count is unchanged. The list must walk in per-candidate lockstep
 * with the Go resolver's, and the wire differential asserts exactly ONE debug
 * trace line per candidate, so shrinking the list would break both. The caller
 * short-circuits a bad slot to a definitive miss, without classifying it and
 * without touching the wire.
 *
 * The same test is applied identically before EACH of the three would-be-length
 * computations below, and ALL THREE now have WIRE-LEVEL coverage in
 * ../pkg/dns/differential_integration_test.go — named case by named case, never
 * a blanket "covered":
 *
 *   - ABSOLUTE, `len - 1 > MAX` (the trailing-dot branch): boundary_max_name
 *     pins the FALSE polarity (a name at exactly MAX still reaches the wire on
 *     both engines) and boundary_over_max_name the TRUE one (one byte past MAX
 *     reaches neither engine's wire).
 *   - SEARCH-SUFFIXED, `len + 1 + strlen(search) > MAX` (the search loop):
 *     search_suffix_over_boundary pins the TRUE polarity — one dedicated search
 *     domain calibrated so the bare name is under MAX but the suffixed candidate
 *     is over it, so the two candidates of ONE request straddle the boundary and
 *     exactly the suffixed one shows a miss with zero wire I/O. Its FALSE
 *     polarity is the ordinary in-pod path, pinned behaviourally by
 *     TestGetaddrinfoShimResolvesViaStub (a short name's search-expanded
 *     candidate reaches the stub and HITs).
 *   - PLAIN, `len > MAX` (two physical occurrences of one check):
 *     plain_over_boundary pins the TRUE polarity at the TAIL site (ndots high,
 *     an over-long bare name makes every candidate bad, zero observed queries),
 *     absolute_first_over_boundary pins the TRUE polarity at the ABSOLUTE-FIRST
 *     site (the same name with ndots 1, dots >= ndots), and
 *     search_suffix_over_boundary's second candidate pins the FALSE one (the
 *     under-MAX bare name does reach the wire).
 *
 * Keep the sites literally parallel: the differential compares the two engines
 * per CANDIDATE NAME, so a site that computed its length differently would show
 * up as a missing key rather than as a silently wrong verdict.
 */
static int k3sm_candidates(const k3sm_cfg_t *c, const char *name,
                           char out[][K3SM_MAX_NAME], int *bad, int max) {
    int n = 0;
    size_t len = strlen(name);

    if (len > 0 && name[len - 1] == '.') {
        if (n < max) {
            /* would-be length: the name minus its trailing dot */
            bad[n] = (len - 1 > (size_t)K3SM_DNS_MAX_NAME_LEN);
            snprintf(out[n], K3SM_MAX_NAME, "%.*s", (int)(len - 1), name);
            n++;
        }
        return n;
    }

    int dots = k3sm_count_dots(name);
    int absolute_first = (dots >= c->ndots);

    if (absolute_first && n < max) {
        /* would-be length: the name itself */
        bad[n] = (len > (size_t)K3SM_DNS_MAX_NAME_LEN);
        snprintf(out[n], K3SM_MAX_NAME, "%s", name);
        n++;
    }
    for (int i = 0; i < c->nsearch && n < max; i++) {
        /* would-be length: name + '.' + search domain */
        bad[n] = (len + 1 + strlen(c->search[i]) > (size_t)K3SM_DNS_MAX_NAME_LEN);
        snprintf(out[n], K3SM_MAX_NAME, "%s.%s", name, c->search[i]);
        n++;
    }
    if (!absolute_first && n < max) {
        /* would-be length: the name itself */
        bad[n] = (len > (size_t)K3SM_DNS_MAX_NAME_LEN);
        snprintf(out[n], K3SM_MAX_NAME, "%s", name);
        n++;
    }
    return n;
}

/* True if name ends in "."suffix or equals suffix (a single trailing dot on
 * either side is ignored). Both are treated case-sensitively — DNS labels from
 * the config and the candidate list are already lowercased/normalized. */
static int k3sm_has_suffix_domain(const char *name, const char *suffix) {
    size_t nl = strlen(name);
    size_t sl = strlen(suffix);
    if (nl > 0 && name[nl - 1] == '.') {
        nl--;
    }
    if (sl > 0 && suffix[sl - 1] == '.') {
        sl--;
    }
    if (sl == 0 || nl < sl) {
        return 0;
    }
    if (nl == sl) {
        return strncmp(name, suffix, sl) == 0;
    }
    return name[nl - sl - 1] == '.' && strncmp(name + nl - sl, suffix, sl) == 0;
}

/*
 * Whether a TRANSIENT failure on this candidate must fail CLOSED (EAI_AGAIN, no
 * host fallthrough) rather than fall through to the host resolver. A candidate
 * is cluster-scoped — fail closed — when it is under the cluster domain or a
 * search domain, OR when it is a bare single-label name (which can never be a
 * real external FQDN, so it is a Service short name). Only a dotted candidate
 * that is NOT under any cluster/search domain (e.g. "github.com") is external:
 * during a resolver blip it may fall through to the host so external DNS stays
 * alive. Deliberate fail-closed-for-cluster / fall-through-for-external trade,
 * mirrored in the Go resolver's LookupHost walk.
 *
 * ACKNOWLEDGED CEILING of that trade: the k8s partial forms "svc.ns" /
 * "svc.ns.svc" are dotted and under no suffix, so they classify EXTERNAL —
 * during a cluster-resolver outage their search-expanded candidates fail
 * closed, but the absolute candidate falls through to the host, whose NXDOMAIN
 * turns a TRANSIENT outage into a definitive not-found for exactly those
 * forms. Suffix-based scoping cannot tell "db.prod" from "github.com"; the
 * bare-label and fully-qualified cluster forms keep the EAI_AGAIN guarantee.
 */
static int k3sm_candidate_fail_closed(const k3sm_cfg_t *c, const char *cand) {
    /*
     * Exclusive mode: there is no host resolver to fall through to, so EVERY
     * candidate fails closed. Deciding it here, inside the classifier, rather
     * than at the call sites also settles an empty cluster domain uniformly:
     * a dotted name under no domain is external only outside exclusive mode.
     */
    if (c->exclusive) {
        return 1;
    }
    if (strchr(cand, '.') == NULL) {
        return 1; /* bare label: a cluster short name, never external */
    }
    if (c->domain[0] != '\0' && k3sm_has_suffix_domain(cand, c->domain)) {
        return 1;
    }
    for (int i = 0; i < c->nsearch; i++) {
        if (k3sm_has_suffix_domain(cand, c->search[i])) {
            return 1;
        }
    }
    return 0; /* dotted, not under any cluster/search domain: external */
}

/*
 * Resolve a getaddrinfo service string to a numeric port for the cluster path.
 * A NULL/empty service yields port 0. A purely-numeric service is used
 * verbatim; a numeric service outside the uint16 range is a hard EAI_SERVICE
 * (the system resolver rejects it identically). A non-numeric NAMED service
 * (e.g. "http") is legal getaddrinfo input that the cluster A-record path
 * cannot map to a port — no getservbyname here: Darwin's is not thread-safe
 * and this code runs interposed on arbitrary app threads. It is reported via
 * *named (with *port left 0) so the caller can DEFER the call to the system
 * resolver, which resolves named services natively; only a cluster HIT — where
 * this shim itself would have to fabricate the port — turns a named service
 * into EAI_SERVICE (never a silent port 0, the old atoi behavior). Returns 0
 * on success, an EAI_* code on error.
 */
static int k3sm_parse_port(const char *service, uint16_t *port, int *named) {
    *port = 0;
    *named = 0;
    if (service == NULL || service[0] == '\0') {
        return 0;
    }
    for (const char *p = service; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            *named = 1;
            return 0;
        }
    }
    long v = atol(service);
    if (v < 0 || v > 65535) {
        return EAI_SERVICE;
    }
    *port = (uint16_t)v;
    return 0;
}

/* -------- minimal DNS A query over UDP (TCP refetch on truncation) -------- */

/*
 * Per-candidate attempts on a TRANSIENT failure (timeout, network error,
 * SERVFAIL). Mirrors the Go reference resolver's queryAttempts and the
 * resolv.conf "attempts" default; a definitive NOERROR/NXDOMAIN never retries.
 */
#define K3SM_DNS_ATTEMPTS 2

/*
 * k3sm_query_a outcomes. MISS is definitive — the server answered and the name
 * has nothing (NXDOMAIN, or NOERROR with no A record) — so the caller moves to
 * the next search candidate. TEMPFAIL means the outcome is UNKNOWN (timeout,
 * network error, SERVFAIL, malformed response): the caller retries and, if it
 * keeps failing, must NOT treat the name as absent.
 */
#define K3SM_DNS_HIT 0
#define K3SM_DNS_MISS 1
#define K3SM_DNS_TEMPFAIL (-1)

/*
 * EDNS0 advertised UDP payload size (RFC 6891). The query carries an OPT RR
 * telling the server it may return datagrams up to this size before setting TC,
 * so a modestly large answer set (a Service with several endpoints) survives on
 * UDP instead of forcing a TCP refetch. It MUST NOT exceed the UDP receive
 * buffer (a recv() silently drops an oversized datagram) — a _Static_assert in
 * k3sm_query_a couples the two. This is the single C source of the value; the Go
 * reference exports it as dns.EDNSUDPPayloadSize and TestShimEDNSSizeMatchesC
 * binds the two so they cannot drift.
 */
#define K3SM_EDNS_UDP_SIZE 1232

/* Per-attempt wall-clock timeout (seconds) for a UDP/TCP exchange. */
#define K3SM_DNS_TIMEOUT_SEC 2

/*
 * Encode a dotted name into DNS wire label format. Returns bytes written or -1.
 *
 * INVARIANT: callers pass a name with NO trailing dot. k3sm_candidates strips
 * the one legitimate trailing dot in its absolute branch and k3sm_load_cfg
 * strips it from every search domain at config load, so any empty label reaching
 * the loop below is a defect in the requested name, not punctuation. (A trailing
 * dot would not actually reach the reject: the loop ends when the character
 * after the final dot is the NUL. The invariant is what makes that safe, and
 * k3sm_query_a is the single caller today — keep it if that changes.)
 *
 * That same trailing-dot strip is ALSO how a WHOLLY EMPTY name arrives: the
 * request "." leaves k3sm_candidates' absolute branch as "". The per-label loop
 * below never executes for it, so the zero-length-label reject cannot fire and
 * the function would fall through to emitting a BARE ROOT query — a query for
 * the root zone, not for anything the caller asked about. The explicit
 * empty-name guard at the top of the function is what closes that: it is the
 * degenerate member of the same unencodable class, and the Go reference reaches
 * the identical verdict (Message.Pack returns errNonCanonicalName for the empty
 * name, which queryA maps to a definitive miss with zero wire I/O). The wire
 * differential's unencodable_empty_name case pins both engines on it, verdict
 * AND zero queries.
 */
static int k3sm_encode_name(const char *name, uint8_t *buf, size_t cap) {
    size_t pos = 0;
    const char *p = name;
    /*
     * A WHOLLY EMPTY name is UNENCODABLE — reject before the loop, which would
     * never run for it (see the invariant above). Same -1 channel as the
     * zero-length-label reject: it flows through k3sm_build_query < 0 to
     * k3sm_query_a's K3SM_DNS_MISS boundary, so the empty name is a definitive
     * miss with zero wire I/O instead of a root query.
     */
    if (*p == '\0') {
        return -1;
    }
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t label = dot ? (size_t)(dot - p) : strlen(p);
        if (label == 0) {
            /*
             * A ZERO-LENGTH label is UNENCODABLE — reject, never skip. The Go
             * reference reaches the same verdict (dnsmessage's pack returns
             * errZeroSegLen, which queryA maps to a definitive miss with zero
             * wire I/O). Skipping it silently collapsed "a..b" to "a.b", putting
             * a query for a DIFFERENT name than the caller asked for on the
             * wire, which can return a HIT belonging to another host. -1 flows
             * through k3sm_build_query < 0 to k3sm_query_a's existing
             * K3SM_DNS_MISS boundary; no new outcome channel is needed.
             */
            return -1;
        }
        if (label > 63 || pos + label + 1 >= cap) {
            return -1;
        }
        buf[pos++] = (uint8_t)label;
        memcpy(buf + pos, p, label);
        pos += label;
        if (dot == NULL) break;
        p = dot + 1;
    }
    if (pos + 1 >= cap) {
        return -1;
    }
    buf[pos++] = 0; /* root label */
    return (int)pos;
}

/* Build a DNS A query for fqdn into qbuf. Returns the query length or -1. */
static int k3sm_build_query(const char *fqdn, uint8_t qbuf[512]) {
    /* DNS header: id, flags(RD), qd=1. The deterministic id matches the Go
     * reference resolver's stance (trusted VIP path; and a late duplicate from
     * a retried attempt still validates). */
    uint16_t id = 0x1234;
    memset(qbuf, 0, 12);
    qbuf[0] = (uint8_t)(id >> 8);
    qbuf[1] = (uint8_t)(id & 0xff);
    qbuf[2] = 0x01; /* RD */
    qbuf[5] = 0x01; /* QDCOUNT=1 */
    /* ARCOUNT=1 for the EDNS0 OPT appended below. WITHOUT bumping ARCOUNT the
     * server never parses the OPT and the advertised UDP payload size is a
     * silent no-op — the header count, not the trailing bytes, is what makes
     * EDNS take effect. */
    qbuf[11] = 0x01; /* ARCOUNT=1 */
    int npos = k3sm_encode_name(fqdn, qbuf + 12, 512 - 12);
    if (npos < 0) {
        return -1;
    }
    size_t pos = 12 + (size_t)npos;
    /* question QTYPE/QCLASS (4 bytes) + the OPT pseudo-RR (11 bytes) must fit. */
    if (pos + 4 + 11 > 512) {
        return -1;
    }
    qbuf[pos++] = 0x00;
    qbuf[pos++] = 0x01; /* QTYPE=A */
    qbuf[pos++] = 0x00;
    qbuf[pos++] = 0x01; /* QCLASS=IN */

    /*
     * EDNS0 OPT pseudo-RR in the Additional section (RFC 6891 §6.1.2):
     *   NAME  = 0x00                 (root)
     *   TYPE  = 0x00 0x29            (OPT = 41)
     *   CLASS = K3SM_EDNS_UDP_SIZE   (the requestor's UDP payload size, NOT IN)
     *   TTL   = 0x00000000           (ext-rcode 0, version 0, flags 0 — no DO bit)
     *   RDLEN = 0x0000               (no options)
     */
    qbuf[pos++] = 0x00; /* root NAME */
    qbuf[pos++] = 0x00;
    qbuf[pos++] = 0x29; /* TYPE = OPT (41) */
    qbuf[pos++] = (uint8_t)((K3SM_EDNS_UDP_SIZE >> 8) & 0xff);
    qbuf[pos++] = (uint8_t)(K3SM_EDNS_UDP_SIZE & 0xff); /* CLASS = UDP payload size */
    qbuf[pos++] = 0x00; /* TTL: extended RCODE */
    qbuf[pos++] = 0x00; /* TTL: version */
    qbuf[pos++] = 0x00;
    qbuf[pos++] = 0x00; /* TTL: flags (DO bit clear) */
    qbuf[pos++] = 0x00;
    qbuf[pos++] = 0x00; /* RDLEN = 0 */
    return (int)pos;
}

/* Fill sa from configured server si and its port. Returns 0 or -1. */
static int k3sm_server_addr(const k3sm_cfg_t *c, int si, struct sockaddr_in *sa) {
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)atoi(c->ports[si]));
    if (inet_pton(AF_INET, c->servers[si], &sa->sin_addr) != 1) {
        return -1;
    }
    return 0;
}

/*
 * -------- EINTR-safe blocking I/O bounded by a monotonic deadline --------
 *
 * The shim is interposed into ARBITRARY app threads, including ones a profiler
 * (SIGPROF at ~100Hz/thread) or another signal source keeps interrupting. A
 * naive `do {...} while (n < 0 && errno == EINTR)` around recv() re-arms the
 * fixed 2s SO_RCVTIMEO timer on every pass, so under a steady signal the timer
 * is reset before it can fire and an UNREACHABLE resolver hangs the thread
 * FOREVER. Instead we fix an absolute CLOCK_MONOTONIC deadline once per exchange
 * and, on each EINTR retry, re-arm SO_{RCV,SND}TIMEO to only the time that
 * REMAINS — so the exchange is bounded by real wall-clock regardless of how
 * often it is interrupted.
 */

static void k3sm_deadline_from_now(struct timespec *deadline, int timeout_sec) {
    clock_gettime(CLOCK_MONOTONIC, deadline);
    deadline->tv_sec += timeout_sec;
}

/*
 * Arm optname (SO_RCVTIMEO / SO_SNDTIMEO) with the time remaining until
 * deadline. Returns 0 if time remains (socket armed), -1 if the deadline has
 * already passed (the caller treats this as a timeout). A strictly-positive but
 * sub-microsecond remainder is clamped to 1us: a {0,0} timeval means "block
 * forever" for SO_*TIMEO and must never be armed while time still remains.
 */
static int k3sm_arm_remaining(int fd, int optname, const struct timespec *deadline) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long sec = deadline->tv_sec - now.tv_sec;
    long nsec = deadline->tv_nsec - now.tv_nsec;
    if (nsec < 0) {
        sec -= 1;
        nsec += 1000000000L;
    }
    if (sec < 0) {
        return -1; /* deadline passed */
    }
    struct timeval tv;
    tv.tv_sec = sec;
    tv.tv_usec = nsec / 1000;
    if (tv.tv_sec == 0 && tv.tv_usec == 0) {
        tv.tv_usec = 1; /* never arm {0,0} (== block forever) while time remains */
    }
    setsockopt(fd, SOL_SOCKET, optname, &tv, sizeof(tv));
    return 0;
}

/* recv() retried across EINTR, bounded by deadline. Returns bytes, or -1. */
static ssize_t k3sm_recv_deadline(int fd, void *buf, size_t len,
                                  const struct timespec *deadline) {
    for (;;) {
        if (k3sm_arm_remaining(fd, SO_RCVTIMEO, deadline) < 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

/* send() retried across EINTR, bounded by deadline. Returns bytes, or -1. */
static ssize_t k3sm_send_deadline(int fd, const void *buf, size_t len,
                                  const struct timespec *deadline) {
    for (;;) {
        if (k3sm_arm_remaining(fd, SO_SNDTIMEO, deadline) < 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t n = send(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

/* read() retried across EINTR, bounded by deadline. Returns bytes, or -1. */
static ssize_t k3sm_read_deadline(int fd, void *buf, size_t len,
                                  const struct timespec *deadline) {
    for (;;) {
        if (k3sm_arm_remaining(fd, SO_RCVTIMEO, deadline) < 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t n = read(fd, buf, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

/* write() retried across EINTR, bounded by deadline. Returns bytes, or -1. */
static ssize_t k3sm_write_deadline(int fd, const void *buf, size_t len,
                                   const struct timespec *deadline) {
    for (;;) {
        if (k3sm_arm_remaining(fd, SO_SNDTIMEO, deadline) < 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t n = write(fd, buf, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return n;
    }
}

/* One UDP round-trip with server si. Returns response length into rbuf, or -1. */
static ssize_t k3sm_udp_exchange(const k3sm_cfg_t *c, int si, const uint8_t *qbuf,
                                 size_t qlen, uint8_t *rbuf, size_t rcap) {
    struct sockaddr_in sa;
    if (k3sm_server_addr(c, si, &sa) != 0) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timespec deadline;
    k3sm_deadline_from_now(&deadline, K3SM_DNS_TIMEOUT_SEC);

    /* CONNECT the UDP socket to the resolver, then send()/recv() — deliberately
     * NOT sendto()/recvfrom(). Under a pod's Seatbelt profile an UNCONNECTED
     * datagram socket's recvfrom() accepts from any peer and is classified
     * network-inbound, which (allow network-outbound) does NOT grant — the reply
     * is dropped with EPERM and every cluster lookup misses ("no such host"),
     * while the raw UDP query works fine outside the sandbox. A connected socket's
     * recv() belongs to the outbound flow the profile allows, and it hardens the
     * client to accept only the queried resolver's reply. PROBE-VERIFIED on macOS
     * 26.5.1 through the real execshim/Seatbelt path: unconnected recvfrom → EPERM,
     * connected recv → ok, under (allow network-outbound)(allow network-bind).
     *
     * connect() on a DATAGRAM socket only records the default peer in the kernel;
     * it does no handshake and cannot block, so it cannot return EINTR and needs
     * no retry wrapper (unlike the TCP connect() below). */
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    if (k3sm_send_deadline(fd, qbuf, qlen, &deadline) < 0) {
        close(fd);
        return -1;
    }
    ssize_t rn = k3sm_recv_deadline(fd, rbuf, rcap, &deadline);
    close(fd);
    return rn;
}

/*
 * One TCP round-trip with RFC 1035 §4.2.2 length framing — the refetch path
 * when a UDP response has TC set (the answer set did not fit a datagram).
 */
static ssize_t k3sm_tcp_exchange(const k3sm_cfg_t *c, int si, const uint8_t *qbuf,
                                 size_t qlen, uint8_t *rbuf, size_t rcap) {
    struct sockaddr_in sa;
    if (k3sm_server_addr(c, si, &sa) != 0) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct timespec deadline;
    k3sm_deadline_from_now(&deadline, K3SM_DNS_TIMEOUT_SEC);

    /* A blocking connect() on a STREAM socket CAN be interrupted by a signal and
     * return EINTR — and it must NOT be re-called: a second connect() on the same
     * fd returns EISCONN/EALREADY (the handshake is already in progress), not a
     * fresh attempt. So on ANY connect() error, EINTR included, we fail this
     * attempt; the caller's TEMPFAIL retry opens a brand-new socket. This is the
     * deliberate opposite of the UDP connect(), which cannot block at all. */
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    uint8_t framed[2 + 512];
    if (qlen > 512) {
        close(fd);
        return -1;
    }
    framed[0] = (uint8_t)(qlen >> 8);
    framed[1] = (uint8_t)(qlen & 0xff);
    memcpy(framed + 2, qbuf, qlen);
    if (k3sm_write_deadline(fd, framed, 2 + qlen, &deadline) != (ssize_t)(2 + qlen)) {
        close(fd);
        return -1;
    }
    uint8_t lb[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = k3sm_read_deadline(fd, lb + got, 2 - got, &deadline);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    size_t rlen = ((size_t)lb[0] << 8) | lb[1];
    if (rlen > rcap) {
        close(fd);
        return -1;
    }
    got = 0;
    while (got < rlen) {
        ssize_t n = k3sm_read_deadline(fd, rbuf + got, rlen - got, &deadline);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return (ssize_t)rlen;
}

/*
 * Parse a DNS response for the first A record. Returns K3SM_DNS_HIT (addr4
 * filled), K3SM_DNS_MISS (definitive NXDOMAIN / no A record), or
 * K3SM_DNS_TEMPFAIL (malformed / SERVFAIL and friends). *truncated is set when
 * the response carries TC — the caller refetches over TCP.
 */
static int k3sm_parse_a(const uint8_t *rbuf, ssize_t rn, const uint8_t *qbuf,
                        uint8_t addr4[4], int *truncated) {
    *truncated = 0;
    if (rn < 12) {
        return K3SM_DNS_TEMPFAIL;
    }
    /* Verify id and that it actually is a response (QR bit). */
    if (rbuf[0] != qbuf[0] || rbuf[1] != qbuf[1]) {
        return K3SM_DNS_TEMPFAIL;
    }
    if ((rbuf[2] & 0x80) == 0) {
        return K3SM_DNS_TEMPFAIL;
    }
    if (rbuf[2] & 0x02) { /* TC: answer set did not fit — refetch over TCP */
        *truncated = 1;
        return K3SM_DNS_TEMPFAIL; /* overridden by the caller's TCP refetch */
    }
    /*
     * rcode: NOERROR and NXDOMAIN are DEFINITIVE (the server answered);
     * SERVFAIL and everything else is transient upstream trouble and must
     * never be treated as "no such host" (mirrors the Go lookupCandidate).
     */
    int rcode = rbuf[3] & 0x0f;
    if (rcode == 3) { /* NXDOMAIN */
        return K3SM_DNS_MISS;
    }
    if (rcode != 0) { /* SERVFAIL & friends */
        return K3SM_DNS_TEMPFAIL;
    }
    int qdcount = (rbuf[4] << 8) | rbuf[5];
    int ancount = (rbuf[6] << 8) | rbuf[7];
    if (ancount < 1) {
        return K3SM_DNS_MISS; /* NOERROR, no answers: NODATA */
    }

    /* Skip the question section. */
    size_t off = 12;
    for (int q = 0; q < qdcount; q++) {
        while (off < (size_t)rn && rbuf[off] != 0) {
            if ((rbuf[off] & 0xc0) == 0xc0) { /* compression pointer */
                off += 2;
                goto qname_done;
            }
            off += rbuf[off] + 1;
        }
        off += 1; /* root label */
    qname_done:
        off += 4; /* QTYPE + QCLASS */
    }

    /* Walk answers for the first A record. */
    for (int a = 0; a < ancount && off + 12 <= (size_t)rn; a++) {
        /* name (label sequence, possibly ending in a compression pointer) */
        while (off < (size_t)rn && rbuf[off] != 0) {
            if ((rbuf[off] & 0xc0) == 0xc0) {
                off += 1; /* second pointer byte consumed below */
                break;
            }
            off += rbuf[off] + 1;
        }
        off += 1;
        if (off + 10 > (size_t)rn) {
            return K3SM_DNS_TEMPFAIL;
        }
        int type = (rbuf[off] << 8) | rbuf[off + 1];
        int rdlen = (rbuf[off + 8] << 8) | rbuf[off + 9];
        off += 10;
        if (off + (size_t)rdlen > (size_t)rn) {
            return K3SM_DNS_TEMPFAIL;
        }
        if (type == 1 && rdlen == 4) { /* A */
            memcpy(addr4, rbuf + off, 4);
            return K3SM_DNS_HIT;
        }
        off += rdlen;
    }
    return K3SM_DNS_MISS;
}

/*
 * Query configured server si for an A record of fqdn: one UDP round-trip,
 * refetched over TCP when the response is truncated. Returns K3SM_DNS_HIT
 * (addr4 filled), K3SM_DNS_MISS (definitive), or K3SM_DNS_TEMPFAIL.
 *
 * *transport_err (when non-NULL) is set when the TEMPFAIL came from the
 * transport — the UDP exchange or the TCP refetch failed to send, receive, or
 * connect (a timeout, or an error such as ECONNREFUSED) — as opposed to a reply
 * that arrived but was unusable (SERVFAIL, malformed). The server walk marks a
 * server dead on the former only; the Go reference's errTransport draws the
 * same line.
 */
static int k3sm_query_a(const k3sm_cfg_t *c, int si, const char *fqdn,
                        uint8_t addr4[4], int *transport_err) {
    if (transport_err != NULL) {
        *transport_err = 0;
    }
    uint8_t qbuf[512];
    int qlen = k3sm_build_query(fqdn, qbuf);
    if (qlen < 0) {
        return K3SM_DNS_MISS; /* unencodable name can never resolve: definitive */
    }

    uint8_t rbuf[1500];
    /* The advertised EDNS UDP payload size must fit this receive buffer: the
     * kernel silently DROPS a datagram larger than the buffer, so a too-small
     * rbuf under a larger K3SM_EDNS_UDP_SIZE would turn a fitting answer into a
     * phantom timeout. Couple the two at compile time. */
    _Static_assert(K3SM_EDNS_UDP_SIZE <= sizeof(rbuf),
                   "EDNS UDP payload size must fit the UDP receive buffer");
    ssize_t rn = k3sm_udp_exchange(c, si, qbuf, (size_t)qlen, rbuf, sizeof(rbuf));
    if (rn < 0) {
        if (transport_err != NULL) {
            *transport_err = 1;
        }
        return K3SM_DNS_TEMPFAIL;
    }
    int truncated = 0;
    int rc = k3sm_parse_a(rbuf, rn, qbuf, addr4, &truncated);
    if (!truncated) {
        return rc;
    }

    /*
     * Truncation refetch over TCP. The answer set did not fit UDP, so it can be
     * far larger than rbuf — up to the 65535-byte ceiling of the 2-byte TCP
     * length prefix (mirrors the Go reference, which sizes the TCP read from
     * that prefix). Allocate the 64 KiB receive buffer on the HEAP: a buffer
     * that large must never be a stack array in an interposed function running
     * on an arbitrary (possibly small-stacked) app thread. free() on EVERY
     * return path below.
     */
    uint8_t *tbuf = (uint8_t *)malloc(65535);
    if (tbuf == NULL) {
        return K3SM_DNS_TEMPFAIL;
    }
    rn = k3sm_tcp_exchange(c, si, qbuf, (size_t)qlen, tbuf, 65535);
    if (rn < 0) {
        free(tbuf);
        if (transport_err != NULL) {
            *transport_err = 1;
        }
        return K3SM_DNS_TEMPFAIL;
    }
    truncated = 0;
    rc = k3sm_parse_a(tbuf, rn, qbuf, addr4, &truncated);
    free(tbuf);
    if (truncated) {
        return K3SM_DNS_TEMPFAIL; /* TC over TCP is malformed */
    }
    return rc;
}

/* Build a one-entry struct addrinfo result for an IPv4 address and port. */
static int k3sm_make_result(const uint8_t addr4[4], uint16_t port,
                            const struct addrinfo *hints,
                            struct addrinfo **res) {
    struct addrinfo *ai = (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
    if (ai == NULL) {
        return EAI_MEMORY;
    }
    struct sockaddr_in *sin =
        (struct sockaddr_in *)calloc(1, sizeof(struct sockaddr_in));
    if (sin == NULL) {
        free(ai);
        return EAI_MEMORY;
    }
    sin->sin_family = AF_INET;
    sin->sin_len = sizeof(struct sockaddr_in);
    memcpy(&sin->sin_addr, addr4, 4);
    sin->sin_port = htons(port);

    ai->ai_family = AF_INET;
    /* Emit a CONCRETE socktype. A wildcard hints->ai_socktype of 0 would make
     * this single entry advertise "any" (real getaddrinfo returns one entry PER
     * socktype instead); default to SOCK_STREAM so callers that switch on
     * ai_socktype are not handed a 0. */
    ai->ai_socktype =
        (hints != NULL && hints->ai_socktype != 0) ? hints->ai_socktype : SOCK_STREAM;
    ai->ai_protocol = hints ? hints->ai_protocol : 0;
    ai->ai_addrlen = sizeof(struct sockaddr_in);
    ai->ai_addr = (struct sockaddr *)sin;
    ai->ai_next = NULL;
    *res = ai;
    return 0;
}

/*
 * Print the per-candidate K3SM_DNS_DEBUG verdict line. This is the SINGLE place
 * that wording lives: pkg/dns/differential_integration_test.go's traceRE parses
 * it to read the C engine's verdict, and asserts exactly ONE line per candidate.
 * Every path that finishes a candidate calls this exactly once (callers gate on
 * the debug flag). Note it prints cands[i] as STORED — for an over-long name
 * those are the truncated bytes, a storage fact, not a name anything queried.
 * si is the server that gave the verdict (the last one asked for a TEMPFAIL),
 * or -1 when every server was already dead and none was asked.
 */
static void k3sm_trace_verdict(const k3sm_cfg_t *c, const char *cand, int si, int rc) {
    fprintf(stderr, "k3sm-dns:   query %s @ %s:%s -> %s\n", cand,
            si >= 0 ? c->servers[si] : "(none)", si >= 0 ? c->ports[si] : "-",
            rc == K3SM_DNS_HIT    ? "HIT"
            : rc == K3SM_DNS_MISS ? "miss"
                                  : "TEMPFAIL");
}

/*
 * The server walk for one candidate. With a single server it is the classic
 * loop: K3SM_DNS_ATTEMPTS tries, stopping at the first definitive answer. With
 * several it is glibc-shaped — attempt loop outer, server loop inner: a HIT or
 * a definitive MISS (NXDOMAIN/NODATA) from any server ends the candidate, a
 * SERVFAIL or malformed reply moves to the next server, and a server whose
 * exchange failed at the transport level (a timeout or a send/recv error) is
 * marked in dead[] and not asked again for the rest of this getaddrinfo call.
 * So a call costs at most nservers x K3SM_DNS_TIMEOUT_SEC in timeouts however
 * many candidates it expands to. *si receives the server that gave the
 * returned verdict (the last one asked), or -1 if none was asked. Mirrors the
 * Go reference's queryCandidate.
 */
static int k3sm_query_candidate(const k3sm_cfg_t *c, const char *cand,
                                uint8_t addr4[4], int dead[K3SM_MAX_NS], int *si) {
    int rc = K3SM_DNS_TEMPFAIL;
    if (c->nservers == 1) {
        *si = 0;
        for (int attempt = 0; attempt < K3SM_DNS_ATTEMPTS && rc == K3SM_DNS_TEMPFAIL;
             attempt++) {
            rc = k3sm_query_a(c, 0, cand, addr4, NULL);
        }
        return rc;
    }
    *si = -1;
    for (int attempt = 0; attempt < K3SM_DNS_ATTEMPTS; attempt++) {
        int live = 0;
        for (int s = 0; s < c->nservers; s++) {
            if (dead[s]) {
                continue;
            }
            live = 1;
            int transport_err = 0;
            rc = k3sm_query_a(c, s, cand, addr4, &transport_err);
            *si = s;
            if (rc != K3SM_DNS_TEMPFAIL) {
                return rc;
            }
            if (transport_err) {
                dead[s] = 1;
            }
        }
        if (!live) {
            break;
        }
    }
    return K3SM_DNS_TEMPFAIL;
}

/*
 * The host-resolver chokepoint: the ONLY function that passes a node to the
 * real getaddrinfo. Under K3SM_DNS_DEBUG it traces every consult as
 * "k3sm-dns: HOST <reason> node=<node>", so the absence of that line is proof
 * that no host path was taken. Keep every host call routed through here; see
 * TestShimHostCallsUseChokepoint.
 */
static int k3sm_host_getaddrinfo(const char *reason, const char *node,
                                 const char *service,
                                 const struct addrinfo *hints,
                                 struct addrinfo **res) {
    if (getenv("K3SM_DNS_DEBUG") != NULL) {
        fprintf(stderr, "k3sm-dns: HOST %s node=%s service=%s\n", reason,
                node ? node : "(null)", service ? service : "(null)");
    }
    return getaddrinfo(node, service, hints, res);
}

/*
 * Map a NAMED service ("https") to its port for exclusive mode, where the name
 * itself resolves through the pod's own servers. It asks the real getaddrinfo
 * for the service ONLY — a literal NULL node, so no name resolution happens and
 * nothing reaches a DNS server; the lookup reads /etc/services. Unlike
 * getservbyname it is thread-safe, which matters because this code runs
 * interposed on arbitrary app threads. The socket type follows the caller's
 * hints. An unknown service is EAI_SERVICE. Returns 0 or an EAI_* code.
 */
static int k3sm_service_port(const char *service, const struct addrinfo *hints,
                             uint16_t *port) {
    struct addrinfo h;
    memset(&h, 0, sizeof(h));
    h.ai_family = AF_INET;
    h.ai_socktype = hints != NULL ? hints->ai_socktype : 0;
    struct addrinfo *r = NULL;
    int rc = getaddrinfo(NULL, service, &h, &r);
    if (rc == EAI_MEMORY) {
        return rc;
    }
    if (rc != 0) {
        return EAI_SERVICE;
    }
    int out = EAI_SERVICE;
    for (struct addrinfo *p = r; p != NULL; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addr != NULL &&
            p->ai_addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
            *port = ntohs(((const struct sockaddr_in *)p->ai_addr)->sin_port);
            out = 0;
            break;
        }
    }
    freeaddrinfo(r);
    return out;
}

/*
 * True when node is a numeric IPv6 literal, scoped or not. inet_pton rejects a
 * "%zone" suffix ("fe80::1%en0"), so the address part is tested from a bounded
 * local copy with the suffix cut off; the caller still hands the ORIGINAL node
 * to the host resolver, which understands the zone. A value too long to be an
 * address is not a literal.
 */
static int k3sm_is_ipv6_literal(const char *node) {
    char buf[INET6_ADDRSTRLEN];
    const char *pct = strchr(node, '%');
    size_t n = pct != NULL ? (size_t)(pct - node) : strlen(node);
    if (n == 0 || n >= sizeof(buf)) {
        return 0;
    }
    memcpy(buf, node, n);
    buf[n] = '\0';
    struct in6_addr a;
    return inet_pton(AF_INET6, buf, &a) == 1;
}

/*
 * True for the RFC 6761 loopback names: "localhost" or any name ending in
 * ".localhost" (a non-empty label before it), compared case-insensitively with
 * one trailing dot tolerated. "LOCALHOST." and "a.localhost" match;
 * "notlocalhost" and "localhost.example" do not. An upstream dnsPolicy None pod
 * answers these from its /etc/hosts before DNS, so exclusive mode leaves them
 * to the host resolver.
 */
static int k3sm_is_localhost(const char *node) {
    static const char lh[] = "localhost";
    const size_t l = sizeof(lh) - 1;
    size_t n = strlen(node);
    if (n > 0 && node[n - 1] == '.') {
        n--;
    }
    if (n < l || strncasecmp(node + n - l, lh, l) != 0) {
        return 0;
    }
    if (n == l) {
        return 1;
    }
    return n > l + 1 && node[n - l - 1] == '.';
}

/*
 * The interposed getaddrinfo. When the shim is configured (a usable
 * K3SM_DNS_SERVERS or K3SM_DNS_SERVER) and the request is a plain hostname (not
 * a numeric literal, not a service-only lookup), it resolves via the configured
 * servers using ndots/search expansion.
 *
 * Outside exclusive mode, anything it cannot or should not handle falls through
 * to the real getaddrinfo (through k3sm_host_getaddrinfo, traced as HOST).
 *
 * In exclusive mode (K3SM_DNS_EXCLUSIVE "1", dnsPolicy None) no name ever falls
 * through: every candidate fails closed, a transient failure is EAI_AGAIN, all
 * candidates missing is EAI_NONAME, AF_INET6-only hints are EAI_NONAME (the
 * shim serves no AAAA), a named service gets its port from k3sm_service_port,
 * and no usable server at all is EAI_AGAIN. The residual host paths perform no
 * name resolution, or answer the RFC 6761 loopback names the way an upstream
 * pod's /etc/hosts would: a NULL/empty node, a numeric IPv4 literal,
 * AI_NUMERICHOST, a numeric IPv6 literal (scoped or not), and localhost /
 * *.localhost.
 */
int k3sm_getaddrinfo(const char *node, const char *service,
                     const struct addrinfo *hints, struct addrinfo **res) {
    k3sm_cfg_t cfg;
    k3sm_load_cfg(&cfg);

    /* Diagnostic trace, gated on K3SM_DNS_DEBUG: report exactly what the shim sees
     * (whether a server was inherited, the config, each cluster-query outcome, and
     * every host-resolver consult) so an in-pod "no such host" localizes to
     * env-not-seen vs query-miss. Off by default (unset env) — zero overhead and
     * no workload stderr noise. */
    int dbg = getenv("K3SM_DNS_DEBUG") != NULL;
    if (dbg) {
        fprintf(stderr, "k3sm-dns: getaddrinfo node=%s enabled=%d exclusive=%d nservers=%d server=%s port=%s domain=%s nsearch=%d ndots=%d\n",
                node ? node : "(null)", cfg.enabled, cfg.exclusive, cfg.nservers,
                cfg.nservers > 0 ? cfg.servers[0] : "(unset)",
                cfg.nservers > 0 ? cfg.ports[0] : cfg.port,
                cfg.domain[0] ? cfg.domain : "(unset)", cfg.nsearch, cfg.ndots);
    }

    /* No hostname to resolve (a service-only lookup): the system handles it. */
    if (node == NULL || node[0] == '\0') {
        return k3sm_host_getaddrinfo("no-node", node, service, hints, res);
    }
    /* Not configured and not exclusive: defer to the system. */
    if (!cfg.enabled && !cfg.exclusive) {
        return k3sm_host_getaddrinfo("unconfigured", node, service, hints, res);
    }
    /* AI_NUMERICHOST or a literal IPv4: let the system parse it. */
    struct in_addr tmp;
    if (inet_pton(AF_INET, node, &tmp) == 1) {
        return k3sm_host_getaddrinfo("numeric", node, service, hints, res);
    }
    if (hints != NULL && (hints->ai_flags & AI_NUMERICHOST)) {
        return k3sm_host_getaddrinfo("numerichost", node, service, hints, res);
    }
    if (cfg.exclusive) {
        /* A numeric IPv6 literal needs no resolution. Checked BEFORE the
         * AF_INET6-hints rule below, so ("::1", AF_INET6) still parses. */
        if (k3sm_is_ipv6_literal(node)) {
            return k3sm_host_getaddrinfo("numeric6", node, service, hints, res);
        }
        if (k3sm_is_localhost(node)) {
            return k3sm_host_getaddrinfo("localhost", node, service, hints, res);
        }
        if (cfg.nservers == 0) {
            /* Exclusive with no usable server: fail closed, never the host. */
            if (dbg) {
                fprintf(stderr, "k3sm-dns: EAI_AGAIN node=%s — exclusive mode with no usable server\n", node);
            }
            return EAI_AGAIN;
        }
        if (hints != NULL && hints->ai_family == AF_INET6) {
            /* The shim serves no AAAA, and exclusive mode forbids asking the
             * host resolver for one. */
            if (dbg) {
                fprintf(stderr, "k3sm-dns: EAI_NONAME node=%s — AF_INET6 in exclusive mode\n", node);
            }
            return EAI_NONAME;
        }
    } else if (hints != NULL && hints->ai_family == AF_INET6) {
        /* Only IPv4 is served by the cluster path; for AF_INET6-only requests defer. */
        return k3sm_host_getaddrinfo("inet6", node, service, hints, res);
    }

    /* Resolve the service to a numeric port up front. Only a numeric service
     * out of the uint16 range is a hard EAI_SERVICE here; a NAMED service
     * ("http") sets named_service. Outside exclusive mode the walk below defers
     * to the system resolver wherever it would otherwise have to fabricate the
     * port (see k3sm_parse_port). In exclusive mode the port comes from a
     * service-only lookup instead, so the name still resolves through the pod's
     * servers and an unknown service fails before any query. */
    uint16_t port = 0;
    int named_service = 0;
    int serr = k3sm_parse_port(service, &port, &named_service);
    if (serr != 0) {
        return serr;
    }
    if (named_service && cfg.exclusive) {
        serr = k3sm_service_port(service, hints, &port);
        if (serr != 0) {
            if (dbg) {
                fprintf(stderr, "k3sm-dns: service %s unresolved (rc=%d)\n", service, serr);
            }
            return serr;
        }
        named_service = 0;
    }

    char cands[K3SM_MAX_SEARCH + 1][K3SM_MAX_NAME];
    /* bad[i] marks candidate i as over K3SM_DNS_MAX_NAME_LEN — unencodable, so
     * a definitive miss decided without any wire I/O (see the walk below). */
    int bad[K3SM_MAX_SEARCH + 1] = {0};
    int ncand = k3sm_candidates(&cfg, node, cands, bad, K3SM_MAX_SEARCH + 1);
    /* dead[s]: server s failed at the transport level earlier in THIS call and
     * is not asked again (see k3sm_query_candidate). */
    int dead[K3SM_MAX_NS] = {0};
    /*
     * cluster_tempfail records that a CLUSTER-scoped candidate failed
     * transiently. We keep walking past it (a later EXTERNAL absolute candidate
     * may still fall through to the host and keep external DNS alive across a
     * resolver bounce), and only fail closed with EAI_AGAIN at the end if no
     * external fall-through happened. A transient on an EXTERNAL candidate falls
     * through to the host immediately. In exclusive mode every candidate is
     * cluster-scoped (k3sm_candidate_fail_closed), so nothing falls through.
     */
    int cluster_tempfail = 0;
    for (int i = 0; i < ncand; i++) {
        /*
         * An UNENCODABLE candidate (would-be presentation length over
         * K3SM_DNS_MAX_NAME_LEN) is a DEFINITIVE miss with ZERO wire I/O, and it
         * is decided FIRST — before the cluster_tempfail skip, before the
         * named_service defer, and so before k3sm_candidate_fail_closed is ever
         * consulted for this slot. That ordering is the substance, not a style
         * choice: cands[i] holds only the TRUNCATED bytes, so letting them reach
         * either the suffix classification (which decides fail-closed vs
         * external from a name the caller never asked for) or the wire is the
         * same defect twice. The Go reference likewise refuses to encode the
         * name and never classifies it. Falling out of the walk as a miss
         * matches the Go resolver, which advances to the next candidate.
         */
        if (bad[i]) {
            if (dbg) {
                k3sm_trace_verdict(&cfg, cands[i], 0, K3SM_DNS_MISS);
            }
            continue;
        }
        /*
         * Once a cluster-scoped candidate has failed transiently, do NOT try any
         * remaining cluster-scoped candidate: they ask the same unreachable
         * server, and a definitive HIT from a LATER search domain would be a
         * WRONG answer for the short name (the risk TestLookupHostServfail...
         * guards). We keep walking only to reach a still-pending EXTERNAL
         * candidate that may fall through to the host.
         */
        if (cluster_tempfail && k3sm_candidate_fail_closed(&cfg, cands[i])) {
            continue;
        }
        if (named_service && !k3sm_candidate_fail_closed(&cfg, cands[i])) {
            /*
             * EXTERNAL candidate + NAMED service (never in exclusive mode): even
             * a HIT would need a fabricated port, and the system resolver
             * handles both the name and the service natively — defer the whole
             * call without querying. (An up-front EAI_SERVICE here once broke
             * previously-working external lookups like ("api.github.com",
             * "https").)
             */
            return k3sm_host_getaddrinfo("named-service-external", node, service, hints, res);
        }
        uint8_t addr4[4];
        int si = 0;
        int rc = k3sm_query_candidate(&cfg, cands[i], addr4, dead, &si);
        if (dbg) {
            k3sm_trace_verdict(&cfg, cands[i], si, rc);
        }
        if (rc == K3SM_DNS_HIT) {
            if (named_service) {
                /*
                 * Only CLUSTER-scoped candidates are queried when the service
                 * is named (external ones deferred above), and the A-record
                 * path cannot map "http" to a port for the fabricated
                 * sockaddr — refuse honestly rather than return port 0. Use a
                 * numeric port for cluster names. (Exclusive mode resolved the
                 * port up front and cleared named_service.)
                 */
                return EAI_SERVICE;
            }
            return k3sm_make_result(addr4, port, hints, res);
        }
        if (rc == K3SM_DNS_TEMPFAIL) {
            if (k3sm_candidate_fail_closed(&cfg, cands[i])) {
                /*
                 * A CLUSTER-scoped candidate went transient. Deferring to the
                 * host resolver would let it give a confident WRONG answer
                 * (NXDOMAIN) for a cluster name, so we do NOT fall through for
                 * this candidate. Remember it and keep walking — a later
                 * external candidate may still fall through — then fail closed
                 * with EAI_AGAIN below if none does. Mirrors ErrTempFail.
                 */
                cluster_tempfail = 1;
                continue;
            }
            /*
             * An EXTERNAL candidate (dotted, not under the cluster domain) went
             * transient. The cluster resolver is not authoritative for it, so
             * fall through to the host resolver — this keeps github.com and
             * other external names resolving across a resolver blip.
             */
            return k3sm_host_getaddrinfo("external-tempfail", node, service, hints, res);
        }
        /* K3SM_DNS_MISS: definitive — try the next search candidate. */
    }
    if (cluster_tempfail) {
        /*
         * A cluster-scoped candidate failed transiently and nothing resolved or
         * fell through. Report an honest temporary failure; callers retry
         * EAI_AGAIN. This is the fail-closed-for-cluster half of the trade.
         */
        if (dbg) {
            fprintf(stderr,
                    "k3sm-dns: EAI_AGAIN node=%s — resolver unreachable "
                    "(%d candidate(s), %d server(s), %d attempts)\n",
                    node, ncand, cfg.nservers, K3SM_DNS_ATTEMPTS);
        }
        return EAI_AGAIN;
    }
    if (cfg.exclusive) {
        /* Every candidate definitively missed, and exclusive mode has no host
         * resolver to ask: the name does not exist for this pod. */
        if (dbg) {
            fprintf(stderr, "k3sm-dns: EAI_NONAME node=%s — every candidate missed (exclusive)\n", node);
        }
        return EAI_NONAME;
    }
    /* Every candidate definitively missed: an external name — fall through so
     * the host resolver can answer it. */
    return k3sm_host_getaddrinfo("all-missed", node, service, hints, res);
}

/* ==================================================================== */
/* ============ bind() interpose — the per-pod bind discipline ========= */
/* ==================================================================== */

/*
 * WHY THIS EXISTS. macOS has no network namespaces, so every same-node Pod
 * shares one port space: two Pods that both `bind(0.0.0.0:8080)` collide with
 * EADDRINUSE, and whichever binds second crash-loops. k3sm already gives each
 * Pod its own routable /32 (a lo0 alias, ../pkg/podnet), but nothing made a Pod
 * BIND that address — k3sm/docs/DESIGN.md §3/§5b calls this "source identity by
 * bind discipline" and it was never built. This interpose is that discipline:
 * a WILDCARD bind from a pod process is rewritten to the pod's own /32, so two
 * Pods can both hold :8080 and each receives only its own traffic.
 *
 * IT IS A CORRECTNESS DISCIPLINE, NOT A SECURITY BOUNDARY. A pod can still
 * bind another pod's /32 explicitly (a SPECIFIC bind is passed through
 * untouched, by design — see the AF_INET branch), and a pod that sets its own
 * DYLD_INSERT_LIBRARIES, or whose main executable is a platform/hardened binary,
 * never loads this dylib at all (the DYLD-strip ceiling documented at the top of
 * the file). Same-node Pods remain one OS trust domain; enforcement lives
 * elsewhere (a pf anchor, or the `vm` RuntimeClass for untrusted workloads).
 *
 * WHY bind() IS INTERPOSABLE AT ALL, INCLUDING FOR A GO SERVER — the mechanism's
 * whole premise, and the thing that is NOT obvious. Go on darwin does not issue
 * raw `syscall` instructions for socket calls the way it does on Linux: Apple's
 * only supported ABI is libSystem, so runtime/sys_darwin.go imports the libc
 * entry points dynamically —
 *
 *     //go:cgo_import_dynamic libc_bind bind "/usr/lib/libSystem.B.dylib"
 *
 * — and every net.Listen ultimately calls through that normal dynamic binding,
 * which dyld's __DATA,__interpose section can retarget exactly as it does for a
 * C program. This is measured, not assumed: direct observation of a real
 * `net.Listen("tcp", ":18082")` land on the rewritten address (`lsof` showing
 * `TCP 100.64.99.7:18082 (LISTEN)` under the shim vs `TCP *:18082` without it).
 * If a future Go release ever emitted raw syscalls here, this interpose would go
 * silently inert for Go pods — the K3SM_BIND_DEBUG trace is how you would find
 * that out.
 *
 * THE DECISION ORDER BELOW IS LOAD-BEARING. Each step exists because a probe
 * cell or a persona critique demanded it, in this order:
 *   1. family + addrlen, BEFORE any sockaddr cast. bind(2) is domain-generic;
 *      an AF_UNIX sockaddr reinterpreted as a sockaddr_in reads a filesystem
 *      path as an address and a port.
 *   2. K3SM_POD_IP. Unset OR set-but-unparseable => full passthrough, the
 *      identical fail-safe polarity (pinned by the acceptance gate): a
 *      malformed value must never surface an error to the workload.
 *   3. wildcard only. A specific bind is the caller's explicit choice.
 *   4. IPV6_V6ONLY for in6addr_any. A socket whose owner asked for v6-only
 *      semantics must not be given a v4-mapped address (measured directly).
 *   5. the low-port carve (see K3SM_BIND_MIN_PORT).
 *   6. SO_REUSEADDR before the rewritten bind, unconditionally (measured directly).
 */

/*
 * K3SM_BIND_MIN_PORT is the ONE boundary below which a wildcard bind is passed
 * through UNREWRITTEN. pkg/podnet's MinRewritablePort holds the Go-side copy and
 * TestShimMinRewritablePortMatchesC binds the two mechanically.
 *
 * Ports 1..1023 — Darwin INVERTS the rule Linux trains you to expect. A WILDCARD
 * bind needs no privilege at any port, while a SPECIFIC-address bind below 1024
 * returns EACCES for a non-root uid, and k3sm pods never run as root. So
 * rewriting `bind(0.0.0.0:80)` would convert a working nginx-shaped workload into
 * a permission error — a regression, not a discipline. Direct measurement confirmed
 * exactly this and pinned the cause to the uid (the same specific bind succeeds
 * as root and fails unconfined-unprivileged, which clears both Seatbelt and this
 * interposer). Low-port pods therefore keep today's shared wildcard behaviour;
 * that is a NAMED residual, not an oversight.
 *
 * Port 0 — ALSO passed through, and deliberately so. An ephemeral wildcard bind
 * is a CLIENT socket about to connect() somewhere this interpose cannot see;
 * pinning its source to the pod /32 would break an en0-routed external dial,
 * which is precisely the hazard the destination-scoped connect() rung exists
 * to handle and which bind() alone cannot evaluate. An earlier probe artifact
 * rewrote port 0, but no measurement covered that case, so the shipped shim
 * declines it rather than inherit an unmeasured behaviour.
 */
#define K3SM_BIND_MIN_PORT 1024

/*
 * K3SM_MAX_CLUSTER_CIDRS is the ONE ceiling on how many cluster CIDRs the
 * connect() rung will scope against. pkg/podnet's MaxClusterCIDRs holds the
 * Go-side copy and TestShimMaxClusterCIDRsMatchesC binds the two mechanically.
 *
 * 8 is generous for the shape k3sm actually has (a pod CIDR and a Service CIDR,
 * plus room for a second pod CIDR per address family and a few operator
 * additions) and small enough that the whole table is a fixed-size struct member
 * — no allocation inside a function interposed onto arbitrary app threads, and
 * no unbounded loop over attacker-influenced env. A list LONGER than this is
 * treated as unparseable (the whole rung goes passthrough), never truncated:
 * silently dropping the tail would narrow the pinned destination set without
 * saying so, which is the one failure mode a destination-scoped rewrite must not
 * have.
 */
#define K3SM_MAX_CLUSTER_CIDRS 8

/* One parsed cluster CIDR. net/mask are HOST byte order so the containment test
 * is a single compare; s is presentation form for the trace only. */
typedef struct {
    uint32_t net;
    uint32_t mask;
    char s[INET_ADDRSTRLEN + 4];
} k3sm_cidr_t;

typedef struct {
    int enabled;                    /* K3SM_POD_IP parsed as an IPv4 literal */
    int debug;                      /* K3SM_BIND_DEBUG set and not "0"/"" */
    struct in_addr podip;           /* network byte order, ready to memcpy */
    char podip_s[INET_ADDRSTRLEN];  /* presentation form, for the trace only */
    /* The connect() rung's destination scope. ncidrs == 0 means the rung is
     * OFF — K3SM_CLUSTER_CIDRS was unset, empty, or unparseable — and every
     * connect() is passed through, which is the behaviour before the connect()
     * rung existed. */
    int ncidrs;
    k3sm_cidr_t cidrs[K3SM_MAX_CLUSTER_CIDRS];
    /* The interconnect scope (see k3sm_interconnect_cfg_init). nic == 0 means
     * it is OFF — K3SM_INTERCONNECT_IP or K3SM_INTERCONNECT_CIDRS was unset,
     * empty or unparseable, a CIDR lay outside 169.254.0.0/16, the address
     * lay outside every CIDR, or it was the network or broadcast address of a CIDR
     * containing it — and no dial is ever pinned to icip. */
    int nic;
    struct in_addr icip;            /* network byte order, ready to memcpy */
    char icip_s[INET_ADDRSTRLEN];   /* presentation form, for the trace only */
    k3sm_cidr_t iccidrs[K3SM_MAX_CLUSTER_CIDRS];
} k3sm_bind_cfg_t;

/*
 * The bind config is read ONCE per process, under pthread_once. bind() is
 * interposed onto arbitrary application threads (a Go program binds from
 * whichever goroutine's thread runs the listener), so a plain "initialized?"
 * flag would be a data race on first use; and unlike the DNS config there is
 * nothing per-call to vary, so caching costs nothing. getenv() is read only
 * inside the once-initializer, before any concurrent bind can observe the
 * result.
 */
static k3sm_bind_cfg_t k3sm_bind_cfg;
static pthread_once_t k3sm_bind_once = PTHREAD_ONCE_INIT;

static void k3sm_bind_trace(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/*
 * The K3SM_BIND_DEBUG stderr trace, mirroring K3SM_DNS_DEBUG. This is the ONLY
 * field diagnostic for the two silent-by-construction escapes (a v6-only socket
 * and a pod whose binary never loaded the dylib), so an unexplained EADDRINUSE
 * localizes to "the shim never ran" vs "the shim declined this bind".
 *
 * WORDING IS COUPLED: hack/acceptance/bind-interpose.sh parses these lines to read which
 * branch fired, the same private-log coupling the DNS differential carries.
 * Reword a line and update the gate in the same change.
 */
static void k3sm_bind_trace(const char *fmt, ...) {
    if (!k3sm_bind_cfg.debug) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "k3sm-bind: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    fflush(stderr);
}

/*
 * Parse a destination-scope list — a comma-separated list of IPv4 CIDRs
 * ("10.42.0.0/16,10.43.0.0/16") naming the destinations the connect() rung may
 * source-pin. It is the ONE parser for both scopes: K3SM_CLUSTER_CIDRS (into
 * k3sm_bind_cfg.cidrs) and K3SM_INTERCONNECT_CIDRS (into k3sm_bind_cfg.iccidrs).
 * out must hold K3SM_MAX_CLUSTER_CIDRS entries. On success it fills out and
 * returns the count; on ANY defect it returns -1 and the caller leaves its count
 * at 0, which disables that scope entirely.
 *
 * STRICT AND FAIL-SAFE, in that order. Every rejection below collapses to the
 * same outcome as an unset value — no dial is pinned, which is exactly the
 * behaviour before the connect() rung existed — so a malformed value can only cost fidelity, never
 * connectivity. The alternative (accept the entries that parsed, drop the rest)
 * would silently shrink the pinned set, and a destination-scoped rewrite whose
 * scope is quietly wrong is worse than one that is off.
 *
 * A /0 is REJECTED. It is syntactically a CIDR but it names every destination,
 * so it would source-pin an en0-routed external dial onto a lo0 /32 — the exact
 * hazard destination scoping exists to prevent, and unreachable through
 * pkg/podnet's encoder, which never emits one. A hand-set /0 is far more likely
 * to be a mistake than an intent, and this is the fail-safe reading of it.
 */
static int k3sm_parse_cidrs(const char *spec, k3sm_cidr_t *out) {
    char buf[K3SM_MAX_CLUSTER_CIDRS * (INET_ADDRSTRLEN + 4) + 8];
    size_t n = spec == NULL ? 0 : strlen(spec);
    if (n == 0 || n >= sizeof buf) {
        return -1;
    }
    memcpy(buf, spec, n + 1);

    int count = 0;
    const char *cur = buf;
    for (;;) {
        const char *comma = strchr(cur, ',');
        size_t tlen = comma != NULL ? (size_t)(comma - cur) : strlen(cur);
        char tok[INET_ADDRSTRLEN + 8];
        /* An empty token (a trailing or doubled comma) is a defect, not a
         * no-op: it is the shape a mis-joined list takes, and treating it as
         * skippable would let "10.42.0.0/16,," look healthy. */
        if (tlen == 0 || tlen >= sizeof tok) {
            return -1;
        }
        memcpy(tok, cur, tlen);
        tok[tlen] = '\0';

        char *slash = strchr(tok, '/');
        if (slash == NULL || slash == tok) {
            return -1;
        }
        *slash = '\0';
        struct in_addr addr;
        if (inet_pton(AF_INET, tok, &addr) != 1) {
            return -1;
        }
        const char *bits_s = slash + 1;
        if (bits_s[0] == '\0') {
            return -1;
        }
        for (const char *q = bits_s; *q != '\0'; q++) {
            /* strtoul would accept leading space and a sign; a prefix length
             * has neither. Digits only, then the value check. */
            if (*q < '0' || *q > '9') {
                return -1;
            }
        }
        unsigned long bits = strtoul(bits_s, NULL, 10);
        if (bits < 1 || bits > 32) {
            return -1;
        }
        if (count >= K3SM_MAX_CLUSTER_CIDRS) {
            return -1;
        }

        uint32_t mask = bits == 32 ? 0xffffffffu : ~((1u << (32 - (unsigned)bits)) - 1u);
        uint32_t net = ntohl(addr.s_addr) & mask;
        out[count].net = net;
        out[count].mask = mask;
        struct in_addr masked;
        masked.s_addr = htonl(net);
        char abuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &masked, abuf, sizeof abuf);
        /* Store the MASKED form: the trace must show what is actually matched
         * against, not the possibly-unmasked spelling the operator supplied. */
        snprintf(out[count].s, sizeof out[count].s, "%s/%u", abuf, (unsigned)bits);
        count++;

        if (comma == NULL) {
            break;
        }
        cur = comma + 1;
    }
    return count;
}

/* Containment test for an address in HOST byte order against a parsed scope. */
static int k3sm_addr_in(const k3sm_cidr_t *tab, int n, uint32_t a_h) {
    for (int i = 0; i < n; i++) {
        if ((a_h & tab[i].mask) == tab[i].net) {
            return 1;
        }
    }
    return 0;
}

/* Render a parsed scope as "a/n,b/m" for the trace. */
static void k3sm_join_cidrs(const k3sm_cidr_t *tab, int n, char *joined, size_t cap) {
    size_t off = 0;
    joined[0] = '\0';
    for (int i = 0; i < n && off < cap; i++) {
        int w = snprintf(joined + off, cap - off, "%s%s", i == 0 ? "" : ",", tab[i].s);
        if (w < 0 || (size_t)w >= cap - off) {
            break;
        }
        off += (size_t)w;
    }
}

/*
 * K3SM_INTERCONNECT_RANGE_NET / _BITS bound every interconnect CIDR to the IPv4
 * link-local range 169.254.0.0/16. pkg/podnet's interconnectRange holds the
 * Go-side copy and TestShimInterconnectRangeMatchesC binds the two mechanically.
 * Pinning a link-local source onto a dial that leaves the link means its replies
 * can never come back, so a CIDR outside this range turns the whole interconnect
 * scope off, the same reading the cluster scope gives a /0.
 */
#define K3SM_INTERCONNECT_RANGE_NET 0xa9fe0000u /* 169.254.0.0 */
#define K3SM_INTERCONNECT_RANGE_BITS 16

/*
 * The interconnect scope: K3SM_INTERCONNECT_IP (the pod's interconnect address)
 * and K3SM_INTERCONNECT_CIDRS (the interconnect range, today exactly
 * 169.254.0.0/24). An unbound AF_INET dial whose DESTINATION is inside the range
 * is source-pinned to the interconnect address instead of the pod IP: macOS has
 * no source policy routing, so the destination alone puts the packet on the
 * cable, and without the pin XNU would pick some bridge0 address the peer
 * cannot attribute to this pod.
 *
 * Nothing else changes. A wildcard bind still rewrites to K3SM_POD_IP, so an
 * application listener is never reachable over the interconnect; a pod is
 * reachable there only through an explicit bind to its interconnect address,
 * which the bind rung passes through like any specific bind.
 *
 * FAIL-SAFE, every way. Both values must be set and valid, every CIDR must lie
 * inside K3SM_INTERCONNECT_RANGE, and the address must lie inside one of the
 * CIDRs; any defect leaves nic at 0, so no dial is pinned to an interconnect
 * address and the cluster scope behaves exactly as it does without these
 * variables. pkg/podnet's InterconnectEnv is the encoder that never produces a
 * defective pair.
 */
static void k3sm_interconnect_cfg_init(void) {
    const char *ip = getenv("K3SM_INTERCONNECT_IP");
    const char *cidrs = getenv("K3SM_INTERCONNECT_CIDRS");
    if (ip == NULL || ip[0] == '\0' || cidrs == NULL || cidrs[0] == '\0') {
        k3sm_bind_trace("interconnect: K3SM_INTERCONNECT_IP/K3SM_INTERCONNECT_CIDRS unset -> "
                        "no dial is pinned to an interconnect address");
        return;
    }
    if (inet_pton(AF_INET, ip, &k3sm_bind_cfg.icip) != 1) {
        k3sm_bind_trace("interconnect: K3SM_INTERCONNECT_IP=%s unparseable -> off", ip);
        return;
    }
    int n = k3sm_parse_cidrs(cidrs, k3sm_bind_cfg.iccidrs);
    if (n <= 0) {
        k3sm_bind_trace("interconnect: K3SM_INTERCONNECT_CIDRS=%s unparseable -> off", cidrs);
        return;
    }
    const uint32_t rmask = ~((1u << (32 - K3SM_INTERCONNECT_RANGE_BITS)) - 1u);
    for (int i = 0; i < n; i++) {
        if ((k3sm_bind_cfg.iccidrs[i].mask & rmask) != rmask ||
            (k3sm_bind_cfg.iccidrs[i].net & rmask) != K3SM_INTERCONNECT_RANGE_NET) {
            k3sm_bind_trace("interconnect: %s is outside 169.254.0.0/%d -> off",
                            k3sm_bind_cfg.iccidrs[i].s, K3SM_INTERCONNECT_RANGE_BITS);
            return;
        }
    }
    uint32_t icip_h = ntohl(k3sm_bind_cfg.icip.s_addr);
    if (!k3sm_addr_in(k3sm_bind_cfg.iccidrs, n, icip_h)) {
        k3sm_bind_trace("interconnect: K3SM_INTERCONNECT_IP=%s is outside %s -> off", ip, cidrs);
        return;
    }
    /* The network and broadcast addresses of any CIDR that contains the
     * address are not host addresses (169.254.0.0 and 169.254.0.255 for the
     * /24), so they are refused as a source. A /31 or /32 has neither, the
     * RFC 3021 reading, so it is exempt. pkg/podnet's InterconnectEnv applies
     * the same rule. */
    for (int i = 0; i < n; i++) {
        const k3sm_cidr_t *c = &k3sm_bind_cfg.iccidrs[i];
        if ((icip_h & c->mask) != c->net || c->mask == 0xffffffffu || c->mask == 0xfffffffeu) {
            continue;
        }
        if (icip_h == c->net || icip_h == (c->net | ~c->mask)) {
            k3sm_bind_trace("interconnect: K3SM_INTERCONNECT_IP=%s is the network or broadcast "
                            "address of %s -> off", ip, c->s);
            return;
        }
    }
    snprintf(k3sm_bind_cfg.icip_s, sizeof k3sm_bind_cfg.icip_s, "%s", ip);
    k3sm_bind_cfg.nic = n;
    char joined[(INET_ADDRSTRLEN + 5) * K3SM_MAX_CLUSTER_CIDRS + 8];
    k3sm_join_cidrs(k3sm_bind_cfg.iccidrs, n, joined, sizeof joined);
    k3sm_bind_trace("interconnect: source-pin scope %s (unbound AF_INET dials into it get source %s)",
                    joined, k3sm_bind_cfg.icip_s);
}

/*
 * k3sm_probe_mu lets one thread of this process probe at a time (see THE GUARD
 * below). It only orders the probes; it does not protect a fork, because a dial
 * that cannot get it in time probes all the same.
 */
static pthread_mutex_t k3sm_probe_mu = PTHREAD_MUTEX_INITIALIZER;

/*
 * THE FORK GATE. A child inherits every descriptor of its parent, so a fork()
 * while ANY thread has a probe or guard socket open would leave that socket
 * bound for the child's lifetime. An inherited probe is the worse one: the
 * probed port then reads as held, and every dial to it is moved to an address
 * that is bound but never answers, and hangs.
 *
 * So every thread, with or without k3sm_probe_mu, is counted in k3sm_probe_open
 * from before the socket() to after the close(), and fork() waits for that count
 * to reach 0. k3sm_probe_forker names the process and thread between prepare and
 * parent, 0 for none; while it is set, other threads open nothing. Each side
 * writes its own variable before it reads the other's, sequentially consistent,
 * so they cannot both go ahead. Counted sections are a few system calls with
 * every signal blocked, so the fork waits for microseconds.
 *
 * The forking thread itself may pass the gate: a signal handler that dials on it
 * closes its sockets before the thread gets to fork.
 *
 * Both waits are bounded by K3SM_PROBE_GATE_STEPS, about one second. The bound
 * counts steps and not time, so a process stopped and continued during a wait
 * does not find it used up. What happens at the bound:
 *   - A dial whose gate was set by ANOTHER process is in the child of a raw fork,
 *     which runs no handler and inherited the gate from a thread it does not
 *     have. It clears the gate and goes on.
 *   - A dial whose gate was set by its OWN process is waiting for a fork that is
 *     still running, for example of a very large process. It opens nothing and
 *     answers "not held". Clearing the gate there would let the fork copy its
 *     socket.
 *   - A fork goes ahead. The count can only still be up when a counted thread is
 *     gone (a raw fork's child, or a thread killed alone) or has not run for a
 *     whole second.
 */
#define K3SM_PROBE_GATE_STEPS 8000
static uint64_t k3sm_probe_forker; /* k3sm_probe_self() of the forking thread */
static int k3sm_probe_open;

static void k3sm_probe_pause(void);

/* k3sm_probe_self names the calling thread: the pid above its Mach port name.
 * One word holds both, so the gate never shows one without the other. */
static uint64_t k3sm_probe_self(void) {
    return ((uint64_t)(uint32_t)getpid() << 32) | pthread_mach_thread_np(pthread_self());
}

/* k3sm_probe_gate_step is one step of a wait at the gate: a yield for the first
 * few, then a pause. It reports 0, without waiting, once the steps are used up. */
static int k3sm_probe_gate_step(int *steps) {
    if (*steps >= K3SM_PROBE_GATE_STEPS) {
        return 0;
    }
    if ((*steps)++ < 5) {
        (void)sched_yield();
    } else {
        k3sm_probe_pause();
    }
    return 1;
}

/* k3sm_probe_enter counts this thread in before it opens a probe or guard
 * socket. It reports 0, with the thread not counted, when a fork of this process
 * kept the gate shut for the whole wait; the caller must then open nothing.
 * Calls do not nest: a fork that starts in between would wait for the outer one
 * while the inner one waits for the fork. */
static int k3sm_probe_enter(void) {
    const uint64_t self = k3sm_probe_self();
    int steps = 0;
    for (;;) {
        (void)__atomic_add_fetch(&k3sm_probe_open, 1, __ATOMIC_SEQ_CST);
        uint64_t forker = __atomic_load_n(&k3sm_probe_forker, __ATOMIC_SEQ_CST);
        if (forker == 0 || forker == self) {
            return 1;
        }
        (void)__atomic_sub_fetch(&k3sm_probe_open, 1, __ATOMIC_SEQ_CST);
        if (k3sm_probe_gate_step(&steps)) {
            continue;
        }
        if (forker >> 32 == self >> 32) {
            return 0;
        }
        (void)__atomic_compare_exchange_n(&k3sm_probe_forker, &forker, 0, 0, __ATOMIC_SEQ_CST,
                                          __ATOMIC_SEQ_CST);
        steps = 0;
    }
}

/* k3sm_probe_leave counts this thread out after it closed the socket. */
static void k3sm_probe_leave(void) {
    (void)__atomic_sub_fetch(&k3sm_probe_open, 1, __ATOMIC_SEQ_CST);
}

static void k3sm_probe_fork_prepare(void) {
    const int saved = errno;
    const uint64_t self = k3sm_probe_self();
    for (;;) {
        uint64_t forker = 0;
        if (__atomic_compare_exchange_n(&k3sm_probe_forker, &forker, self, 0, __ATOMIC_SEQ_CST,
                                        __ATOMIC_SEQ_CST) ||
            forker == self) {
            break;
        }
        if (forker >> 32 != self >> 32) {
            /* Inherited through a raw fork: no thread here will clear it. */
            (void)__atomic_compare_exchange_n(&k3sm_probe_forker, &forker, 0, 0, __ATOMIC_SEQ_CST,
                                              __ATOMIC_SEQ_CST);
            continue;
        }
        k3sm_probe_pause(); /* another thread is forking, and will finish */
    }
    int steps = 0;
    while (__atomic_load_n(&k3sm_probe_open, __ATOMIC_SEQ_CST) != 0 && k3sm_probe_gate_step(&steps)) {
    }
    errno = saved;
}

static void k3sm_probe_fork_parent(void) {
    __atomic_store_n(&k3sm_probe_forker, 0, __ATOMIC_SEQ_CST);
}

/* The child has one thread: nothing is open, and a mutex that another thread of
 * the parent held has no owner here. */
static void k3sm_probe_fork_child(void) {
    (void)pthread_mutex_init(&k3sm_probe_mu, NULL);
    __atomic_store_n(&k3sm_probe_open, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&k3sm_probe_forker, 0, __ATOMIC_SEQ_CST);
}

/*
 * The fork handlers are registered when the library loads, and not from
 * k3sm_bind_cfg_init: the first bind, connect or sendto of a process can come
 * from another library's fork handler, or from one thread while another forks.
 * Registering there could take libpthread's atfork lock twice, or leave a child
 * with a pthread_once that never finishes. A failure is not reported; its cost
 * is that a fork during a dial may copy a probe or the guard.
 */
__attribute__((constructor)) static void k3sm_probe_register_fork(void) {
    (void)pthread_atfork(k3sm_probe_fork_prepare, k3sm_probe_fork_parent, k3sm_probe_fork_child);
}

static void k3sm_bind_cfg_init(void) {
    memset(&k3sm_bind_cfg, 0, sizeof k3sm_bind_cfg);

    const char *dbg = getenv("K3SM_BIND_DEBUG");
    k3sm_bind_cfg.debug = (dbg != NULL && dbg[0] != '\0' && strcmp(dbg, "0") != 0);

    const char *ip = getenv("K3SM_POD_IP");
    if (ip == NULL || ip[0] == '\0') {
        k3sm_bind_trace("disabled: K3SM_POD_IP unset (passthrough)");
        return;
    }
    if (inet_pton(AF_INET, ip, &k3sm_bind_cfg.podip) != 1) {
        /*
         * Set-but-unparseable behaves EXACTLY like unset: full passthrough, no
         * error surfaced to the workload. Failing the bind here would turn a
         * malformed env value into an unbootable pod, and the discipline is not
         * worth that; pkg/podnet's BindDisciplineEnv is the encoder that makes a
         * malformed value not happen in the first place.
         */
        k3sm_bind_trace("disabled: K3SM_POD_IP=%s unparseable (passthrough)", ip);
        return;
    }
    snprintf(k3sm_bind_cfg.podip_s, sizeof k3sm_bind_cfg.podip_s, "%s", ip);
    k3sm_bind_cfg.enabled = 1;
    k3sm_bind_trace("enabled: pod ip %s (wildcard binds >= %d rewritten)",
                    k3sm_bind_cfg.podip_s, K3SM_BIND_MIN_PORT);

    /* The interconnect scope needs the pod identity too: a process with no
     * K3SM_POD_IP is fully passthrough, whatever else is set. It is read before
     * the cluster scope because that block returns early on its own defects. */
    k3sm_interconnect_cfg_init();

    /*
     * The connect() rung's destination scope, read in the SAME once-initializer:
     * it is per-process configuration with nothing per-call to vary, and folding
     * it in here means one pthread_once covers both rungs (a second one would be
     * a second chance to get the ordering wrong for no benefit). The rung is
     * strictly narrower than the bind rung — it needs K3SM_POD_IP *and* a usable
     * CIDR list — so this runs only after the pod identity parsed.
     */
    const char *cidrs = getenv("K3SM_CLUSTER_CIDRS");
    if (cidrs == NULL || cidrs[0] == '\0') {
        k3sm_bind_trace("connect: K3SM_CLUSTER_CIDRS unset -> no dial is source-pinned");
        return;
    }
    int ncidrs = k3sm_parse_cidrs(cidrs, k3sm_bind_cfg.cidrs);
    if (ncidrs <= 0) {
        k3sm_bind_cfg.ncidrs = 0;
        k3sm_bind_trace("connect: K3SM_CLUSTER_CIDRS=%s unparseable -> no dial is source-pinned",
                        cidrs);
        return;
    }
    k3sm_bind_cfg.ncidrs = ncidrs;
    char joined[(INET_ADDRSTRLEN + 5) * K3SM_MAX_CLUSTER_CIDRS + 8];
    k3sm_join_cidrs(k3sm_bind_cfg.cidrs, ncidrs, joined, sizeof joined);
    k3sm_bind_trace("connect: source-pin scope %s (unbound AF_INET dials into it get source %s)",
                    joined, k3sm_bind_cfg.podip_s);
}

/*
 * SO_REUSEADDR on every socket this shim rewrites — UNCONDITIONAL, and set
 * BEFORE the real bind. Direct measurement is the grounds and it is not a nicety:
 * without it the rewritten bind returns EADDRINUSE against a standing wildcard
 * listener (the node's svclb and the Service proxy both hold one) in every
 * shape and both orders, AND against the socket's own TIME_WAIT after serving a
 * single connection — an ordinary Pod restart. Go sets SO_REUSEADDR itself on
 * stream listeners, but that is a Go fact: a C, JVM, or Python pod sets none,
 * and Go's own net.ListenPacket (UDP) sets none either, where the omission is
 * sharper still (a pod-first UDP bind would otherwise BLOCK the node's wildcard
 * proxy listener). It is applied only on the rewrite path, so no passed-through
 * bind changes behaviour.
 *
 * A setsockopt failure is traced, not fatal: the subsequent bind is still the
 * caller's real bind and reports the real errno.
 */
static void k3sm_bind_set_reuseaddr(int fd) {
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0) {
        k3sm_bind_trace("fd=%d SO_REUSEADDR failed errno=%d — the rewritten bind may hit EADDRINUSE",
                        fd, errno);
        return;
    }
    k3sm_bind_trace("fd=%d SO_REUSEADDR set", fd);
}

/*
 * The interposed bind(). Every path returns the REAL bind()'s result, and no
 * libc call is made between that bind() and the return, so the caller sees the
 * kernel's errno untouched (a trace emitted after a failed bind would clobber
 * it — the traces below are therefore all emitted BEFORE the call).
 */
int k3sm_bind(int fd, const struct sockaddr *addr, socklen_t len) {
    pthread_once(&k3sm_bind_once, k3sm_bind_cfg_init);

    if (addr == NULL) {
        /* A NULL sockaddr is the kernel's EFAULT/EINVAL to report, not ours. */
        return bind(fd, addr, len);
    }

    /*
     * STEP 1 — family + addrlen, before any cast. bind(2) is domain-generic:
     * AF_UNIX, AF_SYSTEM, AF_NDRV and anything else must reach the kernel
     * byte-identical, and a short sockaddr for a family we DO handle is the
     * kernel's EINVAL to raise, not an invitation to read past the buffer.
     */
    int rewritable_shape =
        (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) ||
        (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6));
    if (!rewritable_shape) {
        k3sm_bind_trace("fd=%d family=%d len=%u -> passthrough (not a rewritable shape)",
                        fd, (int)addr->sa_family, (unsigned)len);
        return bind(fd, addr, len);
    }

    /* STEP 2 — the pod identity. Unset or unparseable => transparent passthrough. */
    if (!k3sm_bind_cfg.enabled) {
        k3sm_bind_trace("fd=%d -> passthrough (shim disabled)", fd);
        return bind(fd, addr, len);
    }

    if (addr->sa_family == AF_INET) {
        struct sockaddr_in in;
        memcpy(&in, addr, sizeof in);

        /* STEP 3 — wildcard only. A specific bind is the caller's explicit
         * choice and is preserved untouched, INCLUDING another pod's /32: this
         * shim is a discipline, not an enforcement boundary. */
        if (in.sin_addr.s_addr != htonl(INADDR_ANY)) {
            char buf[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &in.sin_addr, buf, sizeof buf);
            k3sm_bind_trace("fd=%d AF_INET specific %s:%u -> passthrough", fd, buf,
                            (unsigned)ntohs(in.sin_port));
            return bind(fd, addr, len);
        }

        /* STEP 5 — the low-port carve (see K3SM_BIND_MIN_PORT). */
        unsigned port = (unsigned)ntohs(in.sin_port);
        if (port < K3SM_BIND_MIN_PORT) {
            k3sm_bind_trace("fd=%d AF_INET wildcard :%u -> PASSTHROUGH-LOWPORT", fd, port);
            return bind(fd, addr, len);
        }

        in.sin_addr = k3sm_bind_cfg.podip;
        /* STEP 6 — SO_REUSEADDR first, then the rewritten bind. */
        k3sm_bind_set_reuseaddr(fd);
        k3sm_bind_trace("fd=%d AF_INET wildcard :%u -> REWRITE %s:%u", fd, port,
                        k3sm_bind_cfg.podip_s, port);
        return bind(fd, (const struct sockaddr *)&in, (socklen_t)sizeof in);
    }

    /* AF_INET6. Go's net.Listen("tcp", ":8080") produces exactly this socket —
     * an in6addr_any dual-stack listener — so the v6 arm is the COMMON case for
     * a Go workload, not an exotic one. */
    struct sockaddr_in6 in6;
    memcpy(&in6, addr, sizeof in6);

    if (!IN6_IS_ADDR_UNSPECIFIED(&in6.sin6_addr)) {
        char buf[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &in6.sin6_addr, buf, sizeof buf);
        k3sm_bind_trace("fd=%d AF_INET6 specific [%s]:%u -> passthrough", fd, buf,
                        (unsigned)ntohs(in6.sin6_port));
        return bind(fd, addr, len);
    }

    /*
     * STEP 4 — IPV6_V6ONLY. A v6-only socket is left ALONE: its owner asked for
     * v6-only semantics, a v4-mapped address is not even bindable on it, and
     * silently black-holing such a listener would be strictly worse than the
     * loud EADDRINUSE this shim exists to remove. Go's "tcp6" network sets
     * IPV6_V6ONLY=1, as may any C/JVM server (measured directly). A getsockopt
     * failure is treated as "do not touch it" — the fail-safe direction.
     */
    int v6only = -1;
    socklen_t olen = (socklen_t)sizeof v6only;
    if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &olen) != 0) {
        k3sm_bind_trace("fd=%d AF_INET6 getsockopt(IPV6_V6ONLY) errno=%d -> passthrough",
                        fd, errno);
        return bind(fd, addr, len);
    }
    if (v6only != 0) {
        k3sm_bind_trace("fd=%d AF_INET6 in6addr_any but IPV6_V6ONLY=1 -> PASSTHROUGH-V6ONLY", fd);
        return bind(fd, addr, len);
    }

    unsigned port6 = (unsigned)ntohs(in6.sin6_port);
    if (port6 < K3SM_BIND_MIN_PORT) {
        k3sm_bind_trace("fd=%d AF_INET6 wildcard :%u -> PASSTHROUGH-LOWPORT", fd, port6);
        return bind(fd, addr, len);
    }

    /*
     * Rewrite to the v4-mapped form ::ffff:<podip>. Direct measurement proved this binds on
     * a dual-stack socket and that v4 traffic to the alias arrives, while
     * 127.0.0.1 and [::1] are refused — the rewrite genuinely narrows the
     * socket rather than relabelling it — so the fallback path the plan held in
     * reserve (separate v4 handling) is not needed.
     */
    memset(&in6.sin6_addr, 0, sizeof in6.sin6_addr);
    in6.sin6_addr.s6_addr[10] = 0xff;
    in6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&in6.sin6_addr.s6_addr[12], &k3sm_bind_cfg.podip, sizeof k3sm_bind_cfg.podip);
    k3sm_bind_set_reuseaddr(fd);
    k3sm_bind_trace("fd=%d AF_INET6 wildcard :%u (v6only=0) -> REWRITE [::ffff:%s]:%u", fd, port6,
                    k3sm_bind_cfg.podip_s, port6);
    return bind(fd, (const struct sockaddr *)&in6, (socklen_t)sizeof in6);
}

/* ==================================================================== */
/* ====== connect() interpose — destination-scoped source pinning ====== */
/* ==================================================================== */

/*
 * WHY THIS EXISTS, AND WHY bind() ALONE CANNOT DO IT. A /32 lo0 alias installs a
 * host route whose rt_ifa IS that alias, so XNU's source selection for an
 * UNBOUND dial to another pod's /32 picks the DESTINATION's own address as the
 * source. Measured, not inferred: direct observation recorded a confined process
 * holding K3SM_POD_IP=100.64.99.8 dialling 100.64.99.7 and the ACCEPTING side
 * seeing peer=100.64.99.7 — the callee's own IP. Neither loopback (a
 * separate case) nor the caller's alias wins; the destination does, and
 * confinement and language (a Go dialer) are not factors.
 *
 * The consequence is that every same-node pod-to-pod connection looks like it
 * came from the callee, so anything keyed on the peer address — ../pkg/proxy's
 * PolicyTable, an application allowlist, an access log — cannot tell caller A
 * from caller B. Measurement showed the fix: bind(podIP:0) BEFORE connect() makes
 * the accepting side see peer=100.64.99.8. This interpose is that bind, applied
 * automatically and ONLY where it is safe.
 *
 * WHY IT IS DESTINATION-SCOPED, which is the whole design. Source-pinning is
 * correct for a dial that stays inside the cluster and WRONG for one that
 * leaves: binding a lo0 /32 as the source of an en0-routed dial to the internet
 * produces a socket whose replies can never come back. So the rewrite fires only
 * when the destination falls inside K3SM_CLUSTER_CIDRS (pinned to the pod IP) or
 * K3SM_INTERCONNECT_CIDRS (pinned to K3SM_INTERCONNECT_IP). Both unset or
 * unparseable means NO destination qualifies and every dial is passed through —
 * the rung is off by default and off on any doubt.
 *
 * THE DECISION ORDER IS LOAD-BEARING, and mirrors the bind rung's:
 *   1. family + addrlen, BEFORE any sockaddr cast. connect(2) is domain-generic;
 *      an AF_UNIX sockaddr reinterpreted as a sockaddr_in reads a filesystem
 *      path as an address. AF_INET6 is out of scope in v1 (see the file banner).
 *   2. K3SM_POD_IP. Unset or unparseable => full passthrough, the same fail-safe
 *      polarity the bind rung has.
 *   3. the socket must be UNBOUND. An application that bound its own source
 *      address made an explicit choice — including a deliberate choice of
 *      another address, or an explicit ephemeral bind — and this shim is a
 *      discipline, not an enforcement boundary. It is also the correctness
 *      guard for a re-connect (a UDP socket redirected to a new peer, or a
 *      non-blocking connect retried after EINPROGRESS): those sockets are
 *      already bound, and binding again would fail.
 *   4. the DESTINATION must be in scope: the interconnect scope
 *      (K3SM_INTERCONNECT_CIDRS, pinned to K3SM_INTERCONNECT_IP) is tested first,
 *      then K3SM_CLUSTER_CIDRS (pinned to K3SM_POD_IP). This is the step that
 *      keeps external egress working.
 * Only then bind(<pin address>:0), and even that failing is not fatal — see below.
 *
 * TCP AND UDP ALIKE. Nothing here inspects SO_TYPE: a connected SOCK_DGRAM
 * socket has exactly the same source-selection problem and the same fix, and
 * Direct measurement proved the sibling bind-rung claim is not TCP-scoped either.
 *
 * NO SO_REUSEADDR HERE, deliberately — unlike the bind rung. That option exists
 * there because a rewritten LISTENER takes a fixed port that a standing wildcard
 * listener or its own TIME_WAIT may already hold. This rung binds port 0 and
 * lets the kernel choose a free ephemeral port, so the collision it guards
 * against cannot arise, and setting it would change socket semantics the caller
 * never asked to change.
 */

/*
 * k3sm_interconnect_pin_failed reports, ONCE per process and above trace level,
 * that a dial into the interconnect range went out unpinned because binding
 * the interconnect address failed (typically EADDRNOTAVAIL: the bridge0 alias
 * is missing or was removed). The dial still proceeds unpinned, the fail-safe
 * polarity, but the peer across the cable then cannot attribute the
 * connection to this pod, which is worth one line in the unified log
 * (subsystem io.k3sm.shim). Later failures are left to the K3SM_BIND_DEBUG
 * trace, so nothing logs per dial. The caller passes the bind's errno, and the
 * real connect() that follows sets its own, so logging here cannot clobber
 * what the workload sees.
 */
static int k3sm_ic_pin_failed_logged;

static void k3sm_interconnect_pin_failed(int err) {
    if (__atomic_exchange_n(&k3sm_ic_pin_failed_logged, 1, __ATOMIC_RELAXED) != 0) {
        return;
    }
    os_log_t lg = os_log_create("io.k3sm.shim", "interconnect");
    os_log_error(lg,
                 "interconnect source pin to %{public}s failed (errno=%d); dials into the "
                 "interconnect range go out unpinned (logged once per process)",
                 k3sm_bind_cfg.icip_s, err);
}

/* ==================================================================== */
/* ===== loopback rung — 127.0.0.1 inside a pod reaches the pod itself ===== */
/* ==================================================================== */

/*
 * WHY. A native pod has no network namespace, and the bind rung moves a
 * wildcard listener (port K3SM_BIND_MIN_PORT and up) onto the pod's /32. So a
 * process that dials 127.0.0.1:<port> for its OWN server, the way an app, a
 * sidecar or a health check does on Linux, reaches the host's loopback instead
 * and is refused. 127.0.0.0/8 is one address range shared by every pod and the
 * host, so loopback cannot be given to each pod; this rung moves the DIAL
 * instead: a connect() or sendto() to 127.0.0.0/8 (or ::1, or a v4-mapped
 * ::ffff:127.x) is sent to K3SM_POD_IP at the same port.
 *
 * WHEN, which is the whole design. The dial is moved ONLY when a socket of the
 * same type is bound to exactly <pod ip>:<port> right now, which is the
 * observable fact "this pod has a listener on that port". Anything else is
 * passed through, so a pod's dial reaches what it reached before this rung:
 *   - a pod listener bound explicitly to 127.0.0.1 (a "localhost only"
 *     server, which the bind rung leaves alone) is still reached through loopback;
 *   - a v6-only socket dialling ::1 keeps its own loopback, since the pod
 *     address is v4;
 *   - a host service on 127.0.0.1, and a host wildcard listener, are reached
 *     exactly as before. The rung never makes a host loopback service
 *     reachable that was not, and the Seatbelt per-port denies (rendered as
 *     "localhost:<port>", which matches every address the host owns, the pod
 *     aliases included) apply to the moved dial as they did to the original;
 *   - ports below K3SM_BIND_MIN_PORT, where the bind rung never moves a
 *     listener, so a pod's low-port wildcard listener already answers on
 *     127.0.0.1.
 * When the pod does hold the port, its own listener wins over a host service on
 * the same loopback port, which is what 127.0.0.1 means in a Linux pod.
 *
 * "The pod holds the port" is really "SOME socket is bound to <pod ip>:<port>":
 * the probe cannot see who holds it. Every pod on a node shares one uid, and
 * the profile cannot scope network-bind to a pod's own /32, so another pod can
 * bind this pod's address and then receive the loopback dials this rung moves.
 * Before the rung, a pod could not take over a host service's 127.0.0.1 port.
 * This is the shared same-node trust domain (k3sm/docs/DESIGN.md §3), not a new boundary to
 * rely on; untrusted neighbours belong on the vm RuntimeClass. Likewise, for a
 * non-root pod, XNU refuses a specific bind on a port that another uid holds
 * as a wildcard, so such a host listener also reads as held. The moved dial
 * then reaches that same wildcard listener, which 127.0.0.1 reached as well.
 *
 * THE PROBE. "Bound to exactly <pod ip>:<port>" is read by binding a throwaway
 * socket of the caller's SO_TYPE to that address WITH SO_REUSEADDR and
 * closing it. Measured on Darwin: with SO_REUSEADDR the probe bind fails with
 * EADDRINUSE against a socket bound to that exact address (TCP and UDP alike,
 * whatever reuse options the holder set, SO_REUSEPORT included), and succeeds
 * against a wildcard listener on the port, against the port's TIME_WAIT, and
 * against a socket of the other type. A v4-mapped AF_INET6 holder (the Go
 * dual-stack listener the bind rung rewrites to ::ffff:<pod ip>) is checked
 * with a second, AF_INET6 probe. Any probe failure other than EADDRINUSE (a
 * pod without the network grant gets EPERM) answers "not held", so the dial
 * passes through.
 *
 * The probe must NOT set SO_REUSEPORT. That would let probes coexist, but it
 * would also hide every listener that set the option (some servers do by
 * default), and, measured, a probe bound beside such a listener takes its
 * traffic.
 *
 * THE GUARD. A probe is itself a socket bound to the address, so two dials that
 * probe one port at once would each read the other as a listener and be moved
 * to an address where nothing listens. Probes are therefore serialized:
 *   - across the pod by a guard socket, a UDP socket bound WITHOUT any reuse
 *     option to <pod ip>:K3SM_PROBE_GUARD_PORT. The kernel gives it to one
 *     process at a time, and releases it when the holder closes it or dies;
 *   - across the threads of one process by k3sm_probe_mu.
 * A fork() waits until no thread has a probe or the guard open (see THE FORK
 * GATE above), so a child inherits neither.
 * The waits for the mutex and the guard share one budget, K3SM_PROBE_WAIT_NS.
 * Under the guard, two
 * EADDRINUSE in a row read as held; the second probe is there because a
 * process that gave up waiting, or one with an older shim, probes unguarded.
 *
 * WITHOUT THE GUARD one EADDRINUSE proves nothing, so the address is probed up
 * to K3SM_PROBE_UNGUARDED_TRIES times with random gaps. One successful bind
 * proves that nothing holds it; only a full run of EADDRINUSE reads as held.
 *
 * A wait for the guard that ends without it starts a back-off (a budget used up
 * on k3sm_probe_mu alone does not, because it says nothing about the guard): for
 * K3SM_PROBE_BACKOFF_NS each dial tries the guard once and does not wait, so a
 * guard port lost for good costs the wait once per back-off, not once per
 * dial. A try that succeeds ends the back-off at once: the port was only busy,
 * and a process that kept probing unguarded would mislead the guarded ones.
 *
 * All signals are blocked and cancellation is disabled from the lock to the
 * unlock, so no handler or cancel can leave the guard bound.
 *
 * KNOWN LIMITS:
 *   - It is not exact. A dial that runs out of budget probes unguarded, and can
 *     still misread a run of other probes as a listener, or cause a guarded
 *     dial to. This needs many dials at once from several processes.
 *   - posix_spawn(), vfork() and a raw fork run no atfork handler. One that
 *     lands between the guard's socket() and its fcntl() hands the child a
 *     guard without close-on-exec, which it keeps until it exits; one that
 *     lands later hands over a guard that closes at exec. Until then every dial
 *     of the pod probes unguarded. The same calls can hand over a PROBE, and the
 *     probed port then reads as held for as long, so dials to it hang.
 *   - The child of a raw fork can also inherit k3sm_probe_mu locked by a thread
 *     it does not have. Each of its loopback dials then waits out the whole
 *     budget and probes unguarded. Its first dial can also wait about a second
 *     at the fork gate, and so can each of its own fork() calls.
 *   - A wildcard UDP socket on the guard port anywhere on the host, or an
 *     application using <pod ip>:K3SM_PROBE_GUARD_PORT over UDP, disables the
 *     guard, and dials fall back to repeated probing.
 *   - A UDP dial to the guard port is never probed, so a UDP listener on
 *     <pod ip>:K3SM_PROBE_GUARD_PORT is not reached through loopback.
 *   - A process with one free descriptor spends it on the guard, cannot open the
 *     probe, and answers "not held".
 *   - An application binding that UDP port in the microseconds a guard is up
 *     gets EADDRINUSE. So does a server binding <pod ip>:<port> while a probe
 *     of it is up, whatever reuse options it sets; a sidecar that polls
 *     localhost while its server starts can hit that.
 *   - A process stopped while it holds the guard keeps it until it continues.
 *   - Loopback dials of one pod wait for each other, and so does each
 *     unconnected loopback sendto(). A connect() on a non-blocking socket can
 *     therefore block for about K3SM_PROBE_WAIT_NS when many dial at once.
 *   - That is not the longest delay. A dial also waits at the fork gate for as
 *     long as another thread's fork() takes, up to about a second, with every
 *     signal blocked. A fork that takes longer makes it answer "not held", so a
 *     dial to the pod's own listener is then refused.
 *   - A thread killed alone while it is counted in the gate leaves the count up
 *     for good, and every later fork() of the process then takes about a second
 *     longer.
 *
 * A moved TCP dial is source-pinned to the pod address (the pinning rung
 * below), so a host service it reaches sees the pod IP as the peer, not
 * 127.0.0.1, and a service that trusts a loopback source no longer sees one.
 *
 * NOT A BOUNDARY. The rung only produces a destination the pod could dial
 * itself; it opens nothing. A process without the shim (a platform or static
 * binary) keeps the old behaviour. The rung follows the bind rung's switch:
 * K3SM_POD_IP unset or unparseable means passthrough.
 *
 * NOT COVERED: sendmsg() and connectx(), and a UDP reply's source address (a
 * client that sent to 127.0.0.1 with sendto() and compares the reply's
 * source sees the pod address; a connected UDP socket is matched by the kernel
 * and is unaffected).
 */

/*
 * K3SM_PROBE_GUARD_PORT is the UDP port of the guard socket. Every shim of a pod
 * must use the same one. 48321 is in the registered range (1024-49151), so it is
 * outside Darwin's ephemeral range (49152-65535) and the NodePort range
 * (30000-32767), and /etc/services assigns it to nothing.
 * ../pkg/podnet TestLoopbackProbeConcurrentDials reads it from this line.
 */
#define K3SM_PROBE_GUARD_PORT 48321

/*
 * The one budget for the mutex and the guard together. Measured with a model of
 * this protocol, 4 processes dialling without pause; share of dials misread:
 *
 *                                               2 ms budget   10 ms budget
 *   back-off always kept for its full 2 s       2.5 to 2.7%   2.5%
 *   back-off ended by the first try that
 *   gets the guard (what this file does)        0.9%          0.02%
 *
 * A shorter wait, or a longer back-off, sends more dials down the unguarded
 * path, and those mislead the guarded ones.
 */
#define K3SM_PROBE_WAIT_NS 10000000ull
#define K3SM_PROBE_BACKOFF_NS 2000000000ull
#define K3SM_PROBE_YIELDS 5          /* waits that only yield, before any sleep */
#define K3SM_PROBE_GUARDED_TRIES 2
#define K3SM_PROBE_UNGUARDED_TRIES 4

/* Until when (k3sm_probe_now) a dial tries the guard once instead of waiting. */
static uint64_t k3sm_probe_no_wait_until;

static uint64_t k3sm_probe_now(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

/* k3sm_probe_pause sleeps 50 to 200 microseconds. The length is mixed from the
 * clock, the process and the thread's stack, so two waiters do not stay in step
 * and no generator state is shared. */
static void k3sm_probe_pause(void) {
    struct timespec ts = {0, 0};
    uint64_t x = k3sm_probe_now() ^ ((uint64_t)getpid() << 32) ^ (uint64_t)(uintptr_t)&ts;
    x *= 0x9e3779b97f4a7c15ull;
    ts.tv_nsec = 50000 + (long)((x >> 33) % 150001u);
    (void)nanosleep(&ts, NULL);
}

/* k3sm_probe_wait is one step of a bounded wait: a yield for the first few, then
 * a pause. It reports 0, without waiting, once deadline has passed. */
static int k3sm_probe_wait(int *tries, uint64_t deadline) {
    if (k3sm_probe_now() >= deadline) {
        return 0;
    }
    if (*tries < K3SM_PROBE_YIELDS) {
        (*tries)++;
        (void)sched_yield();
    } else {
        k3sm_probe_pause();
    }
    return 1;
}

/* k3sm_probe_bound reports whether a socket of type is bound to exactly sa
 * right now, by a listener or by another probe (see THE GUARD above).
 * errno is preserved, so a caller's later trace and real call see their own. */
static int k3sm_probe_bound(int type, const struct sockaddr *sa, socklen_t salen) {
    int saved = errno;
    int held = 0;
    int p = socket(sa->sa_family, type, 0);
    if (p >= 0) {
        (void)fcntl(p, F_SETFD, FD_CLOEXEC);
        int one = 1;
        (void)setsockopt(p, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (sa->sa_family == AF_INET6) {
            int zero = 0;
            (void)setsockopt(p, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        }
        if (bind(p, sa, salen) != 0 && errno == EADDRINUSE) {
            held = 1;
        }
        close(p);
    }
    errno = saved;
    return held;
}

/* k3sm_probe_held probes sa up to tries times, with a random gap in between when
 * gaps is set (probing without the guard) and a yield otherwise, and reports
 * whether EVERY probe found it bound. *shut reports that the fork gate stayed
 * shut, so nothing was learned; the result is then 0. */
static int k3sm_probe_held(int type, const struct sockaddr *sa, socklen_t salen, int tries, int gaps,
                           int *shut) {
    for (int i = 0; i < tries; i++) {
        if (i > 0 && gaps) {
            k3sm_probe_pause();
        } else if (i > 0) {
            /* Let an unguarded prober on this core close its probe. */
            (void)sched_yield();
        }
        /* Under the guard the caller is already counted in. */
        if (gaps && !k3sm_probe_enter()) {
            *shut = 1;
            return 0;
        }
        int bound = k3sm_probe_bound(type, sa, salen);
        if (gaps) {
            k3sm_probe_leave();
        }
        if (!bound) {
            return 0;
        }
    }
    return 1;
}

/* k3sm_probe_lock takes k3sm_probe_mu before deadline and reports whether it
 * did. It never blocks on the mutex: other threads may hold it for a whole wait
 * for the guard each, and the child of a raw fork may find it locked for good. */
static int k3sm_probe_lock(uint64_t deadline) {
    int tries = 0;
    while (pthread_mutex_trylock(&k3sm_probe_mu) != 0) {
        if (!k3sm_probe_wait(&tries, deadline)) {
            return 0;
        }
    }
    return 1;
}

/* k3sm_guard_try binds the guard once. It returns the socket, or -1 and errno. */
static int k3sm_guard_try(void) {
    int g = socket(AF_INET, SOCK_DGRAM, 0);
    if (g < 0) {
        return -1;
    }
    (void)fcntl(g, F_SETFD, FD_CLOEXEC);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_len = (unsigned char)sizeof sa;
    sa.sin_port = htons(K3SM_PROBE_GUARD_PORT);
    sa.sin_addr = k3sm_bind_cfg.podip;
    if (bind(g, (const struct sockaddr *)&sa, (socklen_t)sizeof sa) != 0) {
        int err = errno;
        close(g);
        errno = err;
        return -1;
    }
    return g;
}

/* k3sm_guard_take returns the guard socket, or -1 when it could not be bound
 * before deadline. Only EADDRINUSE is waited for. *timedout reports that this
 * call waited in vain and started a back-off; a call that found the deadline
 * already spent on the mutex never waited, and starts none. With the guard, the
 * thread stays counted in the fork gate until the caller closes the socket and
 * calls k3sm_probe_leave. *shut reports that the fork gate stayed shut; the
 * caller must then open no socket. */
static int k3sm_guard_take(uint64_t deadline, int *timedout, int *shut) {
    int wait = k3sm_probe_now() >= __atomic_load_n(&k3sm_probe_no_wait_until, __ATOMIC_RELAXED);
    int tries = 0;
    for (;;) {
        if (!k3sm_probe_enter()) {
            *shut = 1;
            return -1;
        }
        int g = k3sm_guard_try();
        int err = errno;
        if (g >= 0) {
            __atomic_store_n(&k3sm_probe_no_wait_until, 0, __ATOMIC_RELAXED);
            return g;
        }
        k3sm_probe_leave();
        if (err != EADDRINUSE || !wait) {
            return -1;
        }
        if (!k3sm_probe_wait(&tries, deadline)) {
            if (tries == 0) {
                return -1;
            }
            __atomic_store_n(&k3sm_probe_no_wait_until, k3sm_probe_now() + K3SM_PROBE_BACKOFF_NS,
                             __ATOMIC_RELAXED);
            *timedout = 1;
            return -1;
        }
    }
}

/* k3sm_pod_holds_port reports whether this pod has a socket of fd's type bound
 * to <pod ip>:port, as a v4 socket or as a v4-mapped v6 one. errno, the signal
 * mask and the cancel state are left as they were. */
static int k3sm_pod_holds_port(int fd, unsigned port) {
    int type = 0;
    socklen_t tl = (socklen_t)sizeof type;
    int saved = errno;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tl) != 0 ||
        (type != SOCK_STREAM && type != SOCK_DGRAM)) {
        errno = saved;
        return 0;
    }
    errno = saved;
    if (type == SOCK_DGRAM && port == K3SM_PROBE_GUARD_PORT) {
        /* A guard, this pod's own included, would read as the holder. */
        k3sm_bind_trace("fd=%d UDP port %u is the probe guard -> not probed", fd, port);
        return 0;
    }
    struct sockaddr_in in4;
    memset(&in4, 0, sizeof in4);
    in4.sin_family = AF_INET;
    in4.sin_len = (unsigned char)sizeof in4;
    in4.sin_port = htons((uint16_t)port);
    in4.sin_addr = k3sm_bind_cfg.podip;
    struct sockaddr_in6 in6;
    memset(&in6, 0, sizeof in6);
    in6.sin6_family = AF_INET6;
    in6.sin6_len = (unsigned char)sizeof in6;
    in6.sin6_port = htons((uint16_t)port);
    in6.sin6_addr.s6_addr[10] = 0xff;
    in6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&in6.sin6_addr.s6_addr[12], &k3sm_bind_cfg.podip, sizeof k3sm_bind_cfg.podip);

    int cancel = 0;
    sigset_t all, mask;
    (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &cancel);
    sigfillset(&all);
    (void)pthread_sigmask(SIG_BLOCK, &all, &mask);

    const uint64_t deadline = k3sm_probe_now() + K3SM_PROBE_WAIT_NS;
    int timedout = 0, shut = 0;
    int locked = k3sm_probe_lock(deadline);
    int guard = locked ? k3sm_guard_take(deadline, &timedout, &shut) : -1;
    int tries = guard >= 0 ? K3SM_PROBE_GUARDED_TRIES : K3SM_PROBE_UNGUARDED_TRIES;
    int held = 0;
    if (!shut) {
        held = k3sm_probe_held(type, (const struct sockaddr *)&in4, (socklen_t)sizeof in4, tries,
                               guard < 0, &shut);
    }
    if (!shut && !held) {
        held = k3sm_probe_held(type, (const struct sockaddr *)&in6, (socklen_t)sizeof in6, tries,
                               guard < 0, &shut);
    }
    if (guard >= 0) {
        close(guard);
        k3sm_probe_leave();
    }
    if (locked) {
        (void)pthread_mutex_unlock(&k3sm_probe_mu);
    }

    (void)pthread_sigmask(SIG_SETMASK, &mask, NULL);
    (void)pthread_setcancelstate(cancel, &cancel);
    if (timedout) {
        k3sm_bind_trace("probe guard %s:%d stayed busy: probing without it, no wait for it for %llu ms",
                        k3sm_bind_cfg.podip_s, K3SM_PROBE_GUARD_PORT,
                        (unsigned long long)(K3SM_PROBE_BACKOFF_NS / 1000000u));
    }
    if (shut) {
        k3sm_bind_trace("fd=%d port %u not probed: a fork() of this process is taking too long", fd,
                        port);
    }
    errno = saved;
    return held;
}

/* k3sm_is_loopback6 reports ::1 and ::ffff:127.0.0.0/104. */
static int k3sm_is_loopback6(const struct in6_addr *a) {
    if (IN6_IS_ADDR_LOOPBACK(a)) {
        return 1;
    }
    return IN6_IS_ADDR_V4MAPPED(a) && a->s6_addr[12] == 127;
}

/*
 * k3sm_loopback_rewrite decides the loopback rung for one dial. It returns 1
 * and fills *out / *outlen when the destination is moved to the pod address,
 * and 0 when addr is to be used unchanged. op names the call in the trace.
 */
static int k3sm_loopback_rewrite(int fd, const struct sockaddr *addr, socklen_t len,
                                 struct sockaddr_storage *out, socklen_t *outlen,
                                 const char *op) {
    if (addr == NULL || !k3sm_bind_cfg.enabled) {
        return 0;
    }
    if (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in in;
        memcpy(&in, addr, sizeof in);
        if ((ntohl(in.sin_addr.s_addr) >> 24) != 127) {
            return 0;
        }
        char dbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &in.sin_addr, dbuf, sizeof dbuf);
        unsigned port = (unsigned)ntohs(in.sin_port);
        if (port < K3SM_BIND_MIN_PORT) {
            k3sm_bind_trace("%s fd=%d dst %s:%u -> LOOPBACK-PASSTHROUGH-LOWPORT", op, fd, dbuf, port);
            return 0;
        }
        if (!k3sm_pod_holds_port(fd, port)) {
            k3sm_bind_trace("%s fd=%d dst %s:%u -> LOOPBACK-PASSTHROUGH (no pod socket on %s:%u)", op,
                            fd, dbuf, port, k3sm_bind_cfg.podip_s, port);
            return 0;
        }
        in.sin_addr = k3sm_bind_cfg.podip;
        memset(out, 0, sizeof *out);
        memcpy(out, &in, sizeof in);
        *outlen = (socklen_t)sizeof in;
        k3sm_bind_trace("%s fd=%d dst %s:%u -> LOOPBACK-OWN %s:%u", op, fd, dbuf, port,
                        k3sm_bind_cfg.podip_s, port);
        return 1;
    }
    if (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 in6;
        memcpy(&in6, addr, sizeof in6);
        if (!k3sm_is_loopback6(&in6.sin6_addr)) {
            return 0;
        }
        unsigned port = (unsigned)ntohs(in6.sin6_port);
        if (port < K3SM_BIND_MIN_PORT) {
            k3sm_bind_trace("%s fd=%d dst [loopback6]:%u -> LOOPBACK-PASSTHROUGH-LOWPORT", op, fd, port);
            return 0;
        }
        /* The pod address is v4; a v6-only socket cannot reach ::ffff:<pod ip>,
         * so it keeps its own loopback. A getsockopt failure is "do not touch". */
        int v6only = -1;
        socklen_t olen = (socklen_t)sizeof v6only;
        int saved = errno;
        if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &olen) != 0 || v6only != 0) {
            errno = saved;
            k3sm_bind_trace("%s fd=%d dst [loopback6]:%u -> LOOPBACK-PASSTHROUGH-V6ONLY", op, fd, port);
            return 0;
        }
        errno = saved;
        if (!k3sm_pod_holds_port(fd, port)) {
            k3sm_bind_trace("%s fd=%d dst [loopback6]:%u -> LOOPBACK-PASSTHROUGH (no pod socket on %s:%u)",
                            op, fd, port, k3sm_bind_cfg.podip_s, port);
            return 0;
        }
        memset(&in6.sin6_addr, 0, sizeof in6.sin6_addr);
        in6.sin6_addr.s6_addr[10] = 0xff;
        in6.sin6_addr.s6_addr[11] = 0xff;
        memcpy(&in6.sin6_addr.s6_addr[12], &k3sm_bind_cfg.podip, sizeof k3sm_bind_cfg.podip);
        in6.sin6_scope_id = 0;
        memset(out, 0, sizeof *out);
        memcpy(out, &in6, sizeof in6);
        *outlen = (socklen_t)sizeof in6;
        k3sm_bind_trace("%s fd=%d dst [loopback6]:%u -> LOOPBACK-OWN [::ffff:%s]:%u", op, fd, port,
                        k3sm_bind_cfg.podip_s, port);
        return 1;
    }
    return 0;
}

/*
 * The interposed sendto(), for the loopback rung only: an unconnected datagram
 * to loopback is moved exactly as a connect() would be. Every other call, and
 * a NULL destination (a connected socket), reaches the real sendto() as given.
 */
ssize_t k3sm_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr,
                    socklen_t len) {
    pthread_once(&k3sm_bind_once, k3sm_bind_cfg_init);
    struct sockaddr_storage moved;
    socklen_t movedlen = 0;
    if (k3sm_loopback_rewrite(fd, addr, len, &moved, &movedlen, "sendto")) {
        return sendto(fd, buf, n, flags, (const struct sockaddr *)&moved, movedlen);
    }
    return sendto(fd, buf, n, flags, addr, len);
}

static int k3sm_connect_pinned(int fd, const struct sockaddr *addr, socklen_t len);

/*
 * The interposed connect(): the loopback rung first, then the source-pinning
 * rung on whatever destination results (a moved dial lands on the pod's own
 * address, which is inside the cluster scope, so it is pinned to the pod IP,
 * the address it is dialling).
 */
int k3sm_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    pthread_once(&k3sm_bind_once, k3sm_bind_cfg_init);
    struct sockaddr_storage moved;
    socklen_t movedlen = 0;
    if (k3sm_loopback_rewrite(fd, addr, len, &moved, &movedlen, "connect")) {
        return k3sm_connect_pinned(fd, (const struct sockaddr *)&moved, movedlen);
    }
    return k3sm_connect_pinned(fd, addr, len);
}

/*
 * The source-pinning rung. Every path returns the REAL connect()'s result, and
 * every trace is emitted BEFORE that call, so the caller sees the kernel's errno
 * untouched (a trace after the call would clobber it).
 */
static int k3sm_connect_pinned(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr == NULL) {
        /* A NULL sockaddr is the kernel's EFAULT/EINVAL to report, not ours. */
        return connect(fd, addr, len);
    }

    /* STEP 1 — family + addrlen, before any cast. AF_INET6, AF_UNIX, AF_SYSTEM
     * and a short sockaddr_in all leave here byte-identical. */
    if (addr->sa_family != AF_INET || len < (socklen_t)sizeof(struct sockaddr_in)) {
        k3sm_bind_trace("connect fd=%d family=%d len=%u -> passthrough (not a rewritable shape)",
                        fd, (int)addr->sa_family, (unsigned)len);
        return connect(fd, addr, len);
    }

    /* STEP 2 — the pod identity. Unset or unparseable => transparent passthrough. */
    if (!k3sm_bind_cfg.enabled) {
        k3sm_bind_trace("connect fd=%d -> passthrough (shim disabled)", fd);
        return connect(fd, addr, len);
    }
    if (k3sm_bind_cfg.ncidrs == 0 && k3sm_bind_cfg.nic == 0) {
        k3sm_bind_trace("connect fd=%d -> PASSTHROUGH-NOSCOPE (no cluster CIDRs configured)", fd);
        return connect(fd, addr, len);
    }

    struct sockaddr_in dst;
    memcpy(&dst, addr, sizeof dst);
    char dbuf[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &dst.sin_addr, dbuf, sizeof dbuf);
    unsigned dport = (unsigned)ntohs(dst.sin_port);

    /* STEP 3 — the socket must be unbound. getsockname on a fresh AF_INET socket
     * reports 0.0.0.0:0; anything else (a specific address, or a port the kernel
     * already assigned to an explicit bind — including an explicit port-0 bind,
     * which assigns immediately on Darwin) means the caller already chose. A
     * getsockname FAILURE is treated as "already bound" — the fail-safe
     * direction, since the alternative is a bind that fails and a trace that
     * lies. */
    struct sockaddr_in local;
    socklen_t llen = (socklen_t)sizeof local;
    memset(&local, 0, sizeof local);
    if (getsockname(fd, (struct sockaddr *)&local, &llen) != 0) {
        k3sm_bind_trace("connect fd=%d -> PASSTHROUGH-BOUND (getsockname errno=%d)", fd, errno);
        return connect(fd, addr, len);
    }
    if (llen < (socklen_t)sizeof local || local.sin_family != AF_INET ||
        local.sin_port != 0 || local.sin_addr.s_addr != htonl(INADDR_ANY)) {
        char lbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &local.sin_addr, lbuf, sizeof lbuf);
        k3sm_bind_trace("connect fd=%d already bound %s:%u -> PASSTHROUGH-BOUND", fd, lbuf,
                        (unsigned)ntohs(local.sin_port));
        return connect(fd, addr, len);
    }

    /* STEP 4 — destination scope. An out-of-cluster dial is en0-routed and must
     * NEVER be pinned to a lo0 /32; that is the entire point of the scoping.
     *
     * PRECEDENCE: the interconnect scope is tested FIRST, so a destination
     * inside K3SM_INTERCONNECT_CIDRS gets the interconnect address even if a
     * cluster CIDR also covers it; every other destination is decided by the
     * cluster scope alone. The two ranges cannot overlap today (the cluster
     * CIDRs are never link-local), so the order only fixes what a hand-set
     * overlap would mean: a dial into the cable's range never carries a lo0
     * pod source the peer across the cable cannot route back to. */
    uint32_t dst_h = ntohl(dst.sin_addr.s_addr);
    const struct in_addr *pin = NULL;
    const char *pin_s = NULL;
    const char *verdict = NULL;
    if (k3sm_bind_cfg.nic > 0 && k3sm_addr_in(k3sm_bind_cfg.iccidrs, k3sm_bind_cfg.nic, dst_h)) {
        pin = &k3sm_bind_cfg.icip;
        pin_s = k3sm_bind_cfg.icip_s;
        verdict = "PIN-INTERCONNECT";
    } else if (k3sm_addr_in(k3sm_bind_cfg.cidrs, k3sm_bind_cfg.ncidrs, dst_h)) {
        pin = &k3sm_bind_cfg.podip;
        pin_s = k3sm_bind_cfg.podip_s;
        verdict = "PIN";
    } else {
        k3sm_bind_trace("connect fd=%d dst %s:%u -> PASSTHROUGH-NOTCLUSTER", fd, dbuf, dport);
        return connect(fd, addr, len);
    }

    struct sockaddr_in src;
    memset(&src, 0, sizeof src);
    src.sin_family = AF_INET;
    src.sin_len = (unsigned char)sizeof src;
    src.sin_port = 0;
    src.sin_addr = *pin;
    if (bind(fd, (const struct sockaddr *)&src, (socklen_t)sizeof src) != 0) {
        int perr = errno;
        /*
         * The alias raced away (EADDRNOTAVAIL after a pod teardown), or the
         * ephemeral range is exhausted. A WORKING DIAL BEATS A PINNED FAILURE:
         * fall through to the unpinned connect, which is exactly what the pod
         * would have done before this rung existed. The cost is one connection
         * whose source is the destination's address again — a fidelity loss the
         * trace names, not an outage.
         */
        k3sm_bind_trace("connect fd=%d dst %s:%u -> PIN-FAILED errno=%d, dialling UNPINNED", fd,
                        dbuf, dport, perr);
        if (pin == &k3sm_bind_cfg.icip) {
            k3sm_interconnect_pin_failed(perr);
        }
        return connect(fd, addr, len);
    }
    k3sm_bind_trace("connect fd=%d dst %s:%u -> %s source %s", fd, dbuf, dport, verdict, pin_s);
    return connect(fd, addr, len);
}
