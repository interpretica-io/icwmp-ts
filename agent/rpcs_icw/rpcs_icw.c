/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief icwmp-ts agent RPC library
 *
 * The RPCs of tarpc_icw.x.m4. They run in the RPC server of a Test Agent:
 *
 * - icw_netns_enter moves the RPC server into the network namespace of a
 *   peer container of the DUT network, so that the server acts as a host
 *   of that network (decision D-4);
 * - icw_acs is the ACS of the CPE: an HTTP/1.1 server that answers CWMP
 *   sessions and hands the CPE the envelopes the test built;
 * - icw_cr_get is the Connection Request of an ACS, with HTTP Digest;
 * - icw_tcp_burst, icw_tcp_trickle and icw_tcp_idle are the TCP clients of
 *   a WAN host that has no credentials;
 * - icw_tarpit is a file server that accepts and never answers;
 * - icw_proc_owners reads the UIDs and the memory of every process from
 *   /proc, for the host-baseline group and the memory checks.
 *
 * The engine builds every envelope (lib/icw_ts_soap.c); the agent only
 * moves bytes and keeps what came back.
 */
#define TE_LGR_USER "RPC ICW"

#include "te_config.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <ifaddrs.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include "te_defs.h"
#include "te_errno.h"
#include "rpc_server.h"
#include "agentlib.h"

/* Largest HTTP message the ACS and the CR client keep: the CPE sends a few
 * KB, a DUStateChangeComplete of many results some tens of KB. */
#define HTTP_MAX        (4 * 1024 * 1024)
#define ACS_CLIENTS     8
#define POLL_MS         50

static int64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
sleep_ms(unsigned int ms)
{
    struct timespec ts = { .tv_sec = ms / 1000,
                           .tv_nsec = (long)(ms % 1000) * 1000000 };

    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static int
make_addr(const char *addr, unsigned int port, struct sockaddr_in *sin)
{
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, addr, &sin->sin_addr) == 1 ? 0 : -1;
}

static int
set_nonblock(int s)
{
    int fl = fcntl(s, F_GETFL);

    return fl < 0 ? -1 : fcntl(s, F_SETFL, fl | O_NONBLOCK);
}

/* Start a non-blocking connect; -1 and errno on a failure at once. */
static int
connect_start(const struct sockaddr_in *sin)
{
    int s = socket(AF_INET, SOCK_STREAM, 0);

    if (s < 0)
        return -1;
    if (set_nonblock(s) != 0 ||
        (connect(s, (const struct sockaddr *)sin, sizeof(*sin)) != 0 &&
         errno != EINPROGRESS))
    {
        int e = errno;

        close(s);
        errno = e;
        return -1;
    }
    return s;
}

/* Whether a started connect completed; errno set when it failed. */
static bool
connect_done(int s)
{
    int       err = 0;
    socklen_t len = sizeof(err);

    if (getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) != 0)
        return false;
    errno = err;
    return err == 0;
}

/* A blocking connect with a timeout. */
static int
connect_wait(const struct sockaddr_in *sin, int timeout_ms)
{
    struct pollfd pfd;
    int           s = connect_start(sin);
    int           e;

    if (s < 0)
        return -1;
    pfd.fd = s;
    pfd.events = POLLOUT;
    if (poll(&pfd, 1, timeout_ms) == 1 && connect_done(s))
        return s;
    e = errno != 0 ? errno : ETIMEDOUT;
    close(s);
    errno = e;
    return -1;
}

static int
listen_on(const char *addr, unsigned int port)
{
    struct sockaddr_in sin;
    int                one = 1;
    int                s;

    if (make_addr(addr, port, &sin) != 0)
    {
        errno = EINVAL;
        return -1;
    }
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) != 0 ||
        listen(s, 64) != 0 || set_nonblock(s) != 0)
    {
        int e = errno;

        close(s);
        errno = e;
        return -1;
    }
    return s;
}

static bool
send_all(int s, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    int64_t        end = now_ms() + 10000;

    while (len > 0 && now_ms() < end)
    {
        ssize_t n = send(s, p, len, MSG_NOSIGNAL);

        if (n > 0)
        {
            p += n;
            len -= (size_t)n;
        }
        else if (n < 0 && (errno == EAGAIN || errno == EINTR))
        {
            struct pollfd pfd = { .fd = s, .events = POLLOUT };

            (void)poll(&pfd, 1, 100);
        }
        else
        {
            return false;
        }
    }
    return len == 0;
}

/* ------------------------------------------------------------------ */
/* Network namespaces                                                  */
/* ------------------------------------------------------------------ */

/* Whether the current namespace has addr on an interface. */
static bool
ns_has_addr(const struct in_addr *addr)
{
    struct ifaddrs *ifa = NULL;
    struct ifaddrs *i;
    bool            found = false;

    if (getifaddrs(&ifa) != 0)
        return false;
    for (i = ifa; i != NULL && !found; i = i->ifa_next)
    {
        if (i->ifa_addr != NULL && i->ifa_addr->sa_family == AF_INET &&
            ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr ==
                addr->s_addr)
            found = true;
    }
    freeifaddrs(ifa);
    return found;
}

static te_errno
icw_netns_enter(const char *addr, tarpc_icw_netns_enter_out *out)
{
    struct in_addr a;
    struct dirent *de;
    struct stat    st;
    ino_t          seen[512];
    size_t         n_seen = 0;
    int            home;
    DIR           *d;
    te_errno       rc = TE_RC(TE_RPC, TE_ENOENT);

    if (inet_pton(AF_INET, addr, &a) != 1)
        return TE_RC(TE_RPC, TE_EINVAL);
    if (ns_has_addr(&a))
    {
        out->pid = getpid();
        return 0;
    }
    home = open("/proc/self/ns/net", O_RDONLY);
    if (home < 0)
        return TE_OS_RC(TE_RPC, errno);
    d = opendir("/proc");
    if (d == NULL)
    {
        close(home);
        return TE_OS_RC(TE_RPC, errno);
    }
    while ((de = readdir(d)) != NULL)
    {
        char   path[300];
        size_t k;
        int    fd;

        if (!isdigit((unsigned char)de->d_name[0]))
            continue;
        snprintf(path, sizeof(path), "/proc/%s/ns/net", de->d_name);
        if (stat(path, &st) != 0)
            continue;
        for (k = 0; k < n_seen && seen[k] != st.st_ino; k++)
            ;
        if (k < n_seen)
            continue;
        if (n_seen < TE_ARRAY_LEN(seen))
            seen[n_seen++] = st.st_ino;
        fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;
        if (setns(fd, CLONE_NEWNET) == 0)
        {
            if (ns_has_addr(&a))
            {
                out->pid = atoi(de->d_name);
                close(fd);
                rc = 0;
                break;
            }
            if (setns(home, CLONE_NEWNET) != 0)
            {
                rc = TE_OS_RC(TE_RPC, errno);
                close(fd);
                break;
            }
        }
        close(fd);
    }
    closedir(d);
    close(home);
    return rc;
}

TARPC_FUNC_STATIC(icw_netns_enter, {},
{
    MAKE_CALL(out->retval = func(in->addr, out));
    out->common.errno_changed = false;
})

/* ------------------------------------------------------------------ */
/* A growing byte buffer                                               */
/* ------------------------------------------------------------------ */

typedef struct buf {
    uint8_t *p;
    size_t   len;
    size_t   cap;
} buf;

static bool
buf_add(buf *b, const void *data, size_t len)
{
    if (b->len + len + 1 > b->cap)
    {
        size_t   ncap = b->cap == 0 ? 4096 : b->cap;
        uint8_t *np;

        while (ncap < b->len + len + 1)
            ncap *= 2;
        np = realloc(b->p, ncap);
        if (np == NULL)
            return false;
        b->p = np;
        b->cap = ncap;
    }
    memcpy(b->p + b->len, data, len);
    b->len += len;
    b->p[b->len] = '\0';
    return true;
}

static void
buf_drop(buf *b, size_t n)
{
    memmove(b->p, b->p + n, b->len - n);
    b->len -= n;
    if (b->p != NULL)
        b->p[b->len] = '\0';
}

/* ------------------------------------------------------------------ */
/* HTTP messages                                                       */
/* ------------------------------------------------------------------ */

/* Value of a header in the head (NUL-terminated), copied to val. */
static bool
http_header(const char *head, const char *name, char *val, size_t size)
{
    size_t      nlen = strlen(name);
    const char *p = strstr(head, "\r\n");

    while (p != NULL)
    {
        p += 2;
        if (strncasecmp(p, name, nlen) == 0 && p[nlen] == ':')
        {
            const char *v = p + nlen + 1;
            const char *e = strstr(v, "\r\n");
            size_t      l;

            while (*v == ' ' || *v == '\t')
                v++;
            l = e != NULL ? (size_t)(e - v) : strlen(v);
            if (l >= size)
                l = size - 1;
            memcpy(val, v, l);
            val[l] = '\0';
            return true;
        }
        p = strstr(p, "\r\n");
    }
    return false;
}

/*
 * Whether b holds one whole message: head, then a body by Content-Length
 * or chunked. Gives the head length and the body (decoded into body).
 * -1: malformed or too long.
 */
static int
http_take(buf *b, size_t *msg_len, buf *head, buf *body)
{
    char       *eoh;
    size_t      hlen;
    char        v[64];

    if (b->len == 0)
        return 0;
    eoh = strstr((char *)b->p, "\r\n\r\n");
    if (eoh == NULL)
        return b->len > 65536 ? -1 : 0;
    hlen = (size_t)(eoh - (char *)b->p) + 4;
    head->len = 0;
    if (!buf_add(head, b->p, hlen))
        return -1;
    body->len = 0;

    if (http_header((char *)head->p, "Transfer-Encoding", v, sizeof(v)) &&
        strcasestr(v, "chunked") != NULL)
    {
        size_t pos = hlen;

        for (;;)
        {
            char         *line_end;
            unsigned long n;

            if (pos >= b->len)
                return 0;
            line_end = strstr((char *)b->p + pos, "\r\n");
            if (line_end == NULL)
                return 0;
            n = strtoul((char *)b->p + pos, NULL, 16);
            pos = (size_t)(line_end - (char *)b->p) + 2;
            if (n > HTTP_MAX)
                return -1;
            if (n == 0)
            {
                if (pos + 2 > b->len)
                    return 0;
                *msg_len = pos + 2;
                return 1;
            }
            if (pos + n + 2 > b->len)
                return 0;
            if (!buf_add(body, b->p + pos, n))
                return -1;
            pos += n + 2;
        }
    }
    else
    {
        unsigned long cl = 0;

        if (http_header((char *)head->p, "Content-Length", v, sizeof(v)))
            cl = strtoul(v, NULL, 10);
        if (cl > HTTP_MAX)
            return -1;
        if (b->len < hlen + cl)
            return 0;
        if (cl > 0 && !buf_add(body, b->p + hlen, cl))
            return -1;
        *msg_len = hlen + cl;
        return 1;
    }
}

/* ------------------------------------------------------------------ */
/* The ACS                                                             */
/* ------------------------------------------------------------------ */

#define ENV_HEAD                                                        \
    "<soap:Envelope "                                                   \
    "xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" "         \
    "xmlns:soap-enc=\"http://schemas.xmlsoap.org/soap/encoding/\" "     \
    "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "                   \
    "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "          \
    "xmlns:cwmp=\"urn:dslforum-org:cwmp-1-2\">"                         \
    "<soap:Header><cwmp:ID soap:mustUnderstand=\"1\">%u</cwmp:ID>"      \
    "</soap:Header><soap:Body>%s</soap:Body></soap:Envelope>"

/* The methods of an ACS (TR-069 Amendment 6, A.4.1). */
static const char *acs_methods[] = {
    "GetRPCMethods", "TransferComplete", "AutonomousTransferComplete",
    "DUStateChangeComplete", "AutonomousDUStateChangeComplete", "Kicked",
    "RequestDownload", NULL
};

/* Whether body holds an element <prefix:name> of any prefix. */
static bool
has_element(const char *body, const char *name)
{
    size_t      nlen = strlen(name);
    const char *p = body;

    while ((p = strstr(p, name)) != NULL)
    {
        char after = p[nlen];

        if (p > body && p[-1] == ':' &&
            (after == '>' || after == ' ' || after == '/'))
            return true;
        p += nlen;
    }
    return false;
}

typedef struct acs_client {
    int  fd;
    buf  in;
    bool cont_sent;     /* 100 Continue sent for the message in progress */
} acs_client;

typedef struct acs_state {
    const uint8_t    *data;
    const tarpc_uint *lens;
    size_t            n_payloads;
    size_t            next;         /* next payload */
    size_t            data_off;
    unsigned int      id;
    unsigned int      sessions;
    unsigned int      posts;
    buf               rx;
    tarpc_uint       *rx_lens;
    size_t            rx_n;
    size_t            rx_cap;
} acs_state;

static bool
acs_reply(int fd, int code, const char *text, const void *body, size_t len)
{
    char head[256];
    int  n;

    n = snprintf(head, sizeof(head),
                 "HTTP/1.1 %d %s\r\n"
                 "Content-Type: text/xml; charset=\"utf-8\"\r\n"
                 "Content-Length: %zu\r\n\r\n", code, text, len);
    return send_all(fd, head, (size_t)n) &&
           (len == 0 || send_all(fd, body, len));
}

static bool
acs_reply_env(acs_state *st, int fd, const char *inner)
{
    size_t size = strlen(inner) + 1024;
    char  *env = malloc(size);
    bool   ok;
    int    n;

    if (env == NULL)
        return false;
    n = snprintf(env, size, ENV_HEAD, ++st->id, inner);
    ok = acs_reply(fd, 200, "OK", env, (size_t)n);
    free(env);
    return ok;
}

static bool
acs_keep_body(acs_state *st, const buf *body)
{
    if (body->len == 0)
        return true;
    if (st->rx.len + body->len > HTTP_MAX)
        return true;    /* keep the first bodies only */
    if (st->rx_n == st->rx_cap)
    {
        size_t      ncap = st->rx_cap == 0 ? 16 : st->rx_cap * 2;
        tarpc_uint *np = realloc(st->rx_lens, ncap * sizeof(*np));

        if (np == NULL)
            return false;
        st->rx_lens = np;
        st->rx_cap = ncap;
    }
    if (!buf_add(&st->rx, body->p, body->len))
        return false;
    st->rx_lens[st->rx_n++] = body->len;
    return true;
}

/* Answer one request of the CPE. false: close the connection. */
static bool
acs_handle(acs_state *st, int fd, const buf *head, const buf *body)
{
    const char  *b = body->len > 0 ? (const char *)body->p : "";
    char         inner[1024];
    unsigned int i;

    if (strncmp((const char *)head->p, "POST ", 5) != 0)
        return acs_reply(fd, 405, "Method Not Allowed", NULL, 0) && false;
    st->posts++;
    if (!acs_keep_body(st, body))
        return false;

    if (has_element(b, "Inform"))
        return acs_reply_env(st, fd, "<cwmp:InformResponse><MaxEnvelopes>1"
                             "</MaxEnvelopes></cwmp:InformResponse>");
    for (i = 0; acs_methods[i] != NULL; i++)
    {
        if (!has_element(b, acs_methods[i]))
            continue;
        if (i == 0)
        {
            size_t       off;
            unsigned int k;

            off = (size_t)snprintf(inner, sizeof(inner),
                                   "<cwmp:GetRPCMethodsResponse><MethodList "
                                   "soap-enc:arrayType=\"xsd:string[%zu]\">",
                                   TE_ARRAY_LEN(acs_methods));
            off += (size_t)snprintf(inner + off, sizeof(inner) - off,
                                    "<string>Inform</string>");
            for (k = 0; acs_methods[k] != NULL; k++)
                off += (size_t)snprintf(inner + off, sizeof(inner) - off,
                                        "<string>%s</string>",
                                        acs_methods[k]);
            snprintf(inner + off, sizeof(inner) - off,
                     "</MethodList></cwmp:GetRPCMethodsResponse>");
        }
        else
        {
            snprintf(inner, sizeof(inner), "<cwmp:%sResponse/>",
                     acs_methods[i]);
        }
        return acs_reply_env(st, fd, inner);
    }

    /* an empty POST or the response to an RPC of the ACS */
    if (st->next < st->n_payloads)
    {
        size_t len = st->lens[st->next];
        bool   ok = acs_reply(fd, 200, "OK", st->data + st->data_off, len);

        st->data_off += len;
        st->next++;
        return ok;
    }
    st->sessions++;
    return acs_reply(fd, 204, "No Content", NULL, 0);
}

static te_errno
icw_acs(const char *addr, unsigned int port, const uint8_t *data,
        size_t data_len, const tarpc_uint *lens, size_t n,
        unsigned int duration_ms, unsigned int max_sessions,
        tarpc_icw_acs_out *out)
{
    acs_client  cl[ACS_CLIENTS];
    acs_state   st;
    buf         head = { 0 };
    buf         body = { 0 };
    int64_t     end = now_ms() + duration_ms;
    size_t      total = 0;
    size_t      i;
    int         ls;
    te_errno    rc = 0;

    for (i = 0; i < n; i++)
        total += lens[i];
    if (total > data_len)
        return TE_RC(TE_RPC, TE_EINVAL);

    memset(&st, 0, sizeof(st));
    st.data = data;
    st.lens = lens;
    st.n_payloads = n;
    for (i = 0; i < ACS_CLIENTS; i++)
    {
        cl[i].fd = -1;
        memset(&cl[i].in, 0, sizeof(cl[i].in));
    }

    ls = listen_on(addr, port);
    if (ls < 0)
        return TE_OS_RC(TE_RPC, errno);

    while (now_ms() < end &&
           (max_sessions == 0 || st.sessions < max_sessions))
    {
        struct pollfd pfd[ACS_CLIENTS + 1];
        int           np = 0;
        int           map[ACS_CLIENTS + 1];

        pfd[np].fd = ls;
        pfd[np].events = POLLIN;
        map[np++] = -1;
        for (i = 0; i < ACS_CLIENTS; i++)
        {
            if (cl[i].fd < 0)
                continue;
            pfd[np].fd = cl[i].fd;
            pfd[np].events = POLLIN;
            map[np++] = (int)i;
        }
        if (poll(pfd, (nfds_t)np, POLL_MS) <= 0)
            continue;

        if (pfd[0].revents & POLLIN)
        {
            int fd = accept(ls, NULL, NULL);

            for (i = 0; fd >= 0 && i < ACS_CLIENTS; i++)
            {
                if (cl[i].fd < 0)
                {
                    cl[i].fd = fd;
                    cl[i].in.len = 0;
                    cl[i].cont_sent = false;
                    fd = -1;
                }
            }
            if (fd >= 0)
                close(fd);
        }
        for (int k = 1; k < np; k++)
        {
            acs_client *c = &cl[map[k]];
            uint8_t     tmp[65536];
            ssize_t     got;
            bool        keep = true;

            if (pfd[k].revents == 0)
                continue;
            got = recv(c->fd, tmp, sizeof(tmp), 0);
            if (got <= 0)
            {
                if (got < 0 && (errno == EAGAIN || errno == EINTR))
                    continue;
                keep = false;
            }
            else if (!buf_add(&c->in, tmp, (size_t)got))
            {
                rc = TE_RC(TE_RPC, TE_ENOMEM);
                keep = false;
            }
            while (keep)
            {
                size_t msg_len = 0;
                int    r = http_take(&c->in, &msg_len, &head, &body);

                if (r == 0)
                {
                    char *eoh = c->in.len > 0 ?
                                strstr((char *)c->in.p, "\r\n\r\n") : NULL;
                    char  v[32];

                    /* libcurl waits a second for 100 Continue before it
                     * sends a large body */
                    if (eoh != NULL && !c->cont_sent)
                    {
                        char save = eoh[2];

                        eoh[2] = '\0';
                        if (http_header((char *)c->in.p, "Expect", v,
                                        sizeof(v)) &&
                            strcasestr(v, "100-continue") != NULL)
                        {
                            static const char cont[] =
                                "HTTP/1.1 100 Continue\r\n\r\n";

                            (void)send_all(c->fd, cont, sizeof(cont) - 1);
                            c->cont_sent = true;
                        }
                        eoh[2] = save;
                    }
                    break;
                }
                if (r < 0)
                {
                    keep = false;
                    break;
                }
                buf_drop(&c->in, msg_len);
                c->cont_sent = false;
                keep = acs_handle(&st, c->fd, &head, &body);
            }
            if (!keep)
            {
                close(c->fd);
                c->fd = -1;
                free(c->in.p);
                memset(&c->in, 0, sizeof(c->in));
            }
        }
    }

    for (i = 0; i < ACS_CLIENTS; i++)
    {
        if (cl[i].fd >= 0)
            close(cl[i].fd);
        free(cl[i].in.p);
    }
    close(ls);
    free(head.p);
    free(body.p);
    out->sessions = st.sessions;
    out->posts = st.posts;
    out->rx_data.rx_data_val = st.rx.p;
    out->rx_data.rx_data_len = st.rx.len;
    out->rx_lens.rx_lens_val = st.rx_lens;
    out->rx_lens.rx_lens_len = st.rx_n;
    return rc;
}

TARPC_FUNC_STATIC(icw_acs, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->data.data_val,
                                 in->data.data_len, in->lens.lens_val,
                                 in->lens.lens_len, in->duration_ms,
                                 in->max_sessions, out));
    out->common.errno_changed = false;
})

/* ------------------------------------------------------------------ */
/* TCP clients of a WAN host                                           */
/* ------------------------------------------------------------------ */

static te_errno
icw_tcp_burst(const char *addr, unsigned int port, unsigned int count,
              unsigned int parallel, tarpc_icw_tcp_burst_out *out)
{
    struct sockaddr_in sin;
    struct pollfd     *pfd;
    int64_t            start = now_ms();
    int64_t            end = start + 120000;
    unsigned int       started = 0;
    unsigned int       done = 0;
    unsigned int       i;

    if (make_addr(addr, port, &sin) != 0)
        return TE_RC(TE_RPC, TE_EINVAL);
    if (parallel == 0)
        parallel = 1;
    pfd = calloc(parallel, sizeof(*pfd));
    if (pfd == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);
    for (i = 0; i < parallel; i++)
        pfd[i].fd = -1;

    while (done < count && now_ms() < end)
    {
        for (i = 0; i < parallel && started < count; i++)
        {
            if (pfd[i].fd >= 0)
                continue;
            pfd[i].fd = connect_start(&sin);
            pfd[i].events = POLLOUT;
            started++;
            if (pfd[i].fd < 0)
            {
                out->failed++;
                done++;
            }
        }
        if (poll(pfd, parallel, POLL_MS) <= 0)
            continue;
        for (i = 0; i < parallel; i++)
        {
            if (pfd[i].fd < 0 || pfd[i].revents == 0)
                continue;
            if (connect_done(pfd[i].fd))
                out->connected++;
            else
                out->failed++;
            close(pfd[i].fd);
            pfd[i].fd = -1;
            done++;
        }
    }
    for (i = 0; i < parallel; i++)
    {
        if (pfd[i].fd >= 0)
        {
            close(pfd[i].fd);
            out->failed++;
        }
    }
    free(pfd);
    out->elapsed_ms = (tarpc_uint)(now_ms() - start);
    return 0;
}

TARPC_FUNC_STATIC(icw_tcp_burst, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->count,
                                 in->parallel, out));
    out->common.errno_changed = false;
})

static te_errno
icw_tcp_trickle(const char *addr, unsigned int port, unsigned int period_ms,
                unsigned int duration_ms, tarpc_icw_tcp_trickle_out *out)
{
    struct sockaddr_in sin;
    int64_t            start = now_ms();
    int64_t            next = start;

    if (make_addr(addr, port, &sin) != 0 || period_ms == 0)
        return TE_RC(TE_RPC, TE_EINVAL);
    while (now_ms() < start + duration_ms)
    {
        int64_t t = now_ms();

        if (t < next)
        {
            sleep_ms((unsigned int)(next - t));
            continue;
        }
        {
            int s = connect_wait(&sin, 2000);

            if (s >= 0)
            {
                out->connected++;
                close(s);
            }
            else
            {
                out->failed++;
            }
        }
        next += period_ms;
    }
    return 0;
}

TARPC_FUNC_STATIC(icw_tcp_trickle, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->period_ms,
                                 in->duration_ms, out));
    out->common.errno_changed = false;
})

static te_errno
icw_tcp_idle(const char *addr, unsigned int port, unsigned int conns,
             unsigned int duration_ms, tarpc_icw_tcp_idle_out *out)
{
    struct sockaddr_in sin;
    struct pollfd     *pfd;
    int64_t            end = now_ms() + duration_ms;
    unsigned int       i;
    bool               backoff = false;

    if (make_addr(addr, port, &sin) != 0 || conns == 0)
        return TE_RC(TE_RPC, TE_EINVAL);
    pfd = calloc(conns, sizeof(*pfd));
    if (pfd == NULL)
        return TE_RC(TE_RPC, TE_ENOMEM);
    for (i = 0; i < conns; i++)
        pfd[i].fd = -1;

    while (now_ms() < end)
    {
        for (i = 0; i < conns; i++)
        {
            if (pfd[i].fd >= 0)
                continue;
            pfd[i].fd = connect_start(&sin);
            pfd[i].events = POLLIN;
            if (pfd[i].fd >= 0)
                out->opened++;
        }
        if (poll(pfd, conns, 200) <= 0)
            continue;
        for (i = 0; i < conns; i++)
        {
            uint8_t   tmp[512];
            int       e = 0;
            socklen_t el = sizeof(e);
            ssize_t   n;

            if (pfd[i].fd < 0 || pfd[i].revents == 0)
                continue;
            if (getsockopt(pfd[i].fd, SOL_SOCKET, SO_ERROR, &e, &el) == 0 &&
                e != 0)
            {
                /* refused or reset before it connected: wait a little,
                 * so a closed port does not make a busy loop */
                close(pfd[i].fd);
                pfd[i].fd = -1;
                backoff = true;
                continue;
            }
            n = recv(pfd[i].fd, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR) ||
                (n < 0 && (pfd[i].revents & (POLLHUP | POLLERR)) != 0))
            {
                /* the peer gave up on the connection: open a new one */
                close(pfd[i].fd);
                pfd[i].fd = -1;
                out->closed++;
            }
        }
        if (backoff)
        {
            sleep_ms(100);
            backoff = false;
        }
    }
    for (i = 0; i < conns; i++)
    {
        if (pfd[i].fd >= 0)
            close(pfd[i].fd);
    }
    free(pfd);
    return 0;
}

TARPC_FUNC_STATIC(icw_tcp_idle, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->conns,
                                 in->duration_ms, out));
    out->common.errno_changed = false;
})

/* ------------------------------------------------------------------ */
/* MD5 (RFC 1321), for HTTP Digest                                     */
/* ------------------------------------------------------------------ */

typedef struct md5_ctx {
    uint32_t s[4];
    uint64_t n;
    uint8_t  blk[64];
} md5_ctx;

#define ROL(x, c) (((x) << (c)) | ((x) >> (32 - (c))))

static void
md5_block(md5_ctx *c, const uint8_t *p)
{
    static const uint32_t k[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf,
        0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af,
        0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e,
        0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6,
        0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
        0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
        0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97,
        0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d,
        0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };
    static const uint8_t r[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };
    uint32_t w[16];
    uint32_t a = c->s[0], b = c->s[1], cc = c->s[2], d = c->s[3];
    int      i;

    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
               ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
    for (i = 0; i < 64; i++)
    {
        uint32_t f;
        int      g;
        uint32_t t;

        if (i < 16)
        {
            f = (b & cc) | (~b & d);
            g = i;
        }
        else if (i < 32)
        {
            f = (d & b) | (~d & cc);
            g = (5 * i + 1) % 16;
        }
        else if (i < 48)
        {
            f = b ^ cc ^ d;
            g = (3 * i + 5) % 16;
        }
        else
        {
            f = cc ^ (b | ~d);
            g = (7 * i) % 16;
        }
        t = d;
        d = cc;
        cc = b;
        b = b + ROL(a + f + k[i] + w[g], r[i]);
        a = t;
    }
    c->s[0] += a;
    c->s[1] += b;
    c->s[2] += cc;
    c->s[3] += d;
}

static void
md5_hex(const char *msg, char hex[33])
{
    md5_ctx      c = { { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 },
                       0, { 0 } };
    size_t       len = strlen(msg);
    size_t       i;
    uint8_t      tail[128];
    size_t       tl;
    uint64_t     bits = (uint64_t)len * 8;

    for (i = 0; i + 64 <= len; i += 64)
        md5_block(&c, (const uint8_t *)msg + i);
    tl = len - i;
    memset(tail, 0, sizeof(tail));
    memcpy(tail, msg + i, tl);
    tail[tl] = 0x80;
    tl = tl + 1 + 8 <= 64 ? 64 : 128;
    for (i = 0; i < 8; i++)
        tail[tl - 8 + i] = (uint8_t)(bits >> (8 * i));
    md5_block(&c, tail);
    if (tl == 128)
        md5_block(&c, tail + 64);
    for (i = 0; i < 16; i++)
        snprintf(hex + i * 2, 3, "%02x",
                 (unsigned int)((c.s[i / 4] >> (8 * (i % 4))) & 0xff));
}

/* ------------------------------------------------------------------ */
/* Connection Request                                                  */
/* ------------------------------------------------------------------ */

/* Send one GET and read the answer head; status 0 when none came. */
static int
cr_once(const struct sockaddr_in *sin, const char *host, const char *path,
        const char *auth, int64_t end, buf *head, int *err)
{
    char    req[2048];
    buf     in = { 0 };
    buf     body = { 0 };
    int     status = 0;
    int     s;
    int     n;

    *err = 0;
    head->len = 0;
    s = connect_wait(sin, (int)(end - now_ms() > 0 ? end - now_ms() : 1));
    if (s < 0)
    {
        *err = errno;
        return 0;
    }
    n = snprintf(req, sizeof(req), "GET %s HTTP/1.1\r\nHost: %s\r\n%s%s"
                 "Content-Length: 0\r\n\r\n", path, host,
                 auth != NULL ? auth : "", auth != NULL ? "\r\n" : "");
    if (!send_all(s, req, (size_t)n))
    {
        *err = errno;
        close(s);
        return 0;
    }
    while (now_ms() < end)
    {
        struct pollfd pfd = { .fd = s, .events = POLLIN };
        uint8_t       tmp[4096];
        ssize_t       got;
        size_t        msg_len;

        if (poll(&pfd, 1, POLL_MS) <= 0)
            continue;
        got = recv(s, tmp, sizeof(tmp), 0);
        if (got < 0 && (errno == EAGAIN || errno == EINTR))
            continue;
        if (got > 0 && buf_add(&in, tmp, (size_t)got) &&
            http_take(&in, &msg_len, head, &body) != 1)
            continue;
        if (got <= 0 && in.len == 0)
        {
            *err = got < 0 ? errno : ECONNRESET;
            break;
        }
        if (head->len == 0 && in.len > 0)
        {
            /* the peer closed after a head with no blank line */
            head->len = 0;
            (void)buf_add(head, in.p, in.len);
        }
        if (head->len > 12 && strncmp((char *)head->p, "HTTP/1.", 7) == 0)
            status = atoi((char *)head->p + 9);
        break;
    }
    if (status == 0 && *err == 0)
        *err = ETIMEDOUT;
    close(s);
    free(in.p);
    free(body.p);
    return status;
}

/* Value of a parameter of a Digest challenge. */
static bool
digest_param(const char *ch, const char *name, char *val, size_t size)
{
    size_t      nlen = strlen(name);
    const char *p = ch;

    while ((p = strcasestr(p, name)) != NULL)
    {
        if ((p == ch || p[-1] == ' ' || p[-1] == ',') && p[nlen] == '=')
        {
            const char *v = p + nlen + 1;
            size_t      l = 0;

            if (*v == '"')
            {
                v++;
                while (v[l] != '\0' && v[l] != '"')
                    l++;
            }
            else
            {
                while (v[l] != '\0' && v[l] != ',' && v[l] != ' ')
                    l++;
            }
            if (l >= size)
                return false;
            memcpy(val, v, l);
            val[l] = '\0';
            return true;
        }
        p += nlen;
    }
    return false;
}

static te_errno
icw_cr_get(const char *addr, unsigned int port, const char *path,
           const char *user, const char *pass, unsigned int timeout_ms,
           tarpc_icw_cr_get_out *out)
{
    struct sockaddr_in sin;
    int64_t            start = now_ms();
    int64_t            end = start + timeout_ms;
    buf                head = { 0 };
    char               host[64];
    char               ch[1024];
    char               realm[256] = "";
    char               nonce[256] = "";
    char               opaque[256] = "";
    char               qop[64] = "";
    char               ha1[33], ha2[33], resp[33];
    char               cnonce[17];
    char              *tmp = NULL;
    char              *auth = NULL;
    int                err = 0;
    int                status;

    if (make_addr(addr, port, &sin) != 0)
        return TE_RC(TE_RPC, TE_EINVAL);
    snprintf(host, sizeof(host), "%s:%u", addr, port);

    status = cr_once(&sin, host, path, NULL, end, &head, &err);
    if (status == 401 && user[0] != '\0' &&
        http_header((char *)head.p, "WWW-Authenticate", ch, sizeof(ch)) &&
        strncasecmp(ch, "Digest", 6) == 0 &&
        digest_param(ch, "realm", realm, sizeof(realm)) &&
        digest_param(ch, "nonce", nonce, sizeof(nonce)))
    {
        bool qop_auth;

        (void)digest_param(ch, "opaque", opaque, sizeof(opaque));
        (void)digest_param(ch, "qop", qop, sizeof(qop));
        qop_auth = strstr(qop, "auth") != NULL;
        snprintf(cnonce, sizeof(cnonce), "%08lx%08lx",
                 (unsigned long)now_ms() & 0xffffffffUL,
                 (unsigned long)getpid());
        if (asprintf(&tmp, "%s:%s:%s", user, realm, pass) < 0)
            return TE_RC(TE_RPC, TE_ENOMEM);
        md5_hex(tmp, ha1);
        free(tmp);
        if (asprintf(&tmp, "GET:%s", path) < 0)
            return TE_RC(TE_RPC, TE_ENOMEM);
        md5_hex(tmp, ha2);
        free(tmp);
        if (qop_auth)
            err = asprintf(&tmp, "%s:%s:00000001:%s:auth:%s", ha1, nonce,
                           cnonce, ha2);
        else
            err = asprintf(&tmp, "%s:%s:%s", ha1, nonce, ha2);
        if (err < 0)
            return TE_RC(TE_RPC, TE_ENOMEM);
        md5_hex(tmp, resp);
        free(tmp);
        if (asprintf(&auth, "Authorization: Digest username=\"%s\", "
                     "realm=\"%s\", nonce=\"%s\", uri=\"%s\", "
                     "response=\"%s\", algorithm=MD5%s%s%s%s%s%s",
                     user, realm, nonce, path, resp,
                     qop_auth ? ", qop=auth, nc=00000001, cnonce=\"" : "",
                     qop_auth ? cnonce : "", qop_auth ? "\"" : "",
                     opaque[0] != '\0' ? ", opaque=\"" : "", opaque,
                     opaque[0] != '\0' ? "\"" : "") < 0)
            return TE_RC(TE_RPC, TE_ENOMEM);
        status = cr_once(&sin, host, path, auth, end, &head, &err);
        free(auth);
    }
    free(head.p);
    out->status = status;
    out->err = status == 0 ? err : 0;
    out->elapsed_ms = (tarpc_uint)(now_ms() - start);
    return 0;
}

TARPC_FUNC_STATIC(icw_cr_get, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->path, in->user,
                                 in->pass, in->timeout_ms, out));
    out->common.errno_changed = false;
})

/* ------------------------------------------------------------------ */
/* A file server that never answers                                    */
/* ------------------------------------------------------------------ */

static te_errno
icw_tarpit(const char *addr, unsigned int port, unsigned int duration_ms,
           tarpc_icw_tarpit_out *out)
{
    int     held[256];
    size_t  n = 0;
    size_t  i;
    int64_t start = now_ms();
    int     ls = listen_on(addr, port);

    if (ls < 0)
        return TE_OS_RC(TE_RPC, errno);
    while (now_ms() < start + duration_ms)
    {
        struct pollfd pfd = { .fd = ls, .events = POLLIN };
        int           fd;

        if (poll(&pfd, 1, POLL_MS) <= 0)
            continue;
        fd = accept(ls, NULL, NULL);
        if (fd < 0)
            continue;
        if (out->accepted == 0)
            out->first_ms = (tarpc_uint)(now_ms() - start);
        out->accepted++;
        if (n < TE_ARRAY_LEN(held))
            held[n++] = fd;
        else
            close(fd);
    }
    for (i = 0; i < n; i++)
        close(held[i]);
    close(ls);
    return 0;
}

TARPC_FUNC_STATIC(icw_tarpit, {},
{
    MAKE_CALL(out->retval = func(in->addr, in->port, in->duration_ms, out));
    out->common.errno_changed = false;
})

/* ------------------------------------------------------------------ */
/* Processes                                                           */
/* ------------------------------------------------------------------ */

static bool
read_status(const char *pid_dir, tarpc_icw_proc_entry *e)
{
    char  path[64];
    char  line[256];
    FILE *f;
    bool  have_uid = false;

    snprintf(path, sizeof(path), "/proc/%s/status", pid_dir);
    f = fopen(path, "r");
    if (f == NULL)
        return false;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        if (strncmp(line, "Name:", 5) == 0)
        {
            char *s = line + 5;
            char *nl;

            while (*s == ' ' || *s == '\t')
                s++;
            nl = strchr(s, '\n');
            if (nl != NULL)
                *nl = '\0';
            free(e->name);
            e->name = strdup(s);
        }
        else if (strncmp(line, "VmRSS:", 6) == 0)
        {
            unsigned int kb;

            if (sscanf(line + 6, "%u", &kb) == 1)
                e->rss_kb = kb;
        }
        else if (strncmp(line, "VmHWM:", 6) == 0)
        {
            unsigned int kb;

            if (sscanf(line + 6, "%u", &kb) == 1)
                e->hwm_kb = kb;
        }
        else if (strncmp(line, "Uid:", 4) == 0)
        {
            unsigned int r, eu, s, fs;

            if (sscanf(line + 4, "%u %u %u %u", &r, &eu, &s, &fs) == 4)
            {
                e->ruid = r;
                e->euid = eu;
                e->suid = s;
                e->fsuid = fs;
                have_uid = true;
            }
        }
    }
    fclose(f);

    /* utime and stime: fields 14 and 15, after the ")" of the name */
    snprintf(path, sizeof(path), "/proc/%s/stat", pid_dir);
    f = fopen(path, "r");
    if (f != NULL)
    {
        if (fgets(line, sizeof(line), f) != NULL)
        {
            char              *p = strrchr(line, ')');
            unsigned long long ut;
            unsigned long long st;

            if (p != NULL &&
                sscanf(p + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u "
                       "%llu %llu", &ut, &st) == 2)
                e->cpu_ticks = ut + st;
        }
        fclose(f);
    }
    return have_uid && e->name != NULL;
}

static te_errno
icw_proc_owners(tarpc_icw_proc_owners_out *out)
{
    tarpc_icw_proc_entry *procs = NULL;
    size_t                n = 0;
    size_t                cap = 0;
    struct dirent        *de;
    DIR                  *d;

    d = opendir("/proc");
    if (d == NULL)
    {
        out->no_proc = true;
        return 0;
    }
    while ((de = readdir(d)) != NULL)
    {
        tarpc_icw_proc_entry e;
        const char          *c;

        for (c = de->d_name; *c != '\0' && isdigit((unsigned char)*c); c++)
            ;
        if (*c != '\0' || de->d_name[0] == '\0')
            continue;

        memset(&e, 0, sizeof(e));
        e.pid = atoi(de->d_name);
        /* a process that exits during the walk is not an error */
        if (!read_status(de->d_name, &e))
        {
            free(e.name);
            continue;
        }
        if (n == cap)
        {
            size_t                ncap = cap == 0 ? 256 : cap * 2;
            tarpc_icw_proc_entry *np = realloc(procs, ncap * sizeof(*np));

            if (np == NULL)
            {
                free(e.name);
                closedir(d);
                out->procs.procs_val = procs;
                out->procs.procs_len = n;
                return TE_RC(TE_RPC, TE_ENOMEM);
            }
            procs = np;
            cap = ncap;
        }
        procs[n++] = e;
    }
    closedir(d);
    out->procs.procs_val = procs;
    out->procs.procs_len = n;
    return 0;
}

TARPC_FUNC_STATIC(icw_proc_owners, {},
{
    UNUSED(in);
    MAKE_CALL(out->retval = func(out));
    out->common.errno_changed = false;
})
