/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief icwmp-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "ICW TS RPC"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "icw_ts.h"

/* The margin over the time the RPC itself takes. */
#define RPC_BASE_MS     15000

te_errno
rpc_icw_netns_enter(rcf_rpc_server *rpcs, const char *addr, int *pid)
{
    tarpc_icw_netns_enter_in  in;
    tarpc_icw_netns_enter_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;

    rcf_rpc_call(rpcs, "icw_netns_enter", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(icw_netns_enter, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_netns_enter, "%s", "%r pid=%d", addr, out.retval,
                 out.pid);
    *pid = out.pid;
    RETVAL_TE_ERRNO(icw_netns_enter, out.retval);
}

te_errno
rpc_icw_acs(rcf_rpc_server *rpcs, const char *addr, unsigned int port,
            const icw_ts_msgs *payloads, unsigned int duration_ms,
            unsigned int max_sessions, icw_ts_msgs *rx, icw_ts_acs_res *res)
{
    tarpc_icw_acs_in  in;
    tarpc_icw_acs_out out;
    bool              call_only = rpcs->op == RCF_RPC_CALL;
    size_t            off = 0;
    size_t            i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    if (payloads != NULL && payloads->n > 0)
    {
        in.data.data_val = payloads->data.ptr;
        in.data.data_len = payloads->data.len;
        in.lens.lens_val = (tarpc_uint *)payloads->lens;
        in.lens.lens_len = payloads->n;
    }
    in.duration_ms = duration_ms;
    in.max_sessions = max_sessions;

    rpcs->timeout = RPC_BASE_MS + duration_ms;
    rcf_rpc_call(rpcs, "icw_acs", &in, &out);
    if (call_only)
    {
        TAPI_RPC_LOG(rpcs, icw_acs, "%s:%u, %zu envelopes, %u ms, %u "
                     "sessions", "started", addr, port,
                     payloads == NULL ? (size_t)0 : payloads->n,
                     duration_ms, max_sessions);
        return RPC_IS_CALL_OK(rpcs) ? 0 : TE_RC(TE_TAPI, TE_ECORRUPTED);
    }
    CHECK_RETVAL_VAR_ERR_COND(icw_acs, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_acs, "%s:%u", "%r sessions=%u posts=%u bodies=%u",
                 addr, port, out.retval, out.sessions, out.posts,
                 out.rx_lens.rx_lens_len);
    if (res != NULL)
    {
        res->sessions = out.sessions;
        res->posts = out.posts;
    }
    for (i = 0; rx != NULL && i < out.rx_lens.rx_lens_len; i++)
    {
        size_t len = out.rx_lens.rx_lens_val[i];

        if (off + len > out.rx_data.rx_data_len)
            break;
        icw_ts_msgs_add(rx, out.rx_data.rx_data_val + off, len);
        off += len;
    }
    RETVAL_TE_ERRNO(icw_acs, out.retval);
}

te_errno
rpc_icw_tcp_burst(rcf_rpc_server *rpcs, const char *addr, unsigned int port,
                  unsigned int count, unsigned int parallel,
                  unsigned int *connected, unsigned int *failed,
                  unsigned int *elapsed_ms)
{
    tarpc_icw_tcp_burst_in  in;
    tarpc_icw_tcp_burst_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    in.count = count;
    in.parallel = parallel;

    /* the agent gives up after 120 s */
    rpcs->timeout = RPC_BASE_MS + 120000;
    rcf_rpc_call(rpcs, "icw_tcp_burst", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(icw_tcp_burst, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_tcp_burst, "%s:%u, %u connections, %u at once",
                 "%r connected=%u failed=%u %u ms", addr, port, count,
                 parallel, out.retval, out.connected, out.failed,
                 out.elapsed_ms);
    *connected = out.connected;
    *failed = out.failed;
    *elapsed_ms = out.elapsed_ms;
    RETVAL_TE_ERRNO(icw_tcp_burst, out.retval);
}

te_errno
rpc_icw_tcp_trickle(rcf_rpc_server *rpcs, const char *addr,
                    unsigned int port, unsigned int period_ms,
                    unsigned int duration_ms, unsigned int *connected,
                    unsigned int *failed)
{
    tarpc_icw_tcp_trickle_in  in;
    tarpc_icw_tcp_trickle_out out;
    bool                      call_only = rpcs->op == RCF_RPC_CALL;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    in.period_ms = period_ms;
    in.duration_ms = duration_ms;

    rpcs->timeout = RPC_BASE_MS + duration_ms;
    rcf_rpc_call(rpcs, "icw_tcp_trickle", &in, &out);
    if (call_only)
        return RPC_IS_CALL_OK(rpcs) ? 0 : TE_RC(TE_TAPI, TE_ECORRUPTED);
    CHECK_RETVAL_VAR_ERR_COND(icw_tcp_trickle, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_tcp_trickle, "%s:%u, one each %u ms for %u ms",
                 "%r connected=%u failed=%u", addr, port, period_ms,
                 duration_ms, out.retval, out.connected, out.failed);
    *connected = out.connected;
    *failed = out.failed;
    RETVAL_TE_ERRNO(icw_tcp_trickle, out.retval);
}

te_errno
rpc_icw_tcp_idle(rcf_rpc_server *rpcs, const char *addr, unsigned int port,
                 unsigned int conns, unsigned int duration_ms,
                 unsigned int *opened, unsigned int *closed)
{
    tarpc_icw_tcp_idle_in  in;
    tarpc_icw_tcp_idle_out out;
    bool                   call_only = rpcs->op == RCF_RPC_CALL;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    in.conns = conns;
    in.duration_ms = duration_ms;

    rpcs->timeout = RPC_BASE_MS + duration_ms;
    rcf_rpc_call(rpcs, "icw_tcp_idle", &in, &out);
    if (call_only)
        return RPC_IS_CALL_OK(rpcs) ? 0 : TE_RC(TE_TAPI, TE_ECORRUPTED);
    CHECK_RETVAL_VAR_ERR_COND(icw_tcp_idle, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_tcp_idle, "%s:%u, %u connections for %u ms",
                 "%r opened=%u closed=%u", addr, port, conns, duration_ms,
                 out.retval, out.opened, out.closed);
    *opened = out.opened;
    *closed = out.closed;
    RETVAL_TE_ERRNO(icw_tcp_idle, out.retval);
}

te_errno
rpc_icw_cr_get(rcf_rpc_server *rpcs, const char *addr, unsigned int port,
               const char *path, const char *user, const char *pass,
               unsigned int timeout_ms, int *status, unsigned int *elapsed_ms,
               int *err)
{
    tarpc_icw_cr_get_in  in;
    tarpc_icw_cr_get_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    in.path = (char *)path;
    in.user = (char *)user;
    in.pass = (char *)pass;
    in.timeout_ms = timeout_ms;

    rpcs->timeout = RPC_BASE_MS + timeout_ms;
    rcf_rpc_call(rpcs, "icw_cr_get", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(icw_cr_get, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_cr_get, "%s:%u%s user '%s'",
                 "%r status=%d %u ms err=%d", addr, port, path, user,
                 out.retval, out.status, out.elapsed_ms, out.err);
    *status = out.status;
    *elapsed_ms = out.elapsed_ms;
    *err = out.err;
    RETVAL_TE_ERRNO(icw_cr_get, out.retval);
}

te_errno
rpc_icw_tarpit(rcf_rpc_server *rpcs, const char *addr, unsigned int port,
               unsigned int duration_ms, unsigned int *accepted,
               unsigned int *first_ms)
{
    tarpc_icw_tarpit_in  in;
    tarpc_icw_tarpit_out out;
    bool                 call_only = rpcs->op == RCF_RPC_CALL;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.addr = (char *)addr;
    in.port = port;
    in.duration_ms = duration_ms;

    rpcs->timeout = RPC_BASE_MS + duration_ms;
    rcf_rpc_call(rpcs, "icw_tarpit", &in, &out);
    if (call_only)
        return RPC_IS_CALL_OK(rpcs) ? 0 : TE_RC(TE_TAPI, TE_ECORRUPTED);
    CHECK_RETVAL_VAR_ERR_COND(icw_tarpit, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_tarpit, "%s:%u for %u ms",
                 "%r accepted=%u first after %u ms", addr, port, duration_ms,
                 out.retval, out.accepted, out.first_ms);
    *accepted = out.accepted;
    *first_ms = out.first_ms;
    RETVAL_TE_ERRNO(icw_tarpit, out.retval);
}

te_errno
rpc_icw_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                    icw_ts_proc_owner **procs, size_t *n)
{
    tarpc_icw_proc_owners_in  in;
    tarpc_icw_proc_owners_out out;
    icw_ts_proc_owner        *res = NULL;
    size_t                    i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));

    rcf_rpc_call(rpcs, "icw_proc_owners", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(icw_proc_owners, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, icw_proc_owners, "", "%r no_proc=%d n=%u",
                 out.retval, out.no_proc, out.procs.procs_len);

    *no_proc = out.no_proc;
    *n = 0;
    if (out.procs.procs_len > 0)
    {
        res = calloc(out.procs.procs_len, sizeof(*res));
        if (res == NULL)
            return TE_RC(TE_TAPI, TE_ENOMEM);
        for (i = 0; i < out.procs.procs_len; i++)
        {
            const tarpc_icw_proc_entry *e = &out.procs.procs_val[i];

            res[i].pid = e->pid;
            res[i].ruid = e->ruid;
            res[i].euid = e->euid;
            res[i].suid = e->suid;
            res[i].fsuid = e->fsuid;
            res[i].rss_kb = e->rss_kb;
            res[i].hwm_kb = e->hwm_kb;
            res[i].cpu_ticks = e->cpu_ticks;
            te_strlcpy(res[i].name, e->name != NULL ? e->name : "",
                       sizeof(res[i].name));
        }
        *n = out.procs.procs_len;
    }
    *procs = res;
    RETVAL_TE_ERRNO(icw_proc_owners, out.retval);
}
