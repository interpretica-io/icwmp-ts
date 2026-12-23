/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the icwmp-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* icw_netns_enter(): move the RPC server into the network namespace
 * that holds the IPv4 address addr on one of its interfaces. The server
 * then acts as a host of that network: the peer containers of the DUT
 * network (decision D-4). The agent keeps its own namespace. */
struct tarpc_icw_netns_enter_in {
    struct tarpc_in_arg common;

    string          addr<>;
};

struct tarpc_icw_netns_enter_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_int       pid;        /* the process whose namespace it took */
};

/* icw_acs(): serve CWMP sessions as an ACS on addr:port over HTTP/1.1.
 * The ACS answers an Inform with an InformResponse and each request of the
 * CPE (GetRPCMethods, TransferComplete, ...) with its response. On an
 * empty POST or an RPC response it sends the next envelope of payloads,
 * then 204, which ends the session. It stops after max_sessions sessions
 * or duration_ms. Every POST body that is not empty comes back. */
struct tarpc_icw_acs_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    uint8_t         data<>;     /* the envelopes, back to back */
    tarpc_uint      lens<>;
    tarpc_uint      duration_ms;
    tarpc_uint      max_sessions;
};

struct tarpc_icw_acs_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      sessions;   /* sessions that ended with 204 */
    tarpc_uint      posts;      /* POST requests, empty ones too */
    uint8_t         rx_data<>;  /* the bodies, back to back */
    tarpc_uint      rx_lens<>;
};

/* icw_tcp_burst(): open count TCP connections to addr:port and close each
 * at once, with up to parallel connections in flight. */
struct tarpc_icw_tcp_burst_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    tarpc_uint      count;
    tarpc_uint      parallel;
};

struct tarpc_icw_tcp_burst_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      connected;
    tarpc_uint      failed;
    tarpc_uint      elapsed_ms;
};

/* icw_tcp_trickle(): open one TCP connection to addr:port and close it at
 * once, every period_ms, for duration_ms. */
struct tarpc_icw_tcp_trickle_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    tarpc_uint      period_ms;
    tarpc_uint      duration_ms;
};

struct tarpc_icw_tcp_trickle_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      connected;
    tarpc_uint      failed;
};

/* icw_tcp_idle(): keep conns TCP connections to addr:port open for
 * duration_ms and send nothing on them. A connection the peer closes is
 * opened again. */
struct tarpc_icw_tcp_idle_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    tarpc_uint      conns;
    tarpc_uint      duration_ms;
};

struct tarpc_icw_tcp_idle_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      opened;     /* connections opened in all */
    tarpc_uint      closed;     /* of them, closed by the peer */
};

/* icw_cr_get(): one Connection Request: GET path from addr:port, and when
 * the CPE answers 401 with a Digest challenge, the GET again with the
 * Digest response for user and pass (RFC 7616, MD5, qop=auth). Empty user
 * sends the first GET only. status is the HTTP status of the last answer,
 * 0 when no answer came within timeout_ms. */
struct tarpc_icw_cr_get_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    string          path<>;
    string          user<>;
    string          pass<>;
    tarpc_uint      timeout_ms;
};

struct tarpc_icw_cr_get_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_int       status;
    tarpc_uint      elapsed_ms;
    tarpc_int       err;        /* errno of a failed connect or read */
};

/* icw_tarpit(): a file server that accepts connections on addr:port and
 * never answers. It keeps them open for duration_ms. */
struct tarpc_icw_tarpit_in {
    struct tarpc_in_arg common;

    string          addr<>;
    tarpc_uint      port;
    tarpc_uint      duration_ms;
};

struct tarpc_icw_tarpit_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_uint      accepted;
    tarpc_uint      first_ms;   /* when the first connection came, from the
                                   start, or 0 */
};

/* icw_proc_owners(): the UIDs and the resident memory of every process,
 * from /proc. */
struct tarpc_icw_proc_entry {
    tarpc_int       pid;
    tarpc_uint      ruid;
    tarpc_uint      euid;
    tarpc_uint      suid;
    tarpc_uint      fsuid;
    tarpc_uint      rss_kb;     /* VmRSS, 0 for a kernel thread */
    tarpc_uint      hwm_kb;     /* VmHWM, the peak of VmRSS */
    uint64_t        cpu_ticks;  /* utime + stime of /proc/<pid>/stat */
    string          name<>;
};

struct tarpc_icw_proc_owners_in {
    struct tarpc_in_arg common;
};

struct tarpc_icw_proc_owners_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      no_proc;    /* the agent has no /proc */
    struct tarpc_icw_proc_entry procs<>;
};

program icw
{
    version ver0
    {
        RPC_DEF(icw_netns_enter)
        RPC_DEF(icw_acs)
        RPC_DEF(icw_tcp_burst)
        RPC_DEF(icw_tcp_trickle)
        RPC_DEF(icw_tcp_idle)
        RPC_DEF(icw_cr_get)
        RPC_DEF(icw_tarpit)
        RPC_DEF(icw_proc_owners)
    } = 1;
} = 59;
