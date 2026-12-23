/** @file
 * @brief icwmp-ts: helpers shared by the tests
 *
 * Three parts:
 *
 * - the context: the Test Agents by role, the build under test, the DUT
 *   container with the processes of a TR-069 CPE (ubusd, rpcd, the bbfdm
 *   micro-services, bbfdmd and icwmpd), and the two peer containers of
 *   the DUT network that the ACS and the attacker act from (decision D-4);
 * - the SOAP envelopes of the ACS, built on the engine (pure logic, no
 *   I/O), see icw_ts_soap.c;
 * - the RPCs of agent/rpcs_icw, see icw_ts_rpc.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef __ICW_TS_H__
#define __ICW_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_dbuf.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Docker network of the DUT and the host side of its bridge (D-4). */
#define ICW_TS_NET          "icwmp-ts"
#define ICW_TS_BRIDGE       "icwts0"
#define ICW_TS_SUBNET       "172.31.77.0/24"
#define ICW_TS_GATEWAY      "172.31.77.1"
/** The DUT and the two peers on the DUT network. */
#define ICW_TS_DUT          "icwmp-ts-dut"
#define ICW_TS_DUT_ADDR     "172.31.77.2"
#define ICW_TS_ACS_HOST     "icwmp-ts-acs"
#define ICW_TS_ACS_ADDR     "172.31.77.3"
#define ICW_TS_ATT_HOST     "icwmp-ts-att"
#define ICW_TS_ATT_ADDR     "172.31.77.4"
/** The ACS URL of the image: http://ICW_TS_ACS_ADDR:7547/ */
#define ICW_TS_ACS_PORT     7547
/** The file server of a Download, on the ACS peer. */
#define ICW_TS_FILE_PORT    8081
/** The Connection Request listener of the test cwmp config. */
#define ICW_TS_CR_PORT      7548
#define ICW_TS_CR_PATH      "/tr69"
#define ICW_TS_CR_USER      "iopsys"
#define ICW_TS_CR_PASS      "iopsys"

/** Lines of the DUT processes the tests read (decision D-10). */
typedef enum icw_ts_line {
    ICW_TS_L_READY = 0,     /**< icwmpd: "Waiting the next session" */
    ICW_TS_L_SAN,           /**< "ERROR: AddressSanitizer: <kind>" */
    ICW_TS_L_ACCESS,        /**< "READ|WRITE of size N" */
    ICW_TS_L_FRAME,         /**< function name of a sanitizer stack frame */
    ICW_TS_L_FORTIFY,       /**< glibc: stack smashing or a heap abort */
    ICW_TS_L_SESSION,       /**< icwmpd: "Start session" */
    ICW_TS_L_RPC,           /**< icwmpd: "SOAP RPC message: <name>" */
    ICW_TS_L_CR,            /**< icwmpd: "Connection Request triggering" */
    ICW_TS_L_CR_BLOCK,      /**< icwmpd: "Too many connection requests" */
    ICW_TS_L_DL_START,      /**< icwmpd: "Launch download file" */
    ICW_TS_L_DL_ERROR,      /**< icwmpd: "Error while downloading" */
    ICW_TS_L_AUTH_FAIL,     /**< icwmpd: "Authentication failed" */
    ICW_TS_L_NUM
} icw_ts_line;

/** A process in the DUT container. */
typedef struct icw_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[ICW_TS_L_NUM];
    char                 name[64];
} icw_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct icw_ts_seen {
    unsigned int n;         /**< lines */
    long         max;       /**< largest number in them, or -1 */
    char         first[128];/**< the first one */
} icw_ts_seen;

/** How a DUT process ended up after a test. */
typedef struct icw_ts_outcome {
    bool        running;
    int         exit_code;      /**< exit status when not running, or -1 */
    bool        san;            /**< a sanitizer report */
    char        san_kind[64];
    char        access[32];     /**< "READ", "WRITE" or "" */
    char        fortify[64];    /**< glibc abort message or "" */
    te_string   frames;         /**< function names, one per line */
} icw_ts_outcome;

/** Processes of the DUT, in the order of the init scripts. */
enum {
    ICW_TS_P_UBUSD = 0,
    ICW_TS_P_RPCD,
    ICW_TS_P_DM_CORE,
    ICW_TS_P_DM_ICWMP,
    ICW_TS_P_SYSMNGR,
    ICW_TS_P_BBFDMD,
    ICW_TS_P_NUM
};

/** Envelopes, back to back, with their lengths. */
typedef struct icw_ts_msgs {
    te_dbuf     data;
    uint32_t   *lens;
    size_t      n;
    size_t      cap;
} icw_ts_msgs;

#define ICW_TS_MSGS_INIT { .data = TE_DBUF_INIT(0) }

/** Results of an icw_acs call. */
typedef struct icw_ts_acs_res {
    unsigned int sessions;  /**< sessions that ended with 204 */
    unsigned int posts;     /**< POST requests, empty ones too */
} icw_ts_acs_res;

/** Test context. */
typedef struct icw_ts_ctx {
    char                iut_ta[64];     /**< runs Docker, as root */
    char                acs_ta[64];     /**< the ACS, as root (setns) */
    char                att_ta[64];     /**< the WAN attacker, as root */
    rcf_rpc_server     *iut;
    rcf_rpc_server     *acs;            /**< the ACS server */
    rcf_rpc_server     *acs_cr;         /**< Connection Requests of the
                                             ACS */
    rcf_rpc_server     *acs_file;       /**< the file server */
    rcf_rpc_server     *att;            /**< TCP clients of the attacker */
    tapi_job_factory_t *factory;        /**< jobs on the IUT agent */
    char                build[8];       /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                image[160];     /**< the image of the build */
    tapi_container     *dut;
    int                 dut_root_pid;   /**< sysmngr of the DUT, whose
                                             /proc root the file helpers
                                             use (D-19) */
    icw_ts_proc         p[ICW_TS_P_NUM];
    icw_ts_proc         c;              /**< icwmpd */
    bool                acs_busy;       /**< an icw_acs call is running */
    unsigned int        acs_ms;         /**< its duration */
} icw_ts_ctx;

/**
 * Resolve the agents by role (TE_ICW_TA_IUT, TE_ICW_TA_ACS,
 * TE_ICW_TA_ATT), create the RPC servers and the job factory, select the
 * build, and move the servers of the ACS and the attacker into the
 * namespaces of their peer containers.
 *
 * @param ctx       Context to fill.
 * @param build     "vuln" (upstream devel) or "fixed" (the fix branches).
 * @param san       "asan" or "plain".
 */
extern te_errno icw_ts_ctx_init(icw_ts_ctx *ctx, const char *build,
                                const char *san);

/**
 * The same without the peers: for the tests that run before the network
 * exists (host-baseline, the prologue).
 */
extern te_errno icw_ts_ctx_init_iut(icw_ts_ctx *ctx);

/** Stop the processes, remove the DUT container, free the factory. */
extern void icw_ts_ctx_fini(icw_ts_ctx *ctx);

/**
 * Create the internal Docker network of the DUT and the two peer
 * containers on it (D-4); remove any left by an aborted run first.
 */
extern te_errno icw_ts_net_ensure(icw_ts_ctx *ctx);

/** Remove the peer containers and the network (epilogue). */
extern te_errno icw_ts_net_remove(icw_ts_ctx *ctx);

/** Run the DUT container of the build without its processes. */
extern te_errno icw_ts_dut_run(icw_ts_ctx *ctx);

/**
 * Start ubusd, rpcd, the bbfdm micro-services and bbfdmd in the DUT
 * container, in the order of the init scripts, and wait for the bbfdm
 * object on ubus.
 */
extern te_errno icw_ts_dut_platform(icw_ts_ctx *ctx);

/**
 * Start icwmpd. It needs the ACS: call icw_ts_acs_start() first, or use
 * icw_ts_dut_start(). Returns when icwmpd waits for the next session.
 *
 * @param boot_ms   How long the boot session may take.
 */
extern te_errno icw_ts_cwmp_start(icw_ts_ctx *ctx, int boot_ms);

/**
 * Run the DUT, start the platform and icwmpd, and serve its boot session
 * with no RPC of the ACS. The DUT is then idle and its CR listener open.
 */
extern te_errno icw_ts_dut_start(icw_ts_ctx *ctx);

/** Read and count the lines of one kind that came within the timeout. */
extern void icw_ts_seen_read(icw_ts_proc *proc, icw_ts_line line,
                             int timeout_ms, icw_ts_seen *seen);

/** Wait for one line of a kind; false when the process ends first. */
extern bool icw_ts_wait_line(icw_ts_proc *proc, icw_ts_line line,
                             int timeout_ms);

/**
 * Wait for a line of a kind whose extracted text contains @p what.
 * Lines of the kind that do not contain it are dropped.
 */
extern bool icw_ts_wait_text(icw_ts_proc *proc, icw_ts_line line,
                             const char *what, int timeout_ms);

/** Drop the lines of a kind that came so far. */
extern void icw_ts_drain(icw_ts_proc *proc, icw_ts_line line);

/** Whether the process still runs. */
extern bool icw_ts_proc_alive(icw_ts_proc *proc);

/** Collect how a process ended up: status, sanitizer report, stack. */
extern void icw_ts_outcome_get(icw_ts_proc *proc, int timeout_ms,
                               icw_ts_outcome *out);

/** The first frame of the stack that belongs to the DUT code. */
extern void icw_ts_outcome_top_frame(const icw_ts_outcome *out, char *buf,
                                     size_t size);

extern void icw_ts_outcome_free(icw_ts_outcome *out);

/** Artifacts of a process that ended: status, report, stack. */
extern void icw_ts_outcome_log(const char *who, const icw_ts_outcome *out);

/* ------------------------------------------------------------------ */
/* Envelopes (icw_ts_soap.c)                                           */
/* ------------------------------------------------------------------ */

extern void icw_ts_msgs_free(icw_ts_msgs *m);

/** Add one envelope. */
extern void icw_ts_msgs_add(icw_ts_msgs *m, const void *data, size_t len);

/** The i-th envelope as a NUL-terminated string (static copy freed by
 *  the next call). */
extern const char *icw_ts_msgs_str(const icw_ts_msgs *m, size_t i);

/** Whether any envelope holds an element named @p name of any prefix. */
extern bool icw_ts_msgs_has(const icw_ts_msgs *m, const char *name);

/** Count of @p name elements in all the envelopes. */
extern unsigned int icw_ts_msgs_count(const icw_ts_msgs *m,
                                      const char *name);

/**
 * Envelope of the ACS with the standard prefixes and @p body inside
 * soap:Body.
 */
extern void icw_ts_env(icw_ts_msgs *m, const char *body);

/**
 * GetRPCMethods in an envelope whose first attribute is not a namespace
 * declaration and has the SOAP namespace URI as its value (I-1). With
 * @p xmlns_first the envelope declares xmlns:soap first, as an ACS does.
 */
extern void icw_ts_env_ns_attr(icw_ts_msgs *m, bool xmlns_first);

/**
 * SetParameterValues with @p n_lists ParameterList elements, the first
 * with @p n_items items of a parameter that does not exist (I-6).
 */
extern void icw_ts_env_spv(icw_ts_msgs *m, unsigned int n_lists,
                           unsigned int n_items);

/**
 * ChangeDUState with @p n_ops InstallOpStruct operations, the flat form
 * icwmp reads (I-4).
 */
extern void icw_ts_env_cdu(icw_ts_msgs *m, unsigned int n_ops);

/** Download of a firmware image from @p url (I-5). */
extern void icw_ts_env_download(icw_ts_msgs *m, const char *url);

/** Malformed envelopes of the soap/malformed test. */
typedef enum icw_ts_bad {
    ICW_TS_BAD_TRUNCATED = 0,   /**< ends inside an element */
    ICW_TS_BAD_NO_BODY,         /**< Envelope with a Header and no Body */
    ICW_TS_BAD_UNKNOWN_RPC,     /**< an RPC name icwmp does not know */
    ICW_TS_BAD_NOT_XML,         /**< binary bytes */
    ICW_TS_BAD_DEEP,            /**< 5000 nested elements in the Body */
    ICW_TS_BAD_EMPTY_RPC,       /**< GetParameterValues with no
                                     ParameterNames */
    ICW_TS_BAD_NUM
} icw_ts_bad;

extern int icw_ts_bad_parse(const char *name);
extern void icw_ts_env_bad(icw_ts_msgs *m, icw_ts_bad bad);

/* ------------------------------------------------------------------ */
/* The ACS and the attacker (icw_ts.c)                                 */
/* ------------------------------------------------------------------ */

/**
 * Start the ACS on its peer: it serves @p payloads (or none) to the next
 * sessions of icwmpd, and stops after @p max_sessions sessions or
 * @p duration_ms. The call returns at once; icw_ts_acs_wait() collects.
 */
extern te_errno icw_ts_acs_start(icw_ts_ctx *ctx,
                                 const icw_ts_msgs *payloads,
                                 unsigned int max_sessions,
                                 unsigned int duration_ms);

/**
 * Wait for the ACS started by icw_ts_acs_start() and take the bodies the
 * CPE posted.
 *
 * @param rx        Where to add the bodies, or NULL.
 * @param res       Sessions that ended with 204 and POSTs, or NULL.
 */
extern te_errno icw_ts_acs_wait(icw_ts_ctx *ctx, icw_ts_msgs *rx,
                                struct icw_ts_acs_res *res);

/**
 * A Connection Request with HTTP Digest from the agent of @p rpcs.
 *
 * @param user      User name, or "" for a GET without credentials.
 * @param status    HTTP status, 0 when no answer came.
 * @param elapsed   Time to the answer.
 */
extern te_errno icw_ts_cr(rcf_rpc_server *rpcs, const char *path,
                          const char *user, const char *pass,
                          unsigned int timeout_ms, int *status,
                          unsigned int *elapsed_ms);

/**
 * One whole session that the ACS starts: the ACS serves @p payloads, the
 * ACS sends a Connection Request, icwmpd opens a session, and the ACS
 * collects what the CPE posted.
 *
 * @param timeout_ms    How long the session may take.
 */
extern te_errno icw_ts_session(icw_ts_ctx *ctx, const icw_ts_msgs *payloads,
                               unsigned int timeout_ms, icw_ts_msgs *rx);

/**
 * Whether the DUT still serves: icwmpd runs and opens a session for a
 * Connection Request of the ACS within @p timeout_ms.
 */
extern bool icw_ts_serves(icw_ts_ctx *ctx, unsigned int timeout_ms);

/**
 * Judge how the DUT ended up after an attack. It reads how icwmpd ended
 * up, names a fault by its sanitizer kind, the access and the first DUT
 * function of the stack, and checks that icwmpd still serves.
 *
 * @param reached   The test saw the line that proves the input reached
 *                  the code under test. When it is false and nothing
 *                  ended, the verdict is trace.target-not-reached.
 * @param check_serves  Check that icwmpd still opens a session.
 * @param verdict   The verdict to fail the test with.
 *
 * @return true when the test must fail with @p verdict.
 */
extern bool icw_ts_judge(icw_ts_ctx *ctx, bool reached, bool check_serves,
                         char *verdict, size_t size);

/**
 * Call @p method of the ubus object @p obj in the DUT with the ubus CLI
 * (decision D-16).
 *
 * @return 0, TE_ETIMEDOUT when no answer came within @p wait_s, or the
 *         error of the run.
 */
extern te_errno icw_ts_ubus(icw_ts_ctx *ctx, const char *obj,
                            const char *method, const char *msg,
                            unsigned int wait_s);

/**
 * Resident memory and its peak of the one process named @p name on the
 * IUT agent (the DUT container shares the process table of the host).
 *
 * @return 0, TE_ENOENT when no such process runs, TE_EEXIST when more
 *         than one runs, or the error of the RPC.
 */
extern te_errno icw_ts_mem_kb(icw_ts_ctx *ctx, const char *name,
                              unsigned int *rss_kb, unsigned int *hwm_kb);

/** Name of the sysmngr process in the process table. */
#define ICW_TS_SYSMNGR_COMM "sysmngr"

/**
 * PID of the one process named @p name on the IUT agent.
 *
 * @return 0, TE_ENOENT when no such process runs, TE_EEXIST when more
 *         than one runs, or the error of the RPC.
 */
extern te_errno icw_ts_pid(icw_ts_ctx *ctx, const char *name, int *pid);

/**
 * Write @p data to the file @p path of the DUT container, as root of the
 * IUT agent, through /proc/<pid of sysmngr>/root (decision D-19). With
 * @p exec the file gets mode 0755, else 0644.
 */
extern te_errno icw_ts_dut_write(icw_ts_ctx *ctx, const char *path,
                                 const char *data, bool exec);

/** Read the file @p path of the DUT container; free @p data. */
extern te_errno icw_ts_dut_read(icw_ts_ctx *ctx, const char *path,
                                char **data);

/**
 * Whether the file @p path of the DUT container exists, and its owner.
 * A missing file is not an error.
 */
extern te_errno icw_ts_dut_stat(icw_ts_ctx *ctx, const char *path,
                                bool *exists, unsigned int *uid);

/** Remove the file @p path of the DUT container. */
extern te_errno icw_ts_dut_unlink(icw_ts_ctx *ctx, const char *path);

/** Name of the icwmpd process in the process table. */
#define ICW_TS_COMM         "icwmpd"

/* ------------------------------------------------------------------ */
/* RPCs of agent/rpcs_icw (icw_ts_rpc.c)                               */
/* ------------------------------------------------------------------ */

extern te_errno rpc_icw_netns_enter(rcf_rpc_server *rpcs, const char *addr,
                                    int *pid);

/**
 * icw_acs. With rpcs->op RCF_RPC_CALL the call returns at once; call it
 * again with the same arguments to wait for the results.
 */
extern te_errno rpc_icw_acs(rcf_rpc_server *rpcs, const char *addr,
                            unsigned int port, const icw_ts_msgs *payloads,
                            unsigned int duration_ms,
                            unsigned int max_sessions, icw_ts_msgs *rx,
                            icw_ts_acs_res *res);

extern te_errno rpc_icw_tcp_burst(rcf_rpc_server *rpcs, const char *addr,
                                  unsigned int port, unsigned int count,
                                  unsigned int parallel,
                                  unsigned int *connected,
                                  unsigned int *failed,
                                  unsigned int *elapsed_ms);

extern te_errno rpc_icw_tcp_trickle(rcf_rpc_server *rpcs, const char *addr,
                                    unsigned int port, unsigned int period_ms,
                                    unsigned int duration_ms,
                                    unsigned int *connected,
                                    unsigned int *failed);

extern te_errno rpc_icw_tcp_idle(rcf_rpc_server *rpcs, const char *addr,
                                 unsigned int port, unsigned int conns,
                                 unsigned int duration_ms,
                                 unsigned int *opened, unsigned int *closed);

extern te_errno rpc_icw_cr_get(rcf_rpc_server *rpcs, const char *addr,
                               unsigned int port, const char *path,
                               const char *user, const char *pass,
                               unsigned int timeout_ms, int *status,
                               unsigned int *elapsed_ms, int *err);

extern te_errno rpc_icw_tarpit(rcf_rpc_server *rpcs, const char *addr,
                               unsigned int port, unsigned int duration_ms,
                               unsigned int *accepted,
                               unsigned int *first_ms);

typedef struct icw_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    unsigned int rss_kb;    /**< VmRSS, 0 for a kernel thread */
    unsigned int hwm_kb;    /**< VmHWM */
    unsigned long cpu_ticks;/**< utime + stime */
    char         name[64];
} icw_ts_proc_owner;

extern te_errno rpc_icw_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                    icw_ts_proc_owner **procs, size_t *n);

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

/** One value on a line graph of the MI log. */
extern void icw_ts_chart(const char *tool, const char *name,
                         const char *title, double value);

/** Group issues by directory (host-baseline). */
extern void icw_ts_issues_by_dir(const tapi_kernel_issues *src,
                                 tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* __ICW_TS_H__ */
