/** @file
 * @brief icwmp-ts: context, the DUT container and its processes, the ACS
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "ICW TS"

#include "te_config.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_string.h"
#include "te_sleep.h"
#include "te_mi_log.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test_log.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_rpc_unistd.h"
#include "tapi_file.h"
#include "icw_ts.h"

/* Nothing is pulled: the images are built in the lab
 * (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* ubusd opens its socket at once; rpcd and the micro-services register
 * in a few seconds, bbfdmd after its services; ASan builds are slower. */
#define UBUSD_UP_MS         1000
#define BBFDM_WAIT_S        60
/* icwmpd waits for bbfdm, reads the data model and runs the boot
 * session: the ASan build needs most of a minute on the lab host. */
#define BOOT_MS             120000
#define POLL_MS             200
/* A session that the ACS starts with a Connection Request. */
#define CR_MS               10000
#define SESSION_MS          60000

/*
 * Sanitizer settings of the DUT processes (decision D-8): a report ends
 * the process, no leak report at exit (the container is removed under
 * it), UBSan reports go on with a stack. stdbuf preloads its library
 * before the ASan runtime, so the link order check is off (D-10).
 */
static const char *san_env[] = {
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:handle_segv=1:"
    "print_cmdline=1:verify_asan_link_order=0",
    "UBSAN_OPTIONS=print_stacktrace=1",
};

/* Lines that any DUT process may print on a fault. */
#define RE_SAN      "ERROR: AddressSanitizer: ([A-Za-z-]+)"
#define RE_ACCESS   "(READ|WRITE) of size [0-9]+"
#define RE_FRAME    "#[0-9]+ 0x[0-9a-f]+ in ([A-Za-z_][A-Za-z_0-9]*)"
#define RE_FORTIFY  "(stack smashing detected|buffer overflow detected|" \
                    "free\\(\\): [a-z ]+|double free[a-z ()]*|"           \
                    "malloc\\(\\): [a-z ]+|corrupted [a-z ]+)"

/* The log lines of icwmpd on its standard output (log_to_console, D-10).
 * The fix branch of the CR limit keeps the start of its warning. */
static const char *cwmp_re[ICW_TS_L_NUM] = {
    [ICW_TS_L_READY] = "(Waiting the next session)",
    [ICW_TS_L_SAN] = RE_SAN,
    [ICW_TS_L_ACCESS] = RE_ACCESS,
    [ICW_TS_L_FRAME] = RE_FRAME,
    [ICW_TS_L_FORTIFY] = RE_FORTIFY,
    [ICW_TS_L_SESSION] = "(Start session)",
    [ICW_TS_L_RPC] = "SOAP RPC message: ([A-Za-z]+)",
    [ICW_TS_L_CR] = "(Connection Request triggering)",
    [ICW_TS_L_CR_BLOCK] = "Too many connection requests ([0-9]+)",
    [ICW_TS_L_DL_START] = "Launch download file ([^ ,]+)",
    [ICW_TS_L_DL_ERROR] = "Error while downloading the file: ([^ ]+)",
    [ICW_TS_L_AUTH_FAIL] = "(Authentication failed[a-z ,]*)",
};

/* The platform processes: a fault there is a fault of the stand, and the
 * judge names it. */
static const char *plat_re[ICW_TS_L_NUM] = {
    [ICW_TS_L_SAN] = RE_SAN,
    [ICW_TS_L_FORTIFY] = RE_FORTIFY,
};

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_ICW_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
icw_ts_ctx_init_iut(icw_ts_ctx *ctx)
{
    te_errno rc;

    memset(ctx, 0, sizeof(*ctx));
    te_strlcpy(ctx->build, "vuln", sizeof(ctx->build));
    te_strlcpy(ctx->san, "plain", sizeof(ctx->san));
    te_snprintf(ctx->image, sizeof(ctx->image), "%s:vuln-plain",
                env_or("ICW_TS_IMAGE", "aob-icwmp-ts"));
    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->factory);
    if (rc != 0)
        ERROR("cannot set up the IUT agent: %r", rc);
    return rc;
}

/* An RPC server of a peer, in the namespace of its container (D-4). */
static te_errno
peer_server(const char *ta, const char *name, const char *addr,
            rcf_rpc_server **rpcs)
{
    int      pid = 0;
    te_errno rc;

    rc = rcf_rpc_server_get(ta, name, NULL, RCF_RPC_SERVER_GET_REUSE, rpcs);
    if (rc == 0)
        rc = rpc_icw_netns_enter(*rpcs, addr, &pid);
    if (rc != 0)
        ERROR("%s on %s cannot act from %s: %r (is the peer container "
              "up? the prologue starts it)", name, ta, addr, rc);
    return rc;
}

te_errno
icw_ts_ctx_init(icw_ts_ctx *ctx, const char *build, const char *san)
{
    te_errno rc;

    if (!one_of(build, "vuln", "fixed") || !one_of(san, "asan", "plain"))
    {
        ERROR("unknown build: '%s' '%s'", build, san);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    rc = icw_ts_ctx_init_iut(ctx);
    if (rc != 0)
        return rc;
    te_strlcpy(ctx->build, build, sizeof(ctx->build));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    te_snprintf(ctx->image, sizeof(ctx->image), "%s:%s-%s",
                env_or("ICW_TS_IMAGE", "aob-icwmp-ts"), build, san);

    rc = role_agent("ACS", ctx->acs_ta, sizeof(ctx->acs_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc == 0)
        rc = peer_server(ctx->acs_ta, "pco_acs", ICW_TS_ACS_ADDR, &ctx->acs);
    if (rc == 0)
        rc = peer_server(ctx->acs_ta, "pco_acs_cr", ICW_TS_ACS_ADDR,
                         &ctx->acs_cr);
    if (rc == 0)
        rc = peer_server(ctx->acs_ta, "pco_acs_file", ICW_TS_ACS_ADDR,
                         &ctx->acs_file);
    if (rc == 0)
        rc = peer_server(ctx->att_ta, "pco_att", ICW_TS_ATT_ADDR, &ctx->att);
    if (rc != 0)
        return rc;
    RING("icwmp-ts: build=%s san=%s image=%s iut=%s acs=%s att=%s",
         build, san, ctx->image, ctx->iut_ta, ctx->acs_ta, ctx->att_ta);
    return 0;
}

static void
proc_stop(icw_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

void
icw_ts_ctx_fini(icw_ts_ctx *ctx)
{
    int i;

    /* an ACS call still running holds its server: a new server takes
     * its place, so the next test starts clean */
    if (ctx->acs_busy && ctx->acs != NULL)
    {
        (void)rcf_rpc_server_restart(ctx->acs);
        ctx->acs_busy = false;
    }
    proc_stop(&ctx->c);
    for (i = ICW_TS_P_NUM - 1; i >= 0; i--)
        proc_stop(&ctx->p[i]);
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
        ctx->dut_root_pid = 0;
    }
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

te_errno
icw_ts_mem_kb(icw_ts_ctx *ctx, const char *name, unsigned int *rss_kb,
              unsigned int *hwm_kb)
{
    icw_ts_proc_owner *procs = NULL;
    size_t             n = 0;
    size_t             i;
    unsigned int       found = 0;
    bool               no_proc = false;
    te_errno           rc;

    *rss_kb = *hwm_kb = 0;
    rc = rpc_icw_proc_owners(ctx->iut, &no_proc, &procs, &n);
    if (rc == 0 && no_proc)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    for (i = 0; rc == 0 && i < n; i++)
    {
        if (strcmp(procs[i].name, name) != 0)
            continue;
        found++;
        *rss_kb = procs[i].rss_kb;
        *hwm_kb = procs[i].hwm_kb;
    }
    free(procs);
    if (rc == 0 && found == 0)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    if (rc == 0 && found > 1)
        rc = TE_RC(TE_TAPI, TE_EEXIST);
    return rc;
}

/*
 * Run one program in the DUT container with an argv array and give its
 * exit status. Only for the ubus CLI, the management interface of the
 * platform (decision D-16). Nothing it prints is parsed.
 */
static te_errno
dut_exec(icw_ts_ctx *ctx, const char **argv, size_t argc, int timeout_ms,
         int *code)
{
    tapi_container_job job = TAPI_CONTAINER_JOB_INIT;
    te_string          out = TE_STRING_INIT;
    te_errno           rc;

    *code = -1;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &job);
    if (rc == 0)
        rc = tapi_container_job_run(&job, timeout_ms, &out, NULL, code);
    (void)tapi_container_job_destroy(&job, 1000);
    /* the TE log format has no precision: cut the output instead */
    if (out.len > 512)
        te_string_cut(&out, out.len - 512);
    RING("DUT: %s %s ... exit %d%s%s", argv[0], argc > 1 ? argv[1] : "",
         *code, out.len > 0 ? ": " : "", te_string_value(&out));
    te_string_free(&out);
    return rc;
}

/* The exit status of the ubus CLI on a timeout (UBUS_STATUS_TIMEOUT). */
#define UBUS_EXIT_TIMEOUT   7

te_errno
icw_ts_ubus(icw_ts_ctx *ctx, const char *obj, const char *method,
            const char *msg, unsigned int wait_s)
{
    const char *argv[7];
    char        wait[16];
    size_t      argc = 0;
    int         code = -1;
    te_errno    rc;

    TE_SPRINTF(wait, "%u", wait_s);
    argv[argc++] = "ubus";
    argv[argc++] = "-t";
    argv[argc++] = wait;
    argv[argc++] = method != NULL ? "call" : "wait_for";
    argv[argc++] = obj;
    if (method != NULL)
        argv[argc++] = method;
    if (msg != NULL)
        argv[argc++] = msg;
    rc = dut_exec(ctx, argv, argc, (int)(wait_s * 1000) + CMD_TIMEOUT_MS,
                  &code);
    if (rc == 0 && code == UBUS_EXIT_TIMEOUT)
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    else if (rc == 0 && code != 0)
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    return rc;
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: the network of the DUT, and the
 * containers left by the prologue or by an aborted run (decision D-5).
 * Nothing it prints is parsed.
 */
static te_errno
docker_cli(icw_ts_ctx *ctx, const char **argv, int *exit_code)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t   st;
    te_errno            rc;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

static te_errno
rm_containers(icw_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "rm", "-f", ICW_TS_DUT, ICW_TS_ACS_HOST,
                         ICW_TS_ATT_HOST, NULL };
    int         code = -1;

    return docker_cli(ctx, rm, &code);
}

/* A peer: a host of the DUT network that only holds a namespace. */
static te_errno
peer_run(icw_ts_ctx *ctx, const char *name, const char *addr)
{
    tapi_container_opt opt = tapi_container_default_opt;
    tapi_container    *peer = NULL;
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *extra[] = { "--log-driver", "none", "--ip", addr };
    te_errno           rc;

    opt.image = ctx->image;
    opt.name = name;
    opt.network = ICW_TS_NET;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    opt.memory = "128m";
    opt.cpus = "1";
    rc = tapi_container_run(ctx->factory, &opt, RUN_TIMEOUT_MS, &peer);
    if (rc != 0)
        ERROR("cannot run the peer %s: %r", name, rc);
    /* the handle is dropped on purpose: the peer outlives the prologue,
     * and the epilogue removes it by name */
    return rc;
}

te_errno
icw_ts_net_ensure(icw_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "network", "rm", ICW_TS_NET, NULL };
    const char *create[] = { "docker", "network", "create", "--internal",
                             "--subnet", ICW_TS_SUBNET,
                             "--gateway", ICW_TS_GATEWAY,
                             "-o", "com.docker.network.bridge.name="
                             ICW_TS_BRIDGE, ICW_TS_NET, NULL };
    int         code = -1;
    te_errno    rc;

    rc = rm_containers(ctx);
    if (rc == 0)
        rc = docker_cli(ctx, rm, &code);
    if (rc == 0)
        rc = docker_cli(ctx, create, &code);
    if (rc == 0 && code != 0)
    {
        ERROR("docker network create %s exited with %d", ICW_TS_NET, code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    if (rc == 0)
        rc = peer_run(ctx, ICW_TS_ACS_HOST, ICW_TS_ACS_ADDR);
    if (rc == 0)
        rc = peer_run(ctx, ICW_TS_ATT_HOST, ICW_TS_ATT_ADDR);
    return rc;
}

te_errno
icw_ts_net_remove(icw_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "network", "rm", ICW_TS_NET, NULL };
    int         code = -1;
    te_errno    rc;

    rc = rm_containers(ctx);
    if (rc == 0)
        rc = docker_cli(ctx, rm, &code);
    return rc;
}

static te_errno
proc_start(icw_ts_ctx *ctx, icw_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &proc->job);
    for (i = 0; rc == 0 && i < ICW_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        /* every pattern with a group extracts its first group */
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s in the DUT: %r", name, rc);
    return rc;
}

te_errno
icw_ts_dut_run(icw_ts_ctx *ctx)
{
    tapi_container_opt opt = tapi_container_default_opt;
    const char        *rm_old[] = { "docker", "rm", "-f", ICW_TS_DUT, NULL };
    const char        *cmd[] = { "sleep", "infinity" };
    /* a DUT that faults in a loop must not fill the disk of the lab with
     * its Docker log: the tests read the processes, not the log */
    const char        *extra[] = { "--log-driver", "none",
                                   "--ip", ICW_TS_DUT_ADDR };
    int                code = -1;
    te_errno           rc;

    /* a DUT container left by an aborted run */
    rc = docker_cli(ctx, rm_old, &code);
    if (rc != 0)
        return rc;

    opt.image = ctx->image;
    opt.name = ICW_TS_DUT;
    opt.network = ICW_TS_NET;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.env = san_env;
    opt.n_env = TE_ARRAY_LEN(san_env);
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    /* the soap/spv_lists control of I-6 grows icwmpd past 1 GB on the
     * vulnerable build: the limit keeps the lab host safe, and the test
     * reads the peak before the limit */
    opt.memory = "2g";
    opt.cpus = "2";
    rc = tapi_container_run(ctx->factory, &opt, RUN_TIMEOUT_MS, &ctx->dut);
    if (rc != 0)
        ERROR("cannot run the DUT container from %s: %r", ctx->image, rc);
    return rc;
}

te_errno
icw_ts_dut_platform(icw_ts_ctx *ctx)
{
    /* not const: tapi_container_job_exec() takes a plain argv */
    static struct {
        const char *name;
        const char *argv[4];
        size_t      argc;
    } plat[ICW_TS_P_NUM] = {
        [ICW_TS_P_UBUSD] = { "ubusd", { "ubusd" }, 1 },
        [ICW_TS_P_RPCD] = { "rpcd", { "rpcd" }, 1 },
        [ICW_TS_P_DM_CORE] = { "dm-service core",
                               { "dm-service", "-m", "core" }, 3 },
        [ICW_TS_P_DM_ICWMP] = { "dm-service icwmp",
                                { "dm-service", "-m", "icwmp" }, 3 },
        [ICW_TS_P_SYSMNGR] = { "sysmngr", { "sysmngr" }, 1 },
        [ICW_TS_P_BBFDMD] = { "bbfdmd", { "bbfdmd" }, 1 },
    };
    unsigned int i;
    te_errno     rc;

    for (i = 0; i < ICW_TS_P_NUM; i++)
    {
        rc = proc_start(ctx, &ctx->p[i], plat[i].name, plat[i].argv,
                        plat[i].argc, plat_re);
        if (rc != 0)
            return rc;
        if (i == ICW_TS_P_UBUSD)
            te_motivated_msleep(UBUSD_UP_MS, "let ubusd open its socket");
    }
    /* bbfdmd publishes its object after it loaded every micro-service of
     * /etc/bbfdm/services */
    rc = icw_ts_ubus(ctx, "bbfdm", NULL, NULL, BBFDM_WAIT_S);
    if (rc == 0)
        rc = icw_ts_ubus(ctx, "network.interface.wan", NULL, NULL, 10);
    if (rc != 0)
        ERROR("the platform of the DUT did not come up: %r", rc);
    return rc;
}

te_errno
icw_ts_cwmp_start(icw_ts_ctx *ctx, int boot_ms)
{
    /* icwmpd logs with puts() and never flushes: on a pipe its lines would
     * come in 4 KB blocks, long after the events (D-10) */
    const char *argv[] = { "stdbuf", "-oL", "icwmpd" };
    te_errno    rc;

    rc = proc_start(ctx, &ctx->c, ICW_TS_COMM, argv, TE_ARRAY_LEN(argv),
                    cwmp_re);
    if (rc != 0)
        return rc;
    if (!icw_ts_wait_line(&ctx->c, ICW_TS_L_READY, boot_ms))
    {
        ERROR("icwmpd did not finish its boot session");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    return 0;
}

te_errno
icw_ts_dut_start(icw_ts_ctx *ctx)
{
    icw_ts_acs_res res = { 0 };
    te_errno       rc;

    rc = icw_ts_dut_run(ctx);
    if (rc == 0)
        rc = icw_ts_dut_platform(ctx);
    if (rc == 0)
        rc = icw_ts_acs_start(ctx, NULL, 1, BOOT_MS);
    if (rc == 0)
        rc = icw_ts_cwmp_start(ctx, BOOT_MS);
    if (rc == 0)
        rc = icw_ts_acs_wait(ctx, NULL, &res);
    if (rc == 0 && res.sessions != 1)
    {
        ERROR("the boot session did not end at the ACS");
        rc = TE_RC(TE_TAPI, TE_EPROTO);
    }
    if (rc == 0)
        RING("DUT up: %s", ctx->image);
    return rc;
}

bool
icw_ts_proc_alive(icw_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

static void
seen_add(icw_ts_seen *seen, const char *text)
{
    char *end = NULL;
    long  v;

    if (seen->n == 0)
        te_strlcpy(seen->first, text, sizeof(seen->first));
    seen->n++;
    v = strtol(text, &end, 10);
    if (end != text && v > seen->max)
        seen->max = v;
}

void
icw_ts_seen_read(icw_ts_proc *proc, icw_ts_line line, int timeout_ms,
                 icw_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    seen->max = -1;
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0)
            seen_add(seen, buf.data.ptr);
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

void
icw_ts_drain(icw_ts_proc *proc, icw_ts_line line)
{
    icw_ts_seen seen;

    icw_ts_seen_read(proc, line, 0, &seen);
}

static int64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

bool
icw_ts_wait_text(icw_ts_proc *proc, icw_ts_line line, const char *what,
                 int timeout_ms)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int64_t           end = now_ms() + timeout_ms;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    /* the clock, not the count of lines, ends the wait */
    while (!got && now_ms() < end)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0)
        {
            if (what == NULL ||
                (buf.data.ptr != NULL && strstr(buf.data.ptr, what) != NULL))
                got = true;
        }
        else if (!tapi_job_is_running(proc->job.job))
        {
            break;
        }
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

bool
icw_ts_wait_line(icw_ts_proc *proc, icw_ts_line line, int timeout_ms)
{
    return icw_ts_wait_text(proc, line, NULL, timeout_ms);
}

void
icw_ts_outcome_get(icw_ts_proc *proc, int timeout_ms, icw_ts_outcome *out)
{
    tapi_job_status_t st;
    icw_ts_seen       seen;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(out, 0, sizeof(*out));
    out->frames = (te_string)TE_STRING_INIT;
    out->exit_code = -1;
    if (proc->job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(proc->job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(proc->job.job);
    /* docker exec gives 128 + signal for a process a signal ended */
    if (!out->running &&
        tapi_job_wait(proc->job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    icw_ts_seen_read(proc, ICW_TS_L_SAN, 500, &seen);
    if (seen.n > 0)
    {
        out->san = true;
        te_strlcpy(out->san_kind, seen.first, sizeof(out->san_kind));
    }
    icw_ts_seen_read(proc, ICW_TS_L_ACCESS, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->access, seen.first, sizeof(out->access));
    icw_ts_seen_read(proc, ICW_TS_L_FORTIFY, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->fortify, seen.first, sizeof(out->fortify));
    while (proc->line[ICW_TS_L_FRAME] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[ICW_TS_L_FRAME]),
                            200, &buf) == 0)
    {
        if (buf.data.len > 0)
            te_string_append(&out->frames, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    RING("%s: running=%d exit=%d san=%s %s fortify='%s' frames:\n%s",
         proc->name, out->running, out->exit_code,
         out->san ? out->san_kind : "-", out->access, out->fortify,
         te_string_value(&out->frames));
}

void
icw_ts_outcome_top_frame(const icw_ts_outcome *out, char *buf, size_t size)
{
    /* frames of libc, of the sanitizer runtime and of the string helpers:
     * the verdict names the first function of the code under test */
    static const char *skip[] = { "mem", "str", "__", "malloc", "free",
                                  "calloc", "realloc", "printf_common",
                                  "MemcmpInterceptor", "icwmp_str",
                                  NULL };
    const char *p = out->frames.ptr;

    snprintf(buf, size, "an unknown function");
    while (p != NULL && *p != '\0')
    {
        const char   *eol = strchr(p, '\n');
        size_t        l = eol != NULL ? (size_t)(eol - p) : strlen(p);
        unsigned int  i;

        for (i = 0; skip[i] != NULL; i++)
        {
            if (strncmp(p, skip[i], strlen(skip[i])) == 0)
                break;
        }
        if (skip[i] == NULL && l > 0)
        {
            snprintf(buf, size, "%.*s", (int)l, p);
            return;
        }
        p = eol != NULL ? eol + 1 : NULL;
    }
}

void
icw_ts_outcome_free(icw_ts_outcome *out)
{
    /* a test zeroes the outcome first: the string may never have been set */
    if (out->frames.ptr != NULL)
        te_string_free(&out->frames);
}

void
icw_ts_outcome_log(const char *who, const icw_ts_outcome *out)
{
    if (out->running && !out->san)
        return;
    TEST_ARTIFACT("%s: exit status %d%s%s%s%s%s%s", who, out->exit_code,
                  out->san ? ", AddressSanitizer " : "",
                  out->san ? out->san_kind : "",
                  out->access[0] != '\0' ? ", " : "", out->access,
                  out->fortify[0] != '\0' ? ", glibc: " : "", out->fortify);
    if (out->frames.len > 0)
        TEST_ARTIFACT("%s: sanitizer stack (function names):\n%s", who,
                      te_string_value(&out->frames));
}

/* ------------------------------------------------------------------ */
/* The ACS and the attacker                                            */
/* ------------------------------------------------------------------ */

te_errno
icw_ts_acs_start(icw_ts_ctx *ctx, const icw_ts_msgs *payloads,
                 unsigned int max_sessions, unsigned int duration_ms)
{
    te_errno rc;

    ctx->acs->op = RCF_RPC_CALL;
    rc = rpc_icw_acs(ctx->acs, ICW_TS_ACS_ADDR, ICW_TS_ACS_PORT, payloads,
                     duration_ms, max_sessions, NULL, NULL);
    if (rc == 0)
    {
        ctx->acs_busy = true;
        ctx->acs_ms = duration_ms;
    }
    else
        ERROR("cannot start the ACS: %r", rc);
    return rc;
}

te_errno
icw_ts_acs_wait(icw_ts_ctx *ctx, icw_ts_msgs *rx, icw_ts_acs_res *res)
{
    icw_ts_acs_res r = { 0 };
    te_errno       rc;

    if (!ctx->acs_busy)
        return TE_RC(TE_TAPI, TE_EINVAL);
    /* the same arguments as the call: rcf_rpc_call() set op to WAIT */
    rc = rpc_icw_acs(ctx->acs, ICW_TS_ACS_ADDR, ICW_TS_ACS_PORT, NULL,
                     ctx->acs_ms, 0, rx, &r);
    ctx->acs_busy = false;
    if (res != NULL)
        *res = r;
    return rc;
}

te_errno
icw_ts_cr(rcf_rpc_server *rpcs, const char *path, const char *user,
          const char *pass, unsigned int timeout_ms, int *status,
          unsigned int *elapsed_ms)
{
    int err = 0;

    return rpc_icw_cr_get(rpcs, ICW_TS_DUT_ADDR, ICW_TS_CR_PORT, path, user,
                          pass, timeout_ms, status, elapsed_ms, &err);
}

te_errno
icw_ts_session(icw_ts_ctx *ctx, const icw_ts_msgs *payloads,
               unsigned int timeout_ms, icw_ts_msgs *rx)
{
    icw_ts_acs_res res = { 0 };
    unsigned int   elapsed = 0;
    int            status = 0;
    te_errno       rc;
    te_errno       rc2;

    rc = icw_ts_acs_start(ctx, payloads, 1, timeout_ms);
    if (rc != 0)
        return rc;
    rc = icw_ts_cr(ctx->acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                   ICW_TS_CR_PASS, CR_MS, &status, &elapsed);
    if (rc == 0 && status != 200)
    {
        ERROR("the Connection Request of the ACS got status %d", status);
        rc = TE_RC(TE_TAPI, TE_EPROTO);
    }
    rc2 = icw_ts_acs_wait(ctx, rx, &res);
    if (rc == 0)
        rc = rc2;
    if (rc == 0 && res.sessions != 1)
    {
        RING("the session did not end with 204 within %u ms", timeout_ms);
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    return rc;
}

bool
icw_ts_serves(icw_ts_ctx *ctx, unsigned int timeout_ms)
{
    icw_ts_msgs rx = ICW_TS_MSGS_INIT;
    bool        ok;

    if (!icw_ts_proc_alive(&ctx->c))
        return false;
    ok = icw_ts_session(ctx, NULL, timeout_ms, &rx) == 0 &&
         icw_ts_msgs_has(&rx, "Inform");
    icw_ts_msgs_free(&rx);
    return ok;
}

/* A fault can come a little after the RPC: icwmpd answers the ACS in the
 * same session and handles some RPCs after it. */
#define SETTLE_MS   3000

static void
fault_text(const char *who, const icw_ts_outcome *out, char *buf,
           size_t size)
{
    char func[128];
    char access[40] = "";

    icw_ts_outcome_top_frame(out, func, sizeof(func));
    /* the filter keeps READ or WRITE: the size changes with the input */
    if (out->access[0] != '\0')
        te_snprintf(access, sizeof(access), " %s", out->access);
    if (out->san)
        te_snprintf(buf, size, "%s ended: AddressSanitizer %s%s in %s", who,
                    out->san_kind, access, func);
    else if (out->fortify[0] != '\0')
        te_snprintf(buf, size, "%s ended: glibc %s", who, out->fortify);
    else
        te_snprintf(buf, size, "%s ended with status %d", who,
                    out->exit_code);
}

bool
icw_ts_judge(icw_ts_ctx *ctx, bool reached, bool check_serves,
             char *verdict, size_t size)
{
    icw_ts_outcome c;
    unsigned int   i;
    bool           fail = true;

    te_motivated_msleep(SETTLE_MS, "let a late fault of the DUT show");
    icw_ts_outcome_get(&ctx->c, 0, &c);
    icw_ts_outcome_log("icwmpd", &c);
    if (!c.running || c.san)
    {
        fault_text("icwmpd", &c, verdict, size);
        icw_ts_outcome_free(&c);
        return true;
    }
    icw_ts_outcome_free(&c);

    for (i = 0; i < ICW_TS_P_NUM; i++)
    {
        if (!icw_ts_proc_alive(&ctx->p[i]))
        {
            te_snprintf(verdict, size, "the platform process %s ended",
                        ctx->p[i].name);
            return true;
        }
    }
    if (!reached)
        te_strlcpy(verdict, "trace.target-not-reached", size);
    else if (check_serves && !icw_ts_serves(ctx, SESSION_MS))
        te_strlcpy(verdict, "icwmpd stops serving: no session for a "
                   "Connection Request of the ACS", size);
    else
        fail = false;
    return fail;
}

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

void
icw_ts_chart(const char *tool, const char *name, const char *title,
             double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
icw_ts_issues_by_dir(const tapi_kernel_issues *src, tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}

te_errno
icw_ts_pid(icw_ts_ctx *ctx, const char *name, int *pid)
{
    icw_ts_proc_owner *procs = NULL;
    size_t             n = 0;
    size_t             i;
    unsigned int       found = 0;
    bool               no_proc = false;
    te_errno           rc;

    *pid = 0;
    rc = rpc_icw_proc_owners(ctx->iut, &no_proc, &procs, &n);
    if (rc == 0 && no_proc)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    for (i = 0; rc == 0 && i < n; i++)
    {
        if (strcmp(procs[i].name, name) != 0)
            continue;
        found++;
        *pid = procs[i].pid;
    }
    free(procs);
    if (rc == 0 && found == 0)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    if (rc == 0 && found > 1)
        rc = TE_RC(TE_TAPI, TE_EEXIST);
    return rc;
}

/*
 * The path of @p path of the DUT on the IUT agent: the root of the DUT
 * container through the /proc entry of its sysmngr (decision D-19). The
 * first call takes the PID while sysmngr runs alone: its tasks fork
 * children of the same name later.
 */
static te_errno
dut_path(icw_ts_ctx *ctx, const char *path, char *buf, size_t len)
{
    te_errno rc;

    if (ctx->dut_root_pid == 0)
    {
        rc = icw_ts_pid(ctx, ICW_TS_SYSMNGR_COMM, &ctx->dut_root_pid);
        if (rc != 0)
            return rc;
    }
    return te_snprintf(buf, len, "/proc/%d/root%s", ctx->dut_root_pid,
                       path);
}

te_errno
icw_ts_dut_write(icw_ts_ctx *ctx, const char *path, const char *data,
                 bool exec)
{
    char     full[PATH_MAX];
    int      fd;
    int      rc_w;
    te_errno rc;

    rc = dut_path(ctx, path, full, sizeof(full));
    if (rc != 0)
        return rc;
    RPC_AWAIT_ERROR(ctx->iut);
    fd = rpc_open(ctx->iut, full, RPC_O_WRONLY | RPC_O_CREAT | RPC_O_TRUNC,
                  exec ? (RPC_S_IRWXU | RPC_S_IRGRP | RPC_S_IXGRP |
                          RPC_S_IROTH | RPC_S_IXOTH)
                       : (RPC_S_IRUSR | RPC_S_IWUSR | RPC_S_IRGRP |
                          RPC_S_IROTH));
    if (fd < 0)
        return RPC_ERRNO(ctx->iut);
    RPC_AWAIT_ERROR(ctx->iut);
    rc_w = rpc_write(ctx->iut, fd, data, strlen(data));
    rpc_close(ctx->iut, fd);
    if (rc_w != (int)strlen(data))
        return TE_RC(TE_TAPI, TE_EIO);
    return 0;
}

te_errno
icw_ts_dut_read(icw_ts_ctx *ctx, const char *path, char **data)
{
    char     full[PATH_MAX];
    te_errno rc;

    *data = NULL;
    rc = dut_path(ctx, path, full, sizeof(full));
    if (rc != 0)
        return rc;
    return tapi_file_read_ta(ctx->iut_ta, full, data);
}

te_errno
icw_ts_dut_stat(icw_ts_ctx *ctx, const char *path, bool *exists,
                unsigned int *uid)
{
    char     full[PATH_MAX];
    rpc_stat st;
    int      fd;
    int      rc_st;
    te_errno rc;

    *exists = false;
    *uid = 0;
    rc = dut_path(ctx, path, full, sizeof(full));
    if (rc != 0)
        return rc;
    memset(&st, 0, sizeof(st));
    /* the agent serves fstat, not stat */
    RPC_AWAIT_ERROR(ctx->iut);
    fd = rpc_open(ctx->iut, full, RPC_O_RDONLY, 0);
    if (fd < 0)
    {
        rc = RPC_ERRNO(ctx->iut);
        return TE_RC_GET_ERROR(rc) == TE_ENOENT ? 0 : rc;
    }
    RPC_AWAIT_ERROR(ctx->iut);
    rc_st = rpc_fstat(ctx->iut, fd, &st);
    if (rc_st != 0)
        rc = RPC_ERRNO(ctx->iut);
    rpc_close(ctx->iut, fd);
    if (rc_st != 0)
        return rc;
    *exists = true;
    *uid = (unsigned int)st.st_uid;
    return 0;
}

te_errno
icw_ts_dut_unlink(icw_ts_ctx *ctx, const char *path)
{
    char     full[PATH_MAX];
    te_errno rc;

    rc = dut_path(ctx, path, full, sizeof(full));
    if (rc != 0)
        return rc;
    RPC_AWAIT_ERROR(ctx->iut);
    if (rpc_unlink(ctx->iut, full) != 0)
        return RPC_ERRNO(ctx->iut);
    return 0;
}
