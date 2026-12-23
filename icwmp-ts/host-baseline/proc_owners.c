/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Host baseline: the owning user of every process of the IUT agent
 *
 * The icw_proc_owners RPC walks /proc on the agent and returns the real,
 * effective, saved and filesystem UIDs of every process, typed. A process
 * whose real and effective UIDs differ runs with privileges its caller does
 * not have; it is a finding unless its name is on the allow-list. A
 * synthetic process table with one such process is the known-bad control.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "host-baseline/proc_owners"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "icw_ts.h"

static bool
allowed(const char *list, const char *name)
{
    size_t len = strlen(name);
    const char *p = list;

    while (p != NULL && *p != '\0')
    {
        if (strncmp(p, name, len) == 0 && (p[len] == ',' || p[len] == '\0'))
            return true;
        p = strchr(p, ',');
        if (p != NULL)
            p++;
    }
    return false;
}

static void
check_procs(const icw_ts_proc_owner *procs, size_t n, const char *allow,
            tapi_kernel_issues *issues, unsigned int *root)
{
    size_t i;

    *root = 0;
    for (i = 0; i < n; i++)
    {
        if (procs[i].euid == 0)
            (*root)++;
        if (procs[i].ruid != procs[i].euid && !allowed(allow, procs[i].name))
            tapi_kernel_issues_add(issues, "proc.setuid", procs[i].name,
                                   "pid %d ruid %u euid %u", procs[i].pid,
                                   procs[i].ruid, procs[i].euid);
    }
}

int
main(int argc, char **argv)
{
    const char         *allow;
    icw_ts_ctx         ctx = { .factory = NULL };
    tapi_kernel_issues  issues;
    te_string           verdict = TE_STRING_INIT;
    icw_ts_proc_owner *procs = NULL;
    icw_ts_proc_owner  fixture[2] = {
        { .pid = 1, .name = "init" },
        { .pid = 2, .ruid = 1000, .euid = 0, .name = "icwmp-ts-control" },
    };
    unsigned int        root = 0;
    size_t              n = 0;
    bool                no_proc = false;

    TEST_START;
    TEST_GET_STRING_PARAM(allow);
    tapi_kernel_issues_init(&issues);
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));

    TEST_STEP("Known-bad control: a process with ruid 1000 and euid 0");
    check_procs(fixture, TE_ARRAY_LEN(fixture), allow, &issues, &root);
    if (tapi_kernel_issues_count(&issues) != 1)
        TEST_FAIL("the process check does not see a setuid process");
    tapi_kernel_issues_free(&issues);
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Read the owners of the processes of agent %s", ctx.iut_ta);
    CHECK_RC(rpc_icw_proc_owners(ctx.iut, &no_proc, &procs, &n));
    if (no_proc)
        TEST_SKIP("the agent has no /proc");
    if (n == 0)
        TEST_FAIL("the agent listed no process");
    check_procs(procs, n, allow, &issues, &root);
    RING("%zu processes, %u with euid 0", n, root);
    icw_ts_chart("icwmp-baseline", "root_processes", "Processes with euid 0",
                  root);

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    free(procs);
    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
