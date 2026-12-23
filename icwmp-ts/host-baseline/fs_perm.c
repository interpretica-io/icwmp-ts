/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Host baseline: permissions of a tree of the IUT agent
 *
 * Walk the roots with tapi_fs_walk() and check them with
 * tapi_fs_perm_check() against the default rules: setuid and setgid
 * programs not on the usual lists, files anyone can write, sensitive
 * paths with wrong modes or owners. A synthetic world-writable entry in
 * /etc is the known-bad control.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "host-baseline/fs_perm"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_fs.h"
#include "tapi_fs_perm.h"
#include "icw_ts.h"

int
main(int argc, char **argv)
{
    const char        *roots_param;
    icw_ts_ctx        ctx = { .factory = NULL };
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;
    te_vec             entries = TE_VEC_INIT(tapi_fs_entry);
    te_vec             fixture = TE_VEC_INIT(tapi_fs_entry);
    tapi_fs_entry      bad;
    char              *roots_buf = NULL;
    const char        *roots[16];
    size_t             n_roots = 0;
    char              *tok;
    char              *save = NULL;

    TEST_START;
    TEST_GET_STRING_PARAM(roots_param);
    tapi_kernel_issues_init(&issues);
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));

    TEST_STEP("Known-bad control: a world-writable file in /etc");
    memset(&bad, 0, sizeof(bad));
    bad.path = strdup("/etc/icwmp-ts-control");
    bad.mode = TAPI_FS_TYPE_REG | 0666;
    TE_VEC_APPEND(&fixture, bad);
    CHECK_RC(tapi_fs_perm_check(&fixture, NULL, &issues));
    if (tapi_kernel_issues_count(&issues) == 0)
        TEST_FAIL("the permission check does not see a world-writable file");
    tapi_kernel_issues_free(&issues);
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Walk %s on agent %s", roots_param, ctx.iut_ta);
    roots_buf = strdup(roots_param);
    CHECK_NOT_NULL(roots_buf);
    for (tok = strtok_r(roots_buf, ",", &save);
         tok != NULL && n_roots < TE_ARRAY_LEN(roots);
         tok = strtok_r(NULL, ",", &save))
        roots[n_roots++] = tok;
    {
        tapi_fs_walk_opt wopt = { .roots = roots, .n_roots = n_roots };

        CHECK_RC(tapi_fs_walk(ctx.factory, &wopt, &entries));
    }
    RING("%u entries under %s", te_vec_size(&entries), roots_param);
    {
        tapi_kernel_issues all;

        tapi_kernel_issues_init(&all);
        CHECK_RC(tapi_fs_perm_check(&entries, NULL, &all));
        icw_ts_chart("icwmp-baseline", "perm_findings", "Permission findings",
                      tapi_kernel_issues_count(&all));
        icw_ts_issues_by_dir(&all, &issues);
        tapi_kernel_issues_free(&all);
    }

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    free(roots_buf);
    tapi_fs_entries_free(&entries);
    tapi_fs_entries_free(&fixture);
    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
