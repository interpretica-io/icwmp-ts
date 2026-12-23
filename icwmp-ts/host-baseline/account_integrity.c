/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Host baseline: accounts against each other and against the files
 *
 * Read the accounts with tapi_fs_accounts_read(). Two accounts with one
 * user ID, or more than one account with user ID 0, are findings. Files
 * under the roots owned by a user or group with no account are findings
 * of tapi_fs_perm_check(). A fixture with two root accounts is the
 * known-bad control.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "host-baseline/account_integrity"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_fs.h"
#include "tapi_fs_perm.h"
#include "icw_ts.h"

static const char *bad_passwd =
    "root:x:0:0:root:/root:/bin/sh\n"
    "toor:x:0:0:root:/root:/bin/sh\n"
    "a:x:1000:1000::/home/a:/bin/sh\n"
    "b:x:1000:1000::/home/b:/bin/sh\n";

static void
check_accounts(const tapi_fs_accounts *acc, tapi_kernel_issues *issues)
{
    size_t n = te_vec_size(&acc->users);
    size_t i;
    size_t j;
    int    uid0 = 0;

    for (i = 0; i < n; i++)
    {
        const tapi_fs_account *a = te_vec_get(&acc->users, i);

        if (a->uid == 0 && ++uid0 > 1)
            tapi_kernel_issues_add(issues, "account.uid0", a->name,
                                   "another account with user ID 0");
        for (j = 0; j < i; j++)
        {
            const tapi_fs_account *b = te_vec_get(&acc->users, j);

            if (a->uid != 0 && a->uid == b->uid)
                tapi_kernel_issues_add(issues, "account.shared-uid", a->name,
                                       "user ID %u is also %s's", a->uid,
                                       b->name);
        }
    }
}

int
main(int argc, char **argv)
{
    const char        *roots_param;
    icw_ts_ctx        ctx = { .factory = NULL };
    tapi_fs_accounts   fixture;
    tapi_fs_accounts   acc;
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;
    te_vec             entries = TE_VEC_INIT(tapi_fs_entry);
    char              *roots_buf = NULL;
    const char        *roots[16];
    size_t             n_roots = 0;
    char              *tok;
    char              *save = NULL;

    TEST_START;
    TEST_GET_STRING_PARAM(roots_param);
    memset(&fixture, 0, sizeof(fixture));
    memset(&acc, 0, sizeof(acc));
    tapi_kernel_issues_init(&issues);
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));

    TEST_STEP("Known-bad control: two root accounts, one shared user ID");
    CHECK_RC(tapi_fs_accounts_parse(bad_passwd, NULL, &fixture));
    check_accounts(&fixture, &issues);
    if (tapi_kernel_issues_count(&issues) != 2)
        TEST_FAIL("the account check misses findings of the fixture");
    tapi_kernel_issues_free(&issues);
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Read the accounts of agent %s", ctx.iut_ta);
    CHECK_RC(tapi_fs_accounts_read(ctx.factory, &acc));
    if (!acc.present)
        TEST_SKIP("the agent has no /etc/passwd");
    check_accounts(&acc, &issues);

    TEST_STEP("Find files under %s with no owning account", roots_param);
    roots_buf = strdup(roots_param);
    CHECK_NOT_NULL(roots_buf);
    for (tok = strtok_r(roots_buf, ",", &save);
         tok != NULL && n_roots < TE_ARRAY_LEN(roots);
         tok = strtok_r(NULL, ",", &save))
        roots[n_roots++] = tok;
    {
        tapi_fs_walk_opt  wopt = { .roots = roots, .n_roots = n_roots };
        tapi_fs_perm_opt  popt = tapi_fs_perm_default_opt;
        tapi_kernel_issues perm;
        tapi_kernel_issues owners;
        size_t             i;

        CHECK_RC(tapi_fs_walk(ctx.factory, &wopt, &entries));
        popt.accounts = &acc;
        tapi_kernel_issues_init(&perm);
        tapi_kernel_issues_init(&owners);
        CHECK_RC(tapi_fs_perm_check(&entries, &popt, &perm));
        /* only the ownership findings belong to this test */
        for (i = 0; i < tapi_kernel_issues_count(&perm); i++)
        {
            const tapi_kernel_issue *is = te_vec_get(&perm.items, i);

            if (strstr(is->check, "owner") != NULL)
                tapi_kernel_issues_add(&owners, is->check, is->subject, "%s",
                                       is->detail != NULL ? is->detail : "");
        }
        icw_ts_issues_by_dir(&owners, &issues);
        tapi_kernel_issues_free(&owners);
        tapi_kernel_issues_free(&perm);
    }

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    free(roots_buf);
    tapi_fs_entries_free(&entries);
    tapi_fs_accounts_free(&fixture);
    tapi_fs_accounts_free(&acc);
    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
