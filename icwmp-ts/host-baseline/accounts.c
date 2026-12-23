/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Host baseline: /etc/passwd and /etc/shadow of the IUT agent
 *
 * tapi_fs_accounts_audit() reads the account databases on the agent and
 * reduces each account to a posture finding; the hashes never leave the
 * agent. A fixture with a hash in passwd runs through the same audit
 * first, as the known-bad control.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "host-baseline/accounts"

#include "te_config.h"
#include "tapi_test.h"
#include "tapi_fs.h"
#include "tapi_fs_secrets.h"
#include "icw_ts.h"

static const char *bad_passwd =
    "root:x:0:0:root:/root:/bin/sh\n"
    "ctl:$1$abcdefgh$0123456789abcdefghijkl:1001:1001::/home/ctl:/bin/sh\n";

int
main(int argc, char **argv)
{
    icw_ts_ctx        ctx = { .factory = NULL };
    tapi_kernel_issues issues;
    te_string          verdict = TE_STRING_INIT;

    TEST_START;
    tapi_kernel_issues_init(&issues);
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));

    TEST_STEP("Known-bad control: a hash in passwd");
    CHECK_RC(tapi_fs_accounts_audit_parse(bad_passwd, NULL, &issues));
    if (tapi_kernel_issues_count(&issues) == 0)
        TEST_FAIL("the accounts audit does not see a hash in passwd");
    tapi_kernel_issues_free(&issues);
    tapi_kernel_issues_init(&issues);

    TEST_STEP("Audit the accounts of agent %s", ctx.iut_ta);
    CHECK_RC(tapi_fs_accounts_audit(ctx.factory, &issues));
    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    tapi_kernel_issues_free(&issues);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
