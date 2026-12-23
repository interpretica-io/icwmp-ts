/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief CR: a Connection Request needs the credentials of the cwmp config
 *
 * TR-069 3.2.2: the CPE answers a Connection Request only after HTTP
 * Digest authentication with the ConnectionRequestUsername and Password,
 * and then opens a session to the ACS. The test sends one request from
 * the attacker peer with a credential variant; only the good variant may
 * start a session. The ACS listens through the whole window, so a session
 * that a bad request starts shows as an Inform at the ACS. After a bad
 * request, a good request of the ACS must still start a session.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cr/cr_auth"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "icw_ts.h"

#define CR_MS       10000
/* icwmpd opens the session within a second of the request */
#define WINDOW_MS   15000
#define SESSION_MS  60000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *cred;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    icw_ts_acs_res  res = { 0 };
    const char     *path = ICW_TS_CR_PATH;
    const char     *user = ICW_TS_CR_USER;
    const char     *pass = ICW_TS_CR_PASS;
    unsigned int    elapsed = 0;
    int             status = 0;
    bool            good;
    bool            cr_line;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(cred);

    good = strcmp(cred, "good") == 0;
    if (strcmp(cred, "bad_pass") == 0)
        pass = "iopsys1";
    else if (strcmp(cred, "bad_user") == 0)
        user = "admin";
    else if (strcmp(cred, "none") == 0)
        user = "";
    else if (strcmp(cred, "bad_path") == 0)
        path = "/tr69x";
    else if (strcmp(cred, "empty_pass") == 0)
        pass = "";
    else if (!good)
        TEST_FAIL("unknown credential variant '%s'", cred);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");
    icw_ts_drain(&ctx.c, ICW_TS_L_CR);

    TEST_STEP("A Connection Request with the variant '%s'", cred);
    CHECK_RC(icw_ts_acs_start(&ctx, NULL, 1, WINDOW_MS));
    CHECK_RC(icw_ts_cr(good ? ctx.acs_cr : ctx.att, path, user, pass, CR_MS,
                       &status, &elapsed));
    CHECK_RC(icw_ts_acs_wait(&ctx, &rx, &res));
    cr_line = icw_ts_wait_line(&ctx.c, ICW_TS_L_CR, 500);
    TEST_ARTIFACT("variant %s: status %d after %u ms; ACS: %u POSTs, %u "
                  "sessions", cred, status, elapsed, res.posts,
                  res.sessions);

    if (status == 0)
        TEST_VERDICT("the CR listener gave no answer");
    if (good)
    {
        if (status != 200)
            TEST_VERDICT("the CPE refused the credentials of its config: "
                         "status %d", status);
        if (!cr_line || res.sessions != 1 ||
            !icw_ts_msgs_has(&rx, "Inform") ||
            strstr(icw_ts_msgs_str(&rx, 0), "6 CONNECTION REQUEST") == NULL)
            TEST_VERDICT("an accepted Connection Request started no session "
                         "with a CONNECTION REQUEST event");
    }
    else
    {
        if (status == 200)
            TEST_VERDICT("the CPE accepted a Connection Request with bad "
                         "credentials");
        if (cr_line || res.posts > 0)
            TEST_VERDICT("a refused Connection Request started a session");
    }

    TEST_STEP("Check the DUT and a session of the ACS");
    if (icw_ts_judge(&ctx, true, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
