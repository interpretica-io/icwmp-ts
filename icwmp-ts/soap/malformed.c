/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief SOAP: malformed envelopes of the ACS
 *
 * The ACS sends one malformed envelope (@p bad): one that ends inside an
 * element, one with no Body, an unknown RPC, bytes that are not XML,
 * 5000 nested elements, or GetParameterValues with no ParameterNames.
 * icwmpd must answer with a SOAP fault or end the session, with no
 * sanitizer report, and still open the next session. TR-069 A.5 gives
 * fault 9000 for an unknown method.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "soap/malformed"

#include "te_config.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define CR_MS       10000
#define WINDOW_MS   30000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *bad;
    int             kind;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    icw_ts_acs_res  res = { 0 };
    unsigned int    elapsed = 0;
    int             status = 0;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(bad);
    kind = icw_ts_bad_parse(bad);
    if (kind < 0)
        TEST_FAIL("unknown malformed envelope '%s'", bad);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The ACS sends the malformed envelope '%s'", bad);
    icw_ts_env_bad(&tx, kind);
    CHECK_RC(icw_ts_acs_start(&ctx, &tx, 1, WINDOW_MS));
    CHECK_RC(icw_ts_cr(ctx.acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                       ICW_TS_CR_PASS, CR_MS, &status, &elapsed));
    CHECK_RC(icw_ts_acs_wait(&ctx, &rx, &res));
    TEST_ARTIFACT("'%s': %u POSTs, %u sessions, fault %s", bad, res.posts,
                  res.sessions, icw_ts_msgs_has(&rx, "Fault") ? "sent" :
                  "not sent");

    TEST_STEP("Check the DUT");
    /* the ACS hands the envelope out on the second POST of the CPE */
    if (icw_ts_judge(&ctx, res.posts >= 2, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (kind == ICW_TS_BAD_UNKNOWN_RPC &&
        !icw_ts_msgs_has(&rx, "FaultCode"))
        TEST_VERDICT("icwmpd sent no fault for an unknown method");
    TEST_SUCCESS;

cleanup:
    icw_ts_msgs_free(&tx);
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
