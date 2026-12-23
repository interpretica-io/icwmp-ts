/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief SOAP: one result per ChangeDUState operation (I-4)
 *
 * TR-069 A.4.1.10: the CPE reports a ChangeDUState with one
 * DUStateChangeComplete whose Results hold one OpResultStruct per
 * operation. The Operations of a ChangeDUState go through the same
 * XML_REC load as the ParameterList of I-6: the vulnerable build reads
 * the list once for each Operations element, so k operations give k * k
 * queued operations and results. The ACS sends one ChangeDUState with
 * @p n_ops install operations; the stand has no software module manager,
 * so each fails, and the count of results must be @p n_ops.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "soap/cdu_ops"

#include "te_config.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define CR_MS       10000
/* the session of the request and the session of the report */
#define WINDOW_MS   90000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    n_ops;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    icw_ts_acs_res  res = { 0 };
    unsigned int    results;
    unsigned int    elapsed = 0;
    int             status = 0;
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n_ops);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The ACS sends ChangeDUState with %u install operations",
              n_ops);
    icw_ts_env_cdu(&tx, n_ops);
    CHECK_RC(icw_ts_acs_start(&ctx, &tx, 2, WINDOW_MS));
    CHECK_RC(icw_ts_cr(ctx.acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                       ICW_TS_CR_PASS, CR_MS, &status, &elapsed));
    CHECK_RC(icw_ts_acs_wait(&ctx, &rx, &res));
    reached = icw_ts_wait_text(&ctx.c, ICW_TS_L_RPC, "ChangeDUState", 1000);

    results = icw_ts_msgs_count(&rx, "OpResultStruct");
    TEST_ARTIFACT("%u operations: %u sessions, DUStateChangeComplete %s, "
                  "%u results", n_ops, res.sessions,
                  icw_ts_msgs_has(&rx, "DUStateChangeComplete") ?
                  "sent" : "not sent", results);
    icw_ts_chart("icwmp-cdu", "results", "Results of one ChangeDUState",
                 results);

    TEST_STEP("Check the DUT");
    if (icw_ts_judge(&ctx, reached, false, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (!icw_ts_msgs_has(&rx, "DUStateChangeComplete"))
        TEST_VERDICT("icwmpd sent no DUStateChangeComplete");
    if (results != n_ops)
        TEST_VERDICT("DUStateChangeComplete holds %s results than "
                     "operations", results > n_ops ? "more" : "fewer");
    if (!icw_ts_serves(&ctx, 60000))
        TEST_VERDICT("icwmpd stops serving: no session for a Connection "
                     "Request of the ACS");
    TEST_SUCCESS;

cleanup:
    icw_ts_msgs_free(&tx);
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
