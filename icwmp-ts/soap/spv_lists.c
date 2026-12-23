/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief SOAP: memory of one SetParameterValues (I-6)
 *
 * load_single_xml_node_data() reads the ParameterList of a
 * SetParameterValues. The nested load already walks every list under the
 * request, and the vulnerable build calls it again for each ParameterList
 * element: N lists of one parameter and a first list of M parameters give
 * N * M entries. The ACS sends one SetParameterValues of @p n_lists lists,
 * the first with @p n_items parameters that do not exist; 1 list is the
 * control. The peak resident memory of icwmpd (VmHWM) must stay under
 * 256 MB, and icwmpd must answer.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "soap/spv_lists"

#include "te_config.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define SESSION_MS  180000
#define HWM_MAX_KB  (256 * 1024)

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    n_lists;
    unsigned int    n_items;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    unsigned int    rss0 = 0;
    unsigned int    hwm0 = 0;
    unsigned int    rss = 0;
    unsigned int    hwm = 0;
    bool            reached;
    te_errno        sess_rc;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n_lists);
    TEST_GET_UINT_PARAM(n_items);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");
    CHECK_RC(icw_ts_mem_kb(&ctx, ICW_TS_COMM, &rss0, &hwm0));

    TEST_STEP("The ACS sends SetParameterValues: %u lists, %u items in the "
              "first", n_lists, n_items);
    icw_ts_env_spv(&tx, n_lists, n_items);
    TEST_ARTIFACT("envelope: %zu bytes", tx.data.len);
    sess_rc = icw_ts_session(&ctx, &tx, SESSION_MS, &rx);
    reached = icw_ts_wait_text(&ctx.c, ICW_TS_L_RPC, "SetParameterValues",
                               1000);
    if (icw_ts_mem_kb(&ctx, ICW_TS_COMM, &rss, &hwm) != 0)
        hwm = 0;
    TEST_ARTIFACT("session %r; icwmpd VmRSS %u -> %u kB, VmHWM %u -> %u kB",
                  sess_rc, rss0, rss, hwm0, hwm);
    icw_ts_chart("icwmp-spv", "hwm_mb", "Peak memory of icwmpd after one "
                 "SetParameterValues, MB", hwm / 1024.0);

    TEST_STEP("Check the DUT");
    if (icw_ts_judge(&ctx, reached, false, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (hwm > HWM_MAX_KB)
        TEST_VERDICT("one SetParameterValues grows icwmpd past %u MB",
                     HWM_MAX_KB / 1024);
    if (!icw_ts_msgs_has(&rx, "Fault") &&
        !icw_ts_msgs_has(&rx, "SetParameterValuesResponse"))
        TEST_VERDICT("icwmpd did not answer the SetParameterValues");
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
