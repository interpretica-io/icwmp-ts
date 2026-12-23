/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief CR: a client without credentials keeps the ACS out (I-2)
 *
 * icwmp_http_server_listen() counts the connections to the CR port before
 * authentication. Past 50 connections in 5 seconds it answers 503 and
 * blocks the port for 5 seconds. The vulnerable build restarts the
 * 5-second block with each blocked connection, so one TCP connect every
 * 4 seconds keeps the block on after one burst, and the ACS cannot reach
 * the CPE.
 *
 * The attacker peer opens 300 connections, 30 at a time, and closes each
 * at once; icwmpd must log "Too many connection requests" (the target).
 * With @p trickle_ms 0 the test waits 7 seconds and the ACS must get 200
 * (the control: the block ends). With @p trickle_ms 4000 the attacker
 * then connects once each 4 seconds for 45 seconds, and the ACS sends a
 * Connection Request 15 and 30 seconds into it: each must get 200.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cr/cr_lockout"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define BURST_N         300
#define BURST_PAR       30
#define TRICKLE_MS      45000
#define CR_MS           10000
#define CHECKS          2
#define CHECK_GAP_MS    15000
/* the block lasts 5 seconds; the control waits a little longer */
#define AFTER_BURST_MS  7000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    trickle_ms;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_seen     blocks;
    unsigned int    connected = 0;
    unsigned int    failed = 0;
    unsigned int    elapsed = 0;
    unsigned int    refused = 0;
    unsigned int    i;
    int             status[CHECKS] = { 0 };
    bool            trickling = false;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(trickle_ms);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The attacker opens %u connections, %u at a time", BURST_N,
              BURST_PAR);
    CHECK_RC(rpc_icw_tcp_burst(ctx.att, ICW_TS_DUT_ADDR, ICW_TS_CR_PORT,
                               BURST_N, BURST_PAR, &connected, &failed,
                               &elapsed));
    icw_ts_seen_read(&ctx.c, ICW_TS_L_CR_BLOCK, 2000, &blocks);
    TEST_ARTIFACT("burst: %u connected, %u failed in %u ms; icwmpd logged "
                  "%u blocks", connected, failed, elapsed, blocks.n);
    if (blocks.n == 0)
        TEST_VERDICT("trace.target-not-reached");

    /* the ACS listens through the checks: an accepted request opens a
     * session, and a session with no ACS would retry into the checks */
    CHECK_RC(icw_ts_acs_start(&ctx, NULL, 0,
                              trickle_ms == 0 ? AFTER_BURST_MS + 30000 :
                                                TRICKLE_MS + 20000));
    if (trickle_ms == 0)
    {
        TEST_STEP("Control: the ACS after the 5-second block");
        te_motivated_msleep(AFTER_BURST_MS, "let the block end");
        CHECK_RC(icw_ts_cr(ctx.acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                           ICW_TS_CR_PASS, CR_MS, &status[0], &elapsed));
        TEST_ARTIFACT("the ACS after the block: status %d", status[0]);
        if (status[0] != 200)
            refused++;
    }
    else
    {
        TEST_STEP("The attacker connects once each %u ms", trickle_ms);
        ctx.att->op = RCF_RPC_CALL;
        CHECK_RC(rpc_icw_tcp_trickle(ctx.att, ICW_TS_DUT_ADDR,
                                     ICW_TS_CR_PORT, trickle_ms, TRICKLE_MS,
                                     &connected, &failed));
        trickling = true;
        for (i = 0; i < CHECKS; i++)
        {
            te_motivated_msleep(CHECK_GAP_MS, "let the attacker go on");
            TEST_SUBSTEP("The ACS sends a Connection Request");
            CHECK_RC(icw_ts_cr(ctx.acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                               ICW_TS_CR_PASS, CR_MS, &status[i], &elapsed));
            TEST_ARTIFACT("the ACS %u s into the trickle: status %d",
                          (i + 1) * CHECK_GAP_MS / 1000, status[i]);
            icw_ts_chart("icwmp-cr", "acs_cr_status",
                         "Status of the CR of the ACS during the trickle",
                         status[i]);
            if (status[i] != 200)
                refused++;
        }
        CHECK_RC(rpc_icw_tcp_trickle(ctx.att, ICW_TS_DUT_ADDR,
                                     ICW_TS_CR_PORT, trickle_ms, TRICKLE_MS,
                                     &connected, &failed));
        trickling = false;
        TEST_ARTIFACT("trickle: %u connected, %u failed", connected, failed);
    }
    CHECK_RC(icw_ts_acs_wait(&ctx, NULL, NULL));

    if (refused > 0 && trickle_ms == 0)
        TEST_VERDICT("the CR port refuses the ACS %u s after a burst of "
                     "connections without credentials",
                     AFTER_BURST_MS / 1000);
    if (refused > 0)
        TEST_VERDICT("the CR port refuses the ACS while a client without "
                     "credentials connects once each %u ms", trickle_ms);

    TEST_STEP("Check the DUT and a session of the ACS");
    if (icw_ts_judge(&ctx, true, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    if (trickling)
        (void)rcf_rpc_server_restart(ctx.att);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
