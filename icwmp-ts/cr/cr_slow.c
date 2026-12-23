/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief CR: idle connections without credentials hold the CR port (I-3)
 *
 * The CR listener of icwmpd is one thread with a listen backlog of 5. It
 * reads each connection to its end or to the 5-second receive timeout
 * before it accepts the next one. A client that opens connections and
 * sends nothing makes each one cost 5 seconds of the thread.
 *
 * The attacker peer holds @p conns idle connections and opens a new one
 * when the CPE closes one. After 5 seconds the ACS sends a Connection
 * Request with a 20-second limit: it must get 200. One idle connection is
 * the control.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cr/cr_slow"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define IDLE_MS     45000
#define START_MS    5000
#define CR_MS       20000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    conns;
    icw_ts_ctx      ctx = { .factory = NULL };
    unsigned int    opened = 0;
    unsigned int    closed = 0;
    unsigned int    elapsed = 0;
    int             status = 0;
    bool            idling = false;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(conns);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The attacker holds %u idle connections", conns);
    ctx.att->op = RCF_RPC_CALL;
    CHECK_RC(rpc_icw_tcp_idle(ctx.att, ICW_TS_DUT_ADDR, ICW_TS_CR_PORT,
                              conns, IDLE_MS, &opened, &closed));
    idling = true;
    te_motivated_msleep(START_MS, "let the idle connections fill the queue");

    TEST_STEP("The ACS sends a Connection Request");
    CHECK_RC(icw_ts_acs_start(&ctx, NULL, 1, CR_MS + 20000));
    CHECK_RC(icw_ts_cr(ctx.acs_cr, ICW_TS_CR_PATH, ICW_TS_CR_USER,
                       ICW_TS_CR_PASS, CR_MS, &status, &elapsed));
    TEST_ARTIFACT("%u idle connections: the ACS got status %d after %u ms",
                  conns, status, elapsed);
    icw_ts_chart("icwmp-cr", "acs_cr_ms", "Time to the answer of the CR of "
                 "the ACS, ms", elapsed);

    CHECK_RC(rpc_icw_tcp_idle(ctx.att, ICW_TS_DUT_ADDR, ICW_TS_CR_PORT,
                              conns, IDLE_MS, &opened, &closed));
    idling = false;
    CHECK_RC(icw_ts_acs_wait(&ctx, NULL, NULL));
    TEST_ARTIFACT("idle: %u opened, %u closed by the CPE", opened, closed);
    if (closed == 0)
        TEST_VERDICT("trace.target-not-reached");
    if (status != 0 && status != 200)
        TEST_VERDICT("the CR port refuses the ACS with status %d while a "
                     "client holds %u idle connections", status, conns);
    if (status != 200)
        TEST_VERDICT("the CR port gives the ACS no answer within %u s while "
                     "a client holds %u idle connections", CR_MS / 1000,
                     conns);

    TEST_STEP("Check the DUT and a session of the ACS");
    if (icw_ts_judge(&ctx, true, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    if (idling)
        (void)rcf_rpc_server_restart(ctx.att);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
