/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief icwmp-ts suite prologue
 *
 * Check that Docker answers on the IUT agent, make the DUT network and
 * its two peer containers (decision D-4), then check the agent topology:
 * the IUT, ACS and ATT roles resolve to running agents, all as root, and
 * the RPC servers of the ACS and the attacker act from the namespaces of
 * their peers. Log the topology.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "prologue"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "icw_ts.h"

int
main(int argc, char **argv)
{
    icw_ts_ctx         ctx = { .factory = NULL };
    tapi_container_opt opt = tapi_container_default_opt;
    tarpc_uid_t        iut_uid;
    tarpc_uid_t        acs_uid;
    tarpc_uid_t        att_uid;

    TEST_START;
    TEST_STEP("Resolve the IUT agent");
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));
    iut_uid = rpc_geteuid(ctx.iut);
    if (iut_uid != 0)
        TEST_FAIL("the IUT agent must run as root to drive Docker");

    TEST_STEP("Check that Docker answers on the IUT agent");
    if (!tapi_container_available(ctx.factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s: no test can start the DUT",
                  ctx.iut_ta);

    TEST_STEP("Make the DUT network " ICW_TS_NET " and its peers");
    CHECK_RC(icw_ts_net_ensure(&ctx));
    icw_ts_ctx_fini(&ctx);

    TEST_STEP("Resolve the ACS and ATT agents and enter the peers");
    CHECK_RC(icw_ts_ctx_init(&ctx, "vuln", "plain"));
    acs_uid = rpc_geteuid(ctx.acs);
    att_uid = rpc_geteuid(ctx.att);
    TEST_ARTIFACT("topology: IUT -> %s (euid %u, runs Docker and the DUT "
                  "container at " ICW_TS_DUT_ADDR "); ACS -> %s (euid %u, "
                  "acts from " ICW_TS_ACS_ADDR "); ATT -> %s (euid %u, acts "
                  "from " ICW_TS_ATT_ADDR "); all local; network "
                  ICW_TS_SUBNET "; image %s",
                  ctx.iut_ta, (unsigned)iut_uid, ctx.acs_ta,
                  (unsigned)acs_uid, ctx.att_ta, (unsigned)att_uid,
                  ctx.image);
    if (acs_uid != 0 || att_uid != 0)
        TEST_FAIL("the ACS and ATT agents must run as root to enter the "
                  "namespaces of the peers");
    TEST_SUCCESS;

cleanup:
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
