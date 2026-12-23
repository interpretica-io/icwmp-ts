/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief icwmp-ts suite epilogue
 *
 * Remove the peer containers and the DUT network made by the prologue
 * (decision D-5). Each test removes its own DUT container.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"
#include "tapi_test.h"
#include "icw_ts.h"

int
main(int argc, char **argv)
{
    icw_ts_ctx ctx = { .factory = NULL };

    TEST_START;
    TEST_STEP("Remove the peers and the DUT network " ICW_TS_NET);
    CHECK_RC(icw_ts_ctx_init_iut(&ctx));
    CHECK_RC(icw_ts_net_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
