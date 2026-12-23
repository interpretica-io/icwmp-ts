/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the ACS reads the CPE, the typical use
 *
 * The ACS sends a Connection Request with the credentials of the cwmp
 * config. icwmpd must open a session with a CONNECTION REQUEST event,
 * answer GetRPCMethods with its method list and GetParameterValues of
 * Device.DeviceInfo. with values from bbfdm, and still serve a second
 * session.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/smoke"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "icw_ts.h"

#define SESSION_MS  60000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    unsigned int    values;
    char            verdict[300];
    bool            reached;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The ACS reads the CPE in a session it starts");
    icw_ts_env(&tx, "<cwmp:GetRPCMethods></cwmp:GetRPCMethods>");
    icw_ts_env(&tx, "<cwmp:GetParameterValues><ParameterNames "
               "soap-enc:arrayType=\"xsd:string[1]\">"
               "<string>Device.DeviceInfo.</string></ParameterNames>"
               "</cwmp:GetParameterValues>");
    if (icw_ts_session(&ctx, &tx, SESSION_MS, &rx) != 0)
        TEST_VERDICT("the session that the ACS starts does not end");
    reached = icw_ts_wait_text(&ctx.c, ICW_TS_L_RPC, "GetParameterValues",
                               1000);

    TEST_STEP("Check the answers of the CPE");
    if (!icw_ts_msgs_has(&rx, "GetRPCMethodsResponse"))
        TEST_VERDICT("no GetRPCMethodsResponse");
    if (!icw_ts_msgs_has(&rx, "GetParameterValuesResponse"))
        TEST_VERDICT("no GetParameterValuesResponse");
    values = icw_ts_msgs_count(&rx, "ParameterValueStruct");
    RING("Device.DeviceInfo.: %u values", values);
    icw_ts_chart("icwmp-smoke", "deviceinfo_values",
                 "Values of Device.DeviceInfo.", values);
    if (values == 0)
        TEST_VERDICT("GetParameterValues of Device.DeviceInfo. holds no "
                     "value");

    TEST_STEP("Check the DUT and a second session");
    if (icw_ts_judge(&ctx, reached, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    icw_ts_msgs_free(&tx);
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
