/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the DUT comes up and runs its boot session
 *
 * A fresh container of the build on the DUT network: ubusd, rpcd with the
 * network.interface stand-ins of the test files, the core and icwmp
 * micro-services of bbfdm, sysmngr, then bbfdmd, which publishes the
 * bbfdm object once its services are up. icwmpd then reads the data
 * model and opens its first session to the ACS of /etc/config/cwmp. The
 * Inform of that session must carry a BOOTSTRAP or BOOT event and the
 * DeviceId, the CPE must ask the ACS for its methods, and every process
 * must still run with no sanitizer report.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/dut_up"

#include "te_config.h"
#include <string.h>
#include "te_str.h"
#include "tapi_test.h"
#include "icw_ts.h"

/* icwmpd waits for bbfdm and reads the data model before it informs */
#define BOOT_MS     120000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    icw_ts_acs_res  res = { 0 };
    const char     *inform = NULL;
    char            verdict[300];
    char            shown[4000];
    size_t          i;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start the platform: ubusd, rpcd, bbfdm, sysmngr");
    CHECK_RC(icw_ts_dut_run(&ctx));
    if (icw_ts_dut_platform(&ctx) != 0)
        TEST_VERDICT("bbfdmd did not publish the bbfdm object");

    TEST_STEP("Start icwmpd with the ACS up");
    CHECK_RC(icw_ts_acs_start(&ctx, NULL, 1, BOOT_MS));
    if (icw_ts_cwmp_start(&ctx, BOOT_MS) != 0)
        TEST_VERDICT("icwmpd did not finish its boot session");
    CHECK_RC(icw_ts_acs_wait(&ctx, &rx, &res));
    RING("boot session: %u sessions, %u POSTs, %zu bodies", res.sessions,
         res.posts, rx.n);

    TEST_STEP("Check the Inform of the boot session");
    for (i = 0; i < rx.n && inform == NULL; i++)
    {
        const char *b = icw_ts_msgs_str(&rx, i);

        if (strstr(b, "Inform>") != NULL || strstr(b, "Inform ") != NULL)
            inform = b;
    }
    if (inform == NULL)
        TEST_VERDICT("the ACS got no Inform in the boot session");
    /* the TE log format has no precision: cut the copy instead */
    te_strlcpy(shown, inform, sizeof(shown));
    TEST_ARTIFACT("Inform of the boot session:\n%s", shown);
    if (strstr(inform, "0 BOOTSTRAP") == NULL &&
        strstr(inform, "1 BOOT") == NULL)
        TEST_VERDICT("the first Inform carries no BOOTSTRAP or BOOT event");
    if (strstr(inform, "<OUI>") == NULL ||
        strstr(inform, "<SerialNumber>") == NULL)
        TEST_VERDICT("the Inform has no DeviceId");
    if (!icw_ts_msgs_has(&rx, "GetRPCMethods"))
        TEST_VERDICT("the CPE did not ask the ACS for its methods");

    TEST_STEP("Check the DUT");
    if (icw_ts_judge(&ctx, true, false, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
