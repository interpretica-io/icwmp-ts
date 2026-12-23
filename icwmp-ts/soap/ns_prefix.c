/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief SOAP: the namespace prefix of an ACS envelope (I-1)
 *
 * The CPE answers in the namespace prefixes of the ACS. To find the prefix
 * of the SOAP envelope namespace, xml__get_attribute_name_by_value() takes
 * the first attribute of the Envelope whose value is the namespace URI.
 * xml_recreate_namespace() then checks byte 5 of its name for the ':' of
 * "xmlns:" with no length check. SOAP 1.1 lets the Envelope carry more
 * namespace-qualified attributes, so an Envelope that starts with
 * ts:a="<SOAP URI>" makes the vulnerable build read past the 5-byte name
 * on the heap (I-1). Without ASan the read finds no ':', the SOAP prefix
 * stays unset, and icwmpd answers the valid request with a Fault.
 *
 * The ACS sends GetRPCMethods with ts:a before the xmlns declarations
 * (@p xmlns_first FALSE) or after them (TRUE, the control). icwmpd must
 * answer GetRPCMethodsResponse, with no sanitizer report.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "soap/ns_prefix"

#include "te_config.h"
#include "tapi_test.h"
#include "icw_ts.h"

#define SESSION_MS  30000

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    bool            xmlns_first;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    bool            reached;
    bool            has_resp;
    bool            has_fault;
    te_errno        sess_rc;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_BOOL_PARAM(xmlns_first);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("The ACS sends GetRPCMethods, the first Envelope attribute "
              "%s", xmlns_first ? "xmlns:soap" : "a plain one");
    icw_ts_env_ns_attr(&tx, xmlns_first);
    sess_rc = icw_ts_session(&ctx, &tx, SESSION_MS, &rx);
    /* the namespaces are read before the method: a build that takes the
     * wrong prefix never logs the RPC, it answers with a Fault */
    has_resp = icw_ts_msgs_has(&rx, "GetRPCMethodsResponse");
    has_fault = icw_ts_msgs_has(&rx, "Fault");
    reached = has_resp || has_fault;
    TEST_ARTIFACT("session %r: %zu bodies, GetRPCMethodsResponse %s, "
                  "Fault %s", sess_rc, rx.n, has_resp ? "yes" : "no",
                  has_fault ? "yes" : "no");

    TEST_STEP("Check the DUT");
    if (icw_ts_judge(&ctx, reached, false, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (!has_resp)
        TEST_VERDICT("icwmpd answers a GetRPCMethods with a Fault when a "
                     "qualified Envelope attribute holds the SOAP URI");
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
