/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Transfer: a file server that sends no data (I-5)
 *
 * icwmpd runs a Download in its main loop with libcurl, with a connect
 * timeout and no limit on a transfer that receives nothing. A file server
 * that accepts and never answers holds the download, and with it every
 * session and the ubus methods of tr069, for as long as the server keeps
 * the connection open.
 *
 * The ACS sends a Download of a firmware image from its file server. With
 * @p server "tarpit" the server accepts and sends nothing for 150 seconds;
 * with "closed" no server listens (the control: the download fails at
 * once). icwmpd must start the download (the target), end it with an
 * error within 90 seconds, and open a session for the ACS after it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "transfer/download_stall"

#include "te_config.h"
#include <string.h>
#include <time.h>
#include "tapi_test.h"
#include "icw_ts.h"

#define TARPIT_MS   150000
#define SESSION_MS  30000
#define START_MS    20000
#define END_MS      90000

static unsigned int
now_s(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned int)ts.tv_sec;
}

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *server;
    bool            tarpit;
    icw_ts_ctx      ctx = { .factory = NULL };
    icw_ts_msgs     tx = ICW_TS_MSGS_INIT;
    icw_ts_msgs     rx = ICW_TS_MSGS_INIT;
    unsigned int    accepted = 0;
    unsigned int    first_ms = 0;
    unsigned int    t0;
    unsigned int    held = 0;
    bool            pit_up = false;
    bool            ended;
    char            url[128];
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(server);
    tarpit = strcmp(server, "tarpit") == 0;
    if (!tarpit && strcmp(server, "closed") != 0)
        TEST_FAIL("unknown server '%s'", server);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    if (icw_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    if (tarpit)
    {
        TEST_STEP("The file server accepts and sends nothing");
        ctx.acs_file->op = RCF_RPC_CALL;
        CHECK_RC(rpc_icw_tarpit(ctx.acs_file, ICW_TS_ACS_ADDR,
                                ICW_TS_FILE_PORT, TARPIT_MS, &accepted,
                                &first_ms));
        pit_up = true;
    }

    TEST_STEP("The ACS sends a Download from the %s server", server);
    te_snprintf(url, sizeof(url), "http://" ICW_TS_ACS_ADDR ":%u/fw.bin",
                ICW_TS_FILE_PORT);
    icw_ts_env_download(&tx, url);
    if (icw_ts_session(&ctx, &tx, SESSION_MS, &rx) != 0)
        TEST_VERDICT("the session of the Download does not end");
    if (!icw_ts_msgs_has(&rx, "DownloadResponse"))
        TEST_VERDICT("icwmpd sent no DownloadResponse");

    TEST_STEP("icwmpd starts the download");
    if (!icw_ts_wait_line(&ctx.c, ICW_TS_L_DL_START, START_MS))
    {
        if (icw_ts_judge(&ctx, false, false, verdict, sizeof(verdict)))
            TEST_VERDICT("%s", verdict);
    }
    t0 = now_s();

    TEST_STEP("icwmpd ends the download within %u s", END_MS / 1000);
    ended = icw_ts_wait_line(&ctx.c, ICW_TS_L_DL_ERROR, END_MS);
    held = now_s() - t0;
    TEST_ARTIFACT("%s server: the download %s after %u s", server,
                  ended ? "ended with an error" : "still runs", held);
    icw_ts_chart("icwmp-download", "held_s", "Time the download holds "
                 "icwmpd, s", held);

    if (pit_up)
    {
        CHECK_RC(rpc_icw_tarpit(ctx.acs_file, ICW_TS_ACS_ADDR,
                                ICW_TS_FILE_PORT, TARPIT_MS, &accepted,
                                &first_ms));
        pit_up = false;
        TEST_ARTIFACT("file server: %u connections, the first after %u ms",
                      accepted, first_ms);
        if (accepted == 0)
            TEST_VERDICT("trace.target-not-reached");
    }
    if (!ended)
        TEST_VERDICT("a download from a file server that sends no data "
                     "holds icwmpd past %u s", END_MS / 1000);

    TEST_STEP("Check the DUT and a session of the ACS");
    if (icw_ts_judge(&ctx, true, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    if (pit_up)
        (void)rcf_rpc_server_restart(ctx.acs_file);
    icw_ts_msgs_free(&tx);
    icw_ts_msgs_free(&rx);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
