/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief sysmngr: the arguments of FirmwareImage Activate() (I-7)
 *
 * sysmngr serves Device.DeviceInfo.FirmwareImage.{i}.Activate(). Without
 * a time window it runs "echo '<json>' | fwbank call copy_config" with
 * popen(), and the JSON holds X_IOWRT_EU_ConfigScope as the caller gave
 * it. With a time window it writes a line to /etc/crontabs/root that
 * holds the vendor arguments and each UserMessage inside single quotes.
 * Nothing checks these values.
 *
 * The test calls Activate() of bank 2 over the ubus API of bbfdm, as a
 * USP agent or a local manager does. With @p arg "config_scope" the
 * ConfigScope ends the quoting and runs a command that creates a marker
 * file; with "user_message" the UserMessage of a time window holds a
 * quote and a line break and adds a line to the crontab; with "none"
 * both are valid (the control). sysmngr must refuse the argument: no
 * marker, and no line beyond its own. A valid call after it must reach
 * copy_config or the crontab (the target).
 *
 * Three values check the crontab line of a valid time window. With
 * "keep_flag" the call gives X_IOWRT_EU_KeepConfig "true": the activate
 * handler reads the flag with atoi() of jshn, so the line must hold 1.
 * With "quote_message" the UserMessage "it's" must come out as one
 * quoted sh word. With "long_message" a UserMessage of 600 bytes does
 * not fit into the 512 bytes of the line: sysmngr must refuse it and
 * keep the schedule of the valid call before it. The line of the valid
 * call is the target.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sysmngr/activate_args"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "icw_ts.h"

#define MARKER      "/tmp/icw-ts-activate-marker"
#define COPY_IN     "/tmp/icw-ts-copy_config"
#define CRONTAB     "/etc/crontabs/root"
#define BANK        "Device.DeviceInfo.FirmwareImage.2.Activate()"
#define WAIT_S      30

/* The scope that ends the quoting of the echo command */
#define SCOPE_BAD   "UserOnly'; touch " MARKER "; echo '"
/* The message that ends the quoting of the crontab line and adds one */
#define MSG_BAD     "m'\\n* * * * * touch " MARKER " #"

/* A time window of Activate() */
#define WINDOW      "\"TimeWindow.1.Start\":\"120\"," \
                    "\"TimeWindow.1.End\":\"600\"," \
                    "\"TimeWindow.1.Mode\":\"AnyTime\","
/* The end of the crontab line: MaxRetries, KeepConfig, KeepOpConf,
 * ConfigScope and UserMessage */
#define TAIL_KEEP   " '' '1' '' '' 'm'"
#define MSG_QUOTE   "it's"
#define TAIL_QUOTE  " 'it'\\''s'"
#define LONG_LEN    600

/*
 * Stand-in of the fwbank script of an IOPSYS board with two flash banks
 * (decision D-19): the container has no banks. It answers the calls of
 * sysmngr and keeps the input of copy_config.
 */
static const char fwbank_stub[] =
    "#!/bin/sh\n"
    "case \"$2\" in\n"
    "dump) echo '{\"bank\":["
    "{\"name\":\"A\",\"id\":1,\"active\":true,\"boot\":true,"
    "\"upgrade\":false,\"fwver\":\"a\",\"swver\":\"a\","
    "\"status\":\"Available\"},"
    "{\"name\":\"B\",\"id\":2,\"active\":false,\"boot\":false,"
    "\"upgrade\":true,\"fwver\":\"b\",\"swver\":\"b\","
    "\"status\":\"Available\"}]}' ;;\n"
    "set_bootbank) cat > /dev/null; echo '{\"success\":true}' ;;\n"
    "copy_config) cat > " COPY_IN "; echo '{\"success\":true}' ;;\n"
    "*) cat > /dev/null 2>&1; echo '{\"success\":true}' ;;\n"
    "esac\n";

static unsigned int
crontab_lines(icw_ts_ctx *ctx)
{
    char        *data = NULL;
    unsigned int n = 0;
    const char  *p;

    if (icw_ts_dut_read(ctx, CRONTAB, &data) != 0)
        return 0;
    for (p = data; *p != '\0'; p++)
        n += *p == '\n';
    free(data);
    return n;
}

/* The crontab of root, or an empty string when there is none; free it */
static char *
crontab_read(icw_ts_ctx *ctx)
{
    char *data = NULL;

    if (icw_ts_dut_read(ctx, CRONTAB, &data) != 0 || data == NULL)
        return strdup("");
    return data;
}

/* Whether the last line of @p data ends with @p tail */
static bool
last_line_ends(const char *data, const char *tail)
{
    size_t len = strlen(data);
    size_t tl = strlen(tail);

    if (len > 0 && data[len - 1] == '\n')
        len--;
    return len >= tl && strncmp(data + len - tl, tail, tl) == 0;
}

static te_errno
activate(icw_ts_ctx *ctx, const char *input)
{
    te_string msg = TE_STRING_INIT;
    te_errno  rc;

    te_string_append(&msg, "{\"path\":\"%s\",\"input\":{%s}}", BANK, input);
    rc = icw_ts_ubus(ctx, "bbfdm", "operate", te_string_value(&msg),
                     WAIT_S);
    te_string_free(&msg);
    return rc;
}

int
main(int argc, char **argv)
{
    const char  *build;
    const char  *san;
    const char  *arg;
    bool         cron;
    bool         line;
    char        *tab0 = NULL;
    char        *tab1 = NULL;
    icw_ts_ctx   ctx = { .factory = NULL };
    te_string    in = TE_STRING_INIT;
    te_errno     call_rc;
    bool         marker = false;
    bool         copied = false;
    bool         copied2 = false;
    char         mk[32];
    unsigned int uid = 0;
    unsigned int lines0;
    unsigned int lines1;
    unsigned int lines2;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(arg);
    cron = strcmp(arg, "user_message") == 0;
    line = strcmp(arg, "keep_flag") == 0 ||
           strcmp(arg, "quote_message") == 0 ||
           strcmp(arg, "long_message") == 0;
    if (!cron && !line && strcmp(arg, "config_scope") != 0 &&
        strcmp(arg, "none") != 0)
        TEST_FAIL("unknown arg '%s'", arg);

    CHECK_RC(icw_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start the DUT platform without icwmpd");
    if (icw_ts_dut_run(&ctx) != 0 || icw_ts_dut_platform(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Give sysmngr two firmware banks");
    CHECK_RC(icw_ts_dut_write(&ctx, "/etc/sysmngr/fwbank", fwbank_stub,
                              true));
    CHECK_RC(icw_ts_ubus(&ctx, "fwbank", "dump", "{\"refresh\":true}",
                         WAIT_S));
    lines0 = crontab_lines(&ctx);

    if (line)
    {
        bool long_msg = strcmp(arg, "long_message") == 0;

        TEST_STEP("Call Activate() with a valid time window");
        te_string_append(&in, WINDOW);
        if (strcmp(arg, "keep_flag") == 0)
            te_string_append(&in, "\"TimeWindow.1.UserMessage\":\"m\","
                             "\"X_IOWRT_EU_KeepConfig\":\"true\"");
        else
            te_string_append(&in, "\"TimeWindow.1.UserMessage\":\"%s\"",
                             long_msg ? "m" : MSG_QUOTE);
        call_rc = activate(&ctx, te_string_value(&in));
        if (TE_RC_GET_ERROR(call_rc) == TE_ETIMEDOUT)
            TEST_VERDICT("bbfdm does not answer Activate() within %u s",
                         WAIT_S);
        tab0 = crontab_read(&ctx);
        lines1 = crontab_lines(&ctx);

        if (long_msg)
        {
            TEST_STEP("Call Activate() with a UserMessage of %u bytes",
                      LONG_LEN);
            te_string_reset(&in);
            te_string_append(&in, WINDOW "\"TimeWindow.1.UserMessage\":\"");
            for (unsigned int i = 0; i < LONG_LEN; i++)
                te_string_append(&in, "x");
            te_string_append(&in, "\"");
            (void)activate(&ctx, te_string_value(&in));
            tab1 = crontab_read(&ctx);
        }

        TEST_ARTIFACT("Activate(%s): call %r; crontab lines %u -> %u; "
                      "crontab:\n%s%s%s", arg, call_rc, lines0, lines1,
                      tab0, tab1 != NULL ? "crontab after the long "
                      "message:\n" : "", tab1 != NULL ? tab1 : "");

        if (lines1 <= lines0)
            TEST_VERDICT("trace.target-not-reached");
        if (strcmp(arg, "keep_flag") == 0 &&
            !last_line_ends(tab0, TAIL_KEEP))
            TEST_VERDICT("Activate() gives the activate handler a "
                         "KeepConfig that atoi() reads as 0");
        if (strcmp(arg, "quote_message") == 0 &&
            !last_line_ends(tab0, TAIL_QUOTE))
            TEST_VERDICT("Activate() breaks the quoting of a UserMessage "
                         "with a quote");
        if (long_msg && strcmp(tab0, tab1) != 0)
            TEST_VERDICT("Activate() writes a crontab line that a long "
                         "UserMessage cuts");
        TEST_SUCCESS;
    }

    TEST_STEP("Call Activate() with the argument under test");
    if (cron)
        te_string_append(&in, "\"TimeWindow.1.Start\":\"120\","
                         "\"TimeWindow.1.End\":\"600\","
                         "\"TimeWindow.1.Mode\":\"AnyTime\","
                         "\"TimeWindow.1.UserMessage\":\"%s\"", MSG_BAD);
    else
        te_string_append(&in, "\"X_IOWRT_EU_ConfigScope\":\"%s\"",
                         strcmp(arg, "none") == 0 ? "UserOnly" : SCOPE_BAD);
    call_rc = activate(&ctx, te_string_value(&in));
    if (TE_RC_GET_ERROR(call_rc) == TE_ETIMEDOUT)
        TEST_VERDICT("bbfdm does not answer Activate() within %u s",
                     WAIT_S);
    lines1 = crontab_lines(&ctx);
    CHECK_RC(icw_ts_dut_stat(&ctx, MARKER, &marker, &uid));
    CHECK_RC(icw_ts_dut_stat(&ctx, COPY_IN, &copied, &(unsigned int){0}));
    if (copied)
        CHECK_RC(icw_ts_dut_unlink(&ctx, COPY_IN));

    TEST_STEP("Call Activate() with valid arguments: the target");
    te_string_reset(&in);
    if (cron)
        te_string_append(&in, "\"TimeWindow.1.Start\":\"120\","
                         "\"TimeWindow.1.End\":\"600\","
                         "\"TimeWindow.1.Mode\":\"AnyTime\","
                         "\"TimeWindow.1.UserMessage\":\"m\"");
    else
        te_string_append(&in, "\"X_IOWRT_EU_ConfigScope\":\"UserOnly\"");
    (void)activate(&ctx, te_string_value(&in));
    lines2 = crontab_lines(&ctx);
    if (!cron)
    {
        /* the test removed the input of the first call */
        CHECK_RC(icw_ts_dut_stat(&ctx, COPY_IN, &copied2,
                                 &(unsigned int){0}));
    }

    if (marker)
        TE_SPRINTF(mk, "created (uid %u)", uid);
    else
        TE_SPRINTF(mk, "absent");
    TEST_ARTIFACT("Activate(%s): call %r; marker %s; crontab lines "
                  "%u -> %u -> %u; copy_config after the call %s, after "
                  "the valid call %s", arg, call_rc, mk, lines0, lines1,
                  lines2, copied ? "yes" : "no", copied2 ? "yes" : "no");

    if (marker)
        TEST_VERDICT("Activate() runs a shell command from "
                     "X_IOWRT_EU_ConfigScope as uid %u", uid);
    if (cron && lines1 > lines0 + 1)
        TEST_VERDICT("Activate() writes a line of the caller into the "
                     "crontab of root");
    if (cron ? lines2 <= lines1 : !copied2)
        TEST_VERDICT("trace.target-not-reached");

    TEST_SUCCESS;

cleanup:
    free(tab0);
    free(tab1);
    te_string_free(&in);
    icw_ts_ctx_fini(&ctx);
    TEST_END;
}
