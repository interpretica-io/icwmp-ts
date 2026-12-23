/** @file
 * @brief icwmp-ts: SOAP envelopes of the ACS
 *
 * Pure logic on the engine: the envelopes go to the ACS agent, which only
 * serves them (agent/rpcs_icw). The RPCs and their arguments follow
 * TR-069 Amendment 6 and the shape icwmp reads (src/xml.c, the
 * xml_nodes_data table).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "ICW TS SOAP"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_string.h"
#include "logger_api.h"
#include "icw_ts.h"

#define ENV_NS                                                      \
    "xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" "     \
    "xmlns:soap-enc=\"http://schemas.xmlsoap.org/soap/encoding/\" " \
    "xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" "               \
    "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "      \
    "xmlns:cwmp=\"urn:dslforum-org:cwmp-1-2\""

#define ENV_HEADER                                                  \
    "<soap:Header><cwmp:ID soap:mustUnderstand=\"1\">ts-1</cwmp:ID>" \
    "</soap:Header>"

void
icw_ts_msgs_free(icw_ts_msgs *m)
{
    te_dbuf_free(&m->data);
    free(m->lens);
    m->lens = NULL;
    m->n = m->cap = 0;
}

void
icw_ts_msgs_add(icw_ts_msgs *m, const void *data, size_t len)
{
    if (m->n == m->cap)
    {
        m->cap = m->cap == 0 ? 8 : m->cap * 2;
        m->lens = realloc(m->lens, m->cap * sizeof(*m->lens));
        if (m->lens == NULL)
            TE_FATAL_ERROR("out of memory");
    }
    te_dbuf_append(&m->data, data, len);
    m->lens[m->n++] = (uint32_t)len;
}

const char *
icw_ts_msgs_str(const icw_ts_msgs *m, size_t i)
{
    static char *copy = NULL;
    size_t       off = 0;
    size_t       k;

    free(copy);
    copy = NULL;
    if (i >= m->n)
        return "";
    for (k = 0; k < i; k++)
        off += m->lens[k];
    copy = malloc(m->lens[i] + 1);
    if (copy == NULL)
        TE_FATAL_ERROR("out of memory");
    memcpy(copy, m->data.ptr + off, m->lens[i]);
    copy[m->lens[i]] = '\0';
    return copy;
}

/* Count <prefix:name followed by '>', ' ' or '/' in a string. */
static unsigned int
count_elem(const char *s, const char *name)
{
    size_t       nlen = strlen(name);
    const char  *p = s;
    unsigned int n = 0;

    while ((p = strstr(p, name)) != NULL)
    {
        char after = p[nlen];

        if (p > s && (p[-1] == ':' || p[-1] == '<') &&
            (after == '>' || after == ' ' || after == '/'))
        {
            const char *lt = p - 1;

            while (lt > s && *lt != '<' && *lt != '>' && *lt != ' ')
                lt--;
            /* an opening tag, not a closing one */
            if (*lt == '<' && lt[1] != '/')
                n++;
        }
        p += nlen;
    }
    return n;
}

unsigned int
icw_ts_msgs_count(const icw_ts_msgs *m, const char *name)
{
    unsigned int n = 0;
    size_t       i;

    for (i = 0; i < m->n; i++)
        n += count_elem(icw_ts_msgs_str(m, i), name);
    return n;
}

bool
icw_ts_msgs_has(const icw_ts_msgs *m, const char *name)
{
    return icw_ts_msgs_count(m, name) > 0;
}

void
icw_ts_env(icw_ts_msgs *m, const char *body)
{
    te_string s = TE_STRING_INIT;

    te_string_append(&s, "<soap:Envelope " ENV_NS ">" ENV_HEADER
                     "<soap:Body>%s</soap:Body></soap:Envelope>", body);
    icw_ts_msgs_add(m, s.ptr, s.len);
    te_string_free(&s);
}

void
icw_ts_env_ns_attr(icw_ts_msgs *m, bool xmlns_first)
{
    /*
     * SOAP 1.1 4.1.1 lets the Envelope carry more attributes when they are
     * namespace-qualified. ts:a holds the SOAP namespace URI as its value.
     * xml_recreate_namespace() takes the prefix from the first attribute
     * with that value and reads past "xmlns:" in its name: with ts:a
     * before xmlns:soap, the vulnerable build reads past the end of "ts:a"
     * (I-1). The control puts the same attribute after the declarations.
     */
    static const char extra[] =
        "xmlns:ts=\"urn:icwmp-ts\" "
        "ts:a=\"http://schemas.xmlsoap.org/soap/envelope/\"";
    te_string s = TE_STRING_INIT;

    te_string_append(&s, "<soap:Envelope %s%s%s>" ENV_HEADER
                     "<soap:Body><cwmp:GetRPCMethods></cwmp:GetRPCMethods>"
                     "</soap:Body></soap:Envelope>",
                     xmlns_first ? ENV_NS " " : extra,
                     xmlns_first ? "" : " ",
                     xmlns_first ? extra : ENV_NS);
    icw_ts_msgs_add(m, s.ptr, s.len);
    te_string_free(&s);
}

void
icw_ts_env_spv(icw_ts_msgs *m, unsigned int n_lists, unsigned int n_items)
{
    te_string    s = TE_STRING_INIT;
    unsigned int l;
    unsigned int i;

    for (l = 0; l < n_lists; l++)
    {
        unsigned int n = l == 0 ? n_items : 1;

        te_string_append(&s, "<ParameterList soap-enc:arrayType="
                         "\"cwmp:ParameterValueStruct[%u]\">", n);
        for (i = 0; i < n; i++)
            te_string_append(&s, "<ParameterValueStruct><Name>"
                             "Device.X_TS_NoSuch.P%u</Name>"
                             "<Value xsi:type=\"xsd:string\">v</Value>"
                             "</ParameterValueStruct>", i);
        te_string_append(&s, "</ParameterList>");
    }
    {
        te_string body = TE_STRING_INIT;

        te_string_append(&body, "<cwmp:SetParameterValues>%s"
                         "<ParameterKey>ts</ParameterKey>"
                         "</cwmp:SetParameterValues>", s.ptr);
        icw_ts_env(m, body.ptr);
        te_string_free(&body);
    }
    te_string_free(&s);
}

void
icw_ts_env_cdu(icw_ts_msgs *m, unsigned int n_ops)
{
    te_string    s = TE_STRING_INIT;
    unsigned int i;

    te_string_append(&s, "<cwmp:ChangeDUState>");
    for (i = 0; i < n_ops; i++)
        te_string_append(&s, "<Operations xsi:type=\"cwmp:InstallOpStruct\">"
                         "<URL>http://" ICW_TS_ACS_ADDR ":%u/du%u.ipk</URL>"
                         "<UUID></UUID><Username></Username>"
                         "<Password></Password>"
                         "<ExecutionEnvRef></ExecutionEnvRef>"
                         "</Operations>", ICW_TS_FILE_PORT, i);
    te_string_append(&s, "<CommandKey>ts</CommandKey></cwmp:ChangeDUState>");
    icw_ts_env(m, s.ptr);
    te_string_free(&s);
}

void
icw_ts_env_download(icw_ts_msgs *m, const char *url)
{
    te_string s = TE_STRING_INIT;

    te_string_append(&s, "<cwmp:Download><CommandKey>ts</CommandKey>"
                     "<FileType>1 Firmware Upgrade Image</FileType>"
                     "<URL>%s</URL><Username></Username>"
                     "<Password></Password><FileSize>0</FileSize>"
                     "<TargetFileName></TargetFileName>"
                     "<DelaySeconds>0</DelaySeconds>"
                     "<SuccessURL></SuccessURL><FailureURL></FailureURL>"
                     "</cwmp:Download>", url);
    icw_ts_env(m, s.ptr);
    te_string_free(&s);
}

static const char *bad_names[ICW_TS_BAD_NUM] = {
    [ICW_TS_BAD_TRUNCATED] = "truncated",
    [ICW_TS_BAD_NO_BODY] = "no_body",
    [ICW_TS_BAD_UNKNOWN_RPC] = "unknown_rpc",
    [ICW_TS_BAD_NOT_XML] = "not_xml",
    [ICW_TS_BAD_DEEP] = "deep",
    [ICW_TS_BAD_EMPTY_RPC] = "empty_rpc",
};

int
icw_ts_bad_parse(const char *name)
{
    int i;

    for (i = 0; i < ICW_TS_BAD_NUM; i++)
    {
        if (strcmp(name, bad_names[i]) == 0)
            return i;
    }
    return -1;
}

void
icw_ts_env_bad(icw_ts_msgs *m, icw_ts_bad bad)
{
    static const uint8_t junk[] = { 0x00, 0x01, 0xff, 0xfe, '<', '<', '<',
                                    '>', '>', '>', 0x00, 0x80 };
    te_string            s = TE_STRING_INIT;
    unsigned int         i;

    switch (bad)
    {
        case ICW_TS_BAD_TRUNCATED:
            te_string_append(&s, "<soap:Envelope " ENV_NS ">" ENV_HEADER
                             "<soap:Body><cwmp:GetParameterValues>"
                             "<ParameterNames><string>Device.");
            break;

        case ICW_TS_BAD_NO_BODY:
            te_string_append(&s, "<soap:Envelope " ENV_NS ">" ENV_HEADER
                             "</soap:Envelope>");
            break;

        case ICW_TS_BAD_UNKNOWN_RPC:
            icw_ts_env(m, "<cwmp:X_TS_NoSuchRPC/>");
            return;

        case ICW_TS_BAD_NOT_XML:
            icw_ts_msgs_add(m, junk, sizeof(junk));
            return;

        case ICW_TS_BAD_DEEP:
            te_string_append(&s, "<soap:Envelope " ENV_NS ">" ENV_HEADER
                             "<soap:Body>");
            for (i = 0; i < 5000; i++)
                te_string_append(&s, "<a>");
            for (i = 0; i < 5000; i++)
                te_string_append(&s, "</a>");
            te_string_append(&s, "</soap:Body></soap:Envelope>");
            break;

        case ICW_TS_BAD_EMPTY_RPC:
            icw_ts_env(m, "<cwmp:GetParameterValues/>");
            return;

        default:
            TE_FATAL_ERROR("unknown malformed envelope %d", bad);
    }
    icw_ts_msgs_add(m, s.ptr, s.len);
    te_string_free(&s);
}
