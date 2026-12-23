# Threat model

## Assets

| Asset | Why |
|---|---|
| A1 Management channel | the operator configures, repairs and upgrades the gateway through it |
| A2 icwmpd process | runs as root; a memory error is code execution as root |
| A3 Memory of the gateway | icwmpd shares it with routing and Wi-Fi |
| A4 Connection Request credentials | let a host start sessions |

## Entry points

| Entry point | Who reaches it | Before auth | Agent role |
|---|---|---|---|
| E1 CR port, TCP 7548 | any WAN host | HTTP parsing, the rate limit | ATT (peer 172.31.77.4) |
| E2 SOAP envelopes of the ACS | the ACS, or a party that answers for the ACS URL (no TLS in the test config, DNS, a misissued URL) | none in TR-069 terms | ACS (peer 172.31.77.3) |
| E3 File server of a transfer | the server the ACS names | none | ACS (its file server) |
| E4 ubus API of bbfdm (operate) | a USP controller through the USP agent, a local manager through rpcd | after the role check of the caller | IUT (ubus in the DUT, D-16) |

## Threats

| ID | Entry | STRIDE | Threat | CWE | Rating | Control claimed | Test |
|---|---|---|---|---|---|---|---|
| T-1 | E1 | S | a request without the right credentials starts a session | CWE-287 | high impact, low likelihood | HTTP Digest | cr/cr_auth |
| T-2 | E1 | D | connections without credentials keep the ACS out | CWE-770 | medium impact, high likelihood (no credentials) | 50 per 5 s limit | cr/cr_lockout (I-2) |
| T-3 | E1 | D | idle connections hold the single CR thread | CWE-400 | medium impact, high likelihood | 5-second receive timeout | cr/cr_slow (I-3) |
| T-4 | E2 | T, E | an envelope makes icwmpd read or write out of bounds | CWE-125, CWE-787 | high impact, medium likelihood | none | soap/ns_prefix (I-1), soap/malformed |
| T-5 | E2 | D | one envelope makes icwmpd allocate without bound | CWE-400 | high impact on A3 | none | soap/spv_lists (I-6) |
| T-6 | E2 | T | one request runs more operations than it holds | CWE-670 | medium impact | none | soap/cdu_ops (I-4) |
| T-7 | E3 | D | a file server that sends nothing holds the main loop | CWE-1088 | medium impact, medium likelihood | connect timeout only | transfer/download_stall (I-5) |
| T-9 | E4 | E | an argument of FirmwareImage Activate() runs a command as root | CWE-78 | high impact, medium likelihood (needs the operate permission) | none in Activate(); upgrade refuses a quote since sysmngr cb59ef9 | sysmngr/activate_args (I-7) |
| T-8 | E2 | I | the CPE leaks the CR credentials to the ACS | CWE-200 | low | the data model hides passwords | not tested (SI-4) |

The ACS is trusted by TR-069. T-4 to T-7 matter because the test config
and many deployments use an HTTP ACS URL, and because a memory error of a
root daemon is a defect whoever sends the bytes. The rating decides the
depth: T-2, T-3 and T-4 get controls and several iterations.
