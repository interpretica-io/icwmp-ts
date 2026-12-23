# Security ideas

| ID | Idea | Source | Result |
|---|---|---|---|
| SI-1 | Credential variants of the Connection Request, from the attacker | T-1 | cr/cr_auth |
| SI-2 | Burst, then a slow trickle on the CR port | T-2, I-2 | cr/cr_lockout |
| SI-3 | Idle connections on the CR port | T-3, I-3 | cr/cr_slow |
| SI-4 | Read the CR password through GetParameterValues | T-8 | rejected for now: the data model of the stand hides it by design; a later iteration |
| SI-5 | Attribute and namespace tricks in the Envelope | T-4, I-1 | soap/ns_prefix |
| SI-6 | Upload to a server that stalls | I-5 variant | rejected for now: the same libcurl setup as Download; the fix branch covers both |
| SI-7 | ScheduleDownload windows with past and huge times | domain pitfalls | not in this iteration |
| SI-8 | Nested arrays of SPV and CDU | T-5, T-6, I-4, I-6 | soap/spv_lists, soap/cdu_ops |
| SI-9 | Malformed envelopes: truncated, no Body, unknown RPC, binary, deep, empty RPC | T-4 | soap/malformed |
| SI-11 | Shell and crontab quoting of the operate arguments in sysmngr | T-9, sibling of sysmngr cb59ef9 | sysmngr/activate_args |
| SI-10 | Digest nonce replay | T-1 | rejected: a replay only triggers a session to the configured ACS |
