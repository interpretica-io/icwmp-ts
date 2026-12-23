# Findings intake

Revision: bbf/icwmp `devel` 17506f0 and system/sysmngr `devel` 2a8fdf0.
Fix branches in the clones of icwmp and sysmngr, merged by
harness/make-src.sh (ICW_FIX, SYSMNGR_FIX). Input not provided: an issue
tracker export and a static analyzer report. The findings come from
reading the code and from runs on the lab stand (ASan and UBSan build,
and the plain build for memory).

The verdict column is the result of the suite on the upstream build; the
fixed build passes each test unless the row says otherwise.

| ID | Finding | CWE | Branch | Test | Verdict (upstream) |
|---|---|---|---|---|---|
| I-1 | xml__get_attribute_name_by_value() returns the first Envelope attribute whose value is the SOAP URI, of any name; xml_recreate_namespace() reads byte 5 of that name for the ':' of "xmlns:" with no length check. Without ASan the prefix stays unset and icwmpd answers a valid GetRPCMethods with a Fault | CWE-125 | aob/soap-namespace-prefix | soap/ns_prefix | confirmed: heap-buffer-overflow READ in xml_recreate_namespace (ASan); a Fault on the plain build |
| I-2 | icwmp_http_server_listen() restarts the 5-second CR block with each blocked connection, before authentication | CWE-770 | aob/cr-rate-limit | cr/cr_lockout | confirmed: the ACS gets 503 at 15 s and 30 s into a trickle of one connection each 4 s; the fixed build answers 200 (run of 2026-12-23) |
| I-3 | the CR listener is one thread with a 5-second receive timeout and a backlog of 5: idle connections queue the ACS out | CWE-400 | none | cr/cr_slow | confirmed on both builds: no answer within 20 s at 8 idle connections; one idle connection already delays the answer by 5 s (run of 2026-12-23) |
| I-4 | load_single_xml_node_data() calls the nested load of an XML_REC tag for each element, and the nested load already walks all of them: k Operations give k*k | CWE-670 | aob/xml-rec-once | soap/cdu_ops | confirmed: 3 operations give 9 results, 8 give 64; the fixed build gives 3 and 8 (run of 2026-12-23) |
| I-5 | download_file() sets no low-speed limit on libcurl; the main loop waits for the download | CWE-1088 | aob/download-stall | transfer/download_stall | confirmed: the download still runs after 90 s; the fixed build ends it after 61 s (run of 2026-12-23) |
| I-6 | the same XML_REC loop as I-4 for the ParameterList of SetParameterValues: N lists and M items give N*M entries | CWE-400 | aob/xml-rec-once | soap/spv_lists | confirmed: VmHWM 593 MB for 317 KB, 14 MB on the fixed build (run of 2026-12-23) |
| I-7 | sysmngr (system/sysmngr devel 2a8fdf0) operate_DeviceInfoFirmwareImage_Activate() puts X_IOWRT_EU_ConfigScope into `echo '<json>' \| fwbank call copy_config` and the vendor arguments and each UserMessage into /etc/crontabs/root, all inside single quotes and unchecked; the upgrade path refuses a quote since cb59ef9 | CWE-78 | sysmngr aob/activate-args | sysmngr/activate_args | confirmed (run of 2026-12-23): a ConfigScope with a quote runs a command as uid 0, a UserMessage with a quote and a line break adds a crontab line of the caller (cron does not run it here: no crond in the container); the fixed build refuses both. The second run of the evening (after a review of the fix) adds three checks of the crontab line of a valid window: KeepConfig "true" reaches the handler as 'true', which jshn reads as 0 (the fixed build writes '1'); the UserMessage "it's" comes out as 'it's' (the fixed build writes 'it'\''s'); a UserMessage of 600 bytes adds a line cut at 512 bytes with no closing quote (the fixed build refuses it and keeps the earlier line) |

## Variant hunt

- I-4 and I-6 share the root cause; every XML_REC tag of the
  xml_nodes_data table goes through the same loop (SPV, CDU, the
  responses the CPE parses). The fix branch changes the loop, so all of
  them get the fix; the suite tests the two an ACS sends.
- I-2 and I-3 are two ways to the same asset, the single CR thread. The
  fix branch of I-2 does not cover I-3: a fix of I-3 needs a CR listener
  that reads with a short header timeout or more than one thread, a
  design change for the maintainers (open question OQ-2).
- I-5: the upload and the ScheduleDownload paths call the same libcurl
  setup; the fix branch covers download_file(), which both downloads use.
  Upload is idea SI-6.

## Observations not made a test

Found by reading, not reproduced, or judged of low value. Each stays an
idea in docs/security-ideas.md.

| Observation | Status |
|---|---|
| A Digest nonce of the CR listener is accepted more than once (replay within its lifetime) | not reproduced; a replay only triggers a session to the configured ACS |
| A Download with DelaySeconds 0 skips the queue limit | low value: the ACS is trusted |
| The ChangeDUState queue has no limit | covered in part by I-4; a limit is a design choice |
| Bootstrap removes the "schedule_download" section where it means "download" | by reading; needs a reboot path the stand lacks |
| Transfer ids start again after a reboot | by reading; needs a reboot |
| cwmp_du_state.c:61 checks the fault of an attr where it means param | by reading |
| The retry of a ScheduleDownload is not saved | by reading |
| autonomous_complpolicy.c:51 cuts a fault code to "900" | by reading |
| The duplicate-name check of SetParameterValues is quadratic | not measured apart from I-6 |
| The notification DB splits a line at 1280 bytes, and a later read may take a NULL | speculative |
| instantiate_param_name() calls snprintf with overlapping buffers | by reading |
| The ACS response body grows with a quadratic copy (http.c:99) | not measured |
