# Requirements

Sources: the user's request (a production-quality suite for bbf/icwmp),
TR-069 Amendment 6, RFC 7616, ETSI EN 303 645, the findings I-1..I-6 of
docs/findings-intake.md, and the deployment of harness/build-lab.sh.

Assessment columns: U unambiguous, V verifiable, A atomic, C consistent,
F feasible here. "ok" means the row meets all five.

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-HOST-1 | skill baseline | No password hash in a world-readable file and no account without a password on the host of the DUT | security | host takeover | ok | host-baseline/accounts |
| REQ-HOST-2 | skill baseline | One UID 0 account, and every file owner exists | security | hidden root | ok | host-baseline/account_integrity |
| REQ-HOST-3 | skill baseline | No world-writable, setuid or ownerless file outside the allow-list under the roots | security | privilege escalation on the host | ok | host-baseline/fs_perm |
| REQ-HOST-4 | skill baseline | No process with euid 0 and another ruid outside the allow-list | security | privilege escalation on the host | ok | host-baseline/proc_owners |
| REQ-DEP-1 | deployment | The image starts ubusd, rpcd, bbfdm and sysmngr, and icwmpd sends a BOOTSTRAP or BOOT Inform with the DeviceId and asks the ACS for its methods | installability | no management | ok | deployment/dut_up |
| REQ-DEP-2 | deployment | Every file of the manifest is in the image, a regular file, executable where it must be, not writable by group or others | installability | broken install | ok | deployment/install_manifest |
| REQ-FN-1 | TR-069 A.3.1, A.3.2.2 | In a session the ACS starts, the CPE answers GetRPCMethods and GetParameterValues of Device.DeviceInfo. with values | functional | no management | ok | deployment/smoke |
| REQ-CR-1 | TR-069 3.2.2, RFC 7616 | The CPE starts a session for a Connection Request only with the credentials and the path of its config; any other request gets a status other than 200 and starts no session | security | unauthenticated management trigger | ok | cr/cr_auth |
| REQ-CR-2 | I-2, EN 303 645 5.9 | Connections without credentials block the CR port for the ACS no longer than the 5-second restriction period after they stop exceeding the limit | security, availability | WAN DoS of management | ok | cr/cr_lockout |
| REQ-CR-3 | I-3, EN 303 645 5.9 | Idle connections without credentials do not keep a Connection Request of the ACS from an answer within 20 seconds | security, availability | WAN DoS of management | assumption: 20 s is the suite's bound, TR-069 gives none (OQ-2) | cr/cr_slow |
| REQ-SOAP-1 | I-1 | The CPE takes the SOAP namespace prefix only from an xmlns declaration, and no attribute of the Envelope makes it read out of bounds | robustness, security | memory error in a root daemon | ok | soap/ns_prefix |
| REQ-SOAP-2 | I-6 | The peak memory of icwmpd for one SetParameterValues of 1000 ParameterList elements and 1999 items (317 KB) stays under 256 MB | capacity | OOM of the gateway | assumption: 256 MB is the suite's bound (OQ-3) | soap/spv_lists |
| REQ-SOAP-3 | I-4, TR-069 A.4.1.10 | DUStateChangeComplete holds one result per operation of the ChangeDUState | functional | k*k software operations | ok | soap/cdu_ops |
| REQ-SOAP-4 | TR-069 A.5, derived | A malformed envelope gets a SOAP fault or ends the session, with no memory error, and the CPE serves the next session | robustness | crash of the management daemon | ok | soap/malformed |
| REQ-XFER-1 | I-5, EN 303 645 5.9 | A download from a server that sends no data ends with an error within 90 seconds, and the CPE serves the ACS after it | availability | management held by a file server | assumption: 90 s is the suite's bound (OQ-4) | transfer/download_stall |
| REQ-SYS-1 | I-7, CWE-78, EN 303 645 5.6 | sysmngr refuses Activate() arguments that end the shell quoting or add a crontab line: no command of the caller runs, and the crontab gets only the line of the call | security | root shell for a caller that may only switch the firmware bank | ok | sysmngr/activate_args |
| REQ-AV-1 | derived | After each test the CPE opens a session for a Connection Request of the ACS | availability | silent loss of management | ok | every test of cr, soap, transfer, deployment/smoke (icw_ts_judge) |

## Excluded

| Text | Reason |
|---|---|
| TLS of the ACS URL and the certificate checks of libcurl | the test config uses HTTP; a TLS ACS needs a PKI stand-in, open question OQ-1 |
| Reboot, FactoryReset, firmware apply | the stand is a container with no flash: a stand-in fwbank answers sysmngr (D-19), and the effects of a bank switch stay out of reach (D-12) |
| Upload, ScheduleDownload, ScheduleInform | not in this iteration; security ideas SI-6, SI-7 |
