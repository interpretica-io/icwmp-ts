# Traceability

| Requirement | Tests |
|---|---|
| REQ-HOST-1 | host-baseline/accounts |
| REQ-HOST-2 | host-baseline/account_integrity |
| REQ-HOST-3 | host-baseline/fs_perm |
| REQ-HOST-4 | host-baseline/proc_owners |
| REQ-DEP-1 | deployment/dut_up |
| REQ-DEP-2 | deployment/install_manifest |
| REQ-FN-1 | deployment/smoke |
| REQ-CR-1 | cr/cr_auth, deployment/smoke |
| REQ-CR-2 | cr/cr_lockout |
| REQ-CR-3 | cr/cr_slow |
| REQ-SOAP-1 | soap/ns_prefix |
| REQ-SOAP-2 | soap/spv_lists |
| REQ-SOAP-3 | soap/cdu_ops |
| REQ-SOAP-4 | soap/malformed |
| REQ-XFER-1 | transfer/download_stall |
| REQ-SYS-1 | sysmngr/activate_args |
| REQ-AV-1 | deployment/smoke, cr/*, soap/*, transfer/* |

| Test | Requirements | Findings |
|---|---|---|
| cr/cr_auth | REQ-CR-1, REQ-AV-1 | |
| cr/cr_lockout | REQ-CR-2, REQ-AV-1 | I-2 |
| cr/cr_slow | REQ-CR-3, REQ-AV-1 | I-3 |
| soap/ns_prefix | REQ-SOAP-1, REQ-AV-1 | I-1 |
| soap/spv_lists | REQ-SOAP-2, REQ-AV-1 | I-6 |
| soap/cdu_ops | REQ-SOAP-3, REQ-AV-1 | I-4 |
| soap/malformed | REQ-SOAP-4, REQ-AV-1 | |
| transfer/download_stall | REQ-XFER-1, REQ-AV-1 | I-5 |
| sysmngr/activate_args | REQ-SYS-1 | I-7 |

Requirements with no test: none. Excluded rows: docs/requirements.md.
