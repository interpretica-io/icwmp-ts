# icwmp-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for [bbf/icwmp](https://dev.iopsys.eu/bbf/icwmp), the TR-069 (CWMP)
client of IOPSYS. The DUT is icwmpd with the platform it needs on a
gateway: ubusd, rpcd, the bbfdm data model with its core and icwmp
micro-services, and sysmngr. The DUT runs in a container on its own
network. The ACS acts from one peer of that network, and a WAN host with
no credentials from another. Every test runs on the upstream build and on
a build with the fix branches of the icwmp and sysmngr forks.

## Groups

| Group | What it tests |
|---|---|
| host-baseline | the posture of the IUT agent: accounts, account integrity, file permissions, process owners |
| deployment | the image of each build, the boot session of the DUT, an ACS that reads the CPE |
| cr | the Connection Request port: Digest credentials, a burst and a trickle of connections without credentials (I-2), idle connections (I-3) |
| soap | envelopes of the ACS: the namespace prefix of the Envelope (I-1), nested lists of SetParameterValues (I-6) and ChangeDUState (I-4), malformed envelopes |
| transfer | a Download from a file server that sends no data (I-5) |
| sysmngr | the arguments of FirmwareImage Activate() that sysmngr puts into a shell command and into the crontab of root (I-7) |

Each test checks that the input reached the code under test (a log line
of icwmpd or a count of the peer, else `trace.target-not-reached`), that
icwmpd and the platform still run with no sanitizer report, and that
icwmpd still opens a session for a Connection Request of the ACS.

## How it reaches the DUT

No test runs a script. The DUT container and its processes are driven with
tsf-container (`tapi_container_run`, `tapi_container_job_exec`,
`tapi_container_job_filter`). The exceptions are single programs with an
argv array: the Docker network and the peers (D-5) and the ubus CLI
(D-16). The agent library `agent/rpcs_icw` holds the peers' side:

- `icw_netns_enter`: move an RPC server into the namespace of a peer
  container (D-4);
- `icw_acs`: an HTTP/1.1 ACS that answers CWMP sessions, serves the
  envelopes the engine built (`icwmp-ts/lib/icw_ts_soap.c`) and returns
  what the CPE posted;
- `icw_cr_get`: a Connection Request with HTTP Digest (MD5, qop=auth);
- `icw_tcp_burst`, `icw_tcp_trickle`, `icw_tcp_idle`: the TCP clients of
  the WAN attacker;
- `icw_tarpit`: a file server that accepts and never answers;
- `icw_proc_owners`: the UIDs and the memory of every process.

The sysmngr group reads and writes files of the DUT through
`/proc/<pid>/root` with `rpc_open`, `rpc_write` and `rpc_fstat` on the
IUT agent, and gives sysmngr a stand-in fwbank with two banks (D-19).

## Images

    harness/make-src.sh <icwmp-clone> <sysmngr-clone> <src>
    harness/build-lab.sh <src>

make-src.sh exports upstream icwmp `devel` 17506f0 and sysmngr `devel`
2a8fdf0, and merges the fix branches into a second tree of each.
build-lab.sh builds sysmngr, icwmpd and the bbf plugin of each build on
`ICW_TS_BASE` (default `aob-icwmp-dut:22.04`: bbfdm and rpcd of their
public devel branches, D-12) into
`aob-icwmp-ts:{vuln,fixed}-{asan,plain}`. `ICW_TS_ONLY=vuln` or `fixed`
builds the images of one build only.

## Run

TE next to the suite (`../test-environment`), the three agents local and
root:

    ./scripts/run.sh guess --cfg=localhost

`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results. `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the requirements, the threat model, the findings and the
decisions the suite is built from.
