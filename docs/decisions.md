# Decisions

## D-1 Standards

Context: icwmp is a TR-069 client of a consumer gateway. Choice: TR-069
Amendment 6 and RFC 7616 for the protocol, ETSI EN 303 645 5.6 and 5.9
for the WAN side. Why: the product claims TR-069; EN 303 645 is the
baseline for consumer gateways in the EU. Verified by: the Source column
of docs/requirements.md.

## D-2 How the DUT is run: tsf-container

Context: icwmpd needs ubusd, rpcd, bbfdm and sysmngr, and an image per
build. Options: a VM, the host, a container. Choice: one Docker container
per test through tsf-container (tapi_container_run), processes started
with tapi_container_job_exec. Why: a clean state per test, and the
sanitizer output of each process on its own channel. Consequence: the
kernel is the host's; nothing of the suite needs another kernel.

## D-3 Deployment is the setup of the IOPSYS CI, not the OpenWrt feed

Context: IOPSYS ships icwmp in an OpenWrt feed. The functional test of
its CI (.gitlab-ci.yml, gitlab-ci/functional-api-test.sh) runs in an
image the public cannot pull (COMMON_IMAGE). It builds icwmpd with cmake
and the CFLAGS of .gitlab-ci.yml (vendor prefix X_IOWRT_EU_, OPCONF,
VENDOR_EXTN, SMM), installs bbfdm from its public devel branch, copies
test/files, and starts bbfdmd, `dm-service -m icwmp` and icwmpd under
supervisor in that order. Options: the OpenWrt feed (needs the firmware
build, not public), the CI setup on a public base. Choice: the CI setup
on Ubuntu 22.04 (harness/build-lab.sh): the same CFLAGS without
coverage, bbfdm, rpcd and sysmngr from their public devel branches, the
test files of the tree, and the start order of the CI in
lib/icw_ts.c. Why: it is the only public, reproducible way to the
product. Consequence: no valgrind (the suite uses ASan, D-8), no
supervisor (tsf-container jobs). Verified by: deployment/install_manifest
and deployment/dut_up on all four images.

## D-4 Topology: an internal Docker network and two peer containers

Context: the ACS and the attacker must reach the DUT over a network path
and from their own addresses. The host firewall (ufw, INPUT DROP) drops
connections from containers to the host, so an ACS on the host cannot
take the sessions of icwmpd. Options: open the host firewall (a change of
the lab's security settings), run Test Agents inside containers (no TE
agent image), or move the RPC servers into the namespaces of peer
containers. Choice: the prologue runs two peer containers on the
internal network icwmp-ts (172.31.77.0/24): icwmp-ts-acs (.3) and
icwmp-ts-att (.4). The RPC icw_netns_enter moves an RPC server of the ACS
or ATT agent into the namespace that holds the peer's address (setns),
and every later RPC of that server acts from there. The DUT is .2, and
its ACS URL is http://172.31.77.3:7547/. Why: each role keeps its own
address on the path, nothing changes on the host firewall, and the
agents stay normal TE agents. Consequence: the ACS and ATT agents run as
root. Verified by: the prologue checks the euid of the agents and enters
both namespaces; every test re-enters them (rpcserver_force_restart).

## D-5 The Docker network and the peers are created with the docker CLI (exception to the hard rule)

Need: create and remove a Docker network with a fixed subnet, and remove
containers by name that an earlier process started. Checked:
tsf-container (tapi_container_run, _remove) has no network API and no
remove by name; Configurator has no Docker subtree. A native RPC would
reimplement the Docker API for two calls. Command: `docker network
create --internal --subnet 172.31.77.0/24 --gateway 172.31.77.1 -o
com.docker.network.bridge.name=icwts0 icwmp-ts`, `docker network rm
icwmp-ts`, `docker rm -f <names>`, through tapi_job with an argv array
(docker_cli in lib/icw_ts.c). Parse: none; only the exit status counts.

## D-6 Envelopes are built on the engine

The SOAP envelopes are pure data (lib/icw_ts_soap.c). The ACS agent only
serves them and returns what the CPE posted. The tests read the bodies
with element counts; no XML parser runs on the agent.

## D-7 The ACS is a native RPC

Need: an HTTP ACS that answers CWMP sessions and serves queued
envelopes. Checked: no tsf-* module serves CWMP; tapi_http audits HTTP
servers, it does not serve. Choice: icw_acs in agent/rpcs_icw, a small
HTTP/1.1 server with Content-Length and chunked bodies, called
asynchronously (RCF_RPC_CALL, then WAIT) while the test drives the CPE.
The same holds for the Connection Request client with Digest (icw_cr_get,
its own MD5), the TCP clients of the attacker and the file server that
never answers.

## D-8 Sanitizer settings of the DUT

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:handle_segv=1, and
UBSAN_OPTIONS=print_stacktrace=1. A report ends the process; the
container is removed under it, so a leak report at exit says nothing.

## D-9 The CR port is reached from the attacker peer, the ACS from its own

The credential variants of cr/cr_auth and the floods come from the ATT
peer; the requests that must succeed come from the ACS peer. A
source-address rule of a later icwmp would show as a difference between
the two.

## D-10 Evidence that the test reached its target

icwmpd logs to its standard output with log_to_console (set in the
image). The suite filters these lines: "SOAP RPC message: <name>" proves
the RPC reached its handler; "Too many connection requests" proves the
burst reached the limit; "Launch download file" proves the download
started; the file server counts the connections it accepted; the idle
client counts the connections the CPE closed. A test that misses its
line ends with trace.target-not-reached.

icwmpd writes these lines with puts() and never flushes stdout, so on the
pipe of tapi_container_job they would come in 4 KB blocks. The suite
starts it as `stdbuf -oL icwmpd` (coreutils): one program in the argv,
no shell, and the lines come as icwmpd writes them. stdbuf preloads its
library before the ASan runtime, so the ASan build runs with
verify_asan_link_order=0.

## D-11 Builds

`vuln` is upstream devel 17506f0; `fixed` merges the four fix branches.
Each comes as `asan` (ASan and UBSan, FORTIFY off) and `plain` (the
flags of the CI). harness/make-src.sh makes the trees, harness/build-lab.sh
the four images aob-icwmp-ts:{vuln,fixed}-{asan,plain}.

## D-12 The platform under icwmpd

Base image aob-icwmp-dut:22.04: bbfdm 911f2a3b with the core
micro-service, rpcd 8689ed8 (no file, iwinfo, rpcsys, ucode plugins) and
sysmngr 036d676, built from their public devel branches; build-lab.sh
replaces sysmngr in each image with a build of the tree of its build
(system/sysmngr 2a8fdf0, or 2a8fdf0 with SYSMNGR_FIX), with the options
of the IOPSYS feed. The services of
ethmngr, netmngr and wifimngr are removed, because bbfdmd waits for each
service it lists. rpcd answers network.interface.wan from the test files
of icwmp (l3_device eth0). Consequence: Reboot, FactoryReset and the
firmware bank are out of reach (excluded in docs/requirements.md).

## D-13 Which builds and sanitizers each test runs

Memory errors need ASan: cr_auth, ns_prefix, cdu_ops, malformed,
download_stall. Memory size needs the plain build, because ASan
quarantine inflates it: spv_lists. Timing of the CR port runs on plain:
cr_lockout, cr_slow. ns_prefix also runs on plain to show what the read
does without ASan.

## D-14 Verdicts of a crash

"icwmpd ended: AddressSanitizer <kind> <READ|WRITE> in <function>", with
the first frame of the DUT code; the access size and the addresses stay
out of the verdict, so TRC can match it.

## D-16 The ubus CLI in the DUT (exception to the hard rule)

Need: wait for the bbfdm and network.interface.wan objects before
icwmpd starts. Checked: no TAPI or tsf-* module speaks ubus; a native
RPC would need libubus inside the DUT container, where no agent runs.
The sysmngr group also calls `fwbank dump` and `bbfdm operate` the same
way, because the ubus API of bbfdm is the interface under test there.
Command: `ubus -t <s> wait_for <object>` or `ubus -t <s> call <object>
<method> <json>` through tapi_container_job_exec with an argv array
(icw_ts_ubus). Parse: none; the exit status counts, 7 is a timeout. The
sysmngr test judges by files in the DUT, not by the answer.

## D-17 "Still serves" means a session for a Connection Request

The judge sends a Connection Request from the ACS peer and expects a
session with an Inform at the ACS. It covers the CR thread, the main
loop and the session code at once.

## D-18 Bounds the protocol does not give

TR-069 sets no limit on the time to answer a Connection Request, the
memory of one request or the length of a stalled transfer. The suite
uses 20 s, 256 MB and 90 s (OQ-2..OQ-4). Each bound sits well above what
the fixed build needs and below what the upstream build does.

## D-19 A stand-in fwbank, and files of the DUT through /proc

Context: sysmngr reads the firmware banks from /etc/sysmngr/fwbank, a
script of the IOPSYS board support that talks to the flash. The
container has no flash, so Device.DeviceInfo.FirmwareImage has no
instance and Activate() is out of reach. Options: leave Activate() out;
a stand-in script; a board image under emulation (not public). Choice:
sysmngr/activate_args writes a stand-in that reports two banks, answers
set_bootbank and keeps the input of copy_config in a file; it is
platform equipment, not test logic, and it runs only what sysmngr asks.
The injected command runs in sysmngr's own `sh -c`, before the
stand-in. The test reads and writes files of the DUT as root of the IUT
agent through /proc/<pid of sysmngr>/root (the container shares the
process table of the host), with rpc_open, rpc_write, rpc_fstat, rpc_unlink and
tapi_file_read_ta; no program runs for it. Consequence: the effect of a
bank switch stays out of reach (D-12). Verified by: the control
iteration (arg none) reaches copy_config on both builds.
