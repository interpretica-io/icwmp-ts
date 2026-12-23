# Domain

## Product

icwmpd is the TR-069 (CWMP) client of IOPSYS: the daemon on a home
gateway that the operator's Auto-Configuration Server (ACS) manages. It
runs as root on OpenWrt-based IOPSYS firmware, next to ubusd, rpcd and
bbfdm, which hold the TR-181 data model. A fault in icwmpd takes the
gateway out of the operator's management: no configuration, no firmware
upgrade, no diagnostics until a reboot. A memory error in it runs with
root privileges.

Upstream: https://dev.iopsys.eu/bbf/icwmp, BSD-3-Clause, branch `devel`.

## Actors

| Actor | Trust |
|---|---|
| ACS of the operator | trusted for management: it reads and writes the data model, sends downloads and software module operations |
| WAN host | untrusted; reaches the Connection Request port, which the CPE opens on the WAN for the ACS |
| File server of a Download or ChangeDUState | trusted as far as the ACS that names it; reached over HTTP or HTTPS |
| LAN user, local processes | reach ubus; out of scope of this suite |

## Interfaces

| Interface | Direction | Spec | Tests |
|---|---|---|---|
| CWMP sessions over HTTP(S), SOAP 1.1 | CPE to ACS, port of the ACS URL | TR-069 Amendment 6, SOAP 1.1 | soap/*, deployment/* |
| Connection Request, HTTP GET with Digest | WAN to CPE, TCP 7548 in the test config | TR-069 3.2.2, RFC 7616 | cr/* |
| File transfer (Download, ChangeDUState) | CPE to file server | TR-069 A.3.2.8, A.4.1.10 | transfer/*, soap/cdu_ops |
| ubus objects tr069, bbfdm | local | IOPSYS, no spec | deployment (indirect) |
| UCI /etc/config/cwmp | local file | IOPSYS, no spec | deployment/install_manifest |

## Data

ACS credentials and Connection Request credentials in /etc/config/cwmp
(secret); the TR-181 data model (configuration of the gateway, integrity
critical); firmware images (integrity critical).

## Lifecycle

Boot (BOOTSTRAP or BOOT Inform), periodic and event sessions, Connection
Requests, transfers and their TransferComplete, reboot and factory reset
(the suite does not run these two: the stand is a container).

## Standards

TR-069 Amendment 6 for the protocol, RFC 7616 for HTTP Digest, ETSI EN
303 645 provisions 5.6 (minimize exposed attack surface) and 5.9 (make
systems resilient to outages) for the WAN side (decision D-1).

## Domain pitfalls

- the Connection Request port is open on the WAN and parses HTTP before
  it authenticates;
- a CWMP client trusts the ACS and its file servers, so a stalled or
  hostile server holds the client;
- SOAP parsers of embedded clients take shortcuts on namespaces and
  nested arrays;
- one management daemon serializes everything: one blocked operation
  blocks the whole management channel.
