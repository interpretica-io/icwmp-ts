# Topology

| Role | Agent | Placement | Privilege | Acts from | Tests | Why separate |
|---|---|---|---|---|---|---|
| IUT | Agt_A | local (TE_IUT) or remote | root (Docker) | host | all | runs the DUT container |
| ACS | Agt_C | local (TE_ACS) or remote on the IUT host | root (setns) | peer icwmp-ts-acs, 172.31.77.3 | all but host-baseline | the CPE connects to the ACS URL; the ACS must be a host of the network, not the IUT |
| ATT | Agt_X | local (TE_ATT) or remote on the IUT host | root (setns) | peer icwmp-ts-att, 172.31.77.4 | cr/* | the WAN attacker of T-1..T-3, with its own address |

The DUT is icwmp-ts-dut, 172.31.77.2, on the internal Docker network
icwmp-ts (bridge icwts0). The peers only hold network namespaces; the RPC
servers of Agt_C and Agt_X enter them (decision D-4). The ACS and ATT
agents must run on the host of the IUT agent, because they enter
namespaces of containers there; a remote placement of them means the same
host by SSH.

Localhost limits: the three agents share the host kernel. No requirement
of the suite depends on a separate kernel; the network path between the
roles is real (veth and bridge).
