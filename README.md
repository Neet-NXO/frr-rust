# frr-rust

[![CI](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

frr-rust is a routing protocol suite for Linux, written in Rust. It reimplements the functionality of [FRRouting](https://frrouting.org) (FRR), with FRR 10.7.1 as the reference version, and uses the same `frr.conf` configuration syntax and `vtysh` command line.

> [!IMPORTANT]
> Version **TODO** has been tested in a production environment. Apart from minor differences in configuration syntax, all functions used there worked as expected. [Production testing](#production-testing) lists the functions covered. All other functions have been tested only in laboratory environments. The software has not undergone a third-party security audit.

## Features

- Each protocol runs in its own process. If a protocol process fails, the main process restarts it and restores its configuration while its routes remain in the kernel.
- In a test with 1.4 million BGP paths, frr-rust converged in 1.4 seconds and used 246 MB of memory, compared with 12.7 seconds and 1212 MB for FRR. See [Performance](#performance).
- Packets are parsed entirely in safe Rust. Within this repository, `unsafe` code is confined to [`crates/sys`](crates/sys), and the compiler rejects it in all other crates.
- Configuration changes to all protocols can be applied as transactions, with comparison, validation, confirmed commit and automatic rollback.
- Interfaces, addresses and VRFs are created and managed from the configuration and synchronized with the kernel in both directions.
- MLAG is built in and does not depend on external software.

[Comparison with FRR](#comparison-with-frr) lists the functions that FRR does not provide, and [Configuration examples](#configuration-examples) shows how they are used.

### Supported protocols and functions

| Category | Support |
|---|---|
| BGP | IPv4 and IPv6 unicast and multicast, labeled unicast, VPNv4/VPNv6, EVPN (VXLAN), Flowspec, BGP-LS, add-path, graceful restart, RPKI, BMP, MPLS and SRv6 VPN |
| Link state | OSPFv2, OSPFv3, IS-IS, OpenFabric, SR-MPLS, SRv6, TI-LFA, remote LFA, traffic engineering |
| Distance vector | RIP, RIPng, EIGRP, Babel |
| Multicast | PIM-SM, PIM-SSM and PIM-DM for IPv4 and IPv6, IGMP, MLD, BSR, Auto-RP, MSDP |
| Other protocols | LDP, BFD, S-BFD, VRRP, NHRP (DMVPN), SR Policy, PCEP |
| Multi-chassis link aggregation | MLAG for IPv4 and IPv6, including operation with VXLAN and multicast |
| Linux networking | Interfaces, addresses, VRFs, static routes, policy routing, MPLS, EVPN, SRv6, FPM |
| Management | `vtysh`, telnet, NETCONF, gRPC, SNMP (read-only) |

The extent of support differs between protocols. Refer to the README of the respective [crate](#crates) for details.

## Installation

### Requirements

- Linux 3.10 or later, including the kernel of CentOS 7. At startup, the program determines which functions the kernel provides. Commands for functions that are not available are hidden, and the corresponding statements in `frr.conf` are not read. See [Kernel versions](docs/kernels.md) (in Chinese).
- `nftables`, which is used for Flowspec, EVPN multihoming, MLAG and packet rewriting in policy routing.
- For building: Rust 1.100 or later, a C compiler, CMake and the PCRE2 development files.

### Prebuilt packages

```sh
curl -fsSL https://raw.githubusercontent.com/neet-nxo/frr-rust/main/install.sh | sudo sh
```

[`install.sh`](install.sh) determines the system, the kernel and an existing installation of FRR, downloads the package of the [latest release](https://github.com/neet-nxo/frr-rust/releases/latest), verifies its checksum and installs it. Run the same command to upgrade. If FRR is present, the script uninstalls it and keeps its configuration; see [Migrating from FRR](#migrating-from-frr).

| Systems | Installation |
|---|---|
| Debian 11 or later, Ubuntu 20.04 or later | `install.sh`, or the `.deb` file |
| CentOS 7, RHEL and compatible distributions 8 to 10, Fedora | `install.sh`, or the `.rpm` file |
| Arch Linux | `install.sh`, or the `.pkg.tar.zst` file |
| openSUSE Leap 16 | `zypper install --allow-unsigned-rpm FILE.rpm` |
| Alpine Linux | `apk add --allow-untrusted FILE.apk`, then `addgroup USER frrvty` for each user of `vtysh` |
| Other distributions with systemd or OpenRC | The `install.sh` in the `.tar.gz` archive |

The packages are available for x86_64 and 64-bit ARM. They are not signed. `install.sh` requires systemd and accepts the following options, for example `curl ... | sudo sh -s -- --check`:

| Option | Function |
|---|---|
| `--check` | Reports what is installed and what would be done, without changing the system |
| `-y` | Replaces FRR without asking for confirmation |
| `--rollback` | Reinstalls the FRR that was replaced, with its configuration |
| `--version X` | Installs the given version instead of the latest one |
| `--from PLACE` | Takes the packages and `SHA256SUMS` from a directory or URL, for systems without access to GitHub |

The `frr` service starts after installation. The package adds the installing user to the `frrvty` group, whose members may run `vtysh` and change the entire routing configuration. To grant this access to another user, run `sudo usermod -aG frrvty USER`.

### Building on Debian 13

The Rust version included in Debian 13 is too old. Install the current stable version with `rustup`, which replaces the `cargo` and `rustc` packages:

```sh
sudo apt install build-essential cmake debhelper libpcre2-dev rustup
rustup update stable
dpkg-buildpackage -b -us -uc
sudo apt install ../frr-rust_*.deb
```

### Docker

```sh
docker build -t frr-rust .
docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN -v ./r1:/etc/frr frr-rust
docker exec -it r1 vtysh
```

To build only the Debian package:

```sh
docker build --target deb --output . .
```

### Building on other distributions

```sh
cargo build --release
```

The resulting programs are `target/release/frr` and `target/release/vtysh`. A systemd unit is provided in [`tools/frr.service`](tools/frr.service).

## Quick start

The following example establishes a BGP session with a neighbor and advertises one prefix. The prefix lists are required because, as in FRR, routes are not exchanged with eBGP neighbors unless a policy is configured.

```
$ vtysh
r1# configure transaction
r1(config)# ip prefix-list OWN seq 5 permit 10.1.0.0/16
r1(config)# ip prefix-list ANY seq 5 permit any
r1(config)# ip route 10.1.0.0/16 blackhole
r1(config)# router bgp 65001
r1(config-router)# neighbor 192.0.2.2 remote-as 65002
r1(config-router)# address-family ipv4 unicast
r1(config-router-af)# redistribute static
r1(config-router-af)# neighbor 192.0.2.2 prefix-list OWN out
r1(config-router-af)# neighbor 192.0.2.2 prefix-list ANY in
r1(config-router-af)# do show | compare
r1(config-router-af)# commit confirmed 5
r1(config-router-af)# commit
r1(config-router-af)# end
r1# show ip bgp summary
```

`do show | compare` displays all pending changes. `commit confirmed 5` applies them and reverts them after five minutes unless they are confirmed with `commit`.

`configure terminal` applies each statement immediately, as in FRR. In both modes the configuration is saved automatically and `write` is not required. Restarting the service therefore does not undo a change. Use `rollback configuration N` to return to an earlier configuration.

The command line, configuration management, SNMP, NETCONF and gRPC are described in the documentation of [`crates/frr`](crates/frr/README.md) (in Chinese).

## Configuration examples

The following examples show functions that FRR does not provide or that behave differently.

### Interfaces and VRFs

The statements create a VRF, a bridge and a VLAN interface in the kernel:

```
r1# configure terminal
r1(config)# vrf RED
r1(config-vrf)# table 100
r1(config-vrf)# exit-vrf
r1(config)# interface br0 vrf RED
r1(config-if)# type bridge
r1(config-if)# ip address 10.5.0.1/24
r1(config-if)# exit
r1(config)# interface eth1.10
r1(config-if)# type vlan 10 parent eth1
r1(config-if)# master br0
r1(config-if)# end
```

If the address is subsequently removed with `ip address del 10.5.0.1/24 dev br0`, it is also removed from the running configuration.

### Reviewing and validating changes

`show | compare` displays the effect of the pending changes, including statements that are removed implicitly. `commit check` validates them without applying them:

```
r1# configure transaction
r1(config)# router bgp 65001
r1(config-router)# timers bgp 10 30
r1(config-router)# no neighbor 192.0.2.2
r1(config-router)# show | compare
 router bgp 65001
- neighbor 192.0.2.2 remote-as 65002
+ timers bgp 10 30
r1(config-router)# commit check
No errors
r1(config-router)# discard
```

`configure exclusive` prevents other users, including NETCONF and gRPC clients, from changing the configuration until the session ends.

### Recovery from a process failure

After the BGP process has been terminated with `kill -9`, its routes remain in the kernel:

```
$ ip route show proto bgp
10.2.0.0/16 nhid 15000003 via 192.0.2.2 dev eth0 metric 20
```

The process is restarted and its configuration restored. `show modules` reports the restart (excerpt):

```
r1# show modules
Module      State        Process      Uptime  Restarts  Last failure
core        running          176    00:00:35         0  -
zebra       running          177    00:00:35         0  -
bgp         running          447    00:00:10         1  the process died
ospf        not in use         -           -         0  -
```

### Restart of the service

After a restart, routes are used only when the rules that apply to them are in effect:

1. The configuration is read completely. Policy routing and its packet filters replace those of the previous run as a whole. The protocols receive their configuration, including all route maps and prefix lists, only after this step, and establish their sessions afterwards.
2. The static routes are installed, and all other routes left by the previous run are withdrawn.
3. Routes learned from BGP are installed, and routes are announced to BGP neighbors, when the Flowspec rules are complete. This is the case when every neighbor with an active Flowspec address family has sent End-of-RIB for it. The new rules replace those of the previous run as a whole. Neighbors that do not support Flowspec are not waited for. If End-of-RIB is not received within the time specified with `bgp graceful-restart restart-time` (default 120 seconds; the largest value if there are several instances), BGP continues without it and writes a message to the log.

Static routes and routes from interior gateway protocols do not wait for Flowspec rules, because BGP sessions may depend on them.

Because forwarding is interrupted, BGP informs its neighbors when the service is stopped and does not claim to have preserved the forwarding state, even if `bgp graceful-restart preserve-fw-state` is configured. OSPF does not perform a graceful restart in this case. Neighbors can therefore use other paths until the router is ready.

During operation, a change to a policy or a packet filter also takes effect as a whole. The previous rules remain in effect until the new ones are, so no packet passes unfiltered in between, and no route is written to the kernel until the rules are in effect there, however long this takes. A rule that the kernel refuses is reported in the log and does not hold up the routes. Several statements that belong together should be applied with `configure transaction`.

This also applies to route maps, prefix lists and the other lists that filter routes. After a change, all existing routes are evaluated again immediately, and routes that are no longer permitted are withdrawn. A route map that is entered line by line takes effect when its section is left. A reference to a list that does not exist permits no routes.

If a single protocol process fails, its routes remain in use while it restarts (see [Recovery from a process failure](#recovery-from-a-process-failure)). The third step applies to the new BGP process as well.

#### Forwarding during a restart

With the option `-g`, the routes of the previous run remain in use until the protocols have recovered. Forwarding is not interrupted, but packets may follow outdated routes during this time. The option is set with `sudo systemctl edit frr`:

```
[Service]
ExecStart=
ExecStart=/usr/sbin/frr -f /etc/frr/frr.conf -r -g 120
```

The rules are replaced as described above. The old routes are removed when the last of the protocols concerned has recovered or its maximum waiting time has elapsed:

- BGP has recovered when all configured neighbors have sent End-of-RIB. The maximum waiting time is the value of `bgp graceful-restart restart-time`.
- OSPF has recovered when its graceful restart is complete, or 60 seconds after the start if none takes place. If `graceful-restart` is configured, the maximum waiting time is its grace period.
- IS-IS and OpenFabric are considered recovered 60 seconds after the start.
- For protocols that do not report recovery, such as RIP, EIGRP, Babel and LDP, the period specified with `-g` applies. The same applies to protocols without a restart time of their own.

### Policy routing with packet modification

UDP packets to port 5060 that arrive on `eth1` from 10.1.0.0/16 are sent to 192.0.2.2 and marked with DSCP EF:

```
nexthop-group WAN
 nexthop 192.0.2.2
exit
pbr-map EDGE seq 10
 match src-ip 10.1.0.0/16
 match ip-protocol udp
 match dst-port 5060
 set nexthop-group WAN
 set dscp ef
exit
interface eth1
 pbr-policy EDGE
exit
```

The packet filters used for packet modification, Flowspec and EVPN multihoming are installed as soon as the corresponding rules are present. They are in effect before the routes that they apply to (see [Restart of the service](#restart-of-the-service)).

### MLAG

Two routers serve a host that is connected to both of them with one LACP bond. The configuration of the second router differs only in `backup-address`:

```
mlag
 peer-link peerlink
 backup-address 192.0.2.2
 system-mac 44:38:39:ff:00:01
exit
interface bond1
 mlag id 1
exit
```

`peerlink` and `bond1` must be ports of the same bridge, and a VLAN interface with an IP address is required on `peerlink`. `show mlag` displays the state (excerpt):

```
r1# show mlag
MLAG: together
  Peer link: peerlink up, session over peerlink.4094
  Backup: 192.0.2.2 answers
  System MAC: 44:38:39:ff:00:01, priority 32768
  Bonds: in service
  Conflicts: none
```

See [`crates/mlag`](crates/mlag/README.md) (in Chinese) for the complete procedure, including VXLAN and multicast.

### EIGRP and BFD authentication

EIGRP with redistribution, a summary address and authentication, and a BFD profile that uses MD5:

```
key chain KEYS
 key 1
  key-string s3cret
  cryptographic-algorithm hmac-sha-256
 exit
exit
router eigrp 100
 network 10.0.0.0/8
 redistribute connected
exit
interface eth0
 ip summary-address eigrp 100 10.1.0.0/16
 ip authentication mode eigrp 100 hmac-sha-256
 ip authentication key-chain eigrp 100 KEYS
exit
key chain BFDKEY
 key 1
  key-string s3cret
  cryptographic-algorithm md5
 exit
exit
bfd
 profile AUTH
  authentication key-chain BFDKEY
 exit
exit
```

### NETCONF

Start `frr` with the additional option `-M netconf` and add the following line to `sshd_config`:

```
Subsystem netconf /usr/bin/vtysh --netconf
```

Clients can then connect with `ssh -s HOST netconf`. The user must be `root` or a member of the `frrvty` group.

## Migrating from FRR

1. Run `install.sh` with `--check`. It lists the statements that are not accepted, references to lists and route maps that are not defined, and options that are not taken over. It does not change the system.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/neet-nxo/frr-rust/main/install.sh | sudo sh -s -- --check
   ```

2. Review the [changes in default behavior](docs/frr-differences.md#升级前请注意). They do not cause error messages. In particular, Flowspec rules received from eBGP neighbors are validated by default.
3. Run `install.sh` without this option. It saves FRR and its configuration in `/var/backups/frr-rust`, asks for confirmation, uninstalls FRR and installs frr-rust. If the new program does not start, FRR is restored.

The configuration remains in `/etc/frr/frr.conf`. The file `/etc/frr/daemons` is no longer used, because protocol processes are started according to the configuration. Installations of FRR from distribution packages, from the FRR repositories and from source code are recognized. Later updates of the system do not reinstall FRR.

On Debian and Ubuntu, use the script instead of installing the `.deb` file by hand. The package manager otherwise still regards `/etc/frr/frr.conf` as belonging to FRR, and a later `apt purge frr` deletes it.

To return to FRR, run `install.sh` with `--rollback`. This also restores the configuration as it was before the replacement. The later one is kept in the backup. A configuration that has been changed with frr-rust may contain statements that FRR does not recognize.

When the service is stopped, routes and packet filters remain in the kernel. The next start replaces them, which interrupts forwarding until the protocols have converged (see [Restart of the service](#restart-of-the-service)). This also applies to upgrades and to the change from FRR. After the package has been removed, routes that are no longer needed must be deleted manually or by restarting the system.

By default, systemd-networkd deletes routes that were added by other programs. The package installs `/usr/lib/systemd/networkd.conf.d/50-frr.conf` to disable this behavior. The setting takes effect after systemd-networkd is restarted.

## Comparison with FRR

The comparison refers to FRR 10.7.1 on Linux. It is based on the source code and documentation of that version and on tests with both implementations.

### Functions not available in FRR

| Function | frr-rust | FRR 10.7.1 |
|---|---|---|
| Transactions in `vtysh` | `configure transaction`, `show \| compare`, `commit check` and `commit` for all protocols | The transactional command line (`--tcli`) is intended for developers and is not supported by `vtysh`. `mgmtd` does not cover BGP, OSPF, IS-IS and other protocols |
| Confirmed commit | `commit confirmed` reverts the change unless it is confirmed, and notifies all logged-in users beforehand | Only in the transactional command line described above |
| Configuration history | The last 20 versions, `rollback configuration N` | Optional at build time, and only for daemons converted to the northbound interface |
| Saving the configuration | Automatic | `write` is required |
| Validation of a configuration file | `frr -C` applies the file in an isolated network namespace, using the code of the protocols | `vtysh -C` checks the syntax |
| Starting protocols | A process is started when the configuration requires it and stopped when it is no longer required | Daemons are selected in `/etc/frr/daemons` |
| Failure of a protocol process | Its routes remain in the kernel, and the running configuration is restored | Its routes are removed unless graceful restart is in effect, and the saved configuration is loaded |
| Failure of the BFD process | Sessions are retained while the process restarts | All sessions go down |
| Creating interfaces | VRF, bridge, bond, VLAN, VXLAN, veth, macvlan and dummy interfaces | Must be created with other tools |
| Changes made with system tools | Removing a configured address also removes it from the running configuration | The address remains in the configuration |
| MLAG | Built in, for IPv4 and IPv6 | Requires the external program `clagd`; IPv4 only |
| Flowspec filters | Installed with nftables, including port and value ranges in any combination, rate limiting and marking | The netfilter driver is not included, so rules that require packet filters have no effect. Rate limiting is not implemented |
| Flowspec validation | RFC 8955 and RFC 9117 | Not implemented |
| Policy routing | Matching ECN; changing addresses, ports, DSCP and ECN | Accepted in the configuration, but ignored on Linux |
| Next-hop groups in policy routing | Backup groups and resilient groups | Ignored by policy routing |
| NETCONF | Built in, with candidate configuration, confirmed commit and locking | Only through an optional plugin for Sysrepo |
| BFD authentication | MD5 and SHA1 according to RFC 5880 | SHA1 with an algorithm that differs from RFC 5880; no MD5 |
| BFD for PIM on IPv6 | `ipv6 pim bfd` | Not available |
| VRRP address owner | `priority 255` | The priority is limited to 254 |
| IS-IS inter-AS traffic engineering | RFC 9346 | The command replies that the function is not yet supported |
| BGP-LS | Also distributes OSPFv3 and OpenFabric topologies and the pseudonodes of broadcast networks | IS-IS and OSPFv2 |
| EIGRP | Redistribution, summary addresses and static neighbors | The statements are not implemented or have no effect |
| Viewing the configuration | `show` in configuration mode displays the current section or selected statements | Only the entire configuration or that of one daemon |

### Protocols and platforms

| | frr-rust | FRR 10.7.1 |
|---|---|---|
| BGP with VPN, EVPN, Flowspec, BGP-LS, RPKI and BMP | Yes | Yes |
| OSPFv2, OSPFv3, IS-IS, OpenFabric | Yes | Yes |
| SR-MPLS, SRv6, TI-LFA, SR Policy, PCEP | Yes | Yes |
| RIP, RIPng, Babel | Yes | Yes |
| EIGRP, NHRP | Yes | Yes, designated as alpha |
| PIM-SM, PIM-SSM, PIM-DM, IGMP, MLD, MSDP | Yes | Yes |
| LDP, BFD, S-BFD, VRRP | Yes | Yes |
| SNMP, gRPC | Yes | Yes, optional at build time |
| VNC and RFAPI | No | Yes |
| ZAPI and third-party ZAPI clients | No | Yes |
| Lua scripts | No | Yes, optional at build time |
| Data planes other than the Linux kernel, such as DPDK, and distributed BFD | No | Yes |
| FPM | Netlink format | Netlink and Protocol Buffers formats |
| Operating systems | Linux | Linux, FreeBSD, OpenBSD |
| Prebuilt packages | Yes, not signed | Yes |
| Use in production | Tested to a limited extent, see [Production testing](#production-testing) | Established |

Of the 2119 configuration statements extracted from the FRR source code, 2069 are recognized. Unsupported statements are rejected with an error message. Because ZAPI is not supported, FRR daemons cannot be used together with frr-rust on the same system.

### Differences in behavior

Where FRR deviates from the relevant RFC, frr-rust follows the RFC unless this would impair interoperability. Examples:

| Function | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2 `summary-address` | Does not install a discard route, which can cause routing loops | Installs a discard route |
| OSPFv3 `area range` | Continues to advertise the summary after a filter has rejected all of its components | Stops advertising the summary |
| EIGRP | Ignores messages that report a route as unreachable | Withdraws the route |
| BGP `addpath-tx-best-selected N` | Sends N+1 paths | Sends N paths |
| IS-IS remote LFA | `isisd` terminates after a link failure | Uses the backup path |
| MSDP RPF check | Does not consider which neighbor advertised the route | Follows RFC 3618 |
| Removing configuration | Removing a statement after its enclosing section can fail or recreate the section | Statements can be removed in any order |

The complete list of differences and unsupported functions is maintained in [docs/frr-differences.md](docs/frr-differences.md) (in Chinese).

## Production testing

| | |
|---|---|
| Version | **TODO** |
| Period | **TODO** |
| System and kernel | **TODO** |
| Previously installed | **TODO** |
| Protocols and functions in use | **TODO** |
| Scale (neighbors, routes) | **TODO** |
| Upgrade while the protocols were running | **TODO**: versions, effect on sessions and routes |

All functions listed worked as expected. Protocols and functions that are not listed have not been tested in production. Their support is based on the tests described under [Development](#development).

The existing configuration of FRR was used. The following differences in syntax and in the meaning of statements apply:

| Statement | FRR 10.7.1 | frr-rust |
|---|---|---|
| Reference to a prefix list, access list, AS path list, community list or route map that is not defined | Several protocols accept all routes | All routes are rejected |
| Flowspec rules from eBGP neighbors | Not validated | Validated, unless `no neighbor X flowspec-validation` is configured |
| `hostname` | Applies to FRR only | Also changes the host name of the system |
| **TODO**: differences found during the test | | |

[docs/frr-differences.md](docs/frr-differences.md) (in Chinese) contains the complete list.

## Performance

All tests compare frr-rust with FRR 10.7.1 on the same machine. The routes are generated, and the distribution of attributes in an actual Internet routing table may differ.

### BGP

Five neighbors with a total of 1.4 million paths, using the same configuration and routes, without installing routes in the kernel. The values are averages of two runs for FRR and three runs for frr-rust. The results of frr-rust vary by about 20% between runs.

| | FRR 10.7.1 | frr-rust | Ratio |
|---|---|---|---|
| Time to receive and process all routes | 12.7 s | 1.4 s | 8.8 |
| CPU time for this step | 15.9 s | 1.3 s | 12.3 |
| Memory after convergence | 1212 MB | 246 MB | 4.9 |
| Time to send the full table to a new neighbor | 4.9 s | 0.53 s | 9.3 |
| Time to process the loss of a neighbor with 1 million routes | 4.6 s | 0.62 s | 7.5 |

### Kernel routes

1.5 million IPv4 routes, most of them /24, submitted by another process.

| | FRR 10.7.1 | frr-rust | Ratio |
|---|---|---|---|
| Time to install all routes | 20.75 s | 1.64 s | 12.7 |
| Time to change the next hop of all routes | 19.99 s | 0.85 s | 23.7 |
| Time to withdraw all routes | 19.39 s | 1.16 s | 16.8 |
| Process memory used for the routes | 792 MiB | 19.5 MiB | 40.6 |

### Other protocols

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2, 2500 routers and 20,000 external prefixes: CPU time | 0.17–0.18 s | 0.05–0.06 s |
| OSPFv2, same network: memory | 41 MB | 14 MB |
| IS-IS, same network: CPU time | 1.8–2.5 s | 0.07–0.09 s |
| IS-IS, same network: memory | 560 MB | 28 MB |
| PIM, 5000 (S,G) joins: time until installed | 48.9 s | 1.1 s |
| PIM, after the joins: memory | 19.6 MiB | 14.7 MiB |
| RIP, 10,000 routes: CPU time | 0.17–0.18 s | 0.04 s |
| RIP, 10,000 routes: memory | 41.8 MB | 25.7 MB |
| EIGRP, 10,000 routes: CPU time | 0.20 s | 0.08 s |
| EIGRP, 10,000 routes: memory | 40.7 MB | 30.4 MB |
| BFD, 300 sessions at 300 ms: CPU load | 6.4–7.0% | 7.7–8.1% |
| BFD, 300 sessions: memory | 31 MB | 23 MB |
| No protocol configured: memory (FRR with 18 daemons) | 91 MB | 18 MB |

The PIM test ran in a virtual machine without hardware support, so its times are suitable only for comparison with each other. For OSPF, IS-IS and PIM, memory refers to the protocol process. For RIP, EIGRP and BFD, it refers to all processes of the router.

Results and test procedures: [BGP](bench/README.md), [kernel routes](bench/zebra.md), [OSPF and IS-IS](tools/igp_bench.py), [multicast](crates/frr-pim/README.md#性能) (in Chinese), [RIP, EIGRP, BFD and idle memory usage](bench/protocols.md).

## Architecture

The main process `frr` starts, monitors and restarts the other processes. It contains no protocol logic.

```
frr
├─ frr-mgmt          vtysh, configuration, commit and rollback
├─ frr-zebra         interfaces, addresses, VRFs, kernel routes
├─ frr-bgp, frr-ospf, ...
│                    one process per protocol, started when configured
└─ frr-northbound    NETCONF and gRPC, started when enabled
```

### Crates

| Crate | Purpose |
|---|---|
| [`frr`](crates/frr/README.md) | Main program, command line, configuration management |
| [`zebra`](crates/zebra/README.md) | Interfaces, routing table, MPLS, EVPN, SRv6, policy routing |
| [`frr-bgp`](crates/frr-bgp/README.md) | BGP |
| [`ospf`](crates/ospf), [`isis`](crates/isis), [`igp`](crates/igp) | OSPFv2 and OSPFv3, IS-IS and OpenFabric, shared components |
| [`frr-pim`](crates/frr-pim/README.md) | PIM, IGMP, MLD, MSDP |
| [`rip`](crates/rip/README.md), [`eigrp`](crates/eigrp/README.md), [`babel`](crates/babel/README.md) | RIP and RIPng, EIGRP, Babel |
| [`ldp`](crates/ldp/README.md), [`bfd`](crates/bfd/README.md), [`vrrp`](crates/vrrp/README.md), [`nhrp`](crates/nhrp/README.md) | LDP, BFD, VRRP, NHRP |
| [`srte`](crates/srte/README.md) | SR Policy and PCEP |
| [`mlag`](crates/mlag/README.md) | MLAG |
| [`northbound`](crates/northbound/README.md) | YANG, NETCONF, gRPC |
| [`filter`](crates/filter) | Prefix lists, access lists, route maps, key chains |
| `module-api`, `rib-api`, `bfd-api`, `ldp-api`, `mlag-api`, `ted-api` | Interfaces between modules, within a process and between processes |
| `proto-rt`, `sys`, `testnet` | Event loop and sockets, system calls, networks for tests |

Third-party dependencies may contain `unsafe` code. One of them, libyang, is a C library and is used only by the `frr-northbound` process.

## Development

```sh
cargo build --release
tools/test.sh             # build and run all tests
tools/test.sh -p zebra    # test a single crate
tools/ci.sh               # checks to run before pushing
```

The tests require root privileges. System tests run in network namespaces and use real packets and kernel routes. Tests for functions that the running kernel lacks have no effect, and `tools/test.sh` reports them.

`tools/ci.sh` runs Clippy and all tests, and repeats the system tests with a complete kernel. That kernel runs as an ordinary process (User Mode Linux) and skips waiting times; [`tools/uml.sh`](tools/uml.sh) downloads and builds it on first use. `tools/ci.sh all` also builds the package. `tools/ci.sh fast` omits the complete kernel. To test with the kernel of a distribution and several CPUs, use [`tools/vmroot.sh`](tools/vmroot.sh).

The GitHub workflow runs Clippy, all tests and the package build for each pull request. Comparisons with FRR require a local FRR installation and are not part of the workflow:

| Test | Scope |
|---|---|
| `tests/interop/run.sh` | Compares the routes advertised by FRR and frr-rust for the same input, in 35 BGP scenarios |
| `tools/interop*.py`, `crates/*/tests/system.rs` | Tests interoperability with FRR daemons |
| `tools/commands.py` | Determines which FRR commands are recognized |

### Contribution guidelines

- Conformance to the relevant standards takes precedence. The order in which policies are applied follows the source code of FRR 10.7.1.
- New differences from FRR are documented in [docs/frr-differences.md](docs/frr-differences.md).
- Maintained third-party crates are preferred to new implementations, provided that they conform to the standards and perform adequately.
- `unsafe` code is permitted only in `crates/sys` and must be accompanied by a justification of its safety.
- `no` statements must work in any order. This is verified by `crates/frr/tests/removal.rs`.
- Tests that fail intermittently are treated as failures and must be investigated.
- Changes to `README.md` are also made in `README.zh-CN.md`, and vice versa.

## License

frr-rust is licensed under the [MIT License](LICENSE).

The YANG modules in `crates/northbound/yang/` and the interface definitions in `crates/northbound/proto/` originate from FRR and the IETF and remain under their respective licenses. See [`debian/copyright`](debian/copyright) for details.

This project is not affiliated with the FRRouting project.
