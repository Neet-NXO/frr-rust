# frr-rust

[![CI](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

frr-rust is a routing protocol suite for Linux, written in Rust. It reimplements the functionality of [FRRouting](https://frrouting.org) (FRR), with FRR 10.7.1 as the reference version, and uses the same `frr.conf` configuration syntax and `vtysh` command line.

> [!IMPORTANT]
> No version has been released yet. The software has no record of production use and has not undergone a third-party security audit. It is currently suitable for laboratories and test networks.

## Features

- Each protocol runs in its own process. If a protocol process fails, the main process restarts it and restores its configuration while its routes remain in the kernel.
- In a test with 1.4 million BGP paths, frr-rust converged in 1.4 seconds and used 246 MB of memory, compared with 12.7 seconds and 1212 MB for FRR. See [Performance](#performance).
- Packets are parsed entirely in safe Rust. Within this repository, `unsafe` code is confined to [`crates/sys`](crates/sys), and the compiler rejects it in all other crates.
- Configuration changes can be applied as transactions, with comparison, validation, confirmed commit and automatic rollback.
- Interfaces, addresses and VRFs are synchronized with the kernel in both directions. Changes made to configured items with tools such as `ip` are reflected in the running configuration.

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

Prebuilt packages are not available at present.

### Debian 13

The Rust version included in Debian 13 is too old. Install the current stable version with `rustup`, which replaces the `cargo` and `rustc` packages:

```sh
sudo apt install build-essential cmake debhelper libpcre2-dev rustup
rustup update stable
dpkg-buildpackage -b -us -uc
sudo apt install ../frr-rust_*.deb
```

The `frr` service starts after installation. The package adds the installing user to the `frrvty` group, whose members may run `vtysh` and change the entire routing configuration. To grant this access to another user, run `sudo usermod -aG frrvty USER`.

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

### Other distributions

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

## Migrating from FRR

1. Back up `/etc/frr/frr.conf`.
2. Check the existing configuration with `sudo frr -C -f /etc/frr/frr.conf`. This command lists the statements that are not accepted and does not change the system. To do so before installing the package, build the program and run `target/release/frr` instead of `frr`.
3. Review the [changes in default behavior](docs/frr-differences.md#升级前请注意). They do not cause error messages. In particular, Flowspec rules received from eBGP neighbors are validated by default.
4. Install the package. It replaces the Debian package `frr` and uses the existing `/etc/frr/frr.conf`. The file `/etc/frr/daemons` is no longer used, because protocol processes are started according to the configuration.

To return to FRR, run `sudo apt install frr` and restore the backup. A configuration that has been changed with frr-rust may contain statements that FRR does not recognize.

Routes remain in the kernel when the service is restarted or upgraded and when the package is removed. After removal, routes that are no longer needed must be deleted manually or by restarting the system.

By default, systemd-networkd deletes routes that were added by other programs. The package installs `/usr/lib/systemd/networkd.conf.d/50-frr.conf` to disable this behavior. The setting takes effect after systemd-networkd is restarted.

## Differences from FRR

Where FRR deviates from the relevant RFC, frr-rust follows the RFC unless this would impair interoperability. Examples:

| Function | FRR 10.7.1 | frr-rust |
|---|---|---|
| BGP Flowspec | Does not validate the origin of received rules | Validates rules according to RFC 8955 and RFC 9117 |
| OSPFv2 `summary-address` | Does not install a discard route, which can cause routing loops | Installs a discard route |
| EIGRP | Ignores messages that report a route as unreachable | Withdraws the route |
| BFD SHA1 authentication | Uses an algorithm that differs from RFC 5880 | Follows RFC 5880 and adapts to neighbors that run FRR |

Of the 2119 configuration statements extracted from the FRR source code, 2069 are recognized. Unsupported statements are rejected with an error message.

The following are not supported:

- Operating systems other than Linux
- ZAPI, and therefore the use of FRR daemons or third-party ZAPI clients together with frr-rust
- VNC and RFAPI

The complete list of differences and unsupported functions is maintained in [docs/frr-differences.md](docs/frr-differences.md) (in Chinese).

## Performance

The following table compares the BGP implementations with five neighbors and a total of 1.4 million paths. Both ran on the same machine with the same configuration and routes, and without installing routes in the kernel. The values are averages of two runs for FRR and three runs for frr-rust.

| | FRR 10.7.1 | frr-rust | Ratio |
|---|---|---|---|
| Time to receive and process all routes | 12.7 s | 1.4 s | 8.8 |
| CPU time for this step | 15.9 s | 1.3 s | 12.3 |
| Memory after convergence | 1212 MB | 246 MB | 4.9 |
| Time to send the full table to a new neighbor | 4.9 s | 0.53 s | 9.3 |
| Time to process the loss of a neighbor with 1 million routes | 4.6 s | 0.62 s | 7.5 |

The routes are generated, and the distribution of attributes in an actual Internet routing table may differ. The results of frr-rust vary by about 20% between runs.

Results and test procedures:

- [BGP](bench/README.md)
- [RIP, EIGRP, BFD and idle memory usage](bench/protocols.md)
- [OSPF and IS-IS](tools/igp_bench.py)
- [Multicast](crates/frr-pim/README.md#性能) (in Chinese)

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

`tools/ci.sh` runs Clippy and all tests. For crates that differ from `origin/main`, it also repeats the affected tests in a virtual machine with a complete kernel, which must be prepared as described in [`tools/vmroot.sh`](tools/vmroot.sh). `tools/ci.sh all` does so for all crates and builds the package. `tools/ci.sh fast` omits the virtual machine.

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
