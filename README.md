# frr-rust: FRRouting (FRR) rewritten in Rust

[![CI](https://github.com/Router46/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/Router46/frr-rust/actions/workflows/ci.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

frr-rust is a rewrite of [FRRouting](https://frrouting.org/) (FRR) in Rust, with FRR 10.7.1 as the reference version. It is a routing protocol suite for Linux that supports BGP, OSPF, IS-IS, EVPN, MPLS, SRv6, PIM and other protocols. It accepts existing FRR configurations, uses less CPU time and memory than FRR in the [tests performed](#performance), applies configuration changes as transactions with `commit` and rollback, and corrects a number of defects of FRR.

frr-rust is an independent project, maintained on a non-profit basis. This is not the official FRRouting repository, and the project is neither affiliated with nor endorsed by the FRRouting project. The official repository is [FRRouting/frr](https://github.com/FRRouting/frr).

Development is continuing. Requests for new functions can be submitted as [issues](https://github.com/Router46/frr-rust/issues) and are implemented as far as possible. [Functions not available in FRR](#functions-not-available-in-frr) lists the functions that frr-rust already provides in addition to those of FRR 10.7.1. The release numbers follow those of FRR (see [Version numbers](#version-numbers)).

> [!IMPORTANT]
> frr-rust has been tested in a production environment, with the state of the code before release 10.7.1-1. Apart from minor differences in configuration syntax, all functions used there worked as expected. [Production testing](#production-testing) lists the functions covered. All other functions have been tested only in laboratory environments. The software has not undergone a third-party security audit.

## Features

- An existing `frr.conf` can be used without conversion, and `vtysh` is operated in the same way as that of FRR. A small number of statements are [not supported](docs/frr-differences.md#尚未实现) (in Chinese). These are rejected with an error message, and the installation script reports them before it changes the system. Some [defaults](#differences-in-behavior) differ from those of FRR.
- In a test with 1.4 million BGP paths, including the installation of the routes in the kernel, frr-rust converged in 2.2 seconds and used 2.6 seconds of CPU time and 186 MB of memory. FRR required 14.6 seconds, 30.9 seconds of CPU time and 1803 MB. In the 18 workloads measured, frr-rust used between 4% and 97% of the CPU time of FRR, with approximately equal CPU time only when idle, and between 8% and 80% of the memory. The time for processing prefix lists and route maps depends very little on their length. See [Performance](#performance).
- Configuration changes to all protocols can be applied as transactions. `configure transaction` collects the changes, `show | compare` displays the differences, `commit check` validates the changes, and `commit` applies them together. `commit confirmed` reverts them automatically unless they are confirmed, and `rollback configuration N` returns to one of the last 20 versions. See [Reviewing and validating changes](#reviewing-and-validating-changes).
- A number of defects of FRR 10.7.1 are corrected. For example, EIGRP withdraws routes that a neighbor reports as unreachable; IS-IS with remote LFA uses the backup path after a link failure, whereas `isisd` terminates; SHA1 authentication of BFD conforms to RFC 5880; and `addpath-tx-best-selected N` sends N paths instead of N+1. See [Differences in behavior](#differences-in-behavior) and the [complete list](docs/frr-differences.md#修复的-frr-问题) (in Chinese).
- Each protocol runs in its own process. If a protocol process fails, the main process restarts it and restores its configuration while its routes remain in the kernel.
- Packets are parsed entirely in safe Rust. Within this repository, `unsafe` code is confined to [`crates/sys`](crates/sys), and the compiler rejects it in all other crates. The protocol processes keep only the four Linux capabilities required for using the network and opening files.
- Interfaces, addresses and VRFs are created and managed from the configuration and synchronized with the kernel in both directions.
- MLAG is built in and does not require an external MLAG daemon such as `clagd`.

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

The extent of support differs between protocols. Refer to the README of the respective [crate](#crates) for details (partly in Chinese). OSPF, IS-IS and OpenFabric are described in the documentation of [`crates/frr`](crates/frr/README.md) and in [docs/frr-differences.md](docs/frr-differences.md) (both in Chinese).

## Installation

### Requirements

- Linux 3.10 or later, including the kernel of CentOS 7. At startup, the program determines which functions the kernel provides. Commands for functions that are not available are hidden, and the corresponding statements in `frr.conf` are not read. See [Kernel versions](docs/kernels.md) (in Chinese).
- `nftables`, which is used for Flowspec, EVPN multihoming, MLAG and packet rewriting in policy routing.
- `modprobe`, which loads kernel modules such as those for MPLS, and `sg` (on Arch Linux `newgrp`), which gives new members of the `frrvty` group access to `vtysh` without logging in again. The packages install these programs and `nftables` as dependencies.
- For building: Rust 1.100 or later, a C compiler, CMake and the PCRE2 development files.

### Version numbers

A release has the version number of the FRR release that it is based on. Revisions based on the same version of FRR add a number after a hyphen. frr-rust 10.7.1-3 and 10.7.1-4 both correspond to FRR 10.7.1 in their functions and configuration syntax.

The number does not denote a release of the FRRouting project. The packages are named `frr-rust`, and `show version` displays both numbers: `frr-rust 10.7.1-4 (feature reference: FRR 10.7.1)`.

### Prebuilt packages

```sh
curl -fsSL https://raw.githubusercontent.com/Router46/frr-rust/main/install.sh | sudo sh
```

[`install.sh`](install.sh) identifies the system and the kernel, detects an existing installation of FRR, downloads the package of the [latest release](https://github.com/Router46/frr-rust/releases/latest), verifies its checksum and installs it. If FRR is present, the script uninstalls it and keeps its configuration; see [Migrating from FRR](#migrating-from-frr). If frr-rust is already installed, the script upgrades it; see [Upgrading](#upgrading).

| Systems | Installation |
|---|---|
| Debian 11 or later, Ubuntu 20.04 or later | `install.sh`, or the `.deb` file |
| CentOS 7, RHEL and compatible distributions 8 to 10, Fedora | `install.sh`, or the `.rpm` file |
| Arch Linux | `install.sh`, or the `.pkg.tar.zst` file |
| openSUSE Leap 16 | `zypper install --allow-unsigned-rpm FILE.rpm` |
| Alpine Linux | `apk add --allow-untrusted FILE.apk`, then `addgroup USER frrvty` for each user of `vtysh` |
| Other distributions with systemd or OpenRC | The `install.sh` in the `.tar.gz` archive |

The packages are available for x86_64 and 64-bit ARM. They do not carry a package signature. Beginning with 10.7.1-4, GitHub attests the commit and the workflow from which each package was built; `gh attestation verify FILE --repo Router46/frr-rust` verifies this statement. The `install.sh` in the `.tar.gz` archive is a separate script, which installs or upgrades the program and accepts only the option `--remove`. The `install.sh` of the repository requires systemd and accepts the following options, for example `curl ... | sudo sh -s -- --check`:

| Option | Function |
|---|---|
| `--check` | Reports what is installed and what would be done, without changing the system |
| `-y` | Replaces FRR, or restarts the service if an upgrade requires it, without asking for confirmation |
| `--force` | Continues even if the configuration contains statements that are not accepted, or if the version is already installed |
| `--use-running` | Takes over the configuration with which FRR is running instead of the saved file |
| `--rollback` | Reinstalls the FRR that was replaced, with its configuration |
| `--version X` | Installs the given version instead of the latest one |
| `--from PLACE` | Takes the packages and `SHA256SUMS` from a directory or URL, for systems without access to GitHub |

The `frr` service starts after installation. The package, except the one for Alpine Linux, adds the installing user to the `frrvty` group, whose members may run `vtysh` and change the entire routing configuration. To grant this access to another user, run `sudo usermod -aG frrvty USER`.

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
r1(config)# commit
r1(config)# end
r1# show ip bgp summary
```

`do show | compare` displays all pending changes. `commit confirmed 5` applies them and reverts them after five minutes unless they are confirmed with `commit`.

`configure terminal` applies each statement immediately, as in FRR, except that a route map takes effect as a whole when its section is left. In both modes the configuration is saved automatically and `write` is not required. Restarting the service therefore does not undo a change, unless the change was made with `commit confirmed` and has not yet been confirmed. Use `rollback configuration N` to return to an earlier configuration.

Configuration management, SNMP, NETCONF and gRPC are described in the documentation of [`crates/frr`](crates/frr/README.md) (in Chinese).

### Command line

`vtysh` is operated in the same way as that of FRR 10.7.1. This applies to abbreviations, to `do`, `quit` and `end` in every section, to completion with Tab and `?`, to the key bindings and the history file, and to the command-line options such as `-c`, `-f`, `-b` and `-E`. Commands that FRR does not provide, such as `commit` and `rollback`, never take precedence over the abbreviation of an FRR command.

About 13,000 statements generated from the command lists of FRR 10.7.1 were compared. For about 97% of the statements that both programs provide, the shortest abbreviation gives the same result. In most of the other cases, the abbreviation has only one or two letters per word, and frr-rust reports it as ambiguous.

The main remaining differences are listed below. The complete list is contained in [docs/frr-differences.md](docs/frr-differences.md#命令行vtysh) (in Chinese).

- In configuration mode, `show` displays the configuration. Commands that display the operational state are entered as `do show`, as in FRR.
- Long output pauses every 50 lines. `terminal length 0` disables this.
- Statements that contain passwords, and those entered with `-c`, are not written to the history file.
- The output can be filtered with `| exclude`, `| begin` and `| count` in addition to `| include`.
- `debug` entered outside the configuration mode does not change the configuration.
- Commands that refer to the internal structure of FRR, such as `show watchfrr`, `show mgmt` and `show work-queues`, are not available.

See [Command line (vtysh)](crates/frr/README.md#命令行vtysh) (in Chinese) for the key bindings, options and return values.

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

`show | compare` displays the effect of the pending changes in the current section, including statements that are removed implicitly; `do show | compare` displays all pending changes. `commit check` validates them without applying them:

```
r1# configure transaction
r1(config)# router bgp 65001
r1(config-router)# timers bgp 10 30
r1(config-router)# no neighbor 192.0.2.2
r1(config-router)# show | compare
 router bgp 65001
- neighbor 192.0.2.2 remote-as 65002
  address-family ipv4 unicast
-  neighbor 192.0.2.2 prefix-list OWN out
-  neighbor 192.0.2.2 prefix-list ANY in
+ timers bgp 10 30
r1(config-router)# commit check
No errors
r1(config-router)# discard
```

`configure exclusive` prevents other users, including NETCONF and gRPC clients, from changing the configuration until the user leaves the configuration mode or the session ends. `clear configuration lock` removes the lock.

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
3. Routes learned from BGP are installed, and routes are announced to BGP neighbors, when the Flowspec rules are complete. This is the case when every neighbor with an active Flowspec address family has sent End-of-RIB for it. The new rules replace those of the previous run as a whole. Neighbors that do not support Flowspec are not waited for. If End-of-RIB is not received within the time specified with `bgp graceful-restart restart-time` (default 120 seconds; the largest value if there are several instances), BGP continues without it and writes a message to the log. For a neighbor that does not support graceful restart, BGP waits only 10 seconds after the session has been established.

Static routes and routes from interior gateway protocols do not wait for Flowspec rules, because BGP sessions may depend on them.

Because forwarding is interrupted, BGP informs its neighbors when the service is stopped and does not claim to have preserved the forwarding state, even if `bgp graceful-restart preserve-fw-state` is configured. OSPF does not perform a graceful restart in this case. Neighbors can therefore use other paths until the router is ready.

During operation, a change to a policy or a packet filter also takes effect as a whole. The previous rules remain in effect until the new ones are, so no packet passes unfiltered in between, and no route is written to the kernel until the rules are in effect there, however long this takes. A rule that the kernel refuses is reported in the log and does not hold up the routes. Several statements that belong together should be applied with `configure transaction`.

This also applies to route maps, prefix lists and the other lists that filter routes. After a change, all existing routes are evaluated again immediately, and routes that are no longer permitted are withdrawn. A route map that is entered line by line takes effect when its section is left. A reference to a list or route map that does not exist permits no routes. As in FRR, this does not apply to a route map referenced with `call`, which is skipped, or to multicast boundaries and the prefix list for dense mode in PIM, which are then not in effect.

If a single protocol process fails, its routes remain in use while it restarts (see [Recovery from a process failure](#recovery-from-a-process-failure)). The third step applies to the new BGP process as well.

#### Forwarding during a restart

With the option `-g`, the routes of the previous run remain in use until the protocols have recovered. Forwarding is not interrupted, but packets may follow outdated routes during this time. The option is set with `sudo systemctl edit frr`:

```
[Service]
ExecStart=
ExecStart=/usr/sbin/frr -f /etc/frr/frr.conf -r -g 120
```

On systems with OpenRC, such as Alpine Linux, additional options are specified in `/etc/conf.d/frr`, in this case with `frr_args="-g 120"`.

The rules are replaced as described above. The old routes are removed when the last of the protocols concerned has recovered or its maximum waiting time has elapsed:

- BGP has recovered when all configured neighbors have sent End-of-RIB. The maximum waiting time is the value of `bgp graceful-restart restart-time`.
- OSPF has recovered when its graceful restart is complete, or 60 seconds after the start if none takes place. If `graceful-restart` is configured, the maximum waiting time is its grace period.
- IS-IS, OpenFabric, RIP, RIPng, EIGRP and Babel are considered recovered 60 seconds after the start.
- For protocols that do not report recovery, such as LDP and NHRP, the period specified with `-g` applies. This period is also the maximum waiting time for protocols without a restart time of their own.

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

1. Run `install.sh` with `--check`. It lists the statements that are not accepted, most of those that are accepted but have no effect, references to lists and route maps that are not defined, options that are not taken over, and the statements that have to be added to retain the behavior of FRR. It also reports the number of statements that are not read because the kernel lacks the required function. It does not change the system.

   ```sh
   curl -fsSL https://raw.githubusercontent.com/Router46/frr-rust/main/install.sh | sudo sh -s -- --check
   ```

2. Review the [changes in default behavior](docs/frr-differences.md#升级前请注意) (in Chinese). They do not cause error messages. In particular, Flowspec rules received from eBGP neighbors are validated by default, and with `frr defaults datacenter` next hops are not resolved through the default route. [Differences in behavior](#differences-in-behavior) lists all defaults that differ and the statements that retain the behavior of FRR.
3. Run `install.sh` without this option. After asking for confirmation, it saves FRR and its configuration in `/var/backups/frr-rust`, uninstalls FRR and installs frr-rust. If the new program does not start, FRR is restored. If the configuration contains statements that are not accepted, the script stops without changing the system. Change these statements, or use `--force` to continue without them.

The configuration remains in `/etc/frr/frr.conf`. The file `/etc/frr/daemons` is no longer used, because protocol processes are started according to the configuration. Installations of FRR from distribution packages, from the FRR repositories and from source code are recognized. Later updates of the system do not reinstall FRR.

On Debian and Ubuntu, use the script instead of installing the `.deb` file by hand. The package manager otherwise still regards `/etc/frr/frr.conf` as belonging to FRR, and a later `apt purge frr` deletes it.

To return to FRR, run `install.sh` with `--rollback`. This also restores the configuration as it was before the replacement. The later one is kept in the backup. A configuration that has been changed with frr-rust may contain statements that FRR does not recognize.

When the service is stopped, routes and packet filters remain in the kernel. The next start replaces them, which interrupts forwarding until the protocols have converged (see [Restart of the service](#restart-of-the-service)). This also applies to the change from FRR, but not to [upgrades](#upgrading). After the package has been removed, routes, policy routing rules and packet filters (the nftables tables whose names begin with `frr_`) that are no longer needed must be deleted manually or by restarting the system.

By default, systemd-networkd deletes routes that were added by other programs. The package installs `/usr/lib/systemd/networkd.conf.d/50-frr.conf` to disable this behavior. The setting takes effect after systemd-networkd is restarted.

## Upgrading

An upgrade does not restart the service. The main process changes to the new program in place. Of the other processes, only those whose code has changed are replaced, one after the other. A new process first reads the complete configuration, including the routing policy, and then takes over the connections and the state of its predecessor. The routes, rules and packet filters in the kernel are neither withdrawn nor rewritten.

```sh
sudo frr-upgrade --check             # show the available version and the processes to be replaced
sudo frr-upgrade                     # upgrade to the latest release
sudo frr-upgrade --version 10.7.1-1  # change to a specific version, which may be an older one
```

`frr-upgrade` is `install.sh` under a different name and is included in the `.deb`, `.rpm` and Arch Linux packages. It requires `apt`, `dnf`, `yum` or `pacman` and also accepts `--from` and `--force`. If one of the two versions cannot hand over its state, the script asks before it restarts the service; `--restart` omits this question. Permanent settings, such as `FROM=` for a mirror or `https_proxy=`, are specified in `/etc/default/frr-upgrade`. The following methods are equivalent:

| Method | Procedure |
|---|---|
| `vtysh` | `upgrade check`, `upgrade` or `upgrade version X`. These commands call `frr-upgrade` and have the same requirements. `show upgrade` displays the running version, the result of the last upgrade and the version of each process |
| Package manager | Install the new package. This also applies to openSUSE and Alpine Linux |
| `.tar.gz` archive | Run the `install.sh` in the new archive |
| Program built from source | `frr upgrade`, called with the new program. `--check` only displays what would be done, and `--all` also replaces processes whose code has not changed |

If the new version does not accept the configuration, or if a process cannot take over, the old version continues to run. `frr-upgrade` and [`install.sh`](install.sh) check the configuration before the installation and stop without changing the system if it is not accepted. If the change to the new version fails after the installation, they reinstall the previous package. With a package manager or the `.tar.gz` archive, the new version remains installed: correct the cause and run `frr upgrade`, or reinstall the previous version. Otherwise the new version is used when the service is next started.

### Measurements

The router had 5 BGP neighbors, 1.4 million received routes and 1 million routes in the kernel. It ran on a virtual machine with 4 cores of an Intel Xeon at 2.1 GHz and forwarded 5,000 or 20,000 packets per second. All processes were replaced in each of four upgrades:

| | Result |
|---|---|
| Duration of the upgrade | 0.6 to 0.8 s |
| Pause in processing by zebra | 38 to 55 ms |
| Pause in processing by BGP | 249 to 428 ms |
| Sessions closed | 0 |
| Routing updates sent to neighbors | 0 |
| Packets lost | 0 of 236,926 |
| Memory before, during (maximum) and after the upgrade | 190 MB, 319 MB, 171 MB |

In a further test, the new BGP process refused to take over. The router returned to the previous version within 1.5 seconds; no session was closed, and none of 37,599 packets was lost. The replacement of all 17 protocol processes on the middle one of three routers, and the upgrade of the two routers of an MLAG pair one after the other, were also completed without loss of packets. The packages were tested on Debian 13, Rocky Linux 9, Arch Linux and CentOS 7.

### Limitations of upgrades

- BMP stations, RPKI caches and FPM receivers see one reconnection. NETCONF and gRPC clients must connect again, and candidate configurations that have not been committed are lost.
- BGP sessions that are being established start again, as does an MRT export in progress.
- A failure in the network that occurs while a process is paused is detected after the pause.
- The free memory must be sufficient for a second copy of the largest process. If it is not, the old version continues to run.
- Upgrades have not been tested on systems with SELinux enabled.

[docs/upgrade.md](docs/upgrade.md) (in Chinese) describes the procedure, the effects for each protocol and the cases in which an upgrade is refused.

## Comparison with FRR

The comparison refers to FRR 10.7.1 on Linux. It is based on the source code and documentation of that version and on tests with both implementations.

### Functions not available in FRR

| Function | frr-rust | FRR 10.7.1 |
|---|---|---|
| Transactions in `vtysh` | `configure transaction`, `show \| compare`, `commit check` and `commit` for all protocols. `configure exclusive` prevents changes by other users | The transactional command line (`--tcli`) is intended for developers and is not supported by `vtysh`. `mgmtd` does not cover BGP, OSPF, IS-IS and other protocols |
| Confirmed commit | `commit confirmed` reverts the change unless it is confirmed, and notifies all logged-in users beforehand | Only in the transactional command line described above |
| Configuration history | The last 20 versions, `rollback configuration N` | The last 10 versions with `mgmt rollback`, only for functions managed by `mgmtd`, such as interfaces, static routes, RIP and route maps |
| Saving the configuration | Automatic | `write` is required |
| Validation of a configuration file | `frr -C` applies the file in an isolated network namespace, using the code of the protocols | `vtysh -C` checks the syntax |
| Starting protocols | A process is started when the configuration requires it and stopped when it is no longer required | Daemons are selected in `/etc/frr/daemons` |
| Failure of a protocol process | Its routes remain in the kernel, and the running configuration is restored | Its routes are removed unless graceful restart is in effect, and the saved configuration is loaded |
| Failure of the process for interfaces and routes (zebra) | Routes remain in the kernel, and BGP sessions are retained | `watchfrr` restarts all daemons |
| Failure of the BFD process | Sessions are retained while the process restarts | All sessions go down |
| Upgrade to a new version | Changed processes are replaced one after the other and hand over their sessions and state, so that sessions and forwarding are not interrupted | The daemons must be restarted, which closes their sessions. Graceful restart can retain the routes during this time |
| Changes to route policies | A route map takes effect as a whole when its section is left. Existing routes are evaluated again immediately after a change | Each statement takes effect when it is entered. BGP evaluates existing routes again after 5 seconds by default |
| Creating interfaces | VRF, bridge, bond, VLAN, VXLAN, veth, macvlan and dummy interfaces | Must be created with other tools |
| Changes made with system tools | Removing a configured address also removes it from the running configuration | The address remains in the configuration |
| MLAG | Built in, for IPv4 and IPv6 | Requires the external program `clagd`; IPv4 only |
| Flowspec filters | Installed with nftables, including port and value ranges in any combination, rate limiting and marking | The netfilter driver is not included, so rules that require packet filters have no effect. Rate limiting is not implemented |
| Flowspec validation | RFC 8955 and RFC 9117 | Not implemented |
| Policy routing | Matching ECN; changing addresses, ports, DSCP and ECN | Accepted in the configuration, but ignored on Linux |
| Next-hop groups in policy routing | Backup groups and resilient groups | Ignored by policy routing |
| NETCONF | Built in, with candidate configuration, confirmed commit and locking. As in FRR, BGP, OSPF, LDP and some other protocols cannot be configured through YANG. Their configuration is preserved but cannot be read or changed over NETCONF | Only through an optional plugin for Sysrepo |
| BFD authentication | MD5 and SHA1 according to RFC 5880 | SHA1 with an algorithm that differs from RFC 5880; no MD5 |
| BFD for PIM on IPv6 | `ipv6 pim bfd` | Not available |
| VRRP address owner | `priority 255` | The priority is limited to 254 |
| IS-IS inter-AS traffic engineering | RFC 9346 | The command replies that the function is not yet supported |
| BGP-LS | Also distributes OSPFv3 and OpenFabric topologies and the pseudonodes of broadcast networks | IS-IS, OSPFv2 and fabrics that use only BGP |
| EIGRP | Redistribution, summary addresses, static neighbors and MD5 authentication | The statements are not implemented or have no effect. MD5 authentication also fails between two FRR routers |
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
| Operating systems | Linux | Linux, FreeBSD, NetBSD, OpenBSD |
| Prebuilt packages | Yes, with a build attestation, without a package signature | Yes |
| Use in production | Tested to a limited extent, see [Production testing](#production-testing) | Established |

All statements that the daemons of FRR 10.7.1 write to `frr.conf` are accepted, except for a small number listed in [Not implemented](docs/frr-differences.md#尚未实现) (in Chinese); these are rejected with an error message. Statements without an equivalent in frr-rust are kept but have no effect. Most of them tune internal mechanisms of FRR, such as `zebra work-queue`; others are static pseudowires, additional log targets (`log extended`) and `no link-detect`. `frr -C` reports most of these statements and states the reason. Because ZAPI is not supported, FRR daemons cannot be used together with frr-rust on the same system.

### Differences in behavior

Where FRR deviates from the relevant RFC or from its own documentation, or fails, frr-rust implements the specified behavior unless this would impair interoperability. Examples:

| Function | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2 `summary-address` | Does not install a discard route, which can cause routing loops | Installs a discard route |
| OSPFv3 `area range` | Continues to advertise the summary after a filter has rejected all of its components | Stops advertising the summary |
| EIGRP | Ignores messages that report a route as unreachable | Withdraws the route |
| BGP `addpath-tx-best-selected N` | Sends N+1 paths | Sends N paths |
| IS-IS remote LFA | `isisd` terminates after a link failure | Uses the backup path |
| MSDP RPF check | Does not consider which neighbor advertised the route | Follows RFC 3618 |
| Removing configuration | Removing a statement after its enclosing section can fail or recreate the section | Statements can be removed in any order |

The following defaults and meanings also differ. They can change the behavior of an existing configuration without an error message. The configuration of FRR does not show these defaults, so `frr.conf` gives no indication of the difference. To retain the behavior of FRR, add the statement in the last column to the configuration. Before it replaces FRR and after the installation, `install.sh` lists those that concern the existing configuration. It does not add them.

| Configuration | FRR 10.7.1 | frr-rust | Statement that retains the behavior of FRR |
|---|---|---|---|
| Reference to a prefix list, access list, AS path list, community list or route map that does not exist | Several protocols permit all routes | No routes are permitted, with the exceptions stated in [Restart of the service](#restart-of-the-service) | Define the list or route map |
| Flowspec rules from eBGP neighbors | Not validated | Validated | `no neighbor X flowspec-validation` |
| Resolution of next hops through the default route with `frr defaults datacenter` | On, for VRFs that exist at the start | Off | `ip nht resolve-via-default` and `ipv6 nht resolve-via-default`, for each VRF |
| Logging of OSPF and OSPFv3 adjacency changes with `frr defaults datacenter` | On | Off | `log-adjacency-changes` |
| Number of equal-cost paths | Up to 256 in the official packages | Up to 16 for BGP and 64 for OSPF | `maximum-paths 256`; for BGP also `maximum-paths ibgp 256`, in each address family |
| SRv6 locator with `behavior usid` and a /48 prefix, without `block-len` and `node-len` | 24-bit block and 24-bit node | 32-bit block and 16-bit node | `block-len 24 node-len 24` in the `prefix` statement |
| Identifier of log messages, such as `[XXXXX-XXXXX]` | Shown | Not shown | `log unique-id` |
| Learning RPs from Auto-RP in PIM | Off after the start | On | `no autorp discovery` in `router pim` |
| /128 prefixes in IPv6 router advertisements | Advertised | Not advertised | `ipv6 nd prefix X/128` |
| Interval between two versions of an IS-IS LSP | 30 seconds | 50 milliseconds after the first change, increasing to 5 seconds while changes continue | `lsp-gen-interval 30` |
| Time in which BGP collects successive changes | At least 1 second | None when idle | `coalesce-time 1000` |
| Time until a changed route map applies to kernel routes | 5 seconds | None | `zebra route-map delay-timer 5` |
| Time for which unused nexthop groups remain in the kernel | 180 seconds | None | `zebra nexthop-group keep 180` |
| Command line over telnet, ports 2601–2623 | On at 127.0.0.1 | Off | No statement; use the option `-P frr` of the program |
| `hostname` | Sets the name used by FRR | Also changes the host name of the system | None |
| `show ip route` | Lists the routes added by the system or the administrator | Reports only their number | None; `show ip route kernel` lists them |

The complete list of differences and unsupported functions is maintained in [docs/frr-differences.md](docs/frr-differences.md) (in Chinese).

### Defaults that the configuration does not show

FRR does not write a setting to its configuration while it has its default value, and `show running-config` does not show it either. Only the `no` form appears once the setting is off. The following table lists settings that are on by default in FRR 10.7.1 without being shown. They are on by default in frr-rust as well and need no statement.

| Scope | Settings that are on by default |
|---|---|
| BGP neighbors | `neighbor X capability fqdn`, `neighbor X enforce-first-as`; `capability extended-nexthop` for interface neighbors; helper mode of graceful restart |
| BGP instances | `bgp default ipv4-unicast`, `bgp ebgp-requires-policy`, `bgp network import-check`, `bgp enforce-first-as`, `bgp reject-as-sets`, `bgp suppress-duplicates`, `bgp client-to-client reflection`, `bgp fast-external-failover`, `bgp graceful-restart notification`, `bgp hard-administrative-reset`, `bgp ipv6-auto-ra` |
| BGP VPN and SRv6 | `bgp retain route-target all`, `srv6-only` |
| BGP EVPN | `dup-addr-detection`, `use-es-l3nhg`; `advertise-pip` in VRF instances |
| BGP monitoring | `bmp stats send-experimental`, `bgp snmp traps rfc4273`, `bgp snmp traps rfc4382` |
| BGP with `frr defaults datacenter` | `bgp deterministic-med`, `bgp log-neighbor-changes`, `bgp default show-hostname`, `bgp default show-nexthop-hostname`, `bgp default dynamic-capability`, `bgp default software-version-capability`; `bgp ebgp-requires-policy` is off in this mode |
| OSPF | `ip ospf capability opaque`, `graceful-restart helper strict-lsa-checking` |
| IS-IS | `isis hello padding`, `isis three-way-handshake`, `isis topology ipv6-unicast`, `hostname dynamic`, `attached-bit send` |
| RIP, RIPng and Babel | `ip rip split-horizon`, `ipv6 ripng split-horizon`; `babel split-horizon` on `babel wired` interfaces |
| PIM, IPv4 and IPv6 | `ip pim bsm`, `ip pim unicast-bsm`, `ipv6 pim bsm`, `ipv6 pim unicast-bsm`, `send-v6-secondary` |
| VRRP | `vrrp N preempt`, `vrrp N checksum-with-ipv4-pseudoheader` |
| Routes and interfaces | `ip nht resolve-via-default` and `ipv6 nht resolve-via-default` (with `frr defaults traditional`), `zebra nexthop kernel enable`, `zebra nexthop resolve-via-backup`, `mpls fec nexthop-resolution`, `evpn accept-bgp-seq`, `ipv6 nd ra-fast-retrans`, `link-detect` |
| FPM | `fpm use-next-hop-groups`, `fpm use-route-replace` |

The table is based on the source code with which the daemons of FRR 10.7.1 write their configuration. In addition, both programs were run with the same configuration, and their state and packets were compared for BGP, OSPF, OSPFv3, IS-IS, RIP, RIPng, EIGRP, Babel, PIM, BFD, LDP, VRRP and IPv6 router advertisements. Timers and other numeric defaults are the same, apart from those listed in the previous section. Settings without an equivalent in frr-rust are not included, for example `service cputime-stats`, `log error-category`, and `proactive-arp` and `socket-per-interface` of OSPF.

As in FRR, a configuration file with a `frr version` earlier than 9.1 retains the defaults of that version. See [changes in default behavior](docs/frr-differences.md#升级前请注意) (in Chinese).

Unlike FRR, frr-rust keeps and displays defaults that are stated explicitly. For example, `bgp network import-check` is shown once it has been entered. The absence of a setting from the configuration does not mean that the function is off.

## Production testing

| Item | Details |
|---|---|
| Version | State of the code before release 10.7.1-1 |
| System and kernel | Debian 13 (amd64), Linux 6.12 |
| Previously installed | FRR 10.7.1 |
| Protocols and functions in use | BGP with IPv6 unicast (two route servers and one upstream) and EVPN with VXLAN (internal BGP with route reflection); OSPFv3 on point-to-multipoint interfaces with a cost for each neighbor; IPv6 static routes; prefix lists and route maps, including the source address of installed routes |

All functions listed worked as expected. Protocols and functions that are not listed have not been tested in production. Their support is based on the tests described under [Development](#development).

The existing configuration of FRR was used. The defaults and meanings listed under [Differences in behavior](#differences-in-behavior) apply.

## Known limitations

- VNC/RFAPI, ZAPI, Lua scripts and data planes other than the Linux kernel are not supported. [Not implemented](docs/frr-differences.md#尚未实现) (in Chinese) lists further functions that are missing in frr-rust or in both implementations.
- NETCONF and gRPC do not cover BGP, OSPF, LDP, OpenFabric, Babel, NHRP, PCEP, policy routing and MLAG. The functions covered are listed in [`crates/northbound`](crates/northbound/README.md) (in Chinese). SNMP provides read access only.
- If the kernel refuses a packet filter rule, or if `nft` is not installed, the rule is not in effect. This is reported in the log, and the routes are installed nevertheless.
- Kernels from 3.10 to 5.10 have been tested only in virtual machines without hardware support, and the packages for 64-bit ARM only in containers.
- After a restart of the service or the change from FRR, forwarding is interrupted until the protocols have converged (see [Restart of the service](#restart-of-the-service)). Upgrades are subject to the [limitations](#limitations-of-upgrades) described above.

## Performance

The comparison refers to the official package of FRR 10.7.1 for Ubuntu 24.04 and to frr-rust at commit `c50f84c`. Both ran on 29 December 2026 on the same virtual machine (4 cores of an Intel Xeon at 2.1 GHz, 15 GB of memory, Linux 6.18) with the same configuration, neighbors and routes. All processes of the router are included, and routes are installed in the kernel. The commit contains the code of release 10.7.1-4.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/performance.en-dark.svg">
  <img src="docs/images/performance.en.svg" alt="CPU time, completion time and memory of frr-rust relative to FRR 10.7.1">
</picture>

CPU time, completion time and memory relative to FRR 10.7.1 (100%); lower is better. The workloads were selected before the measurement, and all of them are shown. When idle, both require approximately the same CPU time.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cpu-time.en-dark.svg">
  <img src="docs/images/cpu-time.en.svg" alt="CPU time of frr-rust divided by that of FRR 10.7.1 for each workload">
</picture>

CPU time of each workload, frr-rust divided by FRR 10.7.1. A value below 1 means that frr-rust uses less. The data are the same as in the first chart.

The table contains the values in the form FRR / frr-rust. Every workload was run once with each program; individual runs can differ by more than 10%.

| Workload | CPU time (s) | Completion time (s) | Memory (MB) |
|---|---|---|---|
| BGP: receive 1.4 million paths from 5 neighbors | 30.95 / 2.63 | 14.64 / 2.17 | 1803 / 186 |
| BGP: advertise 1 million routes to a new neighbor | 2.88 / 0.21 | 4.17 / 0.43 | 1952 / 188 |
| BGP: 100,000 routes change | 2.12 / 0.21 | 0.75 / 0.17 | 1954 / 185 |
| BGP: receive 400,000 paths through filters | 4.33 / 0.60 | 2.81 / 0.47 | 436 / 98 |
| BGP: 100 neighbors with 1,000 routes each | 5.26 / 0.38 | 4.88 / 0.55 | 236 / 63 |
| Show the BGP table with 1 million routes | 1.25 / 0.49 | 1.19 / 0.36 | 1954 / 185 |
| BGP: loss of a neighbor with 1 million routes | 20.06 / 1.92 | 12.95 / 1.34 | 1877 / 151 |
| BGP: withdraw 400,000 routes | 10.75 / 1.01 | 6.80 / 0.98 | 1574 / 126 |
| 1 million routes change their next hop | 24.93 / 1.08 | 16.59 / 1.18 | 1634 / 148 |
| Learn 200,000 routes from the kernel | 2.18 / 0.25 | 1.83 / 1.04 | 151 / 37 |
| Start with a configuration of 40,000 lines | 22.84 / 2.73 | 11.12 / 2.31 | 678 / 64 |
| OSPFv2: synchronize with 2,500 routers | 0.61 / 0.10 | 7.38 / 5.20 | 80 / 38 |
| OSPFv2: 20 link changes | 1.47 / 0.56 | – | 96 / 40 |
| IS-IS: synchronize with 2,500 routers | 0.90 / 0.08 | 27.25 / 22.12 | 585 / 50 |
| IS-IS: 20 link changes | 4.48 / 1.66 | – | 585 / 54 |
| RIP: 10,000 routes, 75 s | 0.15 / 0.07 | – | 40 / 24 |
| BFD: 300 sessions at 300 ms, 30 s | 0.60 / 0.35 | – | 28 / 20 |
| Idle for 60 s | 0.06 / 0.06 | – | 46 / 36 |

- Completion time is not stated where protocol timers or the test determine the duration. For OSPF and IS-IS, most of the completion time is that of the neighbor, which runs FRR in both cases. For RIP, BFD and idle operation, the neighbor runs frr-rust in both cases.
- The kernel of the test system does not support IPv6, MPLS, VRFs and multicast routing. OSPFv3, LDP, EVPN and PIM are therefore not included.
- The routes are generated, and the distribution of attributes in an actual Internet routing table may differ.

### BGP filters

In these workloads, four neighbors announce the same 100,000 prefixes, and every route passes through the inbound filter shown. In the last two rows, 100,000 routes pass through the outbound filter of one neighbor. The table contains the CPU time of all processes in seconds; the difference from the row without a filter is the cost of the filter.

| Filter | FRR 10.7.1 | frr-rust |
|---|---|---|
| None | 3.31 | 0.33 |
| Prefix list with 100 entries | 3.35 | 0.38 |
| Prefix list with 10,000 entries | 3.41 | 0.39 |
| Route map with 10 entries, each with a prefix list | 3.66 | 0.43 |
| Route map with 100 entries, each with a prefix list | 3.88 | 0.50 |
| Route map with 1,000 entries, each with a prefix list | 3.97 | 0.48 |
| AS path list with 100 regular expressions | 27.92 | 0.37 |
| Community list with 1,000 entries | 6.11 | 0.36 |
| Route map with 100 entries, each with a community list | 4.48 | 0.37 |
| Typical filter of a provider: prefixes, AS paths and communities | 5.14 | 0.66 |
| None, outbound | 0.27 | 0.03 |
| Route map with 100 entries, outbound | 0.36 | 0.06 |

frr-rust determines from the prefix and the communities of a route which entries can match and evaluates only these. The regular expressions of a list are evaluated together. The time therefore depends very little on the length of a prefix list or route map.

### Earlier measurements

The following results were obtained with development versions before the first release and have not been repeated:

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| 1.5 million IPv4 routes submitted by another process: time to install | 20.75 s | 1.64 s |
| Same routes: time to change the next hop of all routes | 19.99 s | 0.85 s |
| Same routes: time to withdraw | 19.39 s | 1.16 s |
| PIM, 5,000 (S,G) joins: time until installed | 48.9 s | 1.1 s |
| PIM, after the joins: memory of the protocol process | 19.6 MiB | 14.7 MiB |
| EIGRP, 10,000 routes: CPU time | 0.20 s | 0.08 s |
| EIGRP, 10,000 routes: memory of all processes | 40.7 MB | 30.4 MB |

The PIM test ran in a virtual machine without hardware support, so its times are suitable only for comparison with each other.

Test procedures and all results: [comparison with FRR and BGP alone](bench/README.md), [kernel routes](bench/zebra.md), [multicast](crates/frr-pim/README.md#性能) (in Chinese), [RIP, EIGRP, BFD and idle memory usage](bench/protocols.md).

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
| `process` | Common parts of all protocol processes: start and end, services of other modules, logging, SNMP |
| `proto-rt`, `sys`, `testnet` | Event loop and sockets, system calls, networks for tests |

Third-party dependencies may contain `unsafe` code. Three of them are C libraries: mimalloc, the memory allocator of all processes; libyang, which is used only by the `frr-northbound` process; and PCRE2, which libyang requires.

## Development

```sh
cargo build --release
tools/test.sh             # build and run all tests
tools/test.sh -p zebra    # test a single crate
tools/ci.sh               # checks to run before pushing
tools/ci.sh again         # the same, without tests that have passed with the same sources
```

The tests require root privileges. System tests run in network namespaces and use real packets and kernel routes. Tests for functions that the running kernel lacks have no effect, and `tools/test.sh` reports them.

`tools/ci.sh` runs Clippy and all tests, and repeats the system tests with a complete kernel. That kernel runs as an ordinary process (User Mode Linux) and skips waiting times; [`tools/uml.sh`](tools/uml.sh) downloads and builds it on first use. `tools/ci.sh all` also builds the package. `tools/ci.sh fast` omits the complete kernel. To test with the kernel of a distribution and several CPUs, use [`tools/vmroot.sh`](tools/vmroot.sh).

The GitHub workflow runs Clippy, all tests and the package build. In a pull request, it omits what has already passed with the same sources: a change to the documentation starts no tests, a change to one crate starts the tests of the crates that depend on it, and after a failure only the programs that have not passed run again. After a merge everything runs. [`tools/tests.py`](tools/tests.py) determines what to run. Comparisons with FRR are not part of the workflow. `tests/interop/run.sh` and `tools/commands.py` require a source tree in which FRR has been built. The other tests listed here require an installation in `/opt/frr` or in the directory specified with `FRR_PREFIX`; those in `crates/*/tests/system.rs` are skipped if FRR is not installed:

| Test | Scope |
|---|---|
| `tests/interop/run.sh` | Compares the routes advertised by FRR and frr-rust for the same input, in 35 BGP scenarios |
| `tools/interop*.py`, individual tests in `crates/*/tests/system.rs` | Tests interoperability with FRR daemons |
| `tools/commands.py` | Determines which FRR commands are recognized |

[`tools/upgrade_test.py`](tools/upgrade_test.py) performs the measurements described in [Upgrading](#measurements) and does not require FRR.

### Contribution guidelines

- Conformance to the relevant standards takes precedence. The order in which policies are applied follows the source code of FRR 10.7.1.
- New differences from FRR are documented in [docs/frr-differences.md](docs/frr-differences.md) (in Chinese).
- Maintained third-party crates are preferred to new implementations, provided that they conform to the standards and perform adequately.
- `unsafe` code is permitted only in `crates/sys` and must be accompanied by a justification of its safety.
- `no` statements must work in any order. This is verified by `crates/frr/tests/removal.rs`.
- Tests that fail intermittently are treated as failures and must be investigated.
- Changes to `README.md` are also made in `README.zh-CN.md`, and vice versa.

## License

frr-rust is free software under the [GNU General Public License](LICENSE), version 2 or, at your option, any later version (`GPL-2.0-or-later`). FRR is distributed under the same license.

The programs also contain third-party libraries. Some of them are available only under the Apache License 2.0, which is compatible with version 3 of the GPL but not with version 2, so the compiled programs as a whole are distributed under version 3. The packages contain the notices of all libraries in `third-party-licenses.txt`, in the directory `/usr/share/doc/frr-rust`.

The YANG modules in `crates/northbound/yang/` and the interface definitions in `crates/northbound/proto/` originate from FRR and the IETF and remain under their respective licenses, except for `frr-pathd`, `frr-deviations-ietf-key-chain` and `ietf-syslog-types`, which were written for this project. The patches `tools/sharpd-prefixes.patch` and `tools/uml.patch`, which are used only for benchmarks and tests, change files of FRR and Linux and are under the licenses of those files. See [`debian/copyright`](debian/copyright) for details.

This project is not affiliated with the FRRouting project.
