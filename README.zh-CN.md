# frr-rust：FRRouting（FRR）的 Rust 重构版

[![CI](https://github.com/Router46/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/Router46/frr-rust/actions/workflows/ci.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue.svg)](LICENSE)

[English](README.md) | 简体中文

frr-rust 是 [FRRouting](https://frrouting.org/)（FRR）的 Rust 重构版，以 FRR 10.7.1 为参照版本。它是用于 Linux 的路由协议套件，支持 BGP、OSPF、IS-IS、EVPN、MPLS、SRv6、PIM 等协议。frr-rust 兼容现有的 FRR 配置，在[已进行的测试](#性能)中 CPU 时间和内存占用低于 FRR，以事务方式应用配置变更（`commit` 和回滚），并修复了 FRR 的若干缺陷。

frr-rust 为独立的非盈利项目。本仓库不是 FRRouting 官方仓库，与 FRRouting 项目没有从属关系，也未获其认可。官方仓库为 [FRRouting/frr](https://github.com/FRRouting/frr)。

本项目持续开发，新的功能需求可通过 [Issues](https://github.com/Router46/frr-rust/issues) 提出，并将尽量实现。[FRR 不具备的功能](#frr-不具备的功能)列出 frr-rust 在 FRR 10.7.1 之外已经提供的功能。版本编号沿用 FRR 的编号（见[版本编号](#版本编号)）。

> [!IMPORTANT]
> frr-rust 已在生产环境中进行测试，所用代码为 10.7.1-1 发布之前的状态。除配置语法略有差异外，所使用的功能均正常运行，符合预期。测试涉及的功能见[生产环境测试](#生产环境测试)，其他功能仅在实验环境中测试。本项目未经第三方安全审计。

## 特性

- 现有的 `frr.conf` 无需转换即可使用，`vtysh` 的操作方式与 FRR 相同。少数语句[尚不支持](docs/frr-differences.md#尚未实现)，会被拒绝并返回错误信息，安装脚本在更改系统之前予以报告。部分[默认值](#行为差异)与 FRR 不同。
- 在 140 万条 BGP 路径的测试中（包括将路由安装到内核），frr-rust 的收敛时间为 2.2 秒，CPU 时间为 2.6 秒，内存占用为 186 MB；FRR 分别为 14.6 秒、30.9 秒和 1803 MB。在全部 18 个测试项目中，frr-rust 的 CPU 时间为 FRR 的 4% 至 97%，仅在空闲时与 FRR 基本相同；内存占用为 FRR 的 8% 至 80%。前缀列表和 route-map 的处理时间几乎不受其长度影响。详见[性能](#性能)。
- 所有协议的配置变更均可以事务方式应用。`configure transaction` 收集变更，`show | compare` 显示差异，`commit check` 检查有效性，`commit` 一次性应用全部变更。`commit confirmed` 在未经确认时自动撤销变更，`rollback configuration N` 恢复到最近 20 个版本之一。详见[查看和检查变更](#查看和检查变更)。
- 修复了 FRR 10.7.1 的若干缺陷。例如：EIGRP 撤销邻居通告为不可达的路由；使用远程 LFA 时，IS-IS 在链路故障后切换到备份路径，而 `isisd` 会异常退出；BFD 的 SHA1 认证符合 RFC 5880；`addpath-tx-best-selected N` 发送 N 条路径，而非 N+1 条。详见[行为差异](#行为差异)和[完整列表](docs/frr-differences.md#修复的-frr-问题)。
- 每个协议运行在独立的进程中。协议进程异常退出后，主进程会将其重新启动并恢复配置，其间该协议的路由保留在内核中。
- 报文解析全部使用安全的 Rust 代码。在本仓库中，`unsafe` 代码仅存在于 [`crates/sys`](crates/sys)，其他 crate 均由编译器禁止使用。协议进程仅保留使用网络和打开文件所需的四项 Linux 权限（capabilities）。
- 可通过配置创建和管理接口、地址与 VRF，并与内核双向同步。
- 内置 MLAG，不需要 `clagd` 等外部 MLAG 守护进程。

FRR 不提供的功能见[与 FRR 的对比](#与-frr-的对比)，使用方法见[配置示例](#配置示例)。

### 支持的协议和功能

| 类别 | 支持范围 |
|---|---|
| BGP | IPv4 和 IPv6 单播与组播、标签单播、VPNv4/VPNv6、EVPN（VXLAN）、Flowspec、BGP-LS、add-path、平滑重启、RPKI、BMP、MPLS 与 SRv6 VPN |
| 链路状态协议 | OSPFv2、OSPFv3、IS-IS、OpenFabric、SR-MPLS、SRv6、TI-LFA、远程 LFA、流量工程 |
| 距离向量协议 | RIP、RIPng、EIGRP、Babel |
| 组播 | IPv4 和 IPv6 的 PIM-SM、PIM-SSM 与 PIM-DM，IGMP、MLD、BSR、Auto-RP、MSDP |
| 其他协议 | LDP、BFD、S-BFD、VRRP、NHRP（DMVPN）、SR Policy、PCEP |
| 跨设备链路聚合 | 支持 IPv4 和 IPv6 的 MLAG，可与 VXLAN 和组播配合使用 |
| Linux 网络 | 接口、地址、VRF、静态路由、策略路由、MPLS、EVPN、SRv6、FPM |
| 管理接口 | `vtysh`、telnet、NETCONF、gRPC、SNMP（只读） |

各协议的支持程度有所不同，详见相应 [crate](#crate-列表) 的 README（部分为英文）。OSPF、IS-IS 和 OpenFabric 的说明见 [`crates/frr`](crates/frr/README.md) 的文档和 [docs/frr-differences.md](docs/frr-differences.md)。

## 安装

### 系统要求

- Linux 3.10 或更高版本，包括 CentOS 7 的内核。程序启动时检测内核提供的功能：对于不可用的功能，相关命令不显示，`frr.conf` 中的相应语句不读取。详见[内核版本](docs/kernels.md)。
- `nftables`，用于 Flowspec、EVPN 多归属、MLAG 以及策略路由中的报文改写。
- `modprobe` 和 `sg`（在 Arch Linux 上为 `newgrp`）。前者用于加载 MPLS 等内核模块；后者使 `frrvty` 组的新成员无需重新登录即可使用 `vtysh`。软件包将这两个程序和 `nftables` 作为依赖项安装。
- 编译环境：Rust 1.100 或更高版本、C 编译器、CMake 和 PCRE2 开发文件。

### 版本编号

每个版本采用其所依据的 FRR 版本号。基于同一 FRR 版本的补丁版本在其后增加连字符和序号。frr-rust 10.7.1-3 和 10.7.1-4 的功能和配置语法均对应 FRR 10.7.1。

该编号不表示 FRRouting 项目的发布版本。软件包名称为 `frr-rust`，`show version` 同时显示两个编号：`frr-rust 10.7.1-4 (feature reference: FRR 10.7.1)`。

### 预编译软件包

```sh
curl -fsSL https://raw.githubusercontent.com/Router46/frr-rust/main/install.sh | sudo sh
```

[`install.sh`](install.sh) 识别系统、内核和已安装的 FRR，下载[最新版本](https://github.com/Router46/frr-rust/releases/latest)的软件包，核对校验和后安装。如果系统中已有 FRR，脚本将其卸载并保留配置，详见[从 FRR 迁移](#从-frr-迁移)。如果已安装 frr-rust，脚本对其进行升级，详见[升级](#升级)。

| 系统 | 安装方式 |
|---|---|
| Debian 11 及以上、Ubuntu 20.04 及以上 | `install.sh`，或 `.deb` 文件 |
| CentOS 7，RHEL 及其兼容发行版 8 至 10，Fedora | `install.sh`，或 `.rpm` 文件 |
| Arch Linux | `install.sh`，或 `.pkg.tar.zst` 文件 |
| openSUSE Leap 16 | `zypper install --allow-unsigned-rpm 文件.rpm` |
| Alpine Linux | `apk add --allow-untrusted 文件.apk`，然后为每个使用 `vtysh` 的用户执行 `addgroup 用户名 frrvty` |
| 其他使用 systemd 或 OpenRC 的发行版 | `.tar.gz` 压缩包中的 `install.sh` |

软件包提供 x86_64 和 64 位 ARM 版本，不带软件包签名。自 10.7.1-4 起，GitHub 对每个软件包所依据的提交和构建流程出具证明，可用 `gh attestation verify FILE --repo Router46/frr-rust` 验证。`.tar.gz` 压缩包中的 `install.sh` 是另一个脚本，用于安装或升级程序，仅支持 `--remove` 选项。本仓库的 `install.sh` 要求系统使用 systemd，并支持下列选项，用法如 `curl ... | sudo sh -s -- --check`：

| 选项 | 功能 |
|---|---|
| `--check` | 报告当前的安装情况和将要执行的操作，不更改系统 |
| `-y` | 替换 FRR，或在升级需要重启服务时，不要求确认 |
| `--force` | 配置中存在不接受的语句，或该版本已经安装时，仍继续执行 |
| `--use-running` | 采用 FRR 当前的运行配置，而非已保存的文件 |
| `--rollback` | 重新安装被替换的 FRR，并恢复其配置 |
| `--version X` | 安装指定版本，而非最新版本 |
| `--from 位置` | 从指定目录或 URL 获取软件包和 `SHA256SUMS`，用于无法访问 GitHub 的系统 |

安装完成后，`frr` 服务自动启动。除 Alpine Linux 的软件包外，软件包会将执行安装的用户加入 `frrvty` 组，该组成员可以使用 `vtysh` 并修改全部路由配置。如需授权其他用户，请执行 `sudo usermod -aG frrvty 用户名`。

### 在 Debian 13 上编译

Debian 13 自带的 Rust 版本过低，需使用 `rustup` 安装当前稳定版。`rustup` 会取代 `cargo` 和 `rustc` 软件包。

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

仅构建 Debian 软件包：

```sh
docker build --target deb --output . .
```

### 在其他发行版上编译

```sh
cargo build --release
```

生成的程序为 `target/release/frr` 和 `target/release/vtysh`。systemd 单元文件见 [`tools/frr.service`](tools/frr.service)。

## 快速入门

以下示例与一个邻居建立 BGP 会话，并发布一个前缀。与 FRR 相同，未配置策略时不与 eBGP 邻居交换路由，因此示例中需要配置前缀列表。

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

`do show | compare` 显示全部待提交的变更。`commit confirmed 5` 使变更生效；如果五分钟内未执行 `commit` 确认，变更将自动回滚。

`configure terminal` 与 FRR 相同，每条语句立即生效；但 route-map 在离开该配置块时整体生效。两种模式均自动保存配置，无需执行 `write`，因此重启服务不能撤销变更，经 `commit confirmed` 提交且尚未确认的变更除外。如需恢复到先前的配置，请使用 `rollback configuration N`。

配置管理、SNMP、NETCONF 和 gRPC 的使用方法见 [`crates/frr`](crates/frr/README.md)。

### 命令行

`vtysh` 的操作方式与 FRR 10.7.1 相同，包括命令缩写，各配置块中的 `do`、`quit` 和 `end`，Tab 与 `?` 补全，快捷键和历史记录文件，以及 `-c`、`-f`、`-b`、`-E` 等启动参数。FRR 不具备的命令（如 `commit` 和 `rollback`）不会占用 FRR 命令的缩写。

以 FRR 10.7.1 的命令列表生成约 13,000 条语句进行比较，在两者均提供的语句中，约 97% 的最短缩写结果相同。其余大部分为每个词仅一至两个字母的缩写，frr-rust 提示存在歧义。

仍存在的主要差异如下，完整列表见 [docs/frr-differences.md](docs/frr-differences.md#命令行vtysh)。

- 在配置模式下，`show` 显示配置。查看运行状态的命令与 FRR 相同，以 `do show` 形式输入。
- 较长的输出每 50 行暂停一次，可使用 `terminal length 0` 关闭。
- 包含密码的语句以及通过 `-c` 执行的语句不写入历史记录文件。
- 除 `| include` 外，还可使用 `| exclude`、`| begin` 和 `| count` 过滤输出。
- 在配置模式之外输入的 `debug` 不改变配置。
- 涉及 FRR 内部结构的命令不可用，例如 `show watchfrr`、`show mgmt` 和 `show work-queues`。

快捷键、启动参数和返回值见[命令行（vtysh）](crates/frr/README.md#命令行vtysh)。

## 配置示例

以下示例说明 FRR 不提供或行为不同的功能。

### 接口和 VRF

以下语句在内核中创建 VRF、网桥和 VLAN 接口：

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

此后如果使用 `ip address del 10.5.0.1/24 dev br0` 删除该地址，运行配置中的相应语句也会被删除。

### 查看和检查变更

`show | compare` 显示当前配置块中待提交变更的实际效果，包括随之删除的语句；`do show | compare` 显示全部待提交的变更。`commit check` 检查变更的有效性，但不使其生效：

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

`configure exclusive` 在该用户退出配置模式或会话结束之前，禁止其他用户修改配置，包括 NETCONF 和 gRPC 客户端。`clear configuration lock` 可解除锁定。

### 进程故障恢复

使用 `kill -9` 终止 BGP 进程后，其路由仍保留在内核中：

```
$ ip route show proto bgp
10.2.0.0/16 nhid 15000003 via 192.0.2.2 dev eth0 metric 20
```

该进程会重新启动并恢复配置。`show modules` 显示重启记录（节选）：

```
r1# show modules
Module      State        Process      Uptime  Restarts  Last failure
core        running          176    00:00:35         0  -
zebra       running          177    00:00:35         0  -
bgp         running          447    00:00:10         1  the process died
ospf        not in use         -           -         0  -
```

### 服务重启

重启后，路由在其适用的规则生效之后才会使用：

1. 完整读取配置。策略路由及其报文过滤器整体替换上一次运行留下的内容。各协议在此步骤之后才获得自身配置（包括全部 route-map 和前缀列表），随后建立会话。
2. 安装静态路由，并撤销上一次运行留下的其他全部路由。
3. Flowspec 规则收齐后，安装从 BGP 学到的路由，并向 BGP 邻居通告路由。每个启用了 Flowspec 地址族的邻居均发送该地址族的 End-of-RIB，即视为收齐。新规则整体替换上一次运行留下的规则。不支持 Flowspec 的邻居不在等待之列。如在 `bgp graceful-restart restart-time` 指定的时间内（默认 120 秒；配置了多个实例时取最大值）未收到 End-of-RIB，BGP 不再等待，并写入日志。对于不支持平滑重启的邻居，BGP 在会话建立后仅等待 10 秒。

静态路由和内部网关协议的路由不等待 Flowspec 规则，因为 BGP 会话可能依赖这些路由。

由于转发会中断，服务停止时 BGP 会通知邻居，并且不声明转发状态已保留，即使配置了 `bgp graceful-restart preserve-fw-state` 也是如此。OSPF 在此情况下不进行平滑重启。因此，在路由器就绪之前，邻居可以使用其他路径。

运行期间，对策略或报文过滤器的修改同样整体生效。新规则生效之前，原有规则保持有效，替换过程中没有报文会绕过过滤；规则在内核中生效之前，不向内核写入路由，等待时间不设上限。内核拒绝的规则会写入日志，不阻塞路由。相互关联的多条语句应使用 `configure transaction` 一次提交。

用于过滤路由的 route-map、前缀列表及其他列表同样如此。修改后立即重新判定全部已有路由，并撤销不再允许的路由。逐条输入的 route-map 在离开该配置块时整体生效。引用不存在的列表或 route-map 时，不允许任何路由通过。与 FRR 相同，下列情况除外：`call` 引用的 route-map 不存在时跳过该引用；PIM 的组播边界和密集模式前缀列表不存在时，相应设置不生效。

单个协议进程发生故障时，其路由在进程重启期间继续使用（见[进程故障恢复](#进程故障恢复)）。第 3 步同样适用于新的 BGP 进程。

#### 重启期间保持转发

使用 `-g` 选项时，上一次运行的路由继续使用，直到各协议恢复完成。转发不会中断，但在此期间报文可能沿已失效的路由转发。通过 `sudo systemctl edit frr` 设置该选项：

```
[Service]
ExecStart=
ExecStart=/usr/sbin/frr -f /etc/frr/frr.conf -r -g 120
```

在 Alpine Linux 等使用 OpenRC 的系统中，附加选项在 `/etc/conf.d/frr` 中指定，此处为 `frr_args="-g 120"`。

规则的替换方式与上文相同。最后一个相关协议恢复完成或达到其最长等待时间时，旧路由被删除：

- BGP：所有已配置的邻居均发送 End-of-RIB 后视为恢复完成。最长等待时间为 `bgp graceful-restart restart-time` 的值。
- OSPF：平滑重启完成后视为恢复完成；未进行平滑重启时，为启动后 60 秒。配置了 `graceful-restart` 时，最长等待时间为其 grace-period。
- IS-IS、OpenFabric、RIP、RIPng、EIGRP 和 Babel：启动 60 秒后视为恢复完成。
- LDP 和 NHRP 等不报告恢复状态的协议：等待 `-g` 选项指定的时间。没有自身重启时间的协议，其最长等待时间同样由该选项决定。

### 修改报文的策略路由

将从 `eth1` 收到、源地址属于 10.1.0.0/16 且目的端口为 5060 的 UDP 报文发往 192.0.2.2，并标记为 DSCP EF：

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

用于修改报文、Flowspec 和 EVPN 多归属的报文过滤器在相应规则出现后立即安装。过滤器先于其适用的路由生效（见[服务重启](#服务重启)）。

### MLAG

两台路由器为同一主机提供服务，主机通过一个 LACP bond 同时连接两台路由器。第二台路由器的配置仅 `backup-address` 不同：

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

`peerlink` 和 `bond1` 须为同一网桥的端口，且 `peerlink` 上须有配置了 IP 地址的 VLAN 接口。`show mlag` 显示运行状态（节选）：

```
r1# show mlag
MLAG: together
  Peer link: peerlink up, session over peerlink.4094
  Backup: 192.0.2.2 answers
  System MAC: 44:38:39:ff:00:01, priority 32768
  Bonds: in service
  Conflicts: none
```

完整的配置步骤以及与 VXLAN 和组播配合使用的方法见 [`crates/mlag`](crates/mlag/README.md)。

### EIGRP 和 BFD 认证

以下示例配置 EIGRP 的重分发、汇总地址和认证，以及使用 MD5 的 BFD 配置模板：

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

启动 `frr` 时增加 `-M netconf` 选项，并在 `sshd_config` 中加入以下内容：

```
Subsystem netconf /usr/bin/vtysh --netconf
```

客户端即可通过 `ssh -s 主机 netconf` 连接。登录用户须为 `root` 或 `frrvty` 组成员。

## 从 FRR 迁移

1. 使用 `--check` 选项运行 `install.sh`。脚本列出不被接受的语句、大部分可接受但不起作用的语句、对未定义的列表和 route-map 的引用、不会沿用的选项，以及为保持 FRR 的行为而需要写入配置的语句，并报告因内核缺少相应功能而不读取的语句数量。该操作不更改系统。

   ```sh
   curl -fsSL https://raw.githubusercontent.com/Router46/frr-rust/main/install.sh | sudo sh -s -- --check
   ```

2. 查阅[默认行为的变化](docs/frr-differences.md#升级前请注意)。这些变化不会产生错误提示，其中需要特别注意的是，来自 eBGP 邻居的 Flowspec 规则默认须通过校验；使用 `frr defaults datacenter` 时，不经默认路由解析下一跳。[行为差异](#行为差异)一节列出全部不同的默认值，以及保持 FRR 行为所需的语句。
3. 不带该选项运行 `install.sh`。经确认后，脚本将 FRR 及其配置备份至 `/var/backups/frr-rust`，卸载 FRR 并安装 frr-rust。新程序无法启动时，自动恢复 FRR。如果配置中存在不被接受的语句，脚本停止执行且不更改系统。此时应修改这些语句，或使用 `--force` 忽略这些语句并继续。

配置保留在 `/etc/frr/frr.conf` 中。协议进程根据配置启动，不再使用 `/etc/frr/daemons`。脚本可识别通过发行版软件包、FRR 官方软件源和源码安装的 FRR。此后更新系统不会重新安装 FRR。

在 Debian 和 Ubuntu 上，请使用脚本，而不要手工安装 `.deb` 文件。否则软件包管理器仍将 `/etc/frr/frr.conf` 视为 FRR 的文件，此后执行 `apt purge frr` 会将其删除。

如需恢复使用 FRR，请使用 `--rollback` 选项运行 `install.sh`。该操作同时恢复替换之前的配置，此后的配置保存在备份目录中。经 frr-rust 修改的配置可能包含 FRR 无法识别的语句。

服务停止后，路由和报文过滤器保留在内核中，下次启动时被替换；在各协议完成收敛之前，转发会中断（见[服务重启](#服务重启)）。从 FRR 迁移时同样如此，[升级](#升级)则不会。卸载软件包后，不再需要的路由、策略路由规则和报文过滤器（名称以 `frr_` 开头的 nftables 表）须手动删除，或通过重启系统清除。

systemd-networkd 默认删除由其他程序添加的路由。软件包安装的 `/usr/lib/systemd/networkd.conf.d/50-frr.conf` 会关闭此行为，该设置在 systemd-networkd 重启后生效。

## 升级

升级不会重启服务。主进程在原地切换为新程序；其他进程中，仅替换代码有变化的进程，并逐个进行。新进程先读取全部配置（包括路由策略），再接管原进程的连接和状态。内核中的路由、规则和报文过滤器既不撤销，也不重新写入。

```sh
sudo frr-upgrade --check             # 显示可用的版本和将要替换的进程
sudo frr-upgrade                     # 升级到最新版本
sudo frr-upgrade --version 10.7.1-1  # 切换到指定版本，可以是较旧的版本
```

`frr-upgrade` 与 `install.sh` 是同一脚本，包含在 `.deb`、`.rpm` 和 Arch Linux 软件包中，要求系统使用 `apt`、`dnf`、`yum` 或 `pacman`，并同样支持 `--from` 和 `--force`。两个版本中有一个无法移交状态时，脚本在重启服务之前要求确认；`--restart` 选项省略该确认。固定设置写入 `/etc/default/frr-upgrade`，例如指定镜像的 `FROM=` 或 `https_proxy=`。下列方式与之等效：

| 方式 | 操作 |
|---|---|
| `vtysh` | `upgrade check`、`upgrade` 或 `upgrade version X`。这些命令调用 `frr-upgrade`，系统要求与其相同。`show upgrade` 显示正在运行的版本、最近一次升级的结果以及每个进程的版本 |
| 软件包管理器 | 安装新的软件包，同样适用于 openSUSE 和 Alpine Linux |
| `.tar.gz` 压缩包 | 运行新压缩包中的 `install.sh` |
| 从源码编译的程序 | 使用新程序执行 `frr upgrade`。`--check` 仅显示将要执行的操作，`--all` 同时替换代码没有变化的进程 |

如果新版本不接受现有配置，或某个进程无法完成接管，原版本继续运行。`frr-upgrade` 和 [`install.sh`](install.sh) 在安装之前检查配置，配置不被接受时停止执行，不更改系统；安装之后切换到新版本失败时，重新安装原软件包。使用软件包管理器或 `.tar.gz` 压缩包时，新版本保持已安装状态，此时应排除原因后执行 `frr upgrade`，或重新安装原版本；否则下次启动服务时将使用新版本。

### 实测结果

测试中，路由器有 5 个 BGP 邻居，共收到 140 万条路由，内核中有 100 万条路由。路由器运行在虚拟机（Intel Xeon 2.1 GHz 4 核）中，每秒转发 5,000 或 20,000 个报文。共升级四次，每次均替换全部进程：

| | 结果 |
|---|---|
| 升级用时 | 0.6 至 0.8 秒 |
| zebra 暂停处理的时间 | 38 至 55 毫秒 |
| BGP 暂停处理的时间 | 249 至 428 毫秒 |
| 中断的会话 | 0 |
| 向邻居发送的路由更新 | 0 |
| 丢失的报文 | 236,926 个中 0 个 |
| 升级之前、升级期间（最高值）和升级之后的内存占用 | 190 MB、319 MB、171 MB |

在另一项测试中，新的 BGP 进程拒绝接管，路由器在 1.5 秒内恢复为原版本，会话没有中断，37,599 个报文无一丢失。替换三台路由器中间一台的全部 17 个协议进程，以及先后升级组成 MLAG 的两台路由器，也均未丢失报文。软件包已在 Debian 13、Rocky Linux 9、Arch Linux 和 CentOS 7 上测试。

### 升级的限制

- BMP 采集端、RPKI 缓存和 FPM 接收端会出现一次重新连接。NETCONF 和 gRPC 客户端须重新连接，未提交的候选配置会丢失。
- 正在建立的 BGP 会话重新开始建立，正在进行的 MRT 导出重新开始。
- 进程暂停期间发生的网络故障，在暂停结束后才能检测到。
- 可用内存须能容纳占用最大的进程的第二个副本。内存不足时，原版本继续运行。
- 未在启用 SELinux 的系统上测试升级。

升级过程、各协议受到的影响以及拒绝升级的情况见 [docs/upgrade.md](docs/upgrade.md)。

## 与 FRR 的对比

对比对象为 Linux 上的 FRR 10.7.1，依据为该版本的源码和文档，以及对两种实现的测试。

### FRR 不具备的功能

| 功能 | frr-rust | FRR 10.7.1 |
|---|---|---|
| `vtysh` 中的事务 | `configure transaction`、`show \| compare`、`commit check` 和 `commit`，适用于所有协议。`configure exclusive` 禁止其他用户修改配置 | 事务命令行（`--tcli`）面向开发者，`vtysh` 不支持。`mgmtd` 不涵盖 BGP、OSPF、IS-IS 等协议 |
| 限时确认提交 | `commit confirmed` 在未经确认时撤销变更，并提前通知所有已登录用户 | 仅限上述事务命令行 |
| 配置历史 | 保留最近 20 个版本，支持 `rollback configuration N` | 使用 `mgmt rollback` 恢复最近 10 个版本，仅涵盖由 `mgmtd` 管理的功能，例如接口、静态路由、RIP 和 route-map |
| 配置保存 | 自动保存 | 需要执行 `write` |
| 配置文件检查 | `frr -C` 在隔离的网络命名空间中，由各协议的实际代码应用该文件 | `vtysh -C` 检查语法 |
| 协议启动 | 配置需要时启动相应进程，不再需要时停止 | 在 `/etc/frr/daemons` 中指定守护进程 |
| 协议进程故障 | 路由保留在内核中，并恢复运行配置 | 除非平滑重启生效，否则路由被删除；重新加载已保存的配置 |
| 接口和路由进程（zebra）故障 | 路由保留在内核中，BGP 会话保持 | `watchfrr` 重启全部守护进程 |
| BFD 进程故障 | 进程重启期间会话保持 | 全部会话中断 |
| 升级到新版本 | 逐个替换有变化的进程，并移交会话和状态，会话和转发不中断 | 须重启守护进程，其会话随之中断；平滑重启可在此期间保留路由 |
| 路由策略变更 | route-map 在离开该配置块时整体生效；变更后立即重新判定已有路由 | 每条语句在输入时生效；BGP 默认在 5 秒后重新判定已有路由 |
| 创建接口 | 支持 VRF、网桥、bond、VLAN、VXLAN、veth、macvlan 和 dummy 接口 | 须使用其他工具创建 |
| 使用系统工具所作的修改 | 删除已配置的地址后，该地址同时从运行配置中删除 | 该地址仍保留在配置中 |
| MLAG | 内置，支持 IPv4 和 IPv6 | 依赖外部程序 `clagd`，仅支持 IPv4 |
| Flowspec 过滤 | 通过 nftables 安装，支持端口和取值范围的任意组合、限速和标记 | 未包含 netfilter 驱动，需要报文过滤器的规则不生效；未实现限速 |
| Flowspec 校验 | 遵循 RFC 8955 和 RFC 9117 | 未实现 |
| 策略路由 | 可匹配 ECN，并可修改地址、端口、DSCP 和 ECN | 接受相应配置，但在 Linux 上忽略 |
| 策略路由中的下一跳组 | 支持备份组和弹性组 | 策略路由忽略这两项设置 |
| NETCONF | 内置，支持候选配置、限时确认提交和锁。与 FRR 相同，BGP、OSPF、LDP 等协议不能通过 YANG 配置，其配置予以保留，但不能通过 NETCONF 读取或修改 | 仅可通过可选的 Sysrepo 插件使用 |
| BFD 认证 | 符合 RFC 5880 的 MD5 和 SHA1 | SHA1 算法与 RFC 5880 不一致，不支持 MD5 |
| IPv6 PIM 的 BFD | `ipv6 pim bfd` | 不支持 |
| VRRP 地址拥有者 | `priority 255` | 优先级上限为 254 |
| IS-IS 跨自治系统流量工程 | 遵循 RFC 9346 | 执行命令后提示尚不支持 |
| BGP-LS | 还可发布 OSPFv3 和 OpenFabric 拓扑，以及广播网络的伪节点 | 支持 IS-IS、OSPFv2 和仅使用 BGP 的 fabric |
| EIGRP | 支持重分发、汇总地址、静态邻居和 MD5 认证 | 相应语句未实现或不生效；两台 FRR 路由器之间的 MD5 认证同样失败 |
| 查看配置 | 在配置模式下使用 `show` 查看当前配置块或指定语句 | 仅可查看全部配置或单个守护进程的配置 |

### 协议和平台

| | frr-rust | FRR 10.7.1 |
|---|---|---|
| BGP，包括 VPN、EVPN、Flowspec、BGP-LS、RPKI 和 BMP | 支持 | 支持 |
| OSPFv2、OSPFv3、IS-IS、OpenFabric | 支持 | 支持 |
| SR-MPLS、SRv6、TI-LFA、SR Policy、PCEP | 支持 | 支持 |
| RIP、RIPng、Babel | 支持 | 支持 |
| EIGRP、NHRP | 支持 | 支持，标注为 alpha 阶段 |
| PIM-SM、PIM-SSM、PIM-DM、IGMP、MLD、MSDP | 支持 | 支持 |
| LDP、BFD、S-BFD、VRRP | 支持 | 支持 |
| SNMP、gRPC | 支持 | 支持，编译时可选 |
| VNC 和 RFAPI | 不支持 | 支持 |
| ZAPI 和第三方 ZAPI 客户端 | 不支持 | 支持 |
| Lua 脚本 | 不支持 | 支持，编译时可选 |
| Linux 内核以外的数据面（如 DPDK）以及分布式 BFD | 不支持 | 支持 |
| FPM | netlink 格式 | netlink 和 Protocol Buffers 格式 |
| 操作系统 | Linux | Linux、FreeBSD、NetBSD、OpenBSD |
| 预编译软件包 | 有，附构建证明，不带软件包签名 | 有 |
| 生产环境使用 | 已进行有限测试，见[生产环境测试](#生产环境测试) | 已广泛使用 |

FRR 10.7.1 各守护进程写入 `frr.conf` 的语句均可接受，少数例外列于[尚未实现](docs/frr-differences.md#尚未实现)，此类语句会被拒绝并返回错误信息。在 frr-rust 中没有对应机制的语句会保留但不起作用，其中大部分用于调整 FRR 的内部机制（如 `zebra work-queue`），其余包括静态伪线、附加的日志目标（`log extended`）和 `no link-detect`。`frr -C` 列出其中大部分语句并说明原因。由于不支持 ZAPI，FRR 守护进程不能与 frr-rust 在同一系统中配合使用。

### 行为差异

对于 FRR 不符合相关 RFC 或其自身文档的行为以及 FRR 的故障，frr-rust 按规定的行为实现，影响互通的情况除外。示例如下：

| 功能 | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2 `summary-address` | 不安装黑洞路由，可能导致路由环路 | 安装黑洞路由 |
| OSPFv3 `area range` | 成员路由全部被过滤后，仍继续发布汇总路由 | 停止发布汇总路由 |
| EIGRP | 忽略通告路由不可达的消息 | 撤销相应路由 |
| BGP `addpath-tx-best-selected N` | 发送 N+1 条路径 | 发送 N 条路径 |
| IS-IS 远程 LFA | 链路故障后 `isisd` 异常退出 | 使用备份路径 |
| MSDP RPF 检查 | 不考虑路由由哪个邻居通告 | 遵循 RFC 3618 |
| 删除配置 | 外层配置块删除后，删除其中的语句可能失败或重新创建该配置块 | 可按任意顺序删除语句 |

下列默认值和语句含义也有所不同，可能在没有错误提示的情况下改变现有配置的行为。FRR 的配置不显示这些默认值，因此仅凭 `frr.conf` 无法看出差异。如需保持 FRR 的行为，应将最后一列的语句写入配置。`install.sh` 在替换 FRR 之前和安装完成后列出其中与现有配置有关的语句，但不会自动添加。

| 配置 | FRR 10.7.1 | frr-rust | 保持 FRR 行为所需的语句 |
|---|---|---|---|
| 引用不存在的前缀列表、访问列表、AS 路径列表、团体列表或 route-map | 多个协议允许全部路由 | 不允许任何路由，例外情况见[服务重启](#服务重启) | 定义所引用的列表或 route-map |
| 来自 eBGP 邻居的 Flowspec 规则 | 不校验 | 默认校验 | `no neighbor X flowspec-validation` |
| 使用 `frr defaults datacenter` 时，经默认路由解析下一跳 | 开启（启动时已存在的 VRF） | 关闭 | `ip nht resolve-via-default`、`ipv6 nht resolve-via-default`，每个 VRF 分别配置 |
| 使用 `frr defaults datacenter` 时，记录 OSPF 和 OSPFv3 的邻接变化 | 开启 | 关闭 | `log-adjacency-changes` |
| 等价路径数量 | 官方软件包最多 256 条 | BGP 最多 16 条，OSPF 最多 64 条 | `maximum-paths 256`；BGP 另需 `maximum-paths ibgp 256`，每个地址族分别配置 |
| 使用 `behavior usid` 和 /48 前缀且未指定 `block-len` 与 `node-len` 的 SRv6 locator | block 和 node 各 24 位 | block 32 位，node 16 位 | 在 `prefix` 语句中加入 `block-len 24 node-len 24` |
| 日志消息的标识（如 `[XXXXX-XXXXX]`） | 显示 | 不显示 | `log unique-id` |
| PIM 从 Auto-RP 获取 RP | 启动后关闭 | 开启 | `router pim` 下的 `no autorp discovery` |
| IPv6 路由通告中的 /128 前缀 | 通告 | 不通告 | `ipv6 nd prefix X/128` |
| IS-IS 两次更新 LSP 的间隔 | 30 秒 | 首次变化后 50 毫秒，连续变化时逐步增加到 5 秒 | `lsp-gen-interval 30` |
| BGP 合并连续变化的时间 | 至少 1 秒 | 空闲时立即通告 | `coalesce-time 1000` |
| route-map 变化后应用于内核路由的时间 | 5 秒后 | 立即 | `zebra route-map delay-timer 5` |
| 不再使用的 nexthop group 在内核中保留的时间 | 180 秒 | 立即删除 | `zebra nexthop-group keep 180` |
| 通过 telnet 访问命令行（端口 2601–2623） | 在 127.0.0.1 上开启 | 关闭 | 无对应语句，使用程序的启动选项 `-P frr` |
| `hostname` | 设置 FRR 使用的名称 | 同时修改系统的主机名 | 无 |
| `show ip route` | 列出系统或管理员添加的路由 | 仅显示其数量 | 无，使用 `show ip route kernel` 查看 |

完整的差异和未支持功能列表见 [docs/frr-differences.md](docs/frr-differences.md)。

### 配置中不显示的默认设置

FRR 不会将等于默认值的设置写入配置，`show running-config` 也不显示这些设置，只有关闭时才出现对应的 `no` 语句。下表列出 FRR 10.7.1 中默认开启且不显示的设置。它们在 frr-rust 中同样默认开启，无需写入配置。

| 范围 | 默认开启的设置 |
|---|---|
| BGP 邻居 | `neighbor X capability fqdn`、`neighbor X enforce-first-as`；接口邻居的 `capability extended-nexthop`；作为平滑重启的协助方 |
| BGP 实例 | `bgp default ipv4-unicast`、`bgp ebgp-requires-policy`、`bgp network import-check`、`bgp enforce-first-as`、`bgp reject-as-sets`、`bgp suppress-duplicates`、`bgp client-to-client reflection`、`bgp fast-external-failover`、`bgp graceful-restart notification`、`bgp hard-administrative-reset`、`bgp ipv6-auto-ra` |
| BGP VPN、SRv6 | `bgp retain route-target all`、`srv6-only` |
| BGP EVPN | `dup-addr-detection`、`use-es-l3nhg`；VRF 实例的 `advertise-pip` |
| BGP 监控 | `bmp stats send-experimental`、`bgp snmp traps rfc4273`、`bgp snmp traps rfc4382` |
| BGP，使用 `frr defaults datacenter` 时 | `bgp deterministic-med`、`bgp log-neighbor-changes`、`bgp default show-hostname`、`bgp default show-nexthop-hostname`、`bgp default dynamic-capability`、`bgp default software-version-capability`；`bgp ebgp-requires-policy` 在此模式下关闭 |
| OSPF | `ip ospf capability opaque`、`graceful-restart helper strict-lsa-checking` |
| IS-IS | `isis hello padding`、`isis three-way-handshake`、`isis topology ipv6-unicast`、`hostname dynamic`、`attached-bit send` |
| RIP、RIPng、Babel | `ip rip split-horizon`、`ipv6 ripng split-horizon`；`babel wired` 接口的 `babel split-horizon` |
| PIM，IPv4 和 IPv6 | `ip pim bsm`、`ip pim unicast-bsm`、`ipv6 pim bsm`、`ipv6 pim unicast-bsm`、`send-v6-secondary` |
| VRRP | `vrrp N preempt`、`vrrp N checksum-with-ipv4-pseudoheader` |
| 路由和接口 | `ip nht resolve-via-default` 和 `ipv6 nht resolve-via-default`（使用 `frr defaults traditional` 时）、`zebra nexthop kernel enable`、`zebra nexthop resolve-via-backup`、`mpls fec nexthop-resolution`、`evpn accept-bgp-seq`、`ipv6 nd ra-fast-retrans`、`link-detect` |
| FPM | `fpm use-next-hop-groups`、`fpm use-route-replace` |

该表依据 FRR 10.7.1 各守护进程写入配置的源代码整理。此外，还以相同的配置分别运行两者，比较了 BGP、OSPF、OSPFv3、IS-IS、RIP、RIPng、EIGRP、Babel、PIM、BFD、LDP、VRRP 和 IPv6 路由通告的状态及报文；除上一节所列项目外，定时器等数值的默认值均相同。在 frr-rust 中没有对应机制的设置未列入，例如 `service cputime-stats`、`log error-category`，以及 OSPF 的 `proactive-arp` 和 `socket-per-interface`。

`frr version` 早于 9.1 的配置文件沿用当时的默认值，与 FRR 相同，见[升级前请注意](docs/frr-differences.md#升级前请注意)。

与 FRR 不同，frr-rust 会保留并显示明确写出的默认值。例如，写入 `bgp network import-check` 后，配置中会显示该语句。配置中没有某项设置，并不表示该功能处于关闭状态。

## 生产环境测试

| 项目 | 内容 |
|---|---|
| 版本 | 10.7.1-1 发布之前的代码 |
| 系统和内核 | Debian 13（amd64），Linux 6.12 |
| 此前安装的软件 | FRR 10.7.1 |
| 使用的协议和功能 | BGP：IPv6 单播（两台路由服务器和一个上游）、EVPN 与 VXLAN（内部 BGP，使用路由反射）；OSPFv3：点到多点接口，逐邻居设置开销；IPv6 静态路由；前缀列表和路由策略，包括设置所安装路由的源地址 |

上述功能均正常运行，符合预期。未列出的协议和功能没有在生产环境中测试，其支持情况以[开发](#开发)一节所述的测试为依据。

测试沿用 FRR 的原有配置。[行为差异](#行为差异)一节列出的默认值和语句含义的差异同样适用。

## 已知限制

- 不支持 VNC/RFAPI、ZAPI、Lua 脚本以及 Linux 内核以外的数据面。frr-rust 或两种实现均缺少的其他功能见[尚未实现](docs/frr-differences.md#尚未实现)。
- NETCONF 和 gRPC 不涵盖 BGP、OSPF、LDP、OpenFabric、Babel、NHRP、PCEP、策略路由和 MLAG，所涵盖的功能见 [`crates/northbound`](crates/northbound/README.md)。SNMP 仅提供读取功能。
- 内核拒绝某条报文过滤规则，或系统未安装 `nft` 时，该规则不生效。此情况记录在日志中，路由仍照常安装。
- 3.10 至 5.10 的内核仅在没有硬件虚拟化支持的虚拟机中测试，64 位 ARM 软件包仅在容器中测试。
- 服务重启或从 FRR 迁移后，在各协议完成收敛之前，转发会中断（见[服务重启](#服务重启)）。升级受上文所述[限制](#升级的限制)约束。

## 性能

对比对象为 FRR 10.7.1 的 Ubuntu 24.04 官方软件包和 frr-rust 的 `c50f84c` 提交。两者于 2026 年 12 月 29 日在同一台虚拟机（Intel Xeon 2.1 GHz 4 核，15 GB 内存，Linux 6.18）上测试，采用相同的配置、邻居和路由。测试统计路由器的全部进程，并将路由安装到内核。该提交包含 10.7.1-4 版的代码。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/performance.zh-CN-dark.svg">
  <img src="docs/images/performance.zh-CN.svg" alt="frr-rust 的 CPU 时间、完成时间和内存占用与 FRR 10.7.1 的对比">
</picture>

图中为 CPU 时间、完成时间和内存占用与 FRR 10.7.1 的比值，FRR 为 100%，数值越低越好。测试项目在测量之前选定，并全部列出。空闲时两者的 CPU 时间基本相同。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cpu-time.zh-CN-dark.svg">
  <img src="docs/images/cpu-time.zh-CN.svg" alt="各测试项目中 frr-rust 与 FRR 10.7.1 的 CPU 时间之比">
</picture>

图中为各测试项目的 CPU 时间之比，即 frr-rust 除以 FRR 10.7.1，小于 1 表示 frr-rust 用时更少。数据与上图相同。

下表数值的格式为 FRR / frr-rust。每个项目两者各测试一次；各次测试之间的差异可能超过 10%。

| 测试项目 | CPU 时间（s） | 完成时间（s） | 内存（MB） |
|---|---|---|---|
| BGP：从 5 个邻居接收 140 万条路径 | 30.95 / 2.63 | 14.64 / 2.17 | 1803 / 186 |
| BGP：向新邻居发送 100 万条路由 | 2.88 / 0.21 | 4.17 / 0.43 | 1952 / 188 |
| BGP：10 万条路由更新 | 2.12 / 0.21 | 0.75 / 0.17 | 1954 / 185 |
| BGP：接收 40 万条路径并过滤 | 4.33 / 0.60 | 2.81 / 0.47 | 436 / 98 |
| BGP：100 个邻居，各 1,000 条路由 | 5.26 / 0.38 | 4.88 / 0.55 | 236 / 63 |
| 显示含 100 万条路由的 BGP 表 | 1.25 / 0.49 | 1.19 / 0.36 | 1954 / 185 |
| BGP：断开含 100 万条路由的邻居 | 20.06 / 1.92 | 12.95 / 1.34 | 1877 / 151 |
| BGP：撤销 40 万条路由 | 10.75 / 1.01 | 6.80 / 0.98 | 1574 / 126 |
| 100 万条路由切换下一跳 | 24.93 / 1.08 | 16.59 / 1.18 | 1634 / 148 |
| 从内核学习 20 万条路由 | 2.18 / 0.25 | 1.83 / 1.04 | 151 / 37 |
| 以 4 万行配置启动 | 22.84 / 2.73 | 11.12 / 2.31 | 678 / 64 |
| OSPFv2：同步 2,500 台路由器 | 0.61 / 0.10 | 7.38 / 5.20 | 80 / 38 |
| OSPFv2：20 次链路变化 | 1.47 / 0.56 | – | 96 / 40 |
| IS-IS：同步 2,500 台路由器 | 0.90 / 0.08 | 27.25 / 22.12 | 585 / 50 |
| IS-IS：20 次链路变化 | 4.48 / 1.66 | – | 585 / 54 |
| RIP：1 万条路由，75 秒 | 0.15 / 0.07 | – | 40 / 24 |
| BFD：300 个会话，间隔 300 ms，30 秒 | 0.60 / 0.35 | – | 28 / 20 |
| 空闲 60 秒 | 0.06 / 0.06 | – | 46 / 36 |

- 时长由协议定时器或测试本身决定的项目，不列出完成时间。OSPF 和 IS-IS 的完成时间大部分为邻居所用，两种情况下邻居均运行 FRR。RIP、BFD 和空闲项目的邻居均运行 frr-rust。
- 测试系统的内核不支持 IPv6、MPLS、VRF 和组播路由，因此未包括 OSPFv3、LDP、EVPN 和 PIM。
- 测试路由由程序生成，其属性分布可能与实际的互联网路由表不同。

### BGP 过滤

在这些项目中，4 个邻居通告相同的 10 万个前缀，全部路由都经过表中的入方向过滤。最后两行为 10 万条路由经过一个邻居的出方向过滤。表中为全部进程的 CPU 时间（秒），与不过滤一行的差值即为过滤的开销。

| 过滤 | FRR 10.7.1 | frr-rust |
|---|---|---|
| 不过滤 | 3.31 | 0.33 |
| 100 条的前缀列表 | 3.35 | 0.38 |
| 10,000 条的前缀列表 | 3.41 | 0.39 |
| 10 段的 route-map，每段匹配一个前缀列表 | 3.66 | 0.43 |
| 100 段的 route-map，每段匹配一个前缀列表 | 3.88 | 0.50 |
| 1,000 段的 route-map，每段匹配一个前缀列表 | 3.97 | 0.48 |
| 100 条正则表达式的 AS 路径列表 | 27.92 | 0.37 |
| 1,000 条的团体列表 | 6.11 | 0.36 |
| 100 段的 route-map，每段匹配一个团体列表 | 4.48 | 0.37 |
| 运营商常用的组合：前缀、AS 路径和团体属性 | 5.14 | 0.66 |
| 不过滤，出方向 | 0.27 | 0.03 |
| 100 段的 route-map，出方向 | 0.36 | 0.06 |

frr-rust 根据路由的前缀和团体属性确定可能匹配的条目，并且只对这些条目进行判断；同一列表中的正则表达式合并判断。因此，处理时间几乎不随前缀列表或 route-map 的长度增加。

### 早期测试

以下结果取自首次发布之前的开发版本，此后未重新测试：

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| 由另一进程提交的 150 万条 IPv4 路由：安装时间 | 20.75 s | 1.64 s |
| 相同路由：更改全部路由下一跳的时间 | 19.99 s | 0.85 s |
| 相同路由：撤销时间 | 19.39 s | 1.16 s |
| PIM，5,000 个 (S,G) Join：安装完成的时间 | 48.9 s | 1.1 s |
| PIM，Join 完成后：协议进程的内存 | 19.6 MiB | 14.7 MiB |
| EIGRP，10,000 条路由：CPU 时间 | 0.20 s | 0.08 s |
| EIGRP，10,000 条路由：全部进程的内存 | 40.7 MB | 30.4 MB |

PIM 测试在没有硬件虚拟化支持的虚拟机中进行，其时间仅可用于相互比较。

测试方法和全部结果见：[与 FRR 的对比及 BGP 单项测试](bench/README.md)（英文）、[内核路由](bench/zebra.md)（英文）、[组播](crates/frr-pim/README.md#性能)、[RIP、EIGRP、BFD 和空闲时的内存占用](bench/protocols.md)（英文）。

## 架构

主进程 `frr` 负责启动、监控和重启其他进程，不包含协议逻辑。

```
frr
├─ frr-mgmt          vtysh、配置、提交与回滚
├─ frr-zebra         接口、地址、VRF、内核路由
├─ frr-bgp、frr-ospf 等
│                    每个协议一个进程，根据配置启动
└─ frr-northbound    NETCONF 和 gRPC，启用时启动
```

### Crate 列表

| Crate | 用途 |
|---|---|
| [`frr`](crates/frr/README.md) | 主程序、命令行、配置管理 |
| [`zebra`](crates/zebra/README.md) | 接口、路由表、MPLS、EVPN、SRv6、策略路由 |
| [`frr-bgp`](crates/frr-bgp/README.md) | BGP |
| [`ospf`](crates/ospf)、[`isis`](crates/isis)、[`igp`](crates/igp) | OSPFv2 与 OSPFv3、IS-IS 与 OpenFabric、公共组件 |
| [`frr-pim`](crates/frr-pim/README.md) | PIM、IGMP、MLD、MSDP |
| [`rip`](crates/rip/README.md)、[`eigrp`](crates/eigrp/README.md)、[`babel`](crates/babel/README.md) | RIP 与 RIPng、EIGRP、Babel |
| [`ldp`](crates/ldp/README.md)、[`bfd`](crates/bfd/README.md)、[`vrrp`](crates/vrrp/README.md)、[`nhrp`](crates/nhrp/README.md) | LDP、BFD、VRRP、NHRP |
| [`srte`](crates/srte/README.md) | SR Policy 与 PCEP |
| [`mlag`](crates/mlag/README.md) | MLAG |
| [`northbound`](crates/northbound/README.md) | YANG、NETCONF、gRPC |
| [`filter`](crates/filter) | 前缀列表、访问列表、route-map、密钥链 |
| `module-api`、`rib-api`、`bfd-api`、`ldp-api`、`mlag-api`、`ted-api` | 模块之间的接口，适用于进程内和进程间通信 |
| `process` | 各协议进程的公共部分：启动与结束、调用其他模块、日志、SNMP |
| `proto-rt`、`sys`、`testnet` | 事件循环与套接字、系统调用、测试网络 |

第三方依赖可能包含 `unsafe` 代码。其中有三个 C 语言库：mimalloc 是所有进程的内存分配器；libyang 仅由 `frr-northbound` 进程使用；PCRE2 是 libyang 所依赖的库。

## 开发

```sh
cargo build --release
tools/test.sh             # 编译并运行全部测试
tools/test.sh -p zebra    # 测试单个 crate
tools/ci.sh               # 推送前的检查
tools/ci.sh again         # 同上，但跳过源码未变且已通过的测试
```

测试需要 root 权限。系统测试在网络命名空间中运行，使用真实的报文和内核路由。如果当前内核缺少某项功能，相应的测试不会实际执行，`tools/test.sh` 会列出这些测试。

`tools/ci.sh` 运行 Clippy 和全部测试，并在完整内核中重新运行系统测试。该内核以普通进程的形式运行（User Mode Linux），并跳过等待时间；[`tools/uml.sh`](tools/uml.sh) 在首次使用时下载并编译它。`tools/ci.sh all` 还会构建软件包，`tools/ci.sh fast` 不使用完整内核。如需使用发行版内核和多个 CPU 进行测试，请使用 [`tools/vmroot.sh`](tools/vmroot.sh)。

GitHub 工作流运行 Clippy、全部测试和软件包构建。对于拉取请求，源码未变且已通过的项目会跳过：仅修改文档时不运行测试；修改某个 crate 时，只运行依赖它的 crate 的测试；出现失败后，只重新运行尚未通过的测试程序。合并后运行全部项目。需要运行的内容由 [`tools/tests.py`](tools/tests.py) 确定。与 FRR 的对比测试不包含在工作流中。`tests/interop/run.sh` 和 `tools/commands.py` 需要已完成编译的 FRR 源码目录。下表中的其他测试需要安装在 `/opt/frr` 或 `FRR_PREFIX` 所指定目录中的 FRR；未安装 FRR 时，`crates/*/tests/system.rs` 中的相应测试会跳过：

| 测试 | 范围 |
|---|---|
| `tests/interop/run.sh` | 在 35 个 BGP 场景中，比较 FRR 和 frr-rust 对相同输入所通告的路由 |
| `tools/interop*.py`、`crates/*/tests/system.rs` 中的部分测试 | 测试与 FRR 守护进程的互通性 |
| `tools/commands.py` | 确定可识别的 FRR 命令 |

[`tools/upgrade_test.py`](tools/upgrade_test.py) 用于[升级](#实测结果)一节的测量，不需要 FRR。

### 贡献指南

- 优先遵循相关标准。策略的应用顺序以 FRR 10.7.1 的源码为准。
- 新增的与 FRR 的差异须记录在 [docs/frr-differences.md](docs/frr-differences.md) 中。
- 在符合标准且性能满足要求的前提下，优先使用仍在维护的第三方 crate。
- `unsafe` 代码仅允许出现在 `crates/sys` 中，并须说明其安全性依据。
- `no` 语句须能以任意顺序执行，由 `crates/frr/tests/removal.rs` 验证。
- 偶发失败的测试按失败处理，须查明原因。
- 修改 `README.md` 时须同步修改 `README.zh-CN.md`，反之亦然。

## 许可证

frr-rust 是自由软件，采用 [GNU 通用公共许可证](LICENSE)第 2 版，或由使用者选择任何更新的版本（`GPL-2.0-or-later`）。FRR 采用相同的许可证。

程序中还包含第三方库。其中一部分仅以 Apache License 2.0 提供，该许可证与 GPL 第 3 版兼容，与第 2 版不兼容，因此编译后的程序整体按第 3 版分发。全部第三方库的声明位于软件包的 `/usr/share/doc/frr-rust` 目录下的 `third-party-licenses.txt`。

`crates/northbound/yang/` 中的 YANG 模块和 `crates/northbound/proto/` 中的接口定义来自 FRR 和 IETF，适用其各自的许可证；`frr-pathd`、`frr-deviations-ietf-key-chain` 和 `ietf-syslog-types` 由本项目编写。补丁 `tools/sharpd-prefixes.patch` 和 `tools/uml.patch` 仅用于性能测试和测试，修改的是 FRR 和 Linux 的文件，适用这些文件的许可证。详见 [`debian/copyright`](debian/copyright)。

本项目与 FRRouting 项目没有隶属关系。
