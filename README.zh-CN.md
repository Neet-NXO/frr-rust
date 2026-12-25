# frr-rust

[![CI](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文

frr-rust 是使用 Rust 编写的 Linux 路由协议套件。项目以 [FRRouting](https://frrouting.org)（FRR）10.7.1 为参照版本重新实现其功能，并沿用 `frr.conf` 配置语法和 `vtysh` 命令行。

> [!IMPORTANT]
> **TODO** 版本已在生产环境中进行测试。除配置语法略有差异外，所使用的功能均正常运行，符合预期。测试涉及的功能见[生产环境测试](#生产环境测试)，其他功能仅在实验环境中测试。本项目未经第三方安全审计。

## 特性

- 每个协议运行在独立的进程中。协议进程异常退出后，主进程会将其重新启动并恢复配置，其间该协议的路由保留在内核中。
- 在 140 万条 BGP 路径的测试中，frr-rust 的收敛时间为 1.4 秒，内存占用为 246 MB；FRR 分别为 12.7 秒和 1212 MB。详见[性能](#性能)。
- 报文解析全部使用安全的 Rust 代码。在本仓库中，`unsafe` 代码仅存在于 [`crates/sys`](crates/sys)，其他 crate 均由编译器禁止使用。
- 所有协议的配置变更均支持事务方式，提供差异比较、有效性检查、限时确认和自动回滚。
- 可通过配置创建和管理接口、地址与 VRF，并与内核双向同步。
- 内置 MLAG，不依赖外部软件。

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

各协议的支持程度有所不同，详见相应 [crate](#crate-列表) 的 README。

## 安装

### 系统要求

- Linux 3.10 或更高版本，包括 CentOS 7 的内核。程序启动时检测内核提供的功能：对于不可用的功能，相关命令不显示，`frr.conf` 中的相应语句不读取。详见[内核版本](docs/kernels.md)。
- `nftables`，用于 Flowspec、EVPN 多归属、MLAG 以及策略路由中的报文改写。
- 编译环境：Rust 1.100 或更高版本、C 编译器、CMake 和 PCRE2 开发文件。

### 预编译软件包

```sh
curl -fsSL https://raw.githubusercontent.com/neet-nxo/frr-rust/main/install.sh | sudo sh
```

[`install.sh`](install.sh) 识别系统、内核和已安装的 FRR，下载[最新版本](https://github.com/neet-nxo/frr-rust/releases/latest)的软件包，核对校验和后安装。升级时执行同一命令。如果系统中已有 FRR，脚本将其卸载并保留配置，详见[从 FRR 迁移](#从-frr-迁移)。

| 系统 | 安装方式 |
|---|---|
| Debian 11 及以上、Ubuntu 20.04 及以上 | `install.sh`，或 `.deb` 文件 |
| CentOS 7，RHEL 及其兼容发行版 8 至 10，Fedora | `install.sh`，或 `.rpm` 文件 |
| Arch Linux | `install.sh`，或 `.pkg.tar.zst` 文件 |
| openSUSE Leap 16 | `zypper install --allow-unsigned-rpm 文件.rpm` |
| Alpine Linux | `apk add --allow-untrusted 文件.apk`，然后为每个使用 `vtysh` 的用户执行 `addgroup 用户名 frrvty` |
| 其他使用 systemd 或 OpenRC 的发行版 | `.tar.gz` 压缩包中的 `install.sh` |

软件包提供 x86_64 和 64 位 ARM 版本，未签名。`install.sh` 要求系统使用 systemd，并支持下列选项，用法如 `curl ... | sudo sh -s -- --check`：

| 选项 | 功能 |
|---|---|
| `--check` | 报告当前的安装情况和将要执行的操作，不更改系统 |
| `-y` | 替换 FRR 时不要求确认 |
| `--rollback` | 重新安装被替换的 FRR，并恢复其配置 |
| `--version X` | 安装指定版本，而非最新版本 |
| `--from 位置` | 从指定目录或 URL 获取软件包和 `SHA256SUMS`，用于无法访问 GitHub 的系统 |

安装完成后，`frr` 服务自动启动。软件包会将执行安装的用户加入 `frrvty` 组，该组成员可以使用 `vtysh` 并修改全部路由配置。如需授权其他用户，请执行 `sudo usermod -aG frrvty 用户名`。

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
r1(config-router-af)# commit
r1(config-router-af)# end
r1# show ip bgp summary
```

`do show | compare` 显示全部待提交的变更。`commit confirmed 5` 使变更生效；如果五分钟内未执行 `commit` 确认，变更将自动回滚。

`configure terminal` 与 FRR 相同，每条语句立即生效。两种模式均自动保存配置，无需执行 `write`，因此重启服务不能撤销变更。如需恢复到先前的配置，请使用 `rollback configuration N`。

命令行、配置管理、SNMP、NETCONF 和 gRPC 的使用方法见 [`crates/frr`](crates/frr/README.md)。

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

`show | compare` 显示待提交变更的实际效果，包括随之删除的语句。`commit check` 检查变更的有效性，但不使其生效：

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

`configure exclusive` 在会话结束前禁止其他用户修改配置，包括 NETCONF 和 gRPC 客户端。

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
3. Flowspec 规则收齐后，安装从 BGP 学到的路由，并向 BGP 邻居通告路由。每个启用了 Flowspec 地址族的邻居均发送该地址族的 End-of-RIB，即视为收齐。新规则整体替换上一次运行留下的规则。不支持 Flowspec 的邻居不在等待之列。如在 `bgp graceful-restart restart-time` 指定的时间内（默认 120 秒；配置了多个实例时取最大值）未收到 End-of-RIB，BGP 不再等待，并写入日志。

静态路由和内部网关协议的路由不等待 Flowspec 规则，因为 BGP 会话可能依赖这些路由。

由于转发会中断，服务停止时 BGP 会通知邻居，并且不声明转发状态已保留，即使配置了 `bgp graceful-restart preserve-fw-state` 也是如此。OSPF 在此情况下不进行平滑重启。因此，在路由器就绪之前，邻居可以使用其他路径。

运行期间，对策略或报文过滤器的修改同样整体生效。新规则生效之前，原有规则保持有效，替换过程中没有报文会绕过过滤；规则在内核中生效之前，不向内核写入路由，等待时间不设上限。内核拒绝的规则会写入日志，不阻塞路由。相互关联的多条语句应使用 `configure transaction` 一次提交。

用于过滤路由的 route-map、前缀列表及其他列表同样如此。修改后立即重新判定全部已有路由，并撤销不再允许的路由。逐条输入的 route-map 在离开该配置块时整体生效。引用不存在的列表时，不允许任何路由通过。

单个协议进程发生故障时，其路由在进程重启期间继续使用（见[进程故障恢复](#进程故障恢复)）。第 3 步同样适用于新的 BGP 进程。

#### 重启期间保持转发

使用 `-g` 选项时，上一次运行的路由继续使用，直到各协议恢复完成。转发不会中断，但在此期间报文可能沿已失效的路由转发。通过 `sudo systemctl edit frr` 设置该选项：

```
[Service]
ExecStart=
ExecStart=/usr/sbin/frr -f /etc/frr/frr.conf -r -g 120
```

规则的替换方式与上文相同。最后一个相关协议恢复完成或达到其最长等待时间时，旧路由被删除：

- BGP：所有已配置的邻居均发送 End-of-RIB 后视为恢复完成。最长等待时间为 `bgp graceful-restart restart-time` 的值。
- OSPF：平滑重启完成后视为恢复完成；未进行平滑重启时，为启动后 60 秒。配置了 `graceful-restart` 时，最长等待时间为其 grace-period。
- IS-IS 和 OpenFabric：启动 60 秒后视为恢复完成。
- RIP、EIGRP、Babel 和 LDP 等不报告恢复状态的协议：等待 `-g` 选项指定的时间。没有自身重启时间的协议，其最长等待时间同样由该选项决定。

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

1. 使用 `--check` 选项运行 `install.sh`。脚本列出不被接受的语句、对未定义的列表和 route-map 的引用，以及不会沿用的选项，不会更改系统。

   ```sh
   curl -fsSL https://raw.githubusercontent.com/neet-nxo/frr-rust/main/install.sh | sudo sh -s -- --check
   ```

2. 查阅[默认行为的变化](docs/frr-differences.md#升级前请注意)。这些变化不会产生错误提示，其中需要特别注意的是，来自 eBGP 邻居的 Flowspec 规则默认须通过校验。
3. 不带该选项运行 `install.sh`。脚本将 FRR 及其配置备份至 `/var/backups/frr-rust`，经确认后卸载 FRR 并安装 frr-rust。新程序无法启动时，自动恢复 FRR。

配置保留在 `/etc/frr/frr.conf` 中。协议进程根据配置启动，不再使用 `/etc/frr/daemons`。脚本可识别通过发行版软件包、FRR 官方软件源和源码安装的 FRR。此后更新系统不会重新安装 FRR。

在 Debian 和 Ubuntu 上，请使用脚本，而不要手工安装 `.deb` 文件。否则软件包管理器仍将 `/etc/frr/frr.conf` 视为 FRR 的文件，此后执行 `apt purge frr` 会将其删除。

如需恢复使用 FRR，请使用 `--rollback` 选项运行 `install.sh`。该操作同时恢复替换之前的配置，此后的配置保存在备份目录中。经 frr-rust 修改的配置可能包含 FRR 无法识别的语句。

服务停止后，路由和报文过滤器保留在内核中，下次启动时被替换；在各协议完成收敛之前，转发会中断（见[服务重启](#服务重启)）。升级服务和从 FRR 迁移时同样如此。卸载软件包后，不再需要的路由须手动删除，或通过重启系统清除。

systemd-networkd 默认删除由其他程序添加的路由。软件包安装的 `/usr/lib/systemd/networkd.conf.d/50-frr.conf` 会关闭此行为，该设置在 systemd-networkd 重启后生效。

## 与 FRR 的对比

对比对象为 Linux 上的 FRR 10.7.1，依据为该版本的源码和文档，以及对两种实现的测试。

### FRR 不具备的功能

| 功能 | frr-rust | FRR 10.7.1 |
|---|---|---|
| `vtysh` 中的事务 | `configure transaction`、`show \| compare`、`commit check` 和 `commit`，适用于所有协议 | 事务命令行（`--tcli`）面向开发者，`vtysh` 不支持。`mgmtd` 不涵盖 BGP、OSPF、IS-IS 等协议 |
| 限时确认提交 | `commit confirmed` 在未经确认时撤销变更，并提前通知所有已登录用户 | 仅限上述事务命令行 |
| 配置历史 | 保留最近 20 个版本，支持 `rollback configuration N` | 编译时可选，且仅适用于已转换至 northbound 接口的守护进程 |
| 配置保存 | 自动保存 | 需要执行 `write` |
| 配置文件检查 | `frr -C` 在隔离的网络命名空间中，由各协议的实际代码应用该文件 | `vtysh -C` 检查语法 |
| 协议启动 | 配置需要时启动相应进程，不再需要时停止 | 在 `/etc/frr/daemons` 中指定守护进程 |
| 协议进程故障 | 路由保留在内核中，并恢复运行配置 | 除非平滑重启生效，否则路由被删除；重新加载已保存的配置 |
| BFD 进程故障 | 进程重启期间会话保持 | 全部会话中断 |
| 创建接口 | 支持 VRF、网桥、bond、VLAN、VXLAN、veth、macvlan 和 dummy 接口 | 须使用其他工具创建 |
| 使用系统工具所作的修改 | 删除已配置的地址后，该地址同时从运行配置中删除 | 该地址仍保留在配置中 |
| MLAG | 内置，支持 IPv4 和 IPv6 | 依赖外部程序 `clagd`，仅支持 IPv4 |
| Flowspec 过滤 | 通过 nftables 安装，支持端口和取值范围的任意组合、限速和标记 | 未包含 netfilter 驱动，需要报文过滤器的规则不生效；未实现限速 |
| Flowspec 校验 | 遵循 RFC 8955 和 RFC 9117 | 未实现 |
| 策略路由 | 可匹配 ECN，并可修改地址、端口、DSCP 和 ECN | 接受相应配置，但在 Linux 上忽略 |
| 策略路由中的下一跳组 | 支持备份组和弹性组 | 策略路由忽略这两项设置 |
| NETCONF | 内置，支持候选配置、限时确认提交和锁 | 仅可通过可选的 Sysrepo 插件使用 |
| BFD 认证 | 符合 RFC 5880 的 MD5 和 SHA1 | SHA1 算法与 RFC 5880 不一致，不支持 MD5 |
| IPv6 PIM 的 BFD | `ipv6 pim bfd` | 不支持 |
| VRRP 地址拥有者 | `priority 255` | 优先级上限为 254 |
| IS-IS 跨自治系统流量工程 | 遵循 RFC 9346 | 执行命令后提示尚不支持 |
| BGP-LS | 还可发布 OSPFv3 和 OpenFabric 拓扑，以及广播网络的伪节点 | 支持 IS-IS 和 OSPFv2 |
| EIGRP | 支持重分发、汇总地址和静态邻居 | 相应语句未实现或不生效 |
| 查看配置 | 在配置模式下使用 `show` 查看当前配置节或指定语句 | 仅可查看全部配置或单个守护进程的配置 |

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
| 操作系统 | Linux | Linux、FreeBSD、OpenBSD |
| 预编译软件包 | 有，未签名 | 有 |
| 生产环境使用 | 已进行有限测试，见[生产环境测试](#生产环境测试) | 已广泛使用 |

从 FRR 源码中提取的 2119 种配置语句中，frr-rust 可识别 2069 种。不支持的语句会被拒绝，并返回错误信息。由于不支持 ZAPI，FRR 守护进程不能与 frr-rust 在同一系统中配合使用。

### 行为差异

对于 FRR 不符合相关 RFC 的行为，frr-rust 以 RFC 为准，影响互通的情况除外。示例如下：

| 功能 | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2 `summary-address` | 不安装黑洞路由，可能导致路由环路 | 安装黑洞路由 |
| OSPFv3 `area range` | 成员路由全部被过滤后，仍继续发布汇总路由 | 停止发布汇总路由 |
| EIGRP | 忽略通告路由不可达的消息 | 撤销相应路由 |
| BGP `addpath-tx-best-selected N` | 发送 N+1 条路径 | 发送 N 条路径 |
| IS-IS 远程 LFA | 链路故障后 `isisd` 异常退出 | 使用备份路径 |
| MSDP RPF 检查 | 不考虑路由由哪个邻居通告 | 遵循 RFC 3618 |
| 删除配置 | 外层配置节删除后，删除其中的语句可能失败或重新创建该配置节 | 可按任意顺序删除语句 |

完整的差异和未支持功能列表见 [docs/frr-differences.md](docs/frr-differences.md)。

## 生产环境测试

| | |
|---|---|
| 版本 | **TODO** |
| 测试时间 | **TODO** |
| 系统和内核 | **TODO** |
| 此前安装的软件 | **TODO** |
| 使用的协议和功能 | **TODO** |
| 规模（邻居数、路由数） | **TODO** |
| 协议运行期间的升级 | **TODO**：升级前后的版本，对会话和路由的影响 |

上述功能均正常运行，符合预期。未列出的协议和功能没有在生产环境中测试，其支持情况以[开发](#开发)一节所述的测试为依据。

测试沿用 FRR 的原有配置。语法和语句含义存在下列差异：

| 语句 | FRR 10.7.1 | frr-rust |
|---|---|---|
| 引用未定义的前缀列表、访问列表、AS 路径列表、团体列表或路由映射 | 多个协议接受全部路由 | 拒绝全部路由 |
| 来自 eBGP 邻居的 Flowspec 规则 | 不校验 | 默认校验，可通过 `no neighbor X flowspec-validation` 关闭 |
| `hostname` | 仅作用于 FRR | 同时修改系统的主机名 |
| **TODO**：测试中发现的差异 | | |

完整列表见 [docs/frr-differences.md](docs/frr-differences.md)。

## 性能

以下测试均在同一台机器上比较 frr-rust 与 FRR 10.7.1。测试路由由程序生成，其属性分布可能与实际的互联网路由表不同。

### BGP

测试使用 5 个邻居，共 140 万条路径，两者采用相同的配置和路由，不向内核写入路由。FRR 的数据为两次测试的平均值，frr-rust 的数据为三次测试的平均值。frr-rust 各次测试的结果相差约 20%。

| | FRR 10.7.1 | frr-rust | 比值 |
|---|---|---|---|
| 接收并处理全部路由的时间 | 12.7 s | 1.4 s | 8.8 |
| 该阶段的 CPU 时间 | 15.9 s | 1.3 s | 12.3 |
| 收敛后的内存占用 | 1212 MB | 246 MB | 4.9 |
| 向新邻居发送全表的时间 | 4.9 s | 0.53 s | 9.3 |
| 处理 100 万条路由的邻居断开的时间 | 4.6 s | 0.62 s | 7.5 |

### 内核路由

测试使用由另一进程提交的 150 万条 IPv4 路由，其中大部分为 /24。

| | FRR 10.7.1 | frr-rust | 比值 |
|---|---|---|---|
| 安装全部路由的时间 | 20.75 s | 1.64 s | 12.7 |
| 更改全部路由下一跳的时间 | 19.99 s | 0.85 s | 23.7 |
| 撤销全部路由的时间 | 19.39 s | 1.16 s | 16.8 |
| 进程中路由占用的内存 | 792 MiB | 19.5 MiB | 40.6 |

### 其他协议

| | FRR 10.7.1 | frr-rust |
|---|---|---|
| OSPFv2，2500 台路由器和 20,000 条外部前缀：CPU 时间 | 0.17–0.18 s | 0.05–0.06 s |
| OSPFv2，相同网络：内存 | 41 MB | 14 MB |
| IS-IS，相同网络：CPU 时间 | 1.8–2.5 s | 0.07–0.09 s |
| IS-IS，相同网络：内存 | 560 MB | 28 MB |
| PIM，5000 个 (S,G) Join：安装完成的时间 | 48.9 s | 1.1 s |
| PIM，Join 完成后：内存 | 19.6 MiB | 14.7 MiB |
| RIP，10,000 条路由：CPU 时间 | 0.17–0.18 s | 0.04 s |
| RIP，10,000 条路由：内存 | 41.8 MB | 25.7 MB |
| EIGRP，10,000 条路由：CPU 时间 | 0.20 s | 0.08 s |
| EIGRP，10,000 条路由：内存 | 40.7 MB | 30.4 MB |
| BFD，300 个会话，间隔 300 ms：CPU 占用率 | 6.4–7.0% | 7.7–8.1% |
| BFD，300 个会话：内存 | 31 MB | 23 MB |
| 未配置协议：内存（FRR 运行 18 个守护进程） | 91 MB | 18 MB |

PIM 测试在没有硬件虚拟化支持的虚拟机中进行，其时间仅可用于相互比较。OSPF、IS-IS 和 PIM 的内存为协议进程的内存；RIP、EIGRP 和 BFD 的内存为路由器全部进程的内存。

测试结果和方法见：[BGP](bench/README.md)（英文）、[内核路由](bench/zebra.md)（英文）、[OSPF 和 IS-IS](tools/igp_bench.py)（英文）、[组播](crates/frr-pim/README.md#性能)、[RIP、EIGRP、BFD 和空闲时的内存占用](bench/protocols.md)（英文）。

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
| [`filter`](crates/filter) | 前缀列表、访问列表、路由映射、密钥链 |
| `module-api`、`rib-api`、`bfd-api`、`ldp-api`、`mlag-api`、`ted-api` | 模块之间的接口，适用于进程内和进程间通信 |
| `proto-rt`、`sys`、`testnet` | 事件循环与套接字、系统调用、测试网络 |

第三方依赖可能包含 `unsafe` 代码。其中 libyang 为 C 语言库，仅由 `frr-northbound` 进程使用。

## 开发

```sh
cargo build --release
tools/test.sh             # 编译并运行全部测试
tools/test.sh -p zebra    # 测试单个 crate
tools/ci.sh               # 推送前的检查
```

测试需要 root 权限。系统测试在网络命名空间中运行，使用真实的报文和内核路由。如果当前内核缺少某项功能，相应的测试不会实际执行，`tools/test.sh` 会列出这些测试。

`tools/ci.sh` 运行 Clippy 和全部测试，并在完整内核中重新运行系统测试。该内核以普通进程的形式运行（User Mode Linux），并跳过等待时间；[`tools/uml.sh`](tools/uml.sh) 在首次使用时下载并编译它。`tools/ci.sh all` 还会构建软件包，`tools/ci.sh fast` 不使用完整内核。如需使用发行版内核和多个 CPU 进行测试，请使用 [`tools/vmroot.sh`](tools/vmroot.sh)。

GitHub 工作流对每个拉取请求运行 Clippy、全部测试和软件包构建。与 FRR 的对比测试需要在本地安装 FRR，不包含在工作流中：

| 测试 | 范围 |
|---|---|
| `tests/interop/run.sh` | 在 35 个 BGP 场景中，比较 FRR 和 frr-rust 对相同输入所通告的路由 |
| `tools/interop*.py`、`crates/*/tests/system.rs` | 测试与 FRR 守护进程的互通性 |
| `tools/commands.py` | 确定可识别的 FRR 命令 |

### 贡献指南

- 优先遵循相关标准。策略的应用顺序以 FRR 10.7.1 的源码为准。
- 新增的与 FRR 的差异须记录在 [docs/frr-differences.md](docs/frr-differences.md) 中。
- 在符合标准且性能满足要求的前提下，优先使用仍在维护的第三方 crate。
- `unsafe` 代码仅允许出现在 `crates/sys` 中，并须说明其安全性依据。
- `no` 语句须能以任意顺序执行，由 `crates/frr/tests/removal.rs` 验证。
- 偶发失败的测试按失败处理，须查明原因。
- 修改 `README.md` 时须同步修改 `README.zh-CN.md`，反之亦然。

## 许可证

frr-rust 采用 [MIT 许可证](LICENSE)。

`crates/northbound/yang/` 中的 YANG 模块和 `crates/northbound/proto/` 中的接口定义来自 FRR 和 IETF，适用其各自的许可证，详见 [`debian/copyright`](debian/copyright)。

本项目与 FRRouting 项目没有隶属关系。
