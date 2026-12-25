# frr-rust

[![CI](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文

frr-rust 是使用 Rust 编写的 Linux 路由协议套件。项目以 [FRRouting](https://frrouting.org)（FRR）10.7.1 为参照版本重新实现其功能，并沿用 `frr.conf` 配置语法和 `vtysh` 命令行。

> [!IMPORTANT]
> 本项目尚未发布正式版本，没有生产环境使用记录，也未经第三方安全审计。目前适用于实验环境和测试网络。

## 特性

- 每个协议运行在独立的进程中。协议进程异常退出后，主进程会将其重新启动并恢复配置，其间该协议的路由保留在内核中。
- 在 140 万条 BGP 路径的测试中，frr-rust 的收敛时间为 1.4 秒，内存占用为 246 MB；FRR 分别为 12.7 秒和 1212 MB。详见[性能](#性能)。
- 报文解析全部使用安全的 Rust 代码。在本仓库中，`unsafe` 代码仅存在于 [`crates/sys`](crates/sys)，其他 crate 均由编译器禁止使用。
- 配置变更支持事务方式，提供差异比较、有效性检查、限时确认和自动回滚。
- 接口、地址和 VRF 与内核双向同步。使用 `ip` 等工具修改已配置的项目后，运行配置随之更新。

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

目前不提供预编译的软件包。

### Debian 13

Debian 13 自带的 Rust 版本过低，需使用 `rustup` 安装当前稳定版。`rustup` 会取代 `cargo` 和 `rustc` 软件包。

```sh
sudo apt install build-essential cmake debhelper libpcre2-dev rustup
rustup update stable
dpkg-buildpackage -b -us -uc
sudo apt install ../frr-rust_*.deb
```

安装完成后，`frr` 服务自动启动。软件包会将执行安装的用户加入 `frrvty` 组，该组成员可以使用 `vtysh` 并修改全部路由配置。如需授权其他用户，请执行 `sudo usermod -aG frrvty 用户名`。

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

### 其他发行版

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

## 从 FRR 迁移

1. 备份 `/etc/frr/frr.conf`。
2. 执行 `sudo frr -C -f /etc/frr/frr.conf` 检查现有配置。该命令列出不被接受的语句，不会改变系统状态。如需在安装软件包之前检查，请先编译程序，并以 `target/release/frr` 代替 `frr`。
3. 查阅[默认行为的变化](docs/frr-differences.md#升级前请注意)。这些变化不会产生错误提示，其中需要特别注意的是，来自 eBGP 邻居的 Flowspec 规则默认须通过校验。
4. 安装软件包。该软件包取代 Debian 的 `frr` 软件包，并使用现有的 `/etc/frr/frr.conf`。协议进程根据配置启动，不再使用 `/etc/frr/daemons`。

如需恢复使用 FRR，请执行 `sudo apt install frr` 并还原备份。经 frr-rust 修改的配置可能包含 FRR 无法识别的语句。

重启或升级服务以及卸载软件包时，路由均保留在内核中。卸载后不再需要的路由须手动删除，或通过重启系统清除。

systemd-networkd 默认删除由其他程序添加的路由。软件包安装的 `/usr/lib/systemd/networkd.conf.d/50-frr.conf` 会关闭此行为，该设置在 systemd-networkd 重启后生效。

## 与 FRR 的差异

对于 FRR 不符合相关 RFC 的行为，frr-rust 以 RFC 为准，影响互通的情况除外。示例如下：

| 功能 | FRR 10.7.1 | frr-rust |
|---|---|---|
| BGP Flowspec | 不校验所收到规则的来源 | 按照 RFC 8955 和 RFC 9117 校验 |
| OSPFv2 `summary-address` | 不安装黑洞路由，可能导致路由环路 | 安装黑洞路由 |
| EIGRP | 忽略通告路由不可达的消息 | 撤销相应路由 |
| BFD SHA1 认证 | 所用算法与 RFC 5880 不一致 | 遵循 RFC 5880，并可适配运行 FRR 的邻居 |

从 FRR 源码中提取的 2119 种配置语句中，frr-rust 可识别 2069 种。不支持的语句会被拒绝，并返回错误信息。

以下各项不受支持：

- Linux 以外的操作系统
- ZAPI，因此不能与 FRR 守护进程或第三方 ZAPI 客户端配合使用
- VNC 和 RFAPI

完整的差异和未支持功能列表见 [docs/frr-differences.md](docs/frr-differences.md)。

## 性能

下表比较两者的 BGP 实现。测试使用 5 个邻居，共 140 万条路径，在同一台机器上采用相同的配置和路由，不向内核写入路由。FRR 的数据为两次测试的平均值，frr-rust 的数据为三次测试的平均值。

| | FRR 10.7.1 | frr-rust | 比值 |
|---|---|---|---|
| 接收并处理全部路由的时间 | 12.7 s | 1.4 s | 8.8 |
| 该阶段的 CPU 时间 | 15.9 s | 1.3 s | 12.3 |
| 收敛后的内存占用 | 1212 MB | 246 MB | 4.9 |
| 向新邻居发送全表的时间 | 4.9 s | 0.53 s | 9.3 |
| 处理 100 万条路由的邻居断开的时间 | 4.6 s | 0.62 s | 7.5 |

测试路由由程序生成，其属性分布可能与实际的互联网路由表不同。frr-rust 各次测试的结果相差约 20%。

测试结果和方法见以下文档：

- [BGP](bench/README.md)（英文）
- [RIP、EIGRP、BFD 和空闲时的内存占用](bench/protocols.md)（英文）
- [OSPF 和 IS-IS](tools/igp_bench.py)（英文）
- [组播](crates/frr-pim/README.md#性能)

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

`tools/ci.sh` 运行 Clippy 和全部测试。对于与 `origin/main` 有差异的 crate，还会在具备完整内核的虚拟机中重新运行受影响的测试，虚拟机须按 [`tools/vmroot.sh`](tools/vmroot.sh) 中的说明准备。`tools/ci.sh all` 对所有 crate 执行上述步骤并构建软件包，`tools/ci.sh fast` 不使用虚拟机。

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
