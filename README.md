# frr-rust

[![CI](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/neet-nxo/frr-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

用 Rust 从头写的路由套件，用来替换 [FRRouting](https://frrouting.org)（C 语言）。沿用它的 `frr.conf`、`vtysh` 命令和输出，重写的是背后的一切。

- **一个协议崩溃，只影响它自己。** 每个协议是独立的子进程，崩溃后自动重启并取回配置，期间内核里的路由保留，流量不断。
- **策略不会悄悄失效。** 所有过滤、route-map、聚合的先后顺序与 FRR 10.7.1 逐条对比；FRR 自己做错的地方在这里改正，[逐条列出](docs/frr-differences.md)。
- **更快，更省内存。** 收完 140 万条 BGP 路由用 1.4 秒，FRR 用 12.7 秒；内存是它的五分之一。[测试方法](bench/README.md)
- **`unsafe` 只有一处。** 全部集中在一个小 crate 里，其余代码由编译器禁止使用。
- **改配置更放心。** 提交前看差异、试运行；限时不确认就自动回滚，回滚前在所有终端上提醒；`no` 语句按任何顺序删除都不会报错或残留。

```
r1# show ip route
S>* 10.1.0.0/16 [1/0] unreachable (blackhole)
B>* 10.2.0.0/16 [20/0] via 192.0.2.2, eth0
C>* 192.0.2.0/24 [0/0] is directly connected, eth0

Not shown: 1 made by others (`kernel` instead of a protocol shows them)
```

## 目录

[现状](#现状) · [解决了什么](#从-c-换成-rust-解决了什么) · [功能](#功能) · [安装](#安装) · [快速开始](#快速开始) · [从 FRR 迁移](#从-frr-迁移) · [性能](#性能) · [结构](#结构) · [开发](#开发)

## 现状

**功能已经完整，但还没有正式发布，也没有生产环境的使用记录，没有经过第三方安全审计。** 目前的验证来自自动测试、与真实 FRR 的逐条对比和混合组网，详见[如何验证](#如何验证)。

适合现在用：实验环境、测试网络，以及愿意先在旁路验证的场景。

暂时不适合：

- 需要接入第三方 ZAPI 程序，或必须与原版守护进程混用在同一台机器上
- 依赖[尚未实现的 FRR 命令](docs/frr-differences.md#尚未实现)，例如弹性下一跳组、按源地址选路
- Linux 以外的系统；内核需要 3.10 以上，旧内核缺少的功能见 [内核版本](docs/kernels.md)

## 从 C 换成 Rust 解决了什么

语言本身只解决一部分问题，其余靠的是借重写的机会改掉原来的设计。

| 原来的问题 | 这里的做法 |
|---|---|
| 解析对端报文时的越界读写和释放后使用，是 C 语言路由软件常见的远程漏洞来源 | 报文解析全部是安全代码；`unsafe` 只允许出现在 [`crates/sys`](crates/sys)，每一处都写明理由 |
| 一条异常报文或一个 `show` 命令就能让守护进程退出，并带走它的路由 | 子进程隔离：重启时内核路由保留，zebra 重启也不会断开 BGP 会话；`show` 出错只是这条命令失败 |
| 规则写了却没有生效，而且没有提示 | 不认识或不支持的语句直接报错，不假装接受；`frr -C -f 文件` 可以在上线前检查 |
| BGP 的路由处理集中在一个线程，全表收敛慢，内存大 | 会话并行解析、更新组并行生成；属性去重，每条路径约 185 字节，FRR 约 907 字节 |
| 先删外层再删内层会报错，甚至把外层重新建出来 | 任意顺序都能删干净 |
| 违反规范的行为要一直保持兼容 | 以 RFC 为准，差异逐条记录，确有必要时提供开关 |

几个有实际影响的例子：

- **Flowspec**：FRR 接受任何邻居下发的、针对他人网段的丢包规则。这里按 RFC 8955 校验来源。
- **OSPF 汇总**：FRR 的 OSPFv2 `summary-address` 不装黑洞路由，汇总里缺失的网段可能形成环路。这里会装。
- **EIGRP**：FRR 忽略“路由消失”的消息，失效的网段会一直留着。这里正常处理。
- **BFD 认证**：FRR 的 SHA1 算法与 RFC 5880 不同，不能与其他厂商互通。这里按 RFC，并能自动适应 FRR。

全部差异见 **[与原版 FRR 的差异](docs/frr-differences.md)**，包括修复的问题、有意的不同、为了互通而保留的做法，以及尚未实现的部分。

## 功能

| 类别 | 内容 |
|---|---|
| BGP | IPv4/IPv6 单播与组播、标签单播、VPNv4/v6、EVPN（VXLAN）、Flowspec、BGP-LS；add-path、平滑重启、RPKI、BMP、BFD；MPLS 与 SRv6 VPN |
| 链路状态 | OSPFv2、OSPFv3、IS-IS、OpenFabric；SR-MPLS、SRv6、TI-LFA 与远程 LFA、流量工程 |
| 距离向量 | RIP、RIPng、EIGRP、Babel |
| 组播 | PIM-SM/SSM/DM（IPv4、IPv6）、IGMP、MLD、BSR、Auto-RP、MSDP |
| 其他协议 | LDP、BFD 与 S-BFD、VRRP、NHRP（DMVPN）、SR policy 与 PCEP |
| 双机 | MLAG（CLAG、vPC）：主机用一个 bond 接两台路由器，IPv4 与 IPv6，配合 VXLAN 和组播 |
| 系统 | 接口、地址、VRF、静态路由、策略路由、MPLS、EVPN、SRv6、FPM |
| 管理 | `vtysh`、telnet、NETCONF、gRPC、SNMP（只读） |

命令覆盖率：FRR 源码里的 2119 种配置语句中，认识 2069 种。其余 50 种多数是 FRR 的内部接口和参数，其他是工具生成的不完整语句，[清单](docs/frr-differences.md#frr-有而这里没有)由 `tools/commands.py` 自动得出。

## 安装

还没有预编译的软件包，需要自己编译。Debian 13 自带的 Rust 太旧，先用它的 `rustup` 安装最新稳定版。

**Debian 13**

```sh
apt install build-essential cmake debhelper libpcre2-dev rustup    # 会取代 cargo 和 rustc 软件包
rustup update stable
dpkg-buildpackage -b -us -uc
apt install ../frr-rust_*.deb
```

**Docker**

```sh
docker build -t frr-rust .
docker run -d --name r1 --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN -v ./r1:/etc/frr frr-rust
docker exec -it r1 vtysh
```

只想取出 deb 包：`docker build --target deb --output . .`

**其他发行版**：`cargo build --release`，得到 `target/release/frr` 和 `vtysh`。需要最新稳定版 Rust、C 编译器、CMake 和 PCRE2 的开发文件（用来编译 NETCONF 使用的 libyang）。systemd 单元见 [`tools/frr.service`](tools/frr.service)。

## 快速开始

安装后 `frr` 服务自动启动，没有配置文件时以空配置运行。安装软件包的用户可以直接使用 `vtysh`，不需要 `sudo`，也不用重新登录：

```sh
vtysh
```

（安装时会把该用户加入 `frrvty` 组。组里的用户可以修改全部路由配置；要给其他人权限，执行 `sudo usermod -aG frrvty 用户名`。）

与邻居建立 BGP，只发布自己的网段：

```
r1# configure transaction                              # 改动先收集，提交后一起生效
r1(config)# ip prefix-list OWN seq 5 permit 10.1.0.0/16
r1(config)# ip prefix-list ANY seq 5 permit any
r1(config)# ip route 10.1.0.0/16 blackhole
r1(config)# router bgp 65001
r1(config-router)# neighbor 192.0.2.2 remote-as 65002
r1(config-router)# address-family ipv4 unicast
r1(config-router-af)# redistribute static
r1(config-router-af)# neighbor 192.0.2.2 prefix-list OWN out
r1(config-router-af)# neighbor 192.0.2.2 prefix-list ANY in
r1(config-router-af)# show | compare                   # 当前这一层改了什么；全部用 do show | compare
r1(config-router-af)# commit confirmed 5               # 生效；5 分钟内不确认就自动回滚
r1(config-router-af)# commit                           # 确认保留，并写入 frr.conf
r1(config-router-af)# end
r1# show ip bgp summary
```

`configure`（`conf t`）仍与 FRR 一样，每条语句立即生效；`configure transaction` 才需要 `commit`。两种方式都会自动保存，不需要 `write`。因此重启不能撤销改错的配置：没有把握时用 `commit confirmed`，事后用 `rollback configuration N`。

提交与回滚、`show`、分页、SNMP、NETCONF 等用法见 [`crates/frr`](crates/frr/README.md)。

## 从 FRR 迁移

1. **检查配置。** `frr -C -f /etc/frr/frr.conf` 列出每一条不被接受的语句，不产生任何影响。
2. **看会改变行为的地方。** 不认识的语句会报错，但有[几处默认行为](docs/frr-differences.md#升级前请注意)不同，不会报错，其中最重要的是 eBGP 邻居的 Flowspec 规则默认要校验来源。
3. **安装。** 软件包取代 Debian 的 `frr`，沿用 `/etc/frr/frr.conf`，不再使用 `/etc/frr/daemons`：配置里有哪个协议，就启动哪个协议的进程。
4. **回退。** `apt install frr` 换回原版，配置文件保留。先备份 `frr.conf`：改过配置之后，里面可能有原版不认识的语句。首次修改前的文件保留为 `frr.conf.orig`。

还需要知道：

- 重启、升级和卸载时，内核里的路由都保留。卸载后不再需要的路由要自己删除，或者重启系统。
- systemd-networkd 默认会删除其他程序添加的路由。软件包附带的 `/usr/lib/systemd/networkd.conf.d/50-frr.conf` 关闭了这一行为，在 networkd 重启后生效。

## 性能

同一台机器、同样的配置和路由，5 个邻居共 140 万条路径，不写内核。FRR 10.7.1 测 2 次，本实现测 3 次，取平均：

| | FRR | frr-rust | |
|---|---|---|---|
| 收完并处理完 | 12.7 s | 1.4 s | 8.8 倍 |
| 所用的处理器时间 | 15.9 s | 1.3 s | 12 倍 |
| 稳定后的内存 | 1212 MB | 246 MB | 1/4.9 |
| 新邻居拿到全表 | 4.9 s | 0.53 s | 9.3 倍 |
| 失去 100 万条路由的邻居后处理完 | 4.6 s | 0.62 s | 7.5 倍 |

组播的差距更大：5000 个 (S,G) 的 PIM Join，从 48.9 秒降到 1.1 秒（在没有硬件虚拟化的虚拟机里测得，只宜互相比较）。

**这些数字的局限**：路由是生成的，真实全表的属性分布不同；各次结果相差约 20%（内存在 240–320 MB 之间）；一次测试不能代表您的环境。复现方法和原始数据见 [`bench/`](bench/README.md)、[`crates/frr-pim`](crates/frr-pim/README.md) 和 [`crates/zebra`](crates/zebra/README.md)。

## 结构

```
frr（主进程：只负责守护）
├─ frr-mgmt        vtysh、配置、提交与回滚
├─ frr-zebra       接口、地址、VRF、内核路由
├─ frr-bgp、frr-ospf、…   每个协议一个进程，配置用到时才启动
└─ frr-northbound  NETCONF 与 gRPC，按需启动
```

| crate | 内容 |
|---|---|
| [`frr`](crates/frr/README.md) | 主程序、命令行、配置管理、各项功能的用法 |
| [`zebra`](crates/zebra/README.md) | 接口、路由表、MPLS、EVPN、SRv6、策略路由 |
| [`frr-bgp`](crates/frr-bgp/README.md) | BGP |
| `ospf`、`isis`、`igp` | OSPFv2/v3、IS-IS 与 OpenFabric，以及它们共用的部分 |
| [`frr-pim`](crates/frr-pim/README.md) | PIM、IGMP、MLD、MSDP |
| [`rip`](crates/rip/README.md)、[`eigrp`](crates/eigrp/README.md)、[`babel`](crates/babel/README.md) | 距离向量协议 |
| [`ldp`](crates/ldp/README.md)、[`bfd`](crates/bfd/README.md)、[`vrrp`](crates/vrrp/README.md)、[`mlag`](crates/mlag/README.md)、[`nhrp`](crates/nhrp/README.md)、[`srte`](crates/srte/README.md) | 其他协议 |
| [`northbound`](crates/northbound/README.md) | YANG、NETCONF、gRPC |
| `filter` | 各协议共用的 prefix-list、access-list、route-map、key chain |
| `module-api`、`rib-api`、`bfd-api`、`ldp-api`、`mlag-api`、`ted-api` | 模块之间的接口，进程内外都能用 |
| `proto-rt`、`sys`、`testnet` | 事件循环与套接字；全部 `unsafe` 系统调用；测试用的网络 |

`unsafe` 只在 `crates/sys` 里，用于 Rust 生态里没有安全封装的系统调用（例如内核组播路由和带控制信息的收发）。它对外的函数只接受切片和没有填充字节的类型，因此无论怎样调用都不会越界。其余 crate 设置了 `unsafe_code = "forbid"`。依赖的第三方库里仍有 `unsafe`，其中 libyang 是 C 库，只在 `frr-northbound` 进程中使用。

## 开发

```sh
cargo build --release
tools/test.sh                 # 编译并运行全部测试，多个测试程序同时跑；需要 root，在网络命名空间里测试真实的报文和内核路由
tools/test.sh -p zebra        # 只测一个 crate
tools/ci.sh                   # 推送之前运行：clippy、全部测试，以及改动过的 crate 在完整内核上的测试
```

`tools/ci.sh` 与 GitHub 上的 CI 用同样的步骤，本地通过后再推送。IPv6、VRF、MPLS、GRE 等测试需要完整的内核；本机没有时，`tools/test.sh` 会标出没有实际执行的部分，`tools/ci.sh` 在虚拟机里补跑它们（内核的准备见 `tools/vmroot.sh`）。`tools/ci.sh all` 对所有 crate 这样做，并构建软件包。偶尔失败的测试也当作失败处理，不要重跑了事：到目前为止，多数都查出了程序的缺陷。

### 如何验证

| 方法 | 覆盖 |
|---|---|
| 单元测试与模拟组网 | 每个协议在模拟时间里运行多台路由器，随机中断链路、丢包 |
| `tests/interop/run.sh` | BGP：同样的输入交给真实的 FRR 和本实现，逐条比较发给邻居的内容，35 个场景 |
| `tools/interop*.py`、`crates/*/tests/system.rs` | 与 FRR 守护进程混合组网 |
| `tools/commands.py` | 逐条试验 FRR 的全部命令 |

CI 在每个 PR 上运行 clippy、全部测试和 deb 打包。需要 FRR 的对比测试不在 CI 中，改动协议或策略后请在本地运行。

### 约定

- 协议符合规范、功能正确，优先于其他一切。策略的应用顺序以 FRR 10.7.1 的源码为准。
- 与 FRR 不同时，先看哪一方符合规范，然后写进[差异文档](docs/frr-differences.md)。
- 已有合适的、仍在维护的 crate 就用它，除非它的性能太差或不符合规范。
- 不写 `unsafe`。确实需要新的系统调用时，加到 `crates/sys`，并写明为什么安全。
- 使用最新的稳定版 Rust，不为旧版本改写代码。
- `no` 语句不依赖顺序，由 `crates/frr/tests/removal.rs` 检查。

## 许可证

[MIT](LICENSE)。

本项目与 FRRouting 项目没有隶属关系。命令语法、输出格式和默认值参照 FRR，代码是重新编写的；`crates/northbound/yang/` 中的 YANG 模块来自 FRR 和 IETF，各自保留原来的许可声明。
