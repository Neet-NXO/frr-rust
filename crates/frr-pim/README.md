# frr-pim

组播：PIM（IPv4、IPv6）、IGMP、MLD、MSDP，对照 FRR 10.7.1 的 pimd 和 pim6d，作为 frr 的两个模块 `pim` 和 `pim6`（`run::PimModule::<false>` 和 `<true>`）。代码按 RFC 编写，行为、命令和输出向 FRR 看齐。

| 功能 | 说明 |
|---|---|
| PIM-SM、SSM | RFC 7761：Hello、DR、Join/Prune、Register、Assert、SPT 切换（可按 prefix-list 或永不），ECMP，VRF，BFD |
| PIM-DM | RFC 3973：泛洪、剪枝、嫁接、State Refresh；接口可为 sparse、dense、sparse-dense |
| RP | 静态（组或 prefix-list）、BSR（RFC 5059，候选 BSR 和候选 RP）、Auto-RP（发现、宣告、mapping agent）、嵌入式 RP（RFC 3956） |
| IGMP、MLD | IGMPv1/2/3，MLDv1/2，静态加入、代理、数量限制、route-map 过滤 |
| MSDP | RFC 3618：对等体、mesh group、SA 过滤和数量限制、MD5、按组加入、Anycast RP |
| MLAG | 两台路由器共用到主机的链路（`ip pim active-active`）时，逐表项选出一台转发，IPv4 和 IPv6；共用的 VXLAN 端点地址（`mlag INTERFACE role … state … addr …`） |
| 其他 | `ip mroute` 静态转发表项和 MRIB（可用 BFD 检测网关）、`rpf-lookup-mode`、边界过滤、mtrace、ssmpingd、VXLAN BUM 组播 |
| 命令 | 配置、`show`（含 JSON）、`clear`、`debug`，语法与 FRR 相同 |

没有配置时不开套接字，不占内存。

## 结构

- `engine`：协议状态机，不做输入输出。每个 VRF、每个地址族一个，时间由外面给，所以整个网络可以在测试里模拟（`engine/sim.rs`）。
- `wire`：报文编解码。
- `kernel`、`io`：内核组播转发表和套接字。
- `run`：把引擎接到 RIB、BFD、过滤器和主程序。
- `cli`、`commands`、`show`、`debug`：命令。

## 与 FRR 的差别

见 [docs/frr-differences.md](../../docs/frr-differences.md)。

没有 YANG 接口。

## MLAG

两台路由器共用到主机的链路时，由 [`mlag`](../mlag/README.md) 进程在两台之间传递消息（经 `mlag-api`），不需要外部程序，IPv4 和 IPv6 相同。

```
interface br0.10
 ip pim
 ip pim active-active                # 两台都写；IPv6 为 ipv6 pim active-active
 ip igmp
```

| 情况 | 行为 |
|---|---|
| 两台协同工作 | 交换各自的表项和到源或 RP 的开销，开销小的转发，相同则主路由器转发；另一台照常加入组播树，随时可以接替 |
| 对端链路断开，对方还在 | 两台各自转发给自己的主机，互不重复，因为此时共用的 bond 只有主路由器在用 |
| 对方已死机 | 本机转发 |
| `mlag` 进程重启 | 20 秒内（`mlag_api::HOLD`）保持原来的结果，新进程接上后继续 |
| 没有配置 `mlag` | 普通的 PIM：指定路由器转发 |
| `mlag IFNAME role … state … addr …`（`router pim` 下，或 `ip pim mlag …`） | 不依赖 `mlag` 进程：本机 VXLAN 端点发出的 BUM 流量同时发给对端，注册报文用 `addr` 作源地址。`role` 和 `state` 与 FRR 一样不参与选举。配置了 `vxlan anycast-address` 时以 `mlag` 进程的信息为准 |

`show ip|ipv6 pim mlag summary|upstream|interface` 的格式和字段名沿用 FRR。

限制：

- 用组播承载 VXLAN 广播流量时，发往对端链路的副本要求转发面不会把从该链路收到的包再发回去。Cumulus 的硬件有这种水平分割，Linux 的组播路由没有；请让 VXLAN 外层 TTL 尽量小，否则副本会在两台之间往返到 TTL 用尽。改用头端复制（EVPN 的默认方式）没有这个问题。
- VXLAN 的 BUM 组播只有 IPv4，与 FRR 相同。

## 测试

```
cargo test -p frr-pim                 # 模拟网络和报文
tools/vmtest-crates.sh frr-pim        # 真实报文，在完整内核里运行；/opt/frr（FRR_PREFIX）存在时包括与 FRR 互通
```

`output_as_frr` 在同一网络里分别运行两个实现，逐条比较 `show` 的输出，`VERBOSE=1` 列出全部差别。

## 性能

```
cargo build --release -p frr; cargo build --release -p frr-pim --example pimload
tools/pim-bench.sh target/release/examples/pimload 5000 frr target/release/frr [4|6] [CYCLES]
tools/pim-bench.sh target/release/examples/pimload 5000 original /opt/frr [4|6]
```

在没有硬件虚拟化的 QEMU 里（4 核，内核 6.8），时间只宜互相比较。FRR 以 `-O2` 编译。“耗时”从发出第一个报文到内核表项齐全。

IPv4：

| 步骤 | 耗时 | FRR | 处理器 | FRR | 之后的内存 | FRR |
|---|---|---|---|---|---|---|
| 启动后 | | | | | 9.3 MiB | 11.1 MiB |
| PIM Join 5000 个 (S,G) | 1.10 s | 48.93 s | 1.10 s | 21.47 s | 14.7 MiB | 19.6 MiB |
| 全部刷新 5 次 | | | 0.37 s | 0.66 s | | |
| IGMPv3 再加 5000 个 (S,G) | 0.48 s | 68.36 s | 0.47 s | 35.07 s | 23.5 MiB | 29.6 MiB |
| 静置 10 s | | | 0.02 s | 1.90 s | | |
| 剪除全部 Join | 0.33 s | 20.93 s | 0.28 s | 14.19 s | 19.0 MiB | 29.6 MiB |
| 成员全部离开 | 2.37 s | 12.64 s | 1.29 s | 10.88 s | 11.6 MiB | 29.6 MiB |

IPv6：

| 步骤 | 耗时 | FRR | 处理器 | FRR | 之后的内存 | FRR |
|---|---|---|---|---|---|---|
| 启动后 | | | | | 9.5 MiB | 10.5 MiB |
| PIM Join 5000 个 (S,G) | 0.74 s | 41.04 s | 0.68 s | 20.44 s | 15.0 MiB | 32.6 MiB |
| 全部刷新 5 次 | | | 0.67 s | 0.70 s | | |
| MLDv2 再加 5000 个 (S,G) | 0.83 s | 116.48 s | 0.67 s | 54.29 s | 23.7 MiB | 55.1 MiB |
| 静置 10 s | | | 0.01 s | 0.84 s | | |
| 剪除全部 Join | 0.54 s | 20.01 s | 0.47 s | 14.66 s | 19.1 MiB | 55.1 MiB |
| 成员全部离开 | 3.36 s | 19.42 s | 1.98 s | 12.07 s | 12.0 MiB | 55.1 MiB |

FRR 在 MLDv2 和“成员全部离开”两步里丢失报文，由测试程序重发，耗时包含重发前的等待。全部增删再重复 5 轮，本实现的内存每轮都回到 11.4–12.2 MiB。
