# frr-rust

用 Rust 重新实现的 FRR 路由套件：高性能、低内存的 BGP，以及原生管理 Linux 接口、IP、VRF 和内核路由的 RIB。

| crate | 内容 |
|---|---|
| `crates/rib-api` | 路由协议与 RIB 之间的接口，以及跨进程连接 |
| `crates/frr-bgp` | BGP 实现 |
| `crates/ospf` | OSPFv2 与 OSPFv3 |
| `crates/isis` | IS-IS 与 OpenFabric |
| `crates/igp` | 链路状态协议共用的部分：最短路径、认证、配置、事件循环 |
| `crates/bfd-api`、`crates/ldp-api` | BFD、LDP 与其他协议之间的接口，以及跨进程连接 |
| `crates/zebra` | Linux 接口、IP、VRF、内核路由、MPLS、EVPN、SRv6 与策略路由 |
| `crates/module-api` | 协议作为模块运行所需的接口：启动、停止、配置、命令、日志 |
| `crates/filter` | 各协议共用的 prefix-list、access-list、route-map、key chain |
| `crates/frr` | 主程序 `frr`（守护进程加各协议子进程）与命令行 `vtysh` |
| `crates/northbound` | YANG 模块、配置与 YANG 数据的互相转换、NETCONF 与 gRPC |

构建与测试：`cargo build --release`、`cargo test --workspace`。需要官网最新的稳定版 Rust：`rustup update stable`。

每个 PR 和 `main` 的每次更新都由 `.github/workflows/ci.yml` 检查。与原版 FRR 对比的测试不在其中。

## 约定

- 使用最新的稳定版 Rust，不为旧版本改写代码。
- 已有合适的 crate 就用它，不自己写，除非它的性能太差。
