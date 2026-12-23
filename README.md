# frr-rust

用 Rust 重新实现的 FRR 路由套件：高性能、低内存的 BGP，以及原生管理 Linux 接口、IP、VRF 和内核路由的 RIB。

| crate | 内容 |
|---|---|
| `crates/rib-api` | 路由协议与 RIB 之间的接口（零依赖） |
| `crates/frr-bgp` | BGP 实现 |
| `crates/zebra` | Linux 接口、IP、VRF 与内核路由 |
| `crates/module-api` | 协议作为模块运行所需的接口：启动、停止、配置、命令、日志 |
| `crates/filter` | 各协议共用的 prefix-list、access-list、route-map、key chain |
| `crates/frr` | 主程序 `frr`（守护进程加各协议子进程） 与命令行 `vtysh` |

构建与测试：`cargo build --release`、`cargo test --workspace`。
