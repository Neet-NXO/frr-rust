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

构建与测试：`cargo build --release`、`cargo test --workspace`。需要 Rust 1.85 或更新版本、C 编译器、CMake 和 PCRE2 的开发文件。

## Debian 13

只用 Debian 13 自带的软件包即可编译（Rust 1.85）。

在 Debian 13 上编译并安装 deb 包：

```
apt install build-essential cargo cmake debhelper libpcre2-dev rustc
dpkg-buildpackage -b -us -uc
apt install ../frr-rust_*.deb
```

或者用 Docker 编译，只取出 deb 包：`docker build --target deb --output . .`。直接在容器里运行见 `Dockerfile` 开头。

- 安装后 `frr` 服务会启动并设为开机自启，配置文件为 `/etc/frr/frr.conf`，没有时以空配置启动。
- 该包取代 Debian 的 `frr` 包，两者不能同时安装。安装时会卸载原来的包，但保留并沿用 `/etc/frr/frr.conf`；`/etc/frr/daemons` 不再使用。`frr -C -f /etc/frr/frr.conf` 列出配置中不被接受的语句。
- `frrvty` 组的用户可以使用 `vtysh`：`adduser 用户名 frrvty`。
- systemd-networkd 默认会删除其他程序添加的路由、策略规则和 nexthop。包里的 `/usr/lib/systemd/networkd.conf.d/50-frr.conf` 关闭了这一行为，在 networkd 重启或系统重启后生效。
- 重启、升级和卸载时，内核里的路由都会保留。卸载后不再需要的路由要自己删除，或者重启系统。

IPv6、VRF、MPLS 等测试需要完整的内核。`tools/vmroot.sh` 可以用 Debian 的内核运行它们：装好 `linux-image-amd64` 后设 `KERNEL_ROOT=/`。
