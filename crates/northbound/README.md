# northbound：YANG、NETCONF 与 gRPC

用 FRR 10.7.1 的 YANG 模块表示配置与状态。它在自己的子进程里运行，只经 vtysh 的套接字与 `frr-mgmt` 交互，因此崩溃不影响路由。启用方法见 `crates/frr/README.md`。

- `yang/`：模块原文。FRR 的模块为 BSD-2-Clause，IETF 的为 BSD，各自保留声明。原版中没有许可声明的模块不收录；`ietf-syslog-types`、`frr-deviations-ietf-key-chain` 与 `frr-pathd` 是用自己的文字重写的同名模块，节点的名称、路径和类型与原版相同。
- `src/rules.txt`：命令行语句与 YANG 数据的对应关系，双向使用，记法见 `src/rules.rs` 开头。增加语句通常只需改这里。
- `src/proto.rs`：由 `proto/frr-northbound.proto` 用 tonic-prost-build 生成。
- YANG 的解析与校验用 C 库 libyang（crate `yang5`，静态链接，编译时需要 C 编译器和 CMake）。

## 配置

覆盖：prefix-list、access-list、route-map、key chain、日志、转发开关、静态路由（含 SRv6 SID）、VRF、接口、BFD、RIP、RIPng、EIGRP、IS-IS、VRRP、SR policy（segment list、policy 及其候选路径）、PIM/PIMv6、IGMP/MLD、MSDP、AutoRP、BSR。

BGP、OSPF、LDP 等在原版的 northbound 里也没有模块。`frr-pathd` 不含 PCEP 会话和 `mpls-te`。这些语句不出现在 YANG 数据中，经 NETCONF 或 gRPC 修改配置时原样保留。

不能完整转换为命令行的数据会被拒绝，并指出是哪个节点，不会悄悄丢掉。修改配置时，新配置先由 libyang 校验，再整体应用；任何一条失败则全部撤回。

## NETCONF

RFC 6241 的全部操作，1.0 与 1.1 分帧。能力：writable-running、candidate、confirmed-commit、rollback-on-error、validate、xpath、with-defaults，以及用 `get-schema` 下载模块。

- 运行配置会自动保存，所以不声明 `:startup` 能力。从 `running` 复制到 `startup` 仍然接受，相当于 `write`。
- 对 running 的锁同样阻止 vtysh、gRPC 和其他程序；反过来，`configure exclusive` 也阻止 NETCONF（RFC 6241 第 7.5 节）。没有加锁时，如果 vtysh 同时改了配置，修改会基于新的配置重做。
- 不支持通知（RFC 5277）。

## gRPC

原版 `frr-northbound.proto` 的全部方法。`GetTransaction` 与 vtysh 的配置历史是同一份，保留 20 份。

## 状态

接口、VRF、路由、BFD 会话、IS-IS 邻接、VRRP、SR policy 能否转发及选中的路径、RIP 与 RIPng 的邻居和路由、转发开关。其余状态节点不返回，例如 key 的有效期、路由的存在时间、接口的起落次数。

路由可能有上百万条，所以只有过滤条件（NETCONF 的 filter、gRPC 的 path）中提到 `rib` 时才读取。经 YANG 取完整的 BGP 路由表会占用很多内存，不适合日常使用。

操作：`clear-rip-route`、`clear-ripng-route`。原版 zebra 模块中的其他操作大多也只有定义、没有实现，这里都回答不支持。
