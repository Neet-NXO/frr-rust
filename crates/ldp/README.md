# ldp

LDP（RFC 5036），对照 FRR 10.7.1 的 ldpd，作为 frr 的一个模块（`ldp::MODULE`）。

| 功能 | 说明 |
|---|---|
| 发现 | 链路 hello、定向 hello，IPv4、IPv6、双栈（RFC 7552），GTSM（RFC 6720） |
| 会话 | TCP MD5 密码、保活、能力协商（动态通告、类型通配 FEC、LIB 结束标记） |
| 标签 | 下游自主分发，自由保留，independent 与 ordered 控制，implicit/explicit null，按访问列表过滤分配、通告和接受 |
| 伪线 | `l2vpn` 配置节，FEC 128 的信令（RFC 4447/8077）、控制字与状态协商 |
| IGP 同步 | 经 `ldp_api::LdpSync` 提供给 OSPF、IS-IS（RFC 5443） |
| 远端标签 | 经同一接口为 IS-IS 的远程 LFA 建立定向会话并提供标签（RFC 7490） |
| 命令 | `mpls ldp`、`l2vpn` 配置节，`show mpls ldp ...`、`show l2vpn atom ...`（含 JSON），`clear mpls ldp neighbor` |

转发表经 rib-api 下发。接口要用 `mpls enable` 打开标签转发。

未实现：伪线的数据面。Linux 内核没有对应功能，FRR 在 Linux 上也不下发。

## SNMP

MPLS-LDP-STD-MIB（RFC 3815）与 `mplsLdpSessionUp`、`mplsLdpSessionDown` 通知。整台路由器是一个 entity，不能通过 SNMP 创建。与 FRR 的不同：

- 剩余保持时间按 MIB 以百分之一秒为单位（FRR 给的是秒）；时刻从 LDP 进程启动算起。
- entity 不是 targeted peer（FRR 说是，地址是自己），行状态为 active（1），hello 保持时间给出实际值而不是 0。
- 统计表的各种错误、未知报文和 TLV 是实际计数。
- 通知中对象的索引没有 FRR 多出的 `.0`。

## 测试

```
cargo test -p ldp                 # 需要 root；与 FRR 互通的用例需要 /opt/frr（FRR_PREFIX 可改）
tools/vmtest-crates.sh ldp        # 在完整内核里运行，覆盖 MPLS 转发和 IPv6
```
