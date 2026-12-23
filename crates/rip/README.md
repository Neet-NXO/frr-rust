# rip

RIP（RFC 1058、2453、2082）和 RIPng（RFC 2080），对照 FRR 10.7.1 的 ripd、ripngd，作为 frr 的两个模块（`rip::RIP`、`rip::RIPNG`），共用一个引擎。

| 功能 | 说明 |
|---|---|
| 报文 | 版本 1、2 及并用，组播、广播、`neighbor` 单播，请求与应答 |
| 认证 | 明文、MD5（两种摘要长度）、key chain，防重放 |
| 更新 | 定期更新（±50% 抖动）、触发更新、水平分割与毒性逆转、超时与垃圾回收，退出时宣告不可达 |
| 路由 | 多路径（`allow-ecmp`）、重分发、默认路由、静态宣告、RIPng 汇总、按邻居或前缀的管理距离 |
| 过滤 | distribute-list（访问列表、前缀列表）、offset-list、route-map |
| 其他 | 多 VRF 实例、被动接口、邻居 BFD |
| 命令 | `router rip`、`router ripng`、接口下的 `ip rip`、`ipv6 ripng`，`show ip rip [status]`、`show ipv6 ripng [status]`，`clear`，`debug` |

`show` 的输出与 FRR 逐行对照测试。

与 FRR 不同之处：来源不在本链路上的报文不计入邻居表；RIP 的 MD5 防重放允许序号为 0 的报文，这样没有时钟的邻居重启后不会被拒绝。

## SNMP

RIPv2-MIB（RFC 1724），只含默认 VRF。与 FRR 的不同：

- 只列出启用了 RIP 的接口，索引是接口自己的地址（FRR 列出所有接口，索引是网段地址）。
- 状态列为 active（1），FRR 为 2；没有认证时为 noAuthentication（1），FRR 为 0。
- `rip2IfStatSentUpdates` 按 MIB 只数触发更新，FRR 数全部更新。
- 邻居表索引中的 domain 按 MIB 为两个字节。
- `rip2PeerLastUpdate` 与 FRR 一样没有。

## 测试

```
cargo test -p rip                 # 需要 root；与 FRR 互通的用例需要 /opt/frr（FRR_PREFIX 可改）
tools/vmtest-crates.sh rip        # 在完整内核里运行，覆盖 IPv6 和 VRF
```
