# bfd

BFD（RFC 5880/5881/5883）与 SBFD（RFC 7880/7881），对照 FRR 10.7.1 的 bfdd，作为单进程 frr 里的一个模块（`bfd::MODULE`）。

| 功能 | 说明 |
|---|---|
| 会话 | 单跳、多跳，IPv4、IPv6，VRF，profile，passive，shutdown，minimum-ttl |
| 回显 | 自己发出、自己接收；协商回显间隔 |
| 认证 | cleartext、MD5、SHA1 及 meticulous。FRR 的 SHA1 算法与 RFC 5880 不同，两种都能识别，回复时跟随对端 |
| SBFD | init、echo、reflector，可经 SRv6 封装 |
| 命令 | `bfd` 配置节，`show bfd ...`（含 JSON），`clear bfd ...` |

其他协议通过 `services().watch::<dyn bfd_api::Bfd>` 取得服务并登记会话。没有配置也没有登记时不开线程和套接字。

未实现：分布式数据面（bfddp），`show bfd distributed` 只说明数据面未分布。

## 测试

```
cargo test -p bfd                 # 需要 root；与 FRR 互通的用例需要 /opt/frr（FRR_PREFIX 可改）
tools/vmtest-crates.sh bfd        # 在完整内核里运行，覆盖 IPv6 和 VRF
```
