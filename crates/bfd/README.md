# bfd

BFD（RFC 5880/5881/5883）与 SBFD（RFC 7880/7881），对照 FRR 10.7.1 的 bfdd，作为 frr 的一个模块（`bfd::MODULE`）。

| 功能 | 说明 |
|---|---|
| 会话 | 单跳、多跳，IPv4、IPv6，VRF，profile，passive，shutdown，minimum-ttl |
| 回显 | 自己发出、自己接收；协商回显间隔 |
| 认证 | cleartext、MD5、SHA1 及 meticulous。FRR 的 SHA1 算法与 RFC 5880 不同，两种都能识别，回复时跟随对端 |
| SBFD | init、echo、reflector，可经 SRv6 封装 |
| 重启 | 进程被杀或重启后沿用原来的会话，见下 |
| 命令 | `bfd` 配置节，`show bfd ...`（含 JSON），`clear bfd ...` |

其他协议通过 `services().watch::<dyn bfd_api::Bfd>` 取得服务并登记会话。没有配置也没有登记时不开线程和套接字。

## 重启

每个 up 的会话在 `-d` 目录的 `bfd-sessions` 里占 128 字节，标识、端口、对端参数、认证序号等变化时更新（带认证的会话每发一包更新一次）。BFD 进程崩溃、被杀或随 zebra 重启后，新进程用原来的标识和端口立即接着发，只要停顿短于检测时间，对端就察觉不到；登记过会话的协议会先看到 up，而不是 down。停顿太久时会话照常 down。10 秒内没有配置或协议认领的会话作废。

整个程序重新启动时不沿用。连续崩溃时，第二次起要等 1 秒以上才重启，默认的检测时间（900 ms）内来不及。FRR 的 bfdd 没有这个功能。

未实现：分布式数据面（bfddp），`show bfd distributed` 只说明数据面未分布。

## 测试

```
cargo test -p bfd                 # 需要 root；与 FRR 互通的用例需要 /opt/frr（FRR_PREFIX 可改）
tools/vmtest-crates.sh bfd        # 在完整内核里运行，覆盖 IPv6 和 VRF
```
