# vrrp

VRRP 版本 2（RFC 3768）和版本 3（RFC 5798），对照 FRR 10.7.1 的 vrrpd，作为 frr 的一个模块（`vrrp::MODULE`）。

| 功能 | 说明 |
|---|---|
| 选举 | IPv4、IPv6 各自独立，抢占，版本 3 跟随主路由器的通告间隔，退出时通知对方立即接管 |
| 虚拟 MAC | 使用系统里已有的 macvlan 接口，备份状态时用 protodown 关闭它 |
| 接管 | 免费 ARP、非请求邻居通告、IPv6 路由器通告 |
| 自动配置 | `vrrp autoconfigure`：按系统里带虚拟 MAC 的接口生成 |
| 命令 | 接口下的 `vrrp N ...`、`vrrp default ...`，`show vrrp [interface NAME] [N] [json\|summary]`，`debug vrrp` |

## 系统准备

与 FRR 相同，每个虚拟路由器需要一个 macvlan，虚拟地址配在它上面：

```
ip link add vrrp4 link eth0 type macvlan mode bridge
ip link set vrrp4 addrgenmode random            # IPv6 需要，各路由器的链路本地地址不能相同
ip link set vrrp4 address 00:00:5e:00:01:05     # IPv6 为 00:00:5e:00:02:05，末字节是编号
ip addr add 10.0.2.16/24 dev vrrp4
ip link set vrrp4 up
sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
```

Linux 4.5 以前没有 `random`：改为给每台路由器的 macvlan 另加一个不同的链路本地地址，例如 `ip addr add fe80::1/64 dev vrrp6`，本模块会优先使用它。

没有最后一行时，Linux 也会用 eth0 自己的 MAC 应答虚拟地址。

删除配置或停止 VRRP 后，macvlan 保持关闭，以免和接管的路由器地址冲突。不再使用 VRRP 时用 `ip link set vrrp4 protodown off` 打开。

## 地址拥有者

`vrrp N priority 255` 表示虚拟地址就是这台路由器自己的地址：它启动后立即成为主路由器，对方不能抢占。地址仍然只配在 macvlan 上，下层接口另有自己的地址，否则 Linux 会用下层接口的 MAC 应答。

不支持版本 2 的认证，RFC 3768 已经取消它。

## 与 FRR 的差别

见 [docs/frr-differences.md](../../docs/frr-differences.md)。

## 测试

```
cargo test -p vrrp                # 需要 root；与 FRR 互通的用例需要 /opt/frr
tools/vmtest-crates.sh vrrp       # 在完整内核里运行，覆盖 IPv6
```
