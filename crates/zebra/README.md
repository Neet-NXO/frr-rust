# zebra：Linux 接口、地址、VRF 与路由管理

对应 FRR 的 zebra、staticd 和 pbrd。在 `frr` 程序里是一个子进程，也可以单独运行 `zebrad`。
各协议用 `rib-api` 与它交互：跨进程用 `rib_api::ipc`（Unix 套接字），同进程用 `Handle::connect`，两者行为相同。
需要 root 权限和 Linux 3.10 以上内核。5.3 以上使用 nexthop object，更早的内核每条路由自带下一跳（`src/inline.rs`），见 [内核版本](../../docs/kernels.md)。Flowspec 和 EVPN 多归属的过滤需要 `nft` 命令。规则在原来的表里替换，新规则生效前旧规则一直有效（`src/server/filter.rs`）；规则在内核里生效之前不写路由，不设时限（`src/server/rules.rs`）。

## 使用

```
zebrad -f /etc/frr-rust/zebra.conf        # -r：退出时保留路由和过滤器，下次启动时先换规则、再撤旧路由；-g 秒数：旧路由保留到协议恢复，最多等这么久（协议可另定上限）
zctl -c 'show interface brief'
zctl -c 'vrf RED' -c 'table 100'
zctl -c 'interface eth1 vrf RED' -c 'ip address 192.0.2.1/24' -c 'no shutdown'
zctl -c 'ip route 0.0.0.0/0 192.0.2.254 vrf RED' -c 'write'
```

配置写法与 frr.conf 相近：

```
vrf RED
 table 100            # 或 auto；不存在时会真正创建 VRF 设备
exit-vrf
interface eth1 vrf RED
 ip address 192.0.2.1/24
 no shutdown
interface vlan10
 type vlan 10 parent eth0
 master br0
```

`type` 可以是 `dummy`、`bridge`、`bond MODE`、`vlan ID parent IF`、`macvlan parent IF`、`veth peer IF`、`vxlan VNI [local ADDR] [port N]`。

### 其他功能

```
mpls lsp 100 10.0.0.2 200                      # 静态标签；接口下用 mpls enable 接收带标签的报文
mpls label bind 10.5.0.0/16 101                # 指定 BGP labeled-unicast 给这个前缀的本地标签
ipv6 route 2001:db8:9::/48 from 2001:db8:a::/48 2001:db8:2::2   # 只用于来自该网段的报文
ip route 10.9.0.0/16 10.0.0.2 label 100/200    # 也可用 segments fc00::1/fc00::2、color N、onlink、nexthop-vrf V

vrf RED
 vni 5000                                      # EVPN 三层 VNI；二层 VNI 由 VXLAN 接口得出
vni 5001                                       # 同上，用于默认 VRF；加 prefix-routes-only 则主机路由不使用它
interface bond0
 evpn mh es-id 1                               # 多归属：另有 es-sys-mac、es-df-pref，上行口用 evpn mh uplink

segment-routing
 srv6
  locators
   locator MAIN
    prefix fc00:0:1::/48
  static-sids
   sid fc00:0:1:1::/64 locator MAIN behavior uDT46 vrf RED

nexthop-group G
 nexthop 10.0.0.2
 nexthop 10.0.0.3
 backup-group B                                # 以上都不可用时改用 B 的下一跳
 resilient buckets 64 idle-timer 60 unbalanced-timer 300   # 增减下一跳时已有的流不换路；需要 Linux 5.13
pbr-map M seq 10
 match src-ip 10.1.0.0/16
 set nexthop-group G                           # 或 set nexthop ... / set vrf ...
 set dscp ef                                   # 改写报文：src-ip、dst-ip、src-port、dst-port、dscp、ecn（用 nftables）
interface eth1
 pbr-policy M

interface eth2                                 # IPv6 路由通告，选项与 FRR 的 ipv6 nd 相同
 no ipv6 nd suppress-ra
 ipv6 nd rdnss 2001:db8::53

fpm address 192.0.2.10 port 2620               # 以 FPM（netlink 格式）导出转发表
no fpm use-next-hop-groups                     # 接收方不认识 nexthop group 时：每条路由自带下一跳
no fpm use-route-replace                       # 先删后加，不用替换
```

静态路由的其他写法与选项：`A.B.C.D MASK`、`reject`（回应 ICMP 不可达；`blackhole` 则静默丢弃）、`metric N`、`weight N`、`table N`、
`encap-behavior H_Encaps_Red`，以及 `bfd [multi-hop] [source 地址] [profile 名称]`（BFD 会话不通时撤下该下一跳；会话被管理性关闭时保持不变）。

```
ip protocol bgp route-map M                    # 决定协议的哪些路由、哪些下一跳写入内核，也可 set src；不存在的 route-map 视为拒绝
ip nht bgp route-map N                         # 决定协议可以使用哪些下一跳
no ip nht resolve-via-default                  # 下一跳不经默认路由解析；IPv6 与各 VRF 分别设置
router-id 1.1.1.1                              # 未设置时自动选取；每个 VRF 可单独设置
ip import-table 100 distance 30 route-map M    # 把其他程序写在表 100 里的路由用于默认 VRF
ip import-table 101 mrib                       # 只用于组播的 RPF 检查，见 show ip route mrib
zebra route-map delay-timer 5                  # route-map 改变后等待的秒数；默认立即生效
zebra nexthop-group keep 180                   # 没有路由使用的 nexthop group 在内核中保留的秒数；默认立即删除
allow-external-route-update                    # 允许其他程序覆盖本程序写入内核的路由
zebra protodown reason-bit 7
debug zebra events                             # 另有 kernel、rib、nht；debug static、debug pbr
interface eth1
 ip address 10.0.0.1 peer 10.0.0.2/32 label eth1:x
 bandwidth 1000                                # Mbit/s，供协议计算开销
 multicast disable
```

以上前五项都有对应的 IPv6 写法。`ip protocol ... route-map` 不影响直连路由。

内核没有 MPLS 时，LDP 给已有路由加的标签会被忽略，路由照常下发。

EVPN 多归属的其他设置：

| 语句 | 作用 |
|---|---|
| `evpn mh startup-delay 秒` | 程序启动后，以及上行口全部中断又恢复后，接入口先保持关闭这么久，等网络收敛。接入口是 bond 时关闭它的成员口，否则对端的 LACP 看不出来。默认 180，0 为不等待。zebra 进程单独重启时不会关闭 |
| `evpn mh mac-holdtime 秒`、`neigh-holdtime 秒` | 同段的其他路由器不再通告某个主机后，本机继续保留并代为通告这么久。默认 1080 |
| `evpn mh redirect-off` | 接入口故障时，不让内核自行把流量转给同段的其他路由器（只对 `external` 的 VXLAN 设备有效，需要 Linux 6.6）。本程序总会切换，只是稍慢 |
| 接口下 `evpn mh bypass` | 暂时当作普通端口：不再告诉其他路由器本机连接了该网段，主机不带段标识通告，不做转发者选举和水平分割 |
| `no evpn accept-bgp-seq` | BGP 给出的主机移动序号比已知的小时忽略。默认接受 |

`show evpn` 显示这些设置、剩余的启动等待时间和接入口被关闭的原因；`show evpn mac vni N mac X` 的 `Sync-info` 显示同段路由器是否听到该主机，以及剩余的保留时间。

### 查看

- 接口与 VRF：`show interface [NAME|brief|description] [vrf NAME|all]`、`show vrf [vni]`、`show ip neighbor`、`show router-id`、`show ip forwarding`
- 路由：`show ip|ipv6 route [vrf NAME|all] [table N|all] [summary|协议|地址|前缀 [longer-prefixes]|tag N|supernets-only]`，`show ip|ipv6 fib` 只列内核里已有的
- 下一跳：`show nexthop-group rib [ID|singleton|kernel]`、`show interface nexthop-group`、`show ip|ipv6 nht`（协议跟踪的下一跳及解析结果）
- 过滤与静态路由：`show ip|ipv6 protocol`、`show ip nht route-map`、`show static routes`、`show bfd static route`
- 标签：`show mpls table [N]|fec|status`、`show label-table`
- EVPN：`show evpn`、`show evpn vni [N|detail]`、`show evpn mac|arp-cache vni N|all [detail|vtep A|mac X|ip A]`、`rmac|next-hops vni N|all [mac X|ip A]`、`next-hops svd [ip A]`、`es`、`es-evi`、`es-peer`、`l2-nh`、`access-vlan`
- 双机（MLAG）：本 crate 执行网桥、bond、过滤和 VXLAN 地址的改动，配置和查看见 [`mlag`](../mlag/README.md)
- 其他：`show segment-routing srv6 locator|sid`、`show pbr map|interface|nexthop-groups`、`show ipv6 nd ra-interfaces`、`show fpm status`
- 运行状态：`show zebra`、`show zebra client [summary]`、`show zebra dplane|metaq`、`show zebra router table summary`

大部分命令末尾可加 `json`，字段名沿用 FRR。
`resync` 会与内核全量比对并修复差异。

## 与系统的同步规则

- **本程序到系统**：配置会立即写入内核。接口后来才出现、链路中断或加入 VRF 导致 IPv6 地址丢失时，自动补回。
- **系统到本程序**：用 `ip` 等工具修改已配置的项目（删地址、改 MTU、启停、改名、移出 VRF、删除接口或 VRF）时，以系统为准，配置随之更新。执行 `write` 后才写入文件。
- 系统自行添加的地址、接口、VRF 会实时显示，路由参与选路和下一跳解析，都不写进配置（避免把 DHCP 地址固化）。这些路由不在 `show ip route` 里列出，用 `show ip route kernel` 查看。
- 本程序下发的路由（BGP、静态等）被别人删除或覆盖时会重新写入（可用 `allow-external-route-update` 允许覆盖）。管理员添加的路由优先于它们。
- 内核事件丢失时自动全量比对。

## 内存与性能设计

- 每个前缀在哈希表里只占 9 字节（IPv4）或 13 字节（IPv6 /64 及以内），另加哈希表空位；属性和下一跳全部共享。
- 路由引用内核的 nexthop group。IGP 切换时只需改写 group，不必逐条改路由。
- 等待下发期间多次变化的路由只写一次。

对比 FRR 10.7.1：`tools/frr-zebra-bench.sh /opt/frr` 与 `ribbench ipc host`（协议在另一个进程；去掉 `ipc` 则在同一进程）。

## 测试

`cargo test` 以 root 运行时，每个测试使用独立的 network namespace。若本机内核没有 VRF 或 IPv6，可用 `tools/vmtest.sh` 在虚拟机里运行。设置 `ZEBRA_TEST_IPC=1` 时，测试里的协议改经套接字连接。

## 限制

- 没有 ZAPI，原版 FRR 的守护进程不能接入。
- EVPN：每个 VNI 一个 VXLAN 设备，或者用一个 `external` 设备加网桥 VLAN 的 tunnel_info 承载多个 VNI（设备由系统工具创建）；后一种方式可以把路由发往本机没有的 VNI。地址重复检测在 BGP 里。
- 策略路由：不支持匹配和改写 VLAN 标签。改写报文是无状态的，不会自动改回应答；端口只改 TCP 和 UDP。
- `ipv6 route ... from` 需要内核启用 CONFIG_IPV6_SUBTREES（Debian、Ubuntu 已启用）；这类路由不参与下一跳解析，也不重分发，与 FRR 相同。
- 不支持伪线，以及自定义 SRv6 SID 格式的本地编号范围。
