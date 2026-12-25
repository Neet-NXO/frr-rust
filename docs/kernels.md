# 内核版本

支持 Linux 3.10 及以上，包括 CentOS 7 的 3.10.0-1160。启动时在一个临时的网络命名空间里**逐项试用**内核功能，不看版本号，因为发行版会把新功能移植到旧内核，也会去掉一些。

内核做不到的功能，对应的命令不存在：

- `vtysh` 不补全、不提示，也不接受缩写；完整输入时报错并说明原因：`% Unknown command: show vrf (this kernel does not support VRFs (Linux 4.8))`。
- 配置文件里的对应语句不读取，也不会为它们启动协议进程。整段跳过：`vrf RED`、`router bgp 65000 vrf RED`、`interface eth1 vrf RED` 连同其中的全部语句一起跳过；`route-map`、`pbr-map` 的一条里若有内核做不到的匹配条件，整条跳过，否则少一个条件会放过更多。语句不会落到外层或默认 VRF。
- 日志和 `frr -C` 汇总跳过了多少条、缺什么功能，不算错误。
- 配置改动后会自动保存，不需要 `write`。保存前，如果原文件里有被跳过的语句，先把它保留为 `frr.conf.full`，并写入日志；无法保留时不保存。以后又有人在 `frr.conf` 里写入这类语句时，同样保留，已有的 `frr.conf.full` 改名为 `frr.conf.full.1`、`.2`……，不会丢失，内容相同的不重复保留。换新内核后可以从中恢复：`configuration load merge /etc/frr/frr.conf.full`。
- 通过 NETCONF、gRPC 或 `configuration apply FILE strict` 修改时，涉及这些功能的语句报错，不会悄悄略过。

`show version` 列出当前内核缺少的功能。

## 缺少时命令消失的功能

| 功能 | 主线内核 | 消失的命令 |
|---|---|---|
| VRF（VRF 设备和 l3mdev 规则） | 4.8 | `vrf NAME`、所有语句和 `show`、`clear` 里的 `vrf NAME`、`nexthop-vrf`、`import vrf`、`match source-vrf`。`vrf default` 仍可用 |
| 从 VRF 发出 IPv4 组播报文 | 4.10 | `router ospf`、`router rip`、`router eigrp` 的 `vrf NAME`，以及它们的 `show`、`clear` 里的 `vrf NAME`。VRF 里的 VRRP（IPv4）不启动并记日志，否则每台都会成为主路由器 |
| VRF 里的组播路由 | IPv4 4.12，IPv6 4.20 | `router pim vrf`、`router pim6 vrf`、VRF 里的 `ip mroute`、`ip igmp`、`ipv6 mld`，以及相应 `show`、`clear` 里的 `vrf NAME`。VRF 里的接口即使写了 `ip pim` 也不启用，否则邻居会把流量发给一台无法转发的路由器 |
| MPLS（模块 `mpls_router`、`mpls_iptunnel`） | 4.3 | `mpls ...`（含 LDP）、静态路由的 `label`、OSPF 和 IS-IS 的 `segment-routing`、TI-LFA、SR policy、BGP 的 labeled-unicast 地址族、`label vpn`、`nexthop vpn`；SRv6 也没有时还有 `import vpn`、`export vpn`、`rd vpn`、`rt vpn`。`address-family ipv4 vpn` 保留，路由反射器不需要内核支持 |
| SRv6（seg6 封装与 seg6local） | 4.14 | `segment-routing srv6`、`sid ...`、静态路由的 `segments` |
| SRv6 微段（uSID） | 6.1 | locator 的 `behavior usid`、`format usid-*` |
| SRv6 段解封 IPv4（End.DT4、End.DT46） | 5.11、5.14 | `uDT4`、`uDT46`、`sid vpn per-vrf export`、`behavior dt46` |
| EVPN VXLAN（邻居表和网桥接受外部学到的地址） | 4.18 | `evpn ...`、`vni`、`advertise-all-vni` 等、`show evpn`。`address-family l2vpn evpn` 保留，可作路由反射器 |
| EVPN 多归属（网桥的下一跳组、FDB 活动通知） | 5.9 | `evpn mh ...`、`show evpn es`、`es-evi`、`l2-nh`。其他路由器的多归属主机仍可到达，固定走其中一个 VTEP |
| MLAG（网桥接受外部学到的地址、nftables 的 bridge 族、用 netlink 设置 bond 的 LACP 系统标识） | 4.18 | `mlag` 整段、`mlag id`、`show`、`debug`、`clear mlag`、`ip pim active-active`、`ipv6 pim active-active`。缺少其中任何一项，主机都会收到重复的帧、被找到错误的端口上，或把两台看成不同的路由器 |
| IPv4 路由使用 IPv6 下一跳 | 5.2 | `neighbor X capability extended-nexthop`；BGP 也不再向接口邻居通告这一能力，因此只能交换 IPv6 路由，IPv4 需要有地址的邻居 |
| 策略路由按协议和端口匹配 | 4.17 | `pbr-map` 的 `match ip-protocol`、`src-port`、`dst-port` |
| 用 nftables 修改报文 | 4.5；CentOS 7 已移植 | `pbr-map` 的 `match ecn`、`set src-ip`、`dst-ip`、`src-port`、`dst-port`、`dscp`、`ecn` |
| 按源地址选择的 IPv6 路由（`CONFIG_IPV6_SUBTREES`） | 编译选项，CentOS 8 没有打开 | `ipv6 route ... from` |
| 弹性下一跳组 | 5.13 | `nexthop-group` 的 `resilient` |

下面是实际内核上试用的结果，只列出缺少的：

| 发行版内核 | 缺少 |
|---|---|
| CentOS 7，3.10.0-1160 | VRF、MPLS、SRv6、EVPN VXLAN、MLAG、IPv4 经 IPv6 下一跳、策略路由匹配端口、按源地址选择的 IPv6 路由、弹性下一跳组。可以用 nftables 修改报文 |
| Debian 8（3.16）、主线 4.1 | VRF、MPLS、SRv6、EVPN VXLAN、MLAG、IPv4 经 IPv6 下一跳、策略路由匹配端口、用 nftables 修改报文、弹性下一跳组 |
| Debian 9，4.9 | 从 VRF 发出 IPv4 组播报文、VRF 里的组播路由、SRv6、EVPN VXLAN、MLAG、IPv4 经 IPv6 下一跳、策略路由匹配端口、弹性下一跳组 |
| CentOS 8，4.18.0-348 | VRF 里的 IPv6 组播路由、SRv6、EVPN 多归属、IPv4 经 IPv6 下一跳、按源地址选择的 IPv6 路由、弹性下一跳组 |
| Debian 10，4.19 | VRF 里的 IPv6 组播路由、SRv6 微段和 IPv4 解封、EVPN 多归属、IPv4 经 IPv6 下一跳、弹性下一跳组 |
| Debian 11，5.10 | SRv6 微段和 IPv4 解封、弹性下一跳组 |
| Ubuntu 24.04，6.8 | 无 |

## 缺少时换一种做法的功能

| 功能 | 主线内核 | 没有时 |
|---|---|---|
| 下一跳对象（nexthop object） | 5.3，或者配置了 `no zebra nexthop kernel enable` | 每条路由自带下一跳。IPv4 用原子替换。IPv6 不用 `NLM_F_REPLACE`：旧内核替换多下一跳路由时，有的只换掉其中一个，有的会损坏链表；改为用 20、21 两个度量值轮换，先加新路由再逐个删除旧的下一跳，任何时刻内核里至少有一条。下一跳变化时要重写所有使用它的路由，路由多时比新内核慢 |
| SRv6 段 End.DT6 用于 VRF（`vrftable`） | 5.11 | 直接按表号查表。转发相同；发往本路由器自己 VRF 内地址的报文会被旧内核丢弃 |
| SRv6 的倒数第二跳弹出（`flavor psp`） | 6.3 | 由最后一台路由器去掉段列表 |
| VRF 里的套接字能收到发往接口的报文 | IPv4 4.14，IPv6 5.0 | 组播组在 VRF 设备上也加入一次；OSPF、RIPng、BFD 和 BGP 另用不绑定 VRF 的套接字接收，按来源接口区分 |
| 同一端口在多个 VRF 里监听 | 5.0 | 使用 `SO_REUSEPORT` |
| 网桥表项的活动通知（MLAG） | 5.9 | 每 3 秒读取一次网桥表，判断主机是否还在、由哪台听到，最多晚几秒 |
| bond 成员的 LACP 对端状态（MLAG） | 5.5 | 读取 `/proc/net/bonding` |
| 清除 bond 的 LACP 系统标识（取消 MLAG 时） | 5.16 | 改为 bond 自己的 MAC，效果相同 |
| 查询单个邻居（NHRP 判断捷径是否在用） | 5.0 | 读取整张邻居表 |
| 链路本地地址 `addrgenmode random`（VRRP） | 4.5 | 需要手工给每台路由器的 macvlan 加一个不同的链路本地地址，见 [`vrrp`](../crates/vrrp/README.md) |
| 端口的备用下一跳（`backup_nhid`） | 6.6 | 与 `evpn mh redirect-off` 相同：端口断开后逐个主机改走隧道 |
| 接口 protodown | 4.1，且要驱动支持 | 直接关闭接口；重新启用时补回随之消失的 IPv6 地址 |
| IPv6 路由的下一跳权重 | 4.16 | 内核忽略权重，平均分担 |
| IPv6 路由的 `onlink` | 4.16 | 网关不在直连网段时内核拒绝，路由标为 `r`，日志有原因 |
| 策略路由匹配 DSCP | 6.14 | IPv4 用 TOS 匹配 0–7，其余报错；规则写入后会读回核对，核对不上就删除，不会匹配到其他报文 |
| 规则注明由谁创建（`FRA_PROTOCOL`） | 4.17 | 按 FRR 使用的优先级 200、301–1000 识别自己的规则 |
| netlink 错误文字（ext ack）、`CAP_ACK`、严格过滤的 dump | 4.12、4.3、4.20 | 只有错误码；dump 后自己过滤 |
| 单独的网络命名空间（`commit check`、`show \| compare`、`frr -C`） | 3.8；非 root 用户还要用户命名空间，CentOS 7 默认关闭（`user.max_user_namespaces=0`） | root 不受影响。做不到时只检查语法，并注明 `only the syntax was checked` |
| nftables（Flowspec、EVPN 多归属的过滤） | 3.13；CentOS 7 已移植 | 需要 `nft` 命令。没有时记日志，路由不受影响，但规则不在本机执行。内核拒绝的规则逐条跳过并记日志，其余照常生效；4.5 以前不能丢弃超过速率的报文，Flowspec 的限速跳过 |
| 在一个事务里替换 nftables 规则而没有空档 | 4.9；CentOS 7 的 3.10 也没有空档 | 4.1 在新旧规则交替的瞬间会放过个别报文（实测约十万个里几个到几十个），换掉整张表时更久。因此在 3.11 到 4.8 上先装一张内容相同的保护表 `..._guard`，换完原来的表再删除它。这期间限速规则会计两次 |
| `nexthop_compat_mode` | 5.8 | 不需要 |

其他使用的内核接口都早于 3.10：epoll、eventfd、signalfd、`TCP_MD5SIG`、`IP_MINTTL`、`SO_BINDTODEVICE`、组播路由（`MRT_TABLE`）、NFLOG、BPF 套接字过滤器。`TCP_MD5SIG_EXT`、TCP-AO、`openat2`、`memfd` 没有使用。

依赖库会使用较新的系统调用，但都有退路：`getrandom` 退到 `/dev/urandom`（3.17 以前），tokio 的 `pidfd` 退到 `SIGCHLD`，标准库的 `statx`、`close_range`、`copy_file_range`、`clone3` 自行回退。

## 怎样测试

`FRR_TEST_LACKS` 让程序把一些功能当作没有，只用于测试，用逗号分隔：`vrf`、`mpls`、`srv6`、`evpn`、`mlag`、`via6`、`rule-ports`、`nexthop-objects`、`encap`、`namespaces`，以及 `vrf-groups`、`vrf-multicast`、`vrf-multicast6`、`usid`、`segments-v4`、`evpn-mh`、`sources`、`resilient`、`filters`。`nothing` 表示不检测，全部当作具备，例如 `tools/commands.py` 统计命令覆盖率时。

```sh
FRR_TEST_LACKS=nexthop-objects cargo test -p zebra --test system
ZEBRA_TEST_INLINE=1 cargo test -p zebra --test system   # 改用 no zebra nexthop kernel enable
```

真实的旧内核在 QEMU 里启动，不需要 KVM。内核取自发行版的软件包，解开到一个目录：

```sh
export VMTEST_PARTIAL=1          # 内核没有的功能，对应的测试跳过
tools/vmtest.sh el7/boot/vmlinuz-3.10.0-1160.el7.x86_64 el7 target/debug/.../system-*
VMTEST_EXTRA="/bin/bash target/debug/frr target/debug/vtysh" \
    tools/vmtest.sh el7/boot/vmlinuz-3.10.0-1160.el7.x86_64 el7 tools/vm-routing.sh
```

需要更多程序的测试（例如 MLAG）使用本机的文件系统，内核需要有 `9p` 和 `overlay` 模块，CentOS 的没有：

```sh
VM_PARTIAL=1 KERNEL_ROOT=deb-4.19 tools/vmroot.sh target/debug/.../system-*
```

`tools/vm-routing.sh` 在两个命名空间里各运行一份完整程序，用 OSPF、OSPFv3 和 iBGP 交换路由，检查 ECMP、断开一条链路、恢复、`commit check`、退出后清理路由；内核有 VRF 时，还在 VRF 里运行 OSPF、OSPFv3 和经链路本地地址的 BGP、BFD。

2026-12-25 在 CentOS 7（3.10.0-1160）、Debian 8（3.16）、主线 4.1.52、Debian 9（4.9）、CentOS 8（4.18.0-348）、Debian 10（4.19）和 Debian 11（5.10）的内核上测试，都在 QEMU 里，没有用真实硬件：

- 网络层（`zebra`，59 项）和 `tools/vm-routing.sh`：七个内核都通过。
- BGP、LDP、RIP、BFD、Babel、EIGRP、NHRP、PIM、SR policy、VRRP 的系统测试：七个内核都通过。
- 完整程序的 MLAG（`crates/frr/tests/mlag.rs`）：4.19 和 5.10 通过。CentOS 8 的内核没有这项测试需要的 `9p` 模块，只测了网络层里的 MLAG 部分。

内核没有的功能，对应的测试跳过，不计为失败。已知的限制：

- Debian 8 的 3.16 拒绝 nftables 1.0.9 的所有命令，因此 Flowspec 等过滤规则在那里没有测试，也不会生效；路由不受影响。没有试过 Debian 8 自带的旧版 `nft`。
- 4.1 上在高负载下出现过一次重启后某个地址 60 秒不通，此后约 900 次重启没有重现，原因没有查明。
