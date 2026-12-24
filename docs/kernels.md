# 内核版本

支持 Linux 3.10 及以上，包括 CentOS 7 的 3.10.0-1160。启动时在一个临时的网络命名空间里**逐项试用**内核功能，不看版本号，因为发行版会把新功能移植到旧内核，也会去掉一些。

内核做不到的功能，对应的命令不存在：

- `vtysh` 不补全、不提示，也不接受缩写；完整输入时报错并说明原因：`% Unknown command: show vrf (this kernel does not support VRFs (Linux 4.8))`。
- 配置文件里的对应语句不读取。整段跳过：`vrf RED`、`router bgp 65000 vrf RED`、`interface eth1 vrf RED` 连同其中的全部语句一起跳过；`route-map`、`pbr-map` 的一条里若有内核做不到的匹配条件，整条跳过，否则少一个条件会放过更多。语句不会落到外层或默认 VRF。
- 日志和 `frr -C` 汇总跳过了多少条、缺什么功能，不算错误。
- 保存配置时，如果原文件里有被跳过的语句，原文件先保留为 `frr.conf.full`，并在输出里说明。换新内核后可以从中恢复：`configuration load merge /etc/frr/frr.conf.full`。
- 通过 NETCONF、gRPC 或 `configuration apply FILE strict` 修改时，涉及这些功能的语句报错，不会悄悄略过。

`show version` 列出当前内核缺少的功能。

## 缺少时命令消失的功能

| 功能 | 主线内核 | 消失的命令 |
|---|---|---|
| VRF（VRF 设备和 l3mdev 规则） | 4.8 | `vrf NAME`、所有语句和 `show`、`clear` 里的 `vrf NAME`、`nexthop-vrf`、`import vrf`、`match source-vrf`。`vrf default` 仍可用 |
| MPLS（模块 `mpls_router`、`mpls_iptunnel`） | 4.3 | `mpls ...`（含 LDP）、静态路由的 `label`、OSPF 和 IS-IS 的 `segment-routing`、TI-LFA、SR policy、BGP 的 labeled-unicast 地址族、`label vpn`、`nexthop vpn`；SRv6 也没有时还有 `import vpn`、`export vpn`、`rd vpn`、`rt vpn`。`address-family ipv4 vpn` 保留，路由反射器不需要内核支持 |
| SRv6（seg6 封装与 seg6local） | 4.14 | `segment-routing srv6`、`sid ...`、静态路由的 `segments` |
| SRv6 微段（uSID） | 6.1 | locator 的 `behavior usid`、`format usid-*` |
| SRv6 段解封 IPv4（End.DT4、End.DT46） | 5.11、5.14 | `uDT4`、`uDT46`、`sid vpn per-vrf export`、`behavior dt46` |
| EVPN VXLAN（邻居表和网桥接受外部学到的地址） | 4.18 | `evpn ...`、`vni`、`advertise-all-vni` 等、`show evpn`。`address-family l2vpn evpn` 保留，可作路由反射器 |
| EVPN 多归属（网桥的下一跳组、FDB 活动通知） | 5.9 | `evpn mh ...`、`show evpn es`、`es-evi`、`l2-nh`。其他路由器的多归属主机仍可到达，固定走其中一个 VTEP |
| IPv4 路由使用 IPv6 下一跳 | 5.2 | `neighbor X capability extended-nexthop`；BGP 也不再向接口邻居通告这一能力，因此只能交换 IPv6 路由，IPv4 需要有地址的邻居 |
| 策略路由按协议和端口匹配 | 4.17 | `pbr-map` 的 `match ip-protocol`、`src-port`、`dst-port` |

发行版的实际情况（用下面的方法实测）：CentOS 7 上六项都没有，单播路由、ECMP、OSPF、IS-IS、BGP、RIP、BFD、PIM、VRRP 等可用。CentOS 8、Rocky 8 的 4.18 内核全部具备或只缺个别项，以 `show version` 为准。

## 缺少时换一种做法的功能

| 功能 | 主线内核 | 没有时 |
|---|---|---|
| 下一跳对象（nexthop object） | 5.3 | 每条路由自带下一跳。IPv4 用原子替换。IPv6 不用 `NLM_F_REPLACE`：旧内核替换多下一跳路由时，有的只换掉其中一个，有的会损坏链表；改为用 20、21 两个度量值轮换，先加新路由再逐个删除旧的下一跳，任何时刻内核里至少有一条。下一跳变化时要重写所有使用它的路由，路由多时比新内核慢 |
| 端口的备用下一跳（`backup_nhid`） | 6.6 | 与 `evpn mh redirect-off` 相同：端口断开后逐个主机改走隧道 |
| 接口 protodown | 4.1，且要驱动支持 | 直接关闭接口；重新启用时补回随之消失的 IPv6 地址 |
| IPv6 路由的下一跳权重 | 4.16 | 内核忽略权重，平均分担 |
| IPv6 路由的 `onlink` | 4.16 | 网关不在直连网段时内核拒绝，路由标为 `r`，日志有原因 |
| 策略路由匹配 DSCP | 6.14 | IPv4 用 TOS 匹配 0–7，其余报错；规则写入后会读回核对，核对不上就删除，不会匹配到其他报文 |
| 规则注明由谁创建（`FRA_PROTOCOL`） | 4.17 | 按 FRR 使用的优先级 200、301–1000 识别自己的规则 |
| netlink 错误文字（ext ack）、`CAP_ACK`、严格过滤的 dump | 4.12、4.3、4.20 | 只有错误码；dump 后自己过滤 |
| 单独的网络命名空间（`commit check`、`show \| compare`、`frr -C`） | 3.8；非 root 用户还要用户命名空间，CentOS 7 默认关闭（`user.max_user_namespaces=0`） | root 不受影响。做不到时只检查语法，并注明 `only the syntax was checked` |
| nftables（Flowspec、EVPN 多归属的过滤） | 3.13；CentOS 7 已移植 | 需要 `nft` 命令。没有或内核不支持时记日志，路由不受影响，但规则不在本机执行 |
| `nexthop_compat_mode` | 5.8 | 不需要 |

其他使用的内核接口都早于 3.10：epoll、eventfd、signalfd、`TCP_MD5SIG`、`IP_MINTTL`、`SO_BINDTODEVICE`、组播路由（`MRT_TABLE`）、NFLOG、BPF 套接字过滤器。`TCP_MD5SIG_EXT`、TCP-AO、`openat2`、`memfd` 没有使用。

依赖库会使用较新的系统调用，但都有退路：`getrandom` 退到 `/dev/urandom`（3.17 以前），tokio 的 `pidfd` 退到 `SIGCHLD`，标准库的 `statx`、`close_range`、`copy_file_range`、`clone3` 自行回退。

## 怎样测试

`FRR_TEST_LACKS` 让程序把一些功能当作没有，只用于测试，用逗号分隔：`vrf`、`mpls`、`srv6`、`evpn`、`via6`、`rule-ports`、`nexthop-objects`、`encap`、`namespaces`，以及 `usid`、`segments-v4`、`evpn-mh`。`nothing` 表示不检测，全部当作具备，例如 `tools/commands.py` 统计命令覆盖率时。

```sh
FRR_TEST_LACKS=nexthop-objects cargo test -p zebra --test system
```

真实的旧内核在 QEMU 里启动，不需要 KVM。内核取自发行版的软件包，解开到一个目录：

```sh
export VMTEST_PARTIAL=1          # 内核没有的功能，对应的测试跳过
tools/vmtest.sh el7/boot/vmlinuz-3.10.0-1160.el7.x86_64 el7 target/debug/.../system-*
VMTEST_EXTRA="/bin/bash target/debug/frr target/debug/vtysh" \
    tools/vmtest.sh el7/boot/vmlinuz-3.10.0-1160.el7.x86_64 el7 tools/vm-routing.sh
```

`tools/vm-routing.sh` 在两个命名空间里各运行一份完整程序，用 OSPF、OSPFv3 和 iBGP 交换路由，检查 ECMP、断开一条链路、恢复、`commit check`、退出后清理路由。

RESULTS
