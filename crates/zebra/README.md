# zebra：Linux 接口、地址、VRF 与路由管理

对应 FRR 的 zebra、staticd 和 pbrd。在 `frr` 程序里是一个子进程，也可以单独运行 `zebrad`。
各协议用 `rib-api` 与它交互：跨进程用 `rib_api::ipc`（Unix 套接字），同进程用 `Handle::connect`，两者行为相同。
需要 root 权限和 Linux 5.3 以上内核（使用 nexthop object）。Flowspec 和 EVPN 多归属的过滤需要 `nft` 命令。

## 使用

```
zebrad -f /etc/frr-rust/zebra.conf        # -g 秒数：平滑重启；-r：退出时保留路由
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
ip route 10.9.0.0/16 10.0.0.2 label 100/200    # 也可用 segments fc00::1/fc00::2、color N、onlink、nexthop-vrf V

vrf RED
 vni 5000                                      # EVPN 三层 VNI；二层 VNI 由 VXLAN 接口得出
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
pbr-map M seq 10
 match src-ip 10.1.0.0/16
 set nexthop-group G                           # 或 set nexthop ... / set vrf ...
interface eth1
 pbr-policy M

interface eth2                                 # IPv6 路由通告，选项与 FRR 的 ipv6 nd 相同
 no ipv6 nd suppress-ra
 ipv6 nd rdnss 2001:db8::53

fpm address 192.0.2.10 port 2620               # 以 FPM（netlink 格式）导出转发表
```

内核没有 MPLS 时，LDP 给已有路由加的标签会被忽略，路由照常下发。

### 查看

`show interface [NAME|brief]`、`show vrf`、`show ip|ipv6 route [vrf NAME] [summary|协议|地址|前缀]`、`show nexthop-group`、`show mpls table`、`show label-table`、
`show evpn [vni | mac vni N | arp-cache vni N | es]`、`show segment-routing srv6 locator|sid`、`show pbr map|interface|nexthop-groups`、`show ipv6 nd ra-interfaces`、`show fpm status`、`show memory`，末尾都可加 `json`，字段名沿用 FRR；另有 `show running-config`。
`resync` 会与内核全量比对并修复差异。

## 与系统的同步规则

- **本程序到系统**：配置会立即写入内核。接口后来才出现、链路中断或加入 VRF 导致 IPv6 地址丢失时，自动补回。
- **系统到本程序**：用 `ip` 等工具修改已配置的项目（删地址、改 MTU、启停、改名、移出 VRF、删除接口或 VRF）时，以系统为准，配置随之更新。执行 `write` 后才写入文件。
- 系统自行添加的地址、接口、VRF、路由会实时显示并参与选路，但不写进配置（避免把 DHCP 地址固化）。
- 本程序下发的路由（BGP、静态等）被别人删除或覆盖时会重新写入。管理员添加的路由优先于它们。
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
- 策略路由：不支持匹配 ECN、PCP、VLAN，也不支持改写报文字段。
- FPM：路由总是引用 nexthop group（相当于 FRR 默认的 `fpm use-next-hop-groups`）。
- 未支持 `mpls label bind`，以及自定义 SRv6 SID 格式的本地编号范围。
