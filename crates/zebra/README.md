# zebra：Linux 接口、地址、VRF 与路由管理

对应 FRR 的 zebra 和 staticd。可以作为库嵌入（与 BGP 同进程，通过 `rib-api` 交互），也可以单独运行 `zebrad`。
需要 root 权限和 Linux 5.3 以上内核（使用 nexthop object）。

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

查看：`show interface [NAME|brief]`、`show vrf`、`show ip|ipv6 route [vrf NAME] [summary|协议|地址|前缀]`、`show nexthop-group`、`show running-config`、`show memory`。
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

对比 FRR 10.7.1：`tools/frr-zebra-bench.sh /opt/frr` 与 `ribbench host`。

## 测试

`cargo test` 以 root 运行时，每个测试使用独立的 network namespace。若本机内核没有 VRF 或 IPv6，可用 `tools/vmtest.sh` 在虚拟机里运行。

## 尚未实现

MPLS 标签、EVPN（VNI/RMAC）、SRv6、策略路由（PBR）、IPv6 路由通告（RA）、FPM、ZAPI 协议（原版 FRR 守护进程不能接入）、JSON 输出。
