# 与原版 FRR 的差异

以 FRR 10.7.1 为对照。命令、配置文件、`show` 文本和 JSON 默认与它一致；本文列出所有已知的不同之处，是唯一一份，各 crate 的 README 不再重复。

- [修复的 FRR 问题](#修复的-frr-问题)：FRR 违反规范、违反自己的手册，或者会崩溃，本实现按正确的方式做
- [有意不同](#有意不同)：两种做法都说得通，这里选了另一种
- [为互通保留的 FRR 做法](#为互通保留的-frr-做法)：知道不理想，但改了会使混合组网出问题
- [尚未实现](#尚未实现)：包括 FRR 也没有的功能、不接受的 FRR 语句，以及接受但没有效果的语句
- [如何得出与维护](#如何得出与维护)

“依据”一栏：`场景名` 指 `tests/interop/scenarios/` 中与真实 FRR 逐条对比的场景，结果记在 `tests/interop/known/`；“混合组网”指与 FRR 守护进程连在一起的测试或 `tools/interop*.py`；“源码”指阅读 FRR 源码得出，没有实际对跑。

## 升级前请注意

从 FRR 换过来时，下面几处会改变已有网络的行为：

1. **eBGP 邻居的 Flowspec 规则默认要通过校验**。用 eBGP 会话集中下发规则的控制器，要配置 `no neighbor X flowspec-validation`（在 `address-family ipv4 flowspec` 或 `ipv6 flowspec` 下）。iBGP 控制器不受影响。
2. **OSPFv3 的 `area X range`** 在成员网段全部被 filter-list、export-list 或 import-list 拒绝后不再发布汇总路由。
3. **OSPFv2 的 `summary-address`** 生效时，本机会装入一条同前缀的黑洞路由。
4. **`hostname`** 会修改系统的主机名；`show ip route` 不列出系统自己的路由（见[有意不同](#有意不同)）。
5. **配置自动保存**：改动不需要 `write` 就写入 `frr.conf`，重启不再能撤销改错的配置。用 `commit confirmed` 或 `rollback configuration N`，见[自动保存](../crates/frr/README.md#自动保存)。由其他程序生成的 `frr.conf` 不会被覆盖。
6. **`frr version` 早于 9.1 的配置文件**：与 FRR 一样，BGP 沿用当时的默认值（9.1 以前不检查 `enforce-first-as`，8.3 以前不使用 `graceful-restart notification` 和 `hard-administrative-reset`，7.6 以前不使用 `suppress-duplicates`，7.4 以前不要求 `ebgp-requires-policy`）。手工改写或删除这一行会改变这些默认值。
7. **FRR 的配置不显示默认值，而有些默认值与这里不同**，因此看 `frr.conf` 看不出来。影响最大的一项：`frr defaults datacenter` 时，这里不经默认路由解析下一跳，下一跳只能经默认路由到达的 BGP 路由会失效，需要写明 `ip nht resolve-via-default` 和 `ipv6 nht resolve-via-default`。全部项目和保持原样所需的语句见 README 的[行为差异](../README.zh-CN.md#行为差异)；`install.sh` 会列出其中与现有配置有关的。两边都默认开启的设置见[配置中不显示的默认设置](../README.zh-CN.md#配置中不显示的默认设置)。
8. **引用的过滤列表不存在时，一律拒绝**，所有协议都是如此（见[路由策略](#路由策略)）。升级前确认配置中引用的 prefix-list、access-list、as-path、团体列表和 route-map 都已定义。

## 修复的 FRR 问题

### BGP

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| 不校验 Flowspec 规则的来源：任何邻居都能让本机及其下游丢弃去往**他人**网段的流量 | 按 RFC 8955 第 6 节和 RFC 9117：规则必须有目的前缀，发送者须是该前缀最佳单播路由的来源，且其中没有别人的更具体路由；单播路由变化时重新校验。本自治域内部发起的规则不受此限。`show bgp ipv4 flowspec detail` 标出被拒绝的规则 | `flowspec-validation` |
| `addpath-tx-best-selected N` 发送 N+1 条，与手册不符 | 发送 N 条 | `addpath` |
| 不向参与聚合的 AS 发布聚合（RFC 9774）时，把一个邻居的结论用到整个 update group | 逐个邻居判断 | `aggregate` |
| 只有下一跳特性变化时不重发路由，邻居一直保留已失效的 next-next hop | 重发 | `bandwidth` |
| BMP 把收到的路由编码成自己反射之后的样子（多出 ORIGINATOR_ID、CLUSTER_ID），缺 LOCAL_PREF，本地路由重复上报 | 按收到的原样上报 | `bmp` |
| VRF 的标签分配完成后不重新检查已有路由，要等下一次变化才泄漏到 VPN | 立即发布 | `l3vpn` |
| 从 labeled-unicast 邻居学到的路由发给普通单播邻居时缺少必需的 NEXT_HOP，对方只能当作错误 | 带 NEXT_HOP | `labeled` |
| 修改 `bgp labeled-unicast explicit-null` 后，本机路由仍使用旧标签 | 用新标签重新发布 | `labeled` |
| `no sid export` 之后仍通告已释放的 SRv6 SID；`no locator` 之后不再导出使用自己标签的路由 | 撤回该 SID；路由照常导出 | `srv6` |
| 一批 UPDATE 的最后约 1000 个可能留在接收缓冲区，直到有新数据到达 | 全部读完 | `bgp-bench` |
| BGP4-MIB：没有 MED、LOCAL_PREF 时为 0，原子聚合为 1；大于 2³¹ 的 AS 号变成负数 | 按 RFC 4273 为 −1 和 2；超过 16 位的 AS 号为 AS_TRANS（23456） | 源码 |
| `no use-underlays-nexthop-weight` 清除的是另一个标志，该功能打开后只能重启关闭 | 能关闭 | 源码 |

### OSPF

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| OSPFv3：成员网段全部被区域过滤列表拒绝时，`range` 汇总路由仍然发布 | 与 OSPFv2 一样不发布 | 源码 |
| OSPFv2：`summary-address` 不装黑洞路由，汇总中缺失的部分会按默认路由送回，形成环路 | 装入黑洞路由（FRR 只对 OSPFv3 这样做） | 源码 |
| 虚链路两端都是 FRR 时，ASBR 汇总 LSA 不经虚链路洪泛，另一侧缺少外部路由 | 正常洪泛 | 混合组网 |
| 拓扑变化后，ospfd 丢失 TI-LFA 备份路径的标签 | 保持 | 混合组网 |
| OSPF API：收到没有内容的同步请求时 ospfd 退出；默认监听所有地址，而它不验证身份 | 正常应答；默认只监听 127.0.0.1 | 混合组网 |
| OSPF-MIB、OSPFV3-MIB：若干表的索引有误、为空或值超出定义（清单见 `tools/interop_snmp.py`） | 按 MIB 定义 | 混合组网 |

### IS-IS

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| 使用远程 LFA 时，断链后 isisd 崩溃 | 正常切换 | 混合组网 |
| 主路径经过广播网络时，LFA 用“到下一台路由器”而不是“到该网络”的距离计算，漏掉可用的备份 | 按到该网络的距离计算 | FRR 自带的 LFA 测试数据 |
| 某些拓扑的 TI-LFA 路径会把一半流量送回故障点 | 在所有等价路径上都绕开故障 | 同上 |
| 灵活算法的路径不能越过广播网络 | 可以 | 混合组网 |
| 邻居的 SRv6 微段（uA）装入内核时少移一段，之后的转发找不到路 | 长度正确 | 混合组网 |
| JSON 输出把同名的键写多次，只剩最后一个邻居、最后一个 NET | 邻居用数组；有多个 NET 时另有 `nets` | 源码 |
| ISIS-MIB：主机名表索引、SPF 间隔、电路类型等有误（清单见 `tools/interop_snmp.py`） | 按 MIB 定义 | 混合组网 |
| `mpls-te inter-as` 可以输入，但只回答“尚不支持” | 按 RFC 9346 发布到其他自治系统的链路（`link-params` 里有 `neighbor A.B.C.D as N` 的接口）：可限于本区域、level 2 或整个路由域，双 level 路由器负责传递；这类接口不发 Hello | 源码；模拟网络 |

### BFD、VRRP

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| BFD 的 SHA1 认证用 HMAC，而 RFC 5880 规定的是把密钥放在摘要位置后直接散列，因此与其他厂商不能互通；没有 MD5 | 默认按 RFC 5880，并跟随对方的算法。收到对方第一个报文之前两种算法轮流发送，所以与 FRR 也能建立会话 | 单元测试；与 FRR 互通见 `crates/bfd/tests/system.rs` |
| bfdd 重启后会话全部中断 | 重启期间会话保持 | 混合组网 |
| VRRP 不支持地址拥有者（优先级 255） | 支持：启动后立即成为主路由器，不受对方 `preempt` 设置影响 | 单元测试 |

### EIGRP

FRR 的 eigrpd 有许多地方没有完成，以下在 FRR 中都不起作用：

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| 忽略所有“距离变长”和“路由消失”的消息。经过 FRR 路由器学到的网段消失后，会一直留在其他路由器上，直到邻居断开；这一点从外部无法弥补 | 正常处理 | 混合组网 |
| 不应答关于未知网段的查询，对方要等 `timers active-time` 超时后重置邻居 | 应答不可达 | 混合组网 |
| MD5 认证在两台 FRR 之间也不能通过：接收方把 IP 头算了进去 | 采用 Cisco 的格式，并能接受 FRR 的 Hello | 混合组网 |
| `redistribute`、`ip summary-address` 和收到的外部路由都没有效果 | 有效 | 混合组网 |
| 有两个报文使用相同序号的情况 | 序号不重复，并能识别 FRR 的重复序号 | 混合组网 |
| 邻居的在线时间、SRTT、RTO 以及 MIB 的多数对象是固定值 | 真实值 | 源码 |

### RIP、LDP

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| RIP 的 MD5 防重放：没有时钟的邻居重启后序号归零，被一直拒绝 | 允许序号为 0 的报文 | 源码 |
| RIP 把来源不在本链路上的报文计入邻居表 | 不计入 | 源码 |
| RIPv2-MIB：列出没有启用 RIP 的接口，索引用网段地址，状态和认证类型的值不在 MIB 定义内，触发更新的计数包含了全部更新 | 按 RFC 1724 | 混合组网 |
| MPLS-LDP-STD-MIB：剩余时间单位是秒，entity 自称是以自己为对端的 targeted peer，通知中对象的索引多出 `.0` | 按 RFC 3815 | 混合组网 |

### 组播

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| MSDP 的 RPF 检查：最近的 AS 中有多个对端时选地址最低的；不看路由由哪个邻居通告 | 按 RFC 3618 第 10.1.3 节的规则 (i) 至 (iv)：选地址最高的；通告该路由的 BGP 邻居也算 | 源码、单元测试 |
| mtrace 只能应答直连网段上的查询者 | 应答能经过多跳返回 | 系统测试 |
| MLDv2 报告较多，或大量成员同时离开时丢失报文 | 不丢失 | `crates/frr-pim/README.md` 的性能测试 |
| 若干 `show` 命令（如 `show ip pim interface detail`）使 pimd 崩溃 | 正常输出 | 混合组网 |
| `show running-config` 写出的 `msdp timers` 两个参数颠倒，重新载入后数值互换 | 顺序正确 | 源码 |
| `show ip pim interface` 的源数量总是 0；若干命令的 `json` 选项没有效果 | 正确 | 源码 |
| MLAG：没有 clagd 时，`active-active` 接口上两台路由器都转发，主机收到两份 | 由指定路由器（DR）转发 | 源码 |
| MLAG：对端断开后，主路由器仍不把继承自 (*,G) 的共享接口放进 (S,G)；(S,G) 与 (*,G) 的选举结果不同时两台都不转发 | 只看该表项自己的选举结果 | 源码；模拟网络 |

### NHRP、Babel、SR policy

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| NHRP 根据邻居表状态判断 shortcut 是否在用，hold time 较短时会丢掉正在使用的 | 看内核最近是否向它发送过数据 | 源码 |
| `clear ipv6 nhrp` 同时清除 IPv4，反之亦然 | 只清除指定的地址族 | 源码 |
| 内核中邻居的映射被对端的 ARP 改写后不处理 | 立即改回 | 源码 |
| Babel：撤回 IPv4 路由的报文没有带 IPv4 下一跳时忽略撤回；撤回 IPv6 路由的报文没有路由器 ID 时，编造一个来源 | 按 RFC 8966 处理；发送时总是两者都带，使 FRR 也能理解 | 混合组网 |
| Babel 的路由器 ID 固定、序号存在文件里；崩溃后文件丢失，邻居会在一段时间内拒绝它的路由 | 每次启动用新的 ID（RFC 8966 的建议），不需要文件 | 源码 |
| PCEP：路径更新后也声称是自己“创建”的；错误码与 RFC 不符；`show sr-te pcep counters` 使 pathd 崩溃 | 按 RFC 8231、8281 | 源码 |
| SR policy：把 `index` 直接当作标签；`nai prefix … iface` 取了前缀的段而不是邻接的段；下一跳路由器对标签的理解不同时仍压入原标签 | 按将要看到该标签的路由器换算 | 源码 |

### 接口、路由与命令行

| FRR 10.7.1 的问题 | 这里 | 依据 |
|---|---|---|
| `no mpls enable` 之后内核仍然接收带标签的报文 | 一并关闭 | 源码 |
| `ipv6 route P from S`：内核里 P 一旦有了限定来源的路由，其他来源的报文就看不到 P 的普通路由，会走更短的前缀或不可达 | 自动把普通路由补给其余来源（内核中显示为 `from ::/1` 和 `from 8000::/1`） | 系统测试 |
| 策略路由：Linux 上忽略 `match ecn`，规则因此匹配了更多报文；忽略 `set src-ip`、`dst-ip`、`src-port`、`dst-port`、`dscp`、`ecn` | 用 nftables 实现 | 源码、系统测试 |
| `nexthop-group` 的 `backup-group`、`resilient` 只有测试用的 sharpd 使用，策略路由忽略；弹性组的两个计时器在内核中是配置值的 10 倍 | 用于策略路由，时间正确 | 源码、系统测试 |
| 外层配置删除后，再删内层会报错或把外层重新建出来 | 任何顺序都可以，见 [删除配置](../crates/frr/README.md#删除配置) | `crates/frr/tests/removal.rs` |
| `neighbor X rem 65001` 被当作 `remote-link-id`，而不是 `remote-as` | 按 `remote-as` 处理 | 实测、`crates/frr/tests/habits.rs` |

## 有意不同

### 整体

- 一个程序 `frr` 取代各守护进程，外加守护它们的主进程，不需要 watchfrr 和 `/etc/frr/daemons`：配置用到哪个协议，就启动哪个协议的进程，不再用到时退出，见[按需启动协议进程](../crates/frr/README.md#按需启动协议进程)。协议崩溃只影响自己。对应关系见 [`crates/frr`](../crates/frr/README.md#对应关系)。
- 没有 ZAPI，原版的守护进程不能接入。
- `hostname` 同时修改系统的主机名和 `/etc/hostname`。
- `show ip route` 不列出系统或管理员自己的路由，只在末尾提示数量；它们仍参与选路、下一跳解析和 `redistribute kernel`。用 `show ip route kernel` 或指定地址、前缀查看。
- 各协议的进程启动后放弃超级用户的大部分权限，只保留使用网络和读写文件所需的四项（`CAP_NET_ADMIN`、`CAP_NET_RAW`、`CAP_NET_BIND_SERVICE`、`CAP_DAC_OVERRIDE`）。管理进程和 zebra 还要命名主机、装入内核模块、在单独的网络命名空间里试运行配置，权限不减。
- 明确执行 `no interface X` 时，如果 X 是虚拟接口（VLAN、网桥、VXLAN、veth 等），会把它从系统中删除；物理接口只清除配置。从配置文件中去掉 `interface X` 再重新读入，只收回配置过的地址，不删除接口。
- SNMP 只能读取。
- 除了 FRR 的 `configure terminal`，还有事务模式：`configure transaction` 收集改动，`commit` 后生效并保存；`configure exclusive` 独占配置。见 [修改配置](../crates/frr/README.md#修改配置)。
- 明确写出的默认值保留在配置中并照常显示，例如 `bgp network import-check`；FRR 不显示等于默认值的设置。配置中没有某项设置不表示它是关闭的。
- telnet 默认关闭，用启动选项 `-P frr` 打开。FRR 的守护进程默认在 127.0.0.1 上监听。
- 命令行默认分页，配置模式的 `show` 可以按层级查看，见 [frr 的说明](../crates/frr/README.md#查看配置与分页)。

### 命令行（vtysh）

操作习惯与 FRR 相同，见[命令行（vtysh）](../crates/frr/README.md#命令行vtysh)。以 FRR 10.7.1 各模式的命令列表生成约 1.3 万条语句逐条比较：双方都有的语句中，约 97% 的最短缩写结果相同；其余几乎都是只写一两个字母的语句，这里提示有歧义，多写一个字母即可。已知的不同之处：

- 配置模式中的 `show` 显示配置，运行状态用 `do show ...`；不属于配置的 `show` 命令仍按运行状态命令执行。
- FRR 提示有歧义的几种缩写在这里可用，例如 `sh ip rou`、`link-params` 中的 `ex`。
- 启动时不显示欢迎信息。长输出每 50 行暂停，FRR 是否分页取决于 `VTYSH_PAGER`。
- 即时模式的改动自动保存，因此 `write` 只在需要立即写入时使用。
- 含有密码的语句和用 `-c` 执行的语句不写入历史文件。
- 在 `#` 下执行的 `debug` 和 `no debug` 从不改变配置，也不受管理进程重新启动的影响；`no debug all` 停止全部调试输出，配置中的语句保留。FRR 中没有对应分类的 `debug`（见[接受但没有效果](#接受但没有效果)）执行时说明没有效果。
- 除 `| include` 外，还有 `| exclude`、`| begin`、`| count`，都可以缩写；`| more` 和 `| no-more` 决定这一条命令是否分页。
- 管理进程重新启动后自动重新连接。

### 路由策略

规则没有完整生效之前，不放行任何路由。

- 引用的 prefix-list、access-list、as-path 或团体列表、route-map 不存在，视为拒绝全部。FRR 的多个协议在这种情况下放行全部。例外与 FRR 相同：只有 `description` 的 prefix-list；route-map 中 `call` 引用的 route-map 不存在；PIM 的组播边界（`ip multicast boundary`）和密集模式的 `dm prefix-list` 引用的列表不存在，它们不过滤路由，此时不限制任何组播组。
- 即时模式下逐条输入 route-map 时，整段在离开它（`exit`、`end`、进入其他配置块或脚本结束）时一次生效。FRR 逐条生效：刚输入 `route-map X permit 10`、还没有输入 `match` 时，它放行全部路由。见 [修改配置](../crates/frr/README.md#修改配置)。
- 策略或它引用的列表改变后，已有的路由立即重新判定并撤销被拒的，不等待计时器，不需要 `clear`，也不依赖邻居支持 route refresh。为此，BGP 为被策略改写过的路由保留收到时的属性；策略没有改写的路由不多占内存。收到时就被拒绝的路由不保存，规则放宽后通过 route refresh 向邻居重新索取。
- 写入内核的 route-map（`ip protocol ... route-map` 等）与同一批提交的其他改动一起生效。

### BGP

- 同一方向可以同时配置 `prefix-list` 和 `distribute-list`，两者都要通过；FRR 拒绝这样配置。
- `bgp listen range` 的邻居组设有密码时，内核对整个网段检查密码，需要 Linux 4.13 以上；内核装不上密码时拒绝这些邻居的连接，不会不加检查地放行。密码很多时自动调大 `net.core.optmem_max`。
- `maximum-prefix` 在处理完一个 UPDATE 后检查，所以超限前的那个 UPDATE 会整个收下；会话因此结束后不保留它的任何路由。调低上限立即生效。
- `as-override` 换成邻居看到的本地 AS（配置了 `local-as` 时是它）；使用 `local-as` 时，`allowas-in` 只计收到的路径里出现的次数，不含本机加上的。
- Flowspec 规则变成 nftables 过滤器，顺序按 RFC 8955。能装入的比 FRR 多：任意取值集合、只有端口的规则、限速、标记、重定向到 IPv6 路由器。没有动作的规则放行报文。
- 条件通告立即生效，它的计时器可以配置但不使用。
- 启用 `capability dynamic` 时，增删地址族不需要重建会话（add-path 仍需要）。
- `neighbor X capability extended-nexthop` 在 IPv4 会话上也会通告。
- zebra 进程重启时会话、路由表和标签都保留，新进程重新得到全部路由；它还不知道的下一跳、接口和重分发路由在 60 秒内按原状态对待。
- EVPN 多归属：`evpn mh startup-delay` 只在整个程序启动、以及上行口全部中断又恢复时让接入口暂不启用；zebra 进程自己重启时不会，流量不中断。故障时把主机切换到同段的其他路由器总是由本程序完成；内核 6.6 以上并使用 `external` 的 VXLAN 设备时，内核还会先自行切换，`evpn mh redirect-off` 只关闭后者。同段其他路由器不再通告某个主机的 IP 时，立即让内核询问它，有应答就作为本机学到的主机通告，不必等到 `neigh-holdtime` 结束。
- EVPN 的重复地址检测在 BGP 而不是 zebra 里，`show evpn <mac|arp-cache> vni <all|N> duplicate` 列出；被冻结的主机会撤回。
- BGP-LS 还发布伪节点和 OSPFv3，链路带有协议知道的全部属性。所有数据库的标识符都是 0，只包含默认 VRF。
- BMP：包含 add-path 标识；下一跳不可达的路由仍作为策略之后的路由上报；收集器太慢时跳过中间状态；改变某个 target 的监听或目的地会重连它的所有收集器。
- `no bgp default ipv4-unicast` 对已有的邻居同样生效；FRR 只用于此后添加的邻居，已有的保持激活。FRR 写出的配置不受影响，因为其中这条语句在邻居之前，并且写明了 `activate`。
- 只有一个成员的 update group 不把路由发回给通告它的邻居，相当于 `neighbor X solo`。
- 没有配置 `maximum-paths` 时最多使用 16 条等价路径；FRR 的官方软件包是 256 条，编译时没有指定则是 16 条。
- 计时：没有配置 `coalesce-time` 时，空闲状态下的变化立即通告，FRR 至少等待 1 秒；连接失败后的重试间隔固定，FRR 逐次加倍到 120 秒；等待对方 OPEN 的时间是 RFC 4271 建议的 240 秒，FRR 用 hold time。BFD 严格模式下 hold time 为 0 的会话在 BFD 断开时立即结束，不等待 `hold-time N`。
- 还没有 AS 号的邻居（只写了 `peer-group` 或 `interface`）保留在配置中，状态为 `Idle`，与 FRR 相同。只写了其他设置、既没有 AS 也不属于任何组的地址仍然报错。
- `no` 后面的值与配置中的不同时，只能有一个值的语句同样被删除，与 FRR 相同（例如配置为 `timers bgp 10 30` 时执行 `no timers bgp 3 9`）。`remote-as` 例外：FRR 会因此删除整个邻居，这里提示没有可删除的内容。
- `show`：邻居按地址排序；没有 `debug bgp lptest` 的对应物；其余见[查看命令](#查看命令)。
- 重分发的路由总是以本机为下一跳通告；route-map 中的 `match ip next-hop`、`match interface` 针对路由在本机上的下一跳。
- BGP4V2-MIB 另有文本形式的 AS 路径；遍历路由表时，顺序以开始遍历时为准。

### 查看命令

以 FRR 10.7.1 各守护进程声明的全部 `show` 命令（约 6300 种写法）在同一组网中逐条比较过。排版与 FRR 不完全相同，但 FRR 显示的信息都能查到，写在命令里的条件都起作用，不支持的条件会报错。以下是有意保留的差别：

- **一次只有一份答案**。FRR 的每个守护进程各自回答 `show route-map`、`show ip prefix-list`、`show debugging` 等命令，同一内容最多出现十几次；这里只回答一次，`show route-map` 包含各协议的全部语句。
- **没有命中次数**：route-map、prefix-list、access-list 不计数。
- **没有版本号和内部计数**：BGP 路径的 `version`、`show bgp ... version N`、update group 和报文队列的内部计数、对象的内存地址、线程状态。`show zebra client` 显示每个协议持有的路由、变化次数、下一跳和重分发，而不是消息数。
- **路由表**：本机地址只在 `show ip route local` 和 `show ipv6 route local` 中列出；汇总不区分 eBGP 和 iBGP。组播路由表只含静态组播路由，直连网段按 `rpf-lookup-mode` 从单播表中取得；其他 VRF 没有组播路由表，查询时报错。
- **BGP**：RIB 中没有对应路由的 `network` 不列出，单独查询该前缀或执行 `show ip bgp import-check-table` 时说明原因；因缺少 SRv6 SID 而不能导出的 VPN 路由不列出；没有收到 RPKI 数据时，按 RPKI 状态筛选没有结果；`view default` 等同于默认实例；`macTable` 等 EVPN 内部对象没有。
- **EVPN**：网桥没有启用 VLAN 过滤时，VLAN 一栏显示 `-`。`advertise-*` 和重复地址检测的设置在 BGP 的命令里显示。
- **OSPF、IS-IS**：`vrf all` 的 JSON 总是按 VRF 分层。`simulate spf-tree` 没有。没有启用 IPv6 的 OpenFabric 接口不列出 IPv6 地址。没有配置 `link-params` 的带宽时，采用接口的实际速率。
- **EIGRP**：FRR 从不累加的接口计数（始终为 0）不显示。
- **PIM**：注册用的虚接口 `pimreg` 只在 `show ip pim interface` 中列出，没有详细信息。
- **策略路由**：`show pbr ipset` 和 `show pbr iptable` 说明改用 nftables。
- **没有的命令**：`show mgmt ...`、`show event ...`、`show work-queues`、`show rcu`、`show error`、`show vnc ...`、`show logging filter-text`（这些部件在这里不存在），以及 `show mpls pseudowires`（Linux 内核没有伪线；LDP 的伪线用 `show l2vpn atom vc` 和 `show l2vpn atom binding`）。

### 其他协议

- **日志**：`log unique-id` 默认关闭（FRR 默认打开），编号也与 FRR 的不同。没有错误类别，因此 `log error-category` 没有效果。`log monitor 级别` 决定 `terminal monitor` 显示哪些消息；FRR 接受这条语句但不起作用，总是全部显示。
- **PIM**：默认从 Auto-RP 获取 RP，与 FRR 的手册相同；FRR 10.7.1 实际上在读入启动配置后没有开启，并在配置中写 `no autorp discovery`。Auto-RP 的宣告和发现从每个 PIM 接口发出。只在链路内有效的 MLD 组不转发也不显示。IPv6 PIM 支持 BFD（`ipv6 pim bfd`），FRR 没有。计数器和虚接口编号不同，直连源的表项带 T 标志。
- **MLAG**：由本程序的 `mlag` 进程实现（[说明](../crates/mlag/README.md)），配置写在 `mlag` 和接口的 `mlag id N` 里，两台路由器之间用自己的协议。FRR 本身没有这部分，只能连接 Cumulus 的外部程序 `clagd`，而且消息里只有 IPv4；这里不连接 `clagd`，也不能与它配对。`ipv6 pim active-active` 有效，另有 `show ipv6 pim mlag ...`。
- **NHRP**：绑定的 MTU 作为内核路由的 metric；只装入前缀的路由，不像 FRR 那样再装一条到所查询地址的路由。
- **Babel**：运行中可以修改过滤器，重新允许的路由会立即请求；`show babel parameters` 显示这里的设置。
- **SR policy**：`pce-config`、`pce` 的修改立即作用于已有会话；本地端口任意，本地地址取自接口（FRR 用端口 4189 和路由器 ID）；不为等待 IPv6 地址而推迟连接；服务器找不到的路径以“无路由”状态委托出去；`pce-config default` 这个名字保留给默认值；`show pathd ted database` 的排版不同。
- **流量工程数据库**：广播网络用伪节点表示；OSPF 还列出掩码不是 /32 的末梢网段。
- **`no zebra nexthop kernel enable`**：与 FRR 一样，路由不再引用内核的 nexthop object，而是自带下一跳，与 5.3 以前的内核上相同（见[内核版本](kernels.md)）。IPv6 路由的度量值会在 20 和 21 之间变化，使替换时没有空档；FRR 总是 20。运行中可以切换，路由不中断。`zebra nexthop proto only` 效果相同。
- **OSPF**：没有配置 `maximum-paths` 时最多 64 条等价路径，FRR 的官方软件包是 256 条；可以配置到 256。OSPFv3 的 `redistribute connected` 不包括已经启用 OSPFv3 的接口，FRR 为它们的前缀另外发布外部 LSA。`proactive-arp` 没有效果，邻居的地址在第一次使用时解析。`frr defaults datacenter` 不打开邻接变化的日志，需要时在 `router ospf` 和 `router ospf6` 下配置 `log-adjacency-changes`。
- **IS-IS**：没有配置 `lsp-gen-interval` 时，第一次变化 50 毫秒后就更新自己的 LSP，连续变化时间隔从 200 毫秒增加到 5 秒；FRR 固定为 30 秒。SPF 同样先快后慢，不超过 `spf-interval`。
- **SRv6**：`behavior usid` 的 locator 没有写 `block-len` 和 `node-len` 时，/48 按 32+16 划分；FRR 不区分，总是 24+24。FRR 恰好在 24+24 时不把这两个词写进 `frr.conf`，要保持它时请写明 `block-len 24 node-len 24`。
- **IPv6 路由通告**：没有配置 `ipv6 nd prefix` 时通告接口上各地址的前缀，但不包括 /128 的地址；FRR 也通告后者。
- **下一跳经默认路由解析**：`frr defaults datacenter` 时默认关闭，与 FRR 的手册相同。但 FRR 在读入配置之前就为已有的 VRF 设定了这个值，因此实际上是开启的，`show running-config` 也不显示。要保持开启，配置 `ip nht resolve-via-default` 和 `ipv6 nht resolve-via-default`，每个 VRF 分别配置。
- **下一跳**：标签路径总会经递归下一跳解析，下一跳总能使用沿途路由的备份，相当于一直启用 `mpls fec nexthop-resolution` 和 `zebra nexthop resolve-via-backup`；这两条语句可以写，但没有区别。
- **route-map 与内核中的 nexthop group**：默认立即生效、立即删除，FRR 分别等待 5 秒和 180 秒。要等待时配置 `zebra route-map delay-timer`、`zebra nexthop-group keep`。
- **`ip table range`** 只用于 Flowspec 重定向的路由表；策略路由用 `pbr table range`。

## 为互通保留的 FRR 做法

- **IS-IS 重分发的 IPv6 前缀不设“外部”位**。RFC 5308 要求设置，但 FRR 把同一前缀的内部和外部通告当作两条路由，最后采用较远的一条。混合组网中如果一台通告为内部、另一台通告为外部，相邻的两台 FRR 可能各自选择对方，形成环路。
- **OSPF、OSPFv3、IS-IS 的 MIB** 只显示默认 VRF 的第一个实例：这些 MIB 本身没有区分实例的办法。
- **BMP** 的策略前路由需要 `soft-reconfiguration inbound`，否则没有保存原始属性。
- **EVPN** 下行 VNI（本机没有的 VNI）需要一个 `external` 的 VXLAN 设备。
- telnet 的 `access-class` 引用的列表不存在时放行。
- VPN 地址族的 Flowspec 只转发不安装，因此不校验。

## 尚未实现

### 双方都没有

- IS-IS：平滑重启（RFC 8706）
- Babel：认证（RFC 8967）、DTLS（RFC 8968）、按源地址选路（RFC 9079）、IPv4 路由使用 IPv6 下一跳（RFC 9229）
- PIM：BSR 的管理范围区域（RFC 5059）
- EIGRP：宽度量、命名模式、stub 路由器、`passive-interface default`
- NHRP：默认 VRF 之外；隧道外层为 IPv6
- BGP：TCP-AO
- SR policy：SRv6 段
- LDP 伪线的数据面：Linux 内核没有对应功能
- VRRP 版本 2 的认证：RFC 3768 已经取消，不会实现

### FRR 有而这里没有

下面的语句执行时报错，不会假装接受。除此之外，FRR 10.7.1 的各守护进程会写进 `frr.conf` 的语句都能读入：依据是逐个阅读它们写配置的代码，并用 `frr -C` 逐条试验。

- **内部接口**：VNC（`vnc ...`、`vrf-policy ...`、`rfp ...`、`debug bgp vnc ...`）、`mgmt ...`。配置与提交在这里用 `configure transaction`、NETCONF 或 gRPC。
- **旧式 FPM**：`fpm connection ip ...`，改用 `fpm address`。
- **外部程序和脚本**：`ptm-enable`、`zebra on-rib-process script`、route-map 的 `match script`。
- **需要转发硬件**：策略路由的 `match vlan|pcp`。Linux 在路由之前已去掉 VLAN 标签，应把策略用在 VLAN 接口上；FRR 接受这两条语句但忽略它们，策略因此作用于更多报文。
- **没有这类路由**：OSPF、IS-IS、RIP、EIGRP、Babel 的 `redistribute local|vnc|sharp|table-direct`，`ip protocol sharp`、`ip nht sharp`。
- **正则表达式的反向引用和前后查找**：as-path 和团体列表中的 `\1`、`(?!...)`、`(?<=...)`；方括号内的 `[` 要写成 `\[`。
- **其他**：`nexthop-group` 中下一跳的 `vni N`；`ipv6 mld proxy`（FRR 只能通过 YANG 设置）；`debug bgp updates prefix l2vpn evpn ...`。
- **运行状态命令**：`show event ...`、`show work-queues`、`show watchfrr`、`show mgmt ...`、`show yang ...`、`show ip rpf`、`clear ip prefix-list`、`clear route-map counters`、`send log`；带实例编号的 `show ip ospf (1-65535) ...`，这里直接列出所有实例。
- **FRR 的测试命令**：`bgp local-mac vni N mac X seq N`，向 BGP 伪造一个本机的主机。

### 接受但没有效果

下面的语句调整的是 FRR 内部的机制，这里没有对应的东西。它们照常保存、显示并写回 `frr.conf`，不影响其他语句。`frr -C` 和 `install.sh` 会列出其中 FRR 确实会起作用的，并注明原因。

- **内部队列**：`zebra work-queue`、`zebra zapi-packets`、`zebra dplane limit`、`zebra kernel netlink batch-tx-buf`；`memory release rate`。
- **转发硬件**：策略路由的 `set vlan|pcp|queue-id`、`strip vlan`，DPDK 用的 `pbr nexthop-resolve`。FRR 在 Linux 上也不起作用。
- **伪线**：`pseudowire` 配置块（静态伪线），Linux 内核没有对应功能。
- **SRv6**：`formats` 配置块中的数值；SID 的分配范围在这里由 locator 决定。
- **日志**：`log extended` 配置块、`log error-category`，以及没有对应分类的 `debug`（如 `debug ospf6 lsa ...`、`debug zebra dplane`、`debug route-map`）。
- **vtysh**：顶层的 `exec-timeout`、`username NAME nopassword`。telnet 的超时在 `line vty` 中设置。
- **接口**：`no link-detect`。这里总是跟随链路状态。

## 如何得出与维护

| 方法 | 覆盖 |
|---|---|
| `tests/interop/run.sh` | BGP：同一份配置和路由交给 FRR 与本实现，逐条比较邻居收到的内容。35 个场景中 27 个完全相同，8 个有已知差异，都是上面列出的 FRR 问题 |
| `tools/interop*.py` | OSPF、IS-IS、SR、SRv6、快速重路由、平滑重启、SNMP、OSPF API：与 FRR 混合组网 |
| `crates/*/tests/system.rs` | BFD、RIP、LDP、EIGRP、Babel、NHRP、VRRP、PIM：与 FRR 守护进程互通，需要 `/opt/frr` |
| `tools/commands.py` | 命令的覆盖率 |
| 阅读各守护进程写配置的代码 | FRR 10.7.1 会写进 `frr.conf` 的语句是否都接受，以及没有写出的默认值是否相同 |

发现新的差异时：先判断哪一方符合规范。这里错就改这里；FRR 错则保留正确的做法，在本文加一行，BGP 场景的差异连同原因写进 `tests/interop/known/`。
