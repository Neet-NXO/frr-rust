# mlag：两台路由器共用主机的 bond

MLAG（Cumulus 称 CLAG，Cisco 称 vPC）：主机用一个普通的 LACP bond 同时接到两台路由器，两条链路都转发，任何一台路由器、任何一条链路故障都不中断。本模块是 frr 的一个子进程（`frr-mlag`，`mlag::MODULE`），配置里有 `mlag` 时才启动，不需要 `clagd` 或任何其他外部程序，IPv4 和 IPv6 都支持。

```
           主机（bond0，LACP）
          /                 \
     bond1                   bond1          同一个编号：mlag id 1
   路由器 A ===== peerlink ===== 路由器 B     peerlink 是网桥端口
        \____ 备用地址（管理网）____/
```

## 配置

两台路由器各自写一份，只有 `backup-address`（和可选的 `priority`、`peer-address`）不同：

```
mlag
 peer-link peerlink                       # 通往对方的网桥端口
 backup-address 192.0.2.2 vrf mgmt        # 对方在另一条路径上的地址，强烈建议配置
 system-mac 44:38:39:ff:00:01             # 两台相同，主机在 LACP 里看到的就是它
exit
interface bond1
 mlag id 1                                # 两台上连接同一主机的 bond 用同一个编号
exit
```

网桥、bond、对端链路由系统工具或本程序的 `type`、`master` 语句创建：

```
ip link add br0 type bridge vlan_filtering 1
ip link set peerlink master br0; ip link set bond1 master br0
ip link add link peerlink name peerlink.4094 type vlan id 4094    # 两台在这个接口上对话
```

| 语句 | 说明 |
|---|---|
| `peer-link 接口` | 必需。通往对方的网桥端口，可以是物理口或 bond |
| `peer-interface 接口` | 两台对话的接口，默认是建在 `peer-link` 上的 VLAN 接口。需要有 IPv4 或 IPv6 地址（链路本地地址即可）。PIM 也把它当作通往对方的接口 |
| `peer-address 地址` | 对方在该接口上的地址。不写时用链路内组播自动发现 |
| `backup-address 地址 [vrf 名称] [source 地址]` | 对方经另一条路径可达的地址，用来区分“对方死了”和“对端链路断了” |
| `system-mac MAC`、`system-priority 1-65535` | LACP 的系统标识，两台必须相同。`system-mac` 必需；优先级默认 32768 |
| `priority 0-65535` | 数值小的成为主路由器，默认 32768，相同则比较 MAC。不抢占：已经是主路由器的保持不变，`clear mlag role` 重新选举 |
| `startup-delay 秒` | 程序启动后先等这么久再为主机服务，让路由收敛。默认 180 |
| `timers 间隔 保持` | 毫秒，默认 1000 5000。保持时间至少是间隔的 3 倍 |
| `vxlan anycast-address 地址` | 两台共用的 VXLAN 端点地址。由本程序加到 `lo` 上，不要自己配置 |
| `password 字符串` | 对两台之间的全部消息做 HMAC-SHA256 认证 |
| `shutdown` | 把有编号的 bond 全部关闭，让对方服务，用于维护 |
| 接口下 `mlag id 1-1023` | 只写这一句而没有 `mlag` 时不起作用，进程也不启动 |

`show mlag [json]` 显示角色、会话、备用地址、冲突和 bond 被关闭的原因，另有 `show mlag interfaces`、`show mlag hosts`、`show mlag statistics`，`debug mlag [session|state|hosts]`，`clear mlag role|statistics`。

## 行为

| 情况 | 结果 |
|---|---|
| 两台都正常 | 都转发。从对端链路收到的帧不会再从对方也在服务的 bond 发出，因此主机不会收到两份 |
| 一台的 bond 断开 | 该主机的流量经对端链路由另一台送达，恢复后换回 |
| 对端链路断开，备用地址有应答 | 从路由器关闭它的 bond，主机只用主路由器 |
| 对端链路断开，备用地址没有应答（例如对方断电） | 保持原状，主机一直可以使用本机；保持时间后成为主路由器 |
| 对端链路断开，没有配置备用地址 | 无法判断，两台各自继续。没有环路，但只接在另一台上的主机互相不通。`show mlag` 会提示缺少备用地址 |
| 对方死机（各条路径在保持时间内都没有消息） | 继续单独服务，并成为主路由器 |
| 对方回来 | 先同步主机，再打开它的 bond，仍为从路由器 |
| 只有某个进程崩溃（`frr-mlag`、`frr-zebra`，或整个程序带 `-r` 重启） | 内核照常转发，新进程在保持时间内接上，主机无感知，角色不变 |
| 正常停止（不带 `-r`），而对方在服务 | 先关闭本机的 bond，主机转到对方；停止后成员口保持关闭，下次启动时恢复，要手工恢复用 `ip link set 成员口 up` |
| 两台配置冲突（system-mac、共享 VXLAN 地址、网桥是否区分 VLAN、密码、协议版本不同） | 从路由器关闭 bond，`show mlag` 的 `Conflicts` 用 `[serious]` 标出原因，改正后自动恢复 |
| VLAN、MTU、VNI、bond 编号不一致 | 只提示，仍然工作 |
| 同一编号的 bond 实际连到不同的主机（LACP 对端 MAC 不同） | 提示，并把它们当作各自的普通端口 |

关闭 bond 时关闭的是它的成员口：只关闭 bond 本身时，主机的 LACP 看不出变化，会继续往这条链路发送。

### bond 恢复时不重复也不丢失

1. bond 有了载波，还要等主机在 LACP 里表示已经开始接收（最多 5 秒，主机不支持 LACP 时即为 5 秒），才改由它送达；在此之前仍由对方送。
2. 本机的广播和组播先不从这个 bond 发出，由对方代送。
3. 对方确认已经关闭“从对端链路到这个 bond”的转发，本机才开始自己发。

目的 MAC 未知的单播无法与普通单播区分，不受第 2 步约束，在这几毫秒里可能重复。

系统测试以每秒约 200 帧持续发送，在 bond 断开和恢复、进程被杀、整个程序重启时检查每一帧恰好到达一次。

### 对内核做了什么

由 zebra 执行（`crates/zebra/src/server/mlag.rs`），取消配置后全部还原：

- **过滤**：nftables 的 `table bridge frr_mlag`，禁止从对端链路到共用 bond 和 VXLAN 设备的转发。
- **对端链路关闭地址学习**，否则主机会在 bond 和对端链路之间来回跳。改由两台互相通告听到的主机，写成网桥表项：在共用 bond 上的写在本机的 bond 上（bond 不可用时写在对端链路上），其余写在对端链路上。
- **网桥关闭组播侦听**（IGMP/MLD snooping）：主机的成员报告只到达其中一台，按它转发会丢失组播。代价是网桥内的组播改为泛洪。
- **LACP**：设置 bond 的系统 MAC、优先级和端口 key（等于编号）。改 key 时内核要求 bond 短暂关闭一次。
- **路由器自己的地址**（SVI、VRRP 的 macvlan）写入网桥并通告对方，发往它们的帧不再泛洪。
- **ARP 和邻居表**：某台得到的应答也告诉另一台。两台使用相同的网关 IP 和 MAC 时，应答可能只到达没有提问的那一台，因此打开 SVI 的 `arp_accept`（和内核有的 `accept_untracked_na`）。写入的是普通表项，由内核自己老化和检查。
- **VXLAN**：把网桥里 VXLAN 设备的本地地址改为共用地址，并把它加到 `lo`；从路由器失去对端链路时改回自己的地址。

与 EVPN 一起使用时，同步来的主机也由本机的 BGP 通告，下一跳是共用地址；主机移到远端后以 EVPN 的序号为准。同一个 bond 不要同时配置 `evpn mh`。

## 两台之间的协议

自有协议，编码见 `src/wire.rs`。端口 5347：UDP 用于发现（IPv6 组 `ff12::4d4c:4147`，IPv4 `224.0.0.1`），TCP 用于会话；UDP 5348 用于备用地址。

- 会话和发现只在 `peer-interface` 上收发，TTL 必须为 255，因此不能从链路之外发起。备用地址的消息要带回对方最近发出的序号，重放旧消息不能证明对方还活着。
- 开头是 96 字节的固定格式，各版本不变，所以主版本不同的两台也能互相识别并报告冲突。之后的每条消息为长度、类型、postcard 编码的内容，上限 1 MiB；次版本新增的类型会被跳过。
- 有密码时每条消息都带 HMAC-SHA256，涵盖方向和序号，会话密钥由双方的随机数得出。消息不加密。
- 只同步有变化的内容，重连后先全部重发，对方删除没有再次提到的部分。

其他模块通过 `mlag-api` 使用它：PIM 用来比较两台到源或 RP 的开销并选出一台转发（`ip pim active-active`、`ipv6 pim active-active`，见 [`frr-pim`](../frr-pim/README.md#mlag)）。

## 限制

- 只有一对路由器、一个网桥。所有共用的 bond 必须和 `peer-link` 在同一个网桥里。
- 对方的程序长时间不在、它的内核却仍在转发时（例如带 `-r` 停止后不再启动），本机无从得知它的 bond 是否还通：本机继续按最后的状态处理。此时如果共用 bond 的状态发生变化，广播可能重复或到达不了。
- Linux 的 bond 不能设置 LACP 端口号，两台上的端口号可能相同。Linux 主机不受影响；如果交换机要求端口号唯一，每台 bond 只放一个成员时无法满足。
- 组播侦听只能关闭，不能在两台之间同步：内核不报告成员的刷新，无法判断哪一台仍听得到。
- 使用 EVPN 对称路由时，两台上三层 VNI 的 SVI 要配置相同的 MAC，否则远端用一台的 MAC 封装、却被送到另一台时会丢弃。
- 两台使用相同的网关 IP 和 MAC 时，从路由器自己发出的 `ping` 可能收不到应答，因为应答可能到达另一台；经过路由器的流量不受影响。
- VXLAN 用组播承载广播流量时，另见 [`frr-pim`](../frr-pim/README.md#mlag) 的限制。

### 内核功能

TESTED

启动时逐项试用。缺少下面任何一项时，`mlag` 的命令不存在，配置文件里的也不读取（见 [内核版本](../../docs/kernels.md)），因为勉强运行会让主机收到重复的帧或失去连接：

- nftables 的 bridge 族（内核模块）
- 网桥接受外部学到的地址（Linux 4.18）
- 用 netlink 设置 bond 的 LACP 系统标识和端口 key

`nft` 命令没有安装，或者运行中内核拒绝了某条规则时，报告 `[serious] no packet filter`，从路由器关闭 bond，只剩一台服务。

以下功能没有也能工作：

| 功能 | 没有时 |
|---|---|
| 用 netlink 读取 bond 成员的 LACP 对端状态（Linux 5.5） | 读取 `/proc/net/bonding` |
| 网桥表项的活动通知（Linux 5.9） | 每 3 秒读取一次网桥表，判断主机是否还在、由哪台听到，最多晚几秒 |
| 清除 bond 的 LACP 系统标识（Linux 5.16） | 取消配置后改为 bond 自己的 MAC，效果相同 |
| `accept_untracked_na`（Linux 5.19） | 使用相同网关地址时，IPv6 邻居的首次解析可能慢约 3 秒 |

## 测试

```
cargo test -p mlag --lib            # 协议编码；两台路由器的模拟，随机中断链路、杀死进程
tools/vmtest-crates.sh mlag         # 真实的网桥、bond、VXLAN 和组播，在完整内核里运行
cargo test -p frr --test mlag       # 完整程序，逐个杀死进程；内核没有网桥或 bond 时跳过
```
