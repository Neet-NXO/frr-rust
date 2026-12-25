# frr：主程序与命令行

只启动一个程序 `frr`。它的主进程只做守护：启动各子进程，子进程退出后重新拉起。协议逻辑全部在子进程里，所有子进程都是同一个可执行文件。

```
frr（主进程：守护）
├─ frr-mgmt    vtysh、配置、提交与回滚
├─ frr-zebra   接口、地址、VRF、内核路由
├─ frr-<协议>  每个协议一个，只在配置用到时存在
└─ frr-northbound  NETCONF 与 gRPC，仅在使用 -M 时启动
```

主进程还持有所有监听套接字，因此某个子进程重启期间，发往它的连接会等待，不会被拒绝。

```
frr -f /etc/frr/frr.conf        # 启动；-g 秒数：旧路由保留到协议恢复；-r：退出时保留路由和过滤器；-x 名称：不启动某模块
vtysh                           # 交互式命令行，操作方式与 FRR 的 vtysh 相同，见“命令行（vtysh）”
vtysh -c 'show ip route'
vtysh -c 'show running-config | include bgp'
vtysh -f changes.conf           # 整个文件作为一批应用
frr -C -f new.conf              # 只检查文件，不产生任何影响
kill -HUP <pid>                 # 重新加载配置文件，只改动有差异的部分
```

systemd 单元：`tools/frr.service`。

## 升级

用法、各协议的情况和实测数据见 [docs/upgrade.md](../../docs/upgrade.md)，这里说明做法。

- 每个模块在编译时得到一个指纹（`build.rs`）：它和它依赖的全部源代码、第三方库的版本、编译选项。`frr --codes` 列出它们。版本号不计入。
- `frr upgrade` 由新程序执行。它先检查运行中的配置，再把自己的路径告诉主进程。主进程保存子进程表，用 `exec` 换成新程序；监听套接字和子进程不变。新程序在限定时间内没有报告就绪，就换回旧程序。
- 随后管理进程重新启动，逐个替换指纹不同的进程。新旧进程同时存在：新进程读完配置并连接 zebra 之后，旧进程执行 `export`，新进程执行 `adopt`，都成功后旧进程才执行 `release` 并退出，新进程执行 `go`。此前的任何失败都由旧进程的 `resume` 收回。接口见 `module-api` 的 `Instance`。
- 交接的内容带有字段名，用 MessagePack 编码。新版本只能增加有默认值的字段，这样 10.7.1 之后的任意两个版本之间都能交接，也包括降级。各协议用一份保存下来的 10.7.1 数据测试这一点。
- 不能交接的模块（`handover_format()` 为 0）改为重启，`frr upgrade` 会说明。目前只有 `northbound` 如此。
- 结果写入运行目录，供 `show upgrade` 读取。从 `vtysh` 启动的升级把全部输出写入其中的 `upgrade.log`，管理进程换过之后 `vtysh` 从那里接着显示。

测试：

| 测试 | 内容 |
|---|---|
| `cargo test -p frr --test processes upgrade` | 用假的协议模块：版本不同、指纹相同、各阶段失败、进程中途被杀 |
| `cargo test -p frr --test upgrade` | 三台路由器和全部协议；替换中间一台的所有进程，核对邻居的会话时长和日志、三台内核的变化、持续发送的报文 |
| `cargo test -p frr --test mlag` | MLAG 的两台路由器先后升级，主机的帧不丢失、不重复 |
| `tools/upgrade_test.py 旧程序 新程序` | 大量 BGP 路由下的停顿、丢包和内存 |

## 按需启动协议进程

没有 `/etc/frr/daemons`，不需要声明启用哪些协议：主进程、`frr-mgmt` 和 `frr-zebra` 一直运行，其余协议由配置决定。

| 进程 | 配置里有这些语句时运行 |
|---|---|
| bgp、ospf、ospf6、isis、openfabric、rip、ripng、eigrp、babel | 对应的 `router ...` |
| pim、pim6 | `router pim`、`router pim6`，或接口的 `ip pim`、`ip igmp`、`ipv6 pim`、`ipv6 mld`，以及组播静态路由、组播边界 |
| ldp | `mpls ldp`、`l2vpn` |
| vrrp | 接口的 `vrrp N ...`、`vrrp autoconfigure` |
| mlag | `mlag`；只有接口的 `mlag id N` 时不运行 |
| nhrp | 接口的 `ip nhrp`、`ipv6 nhrp` |
| srte | `segment-routing` 下的 `traffic-eng` |
| bfd | `bfd` 下的 `peer`、`sbfd`；或正在运行的协议、静态路由的语句里用到 `bfd` |

- 输入第一条相关语句时启动进程，语句返回时协议已经可用。最后一条删除 5 秒后进程有序退出；这段时间内重新配置，进程不会中断。
- 单独出现时不起作用的语句不算用到，例如没有 `router ospf` 时接口的 `ip ospf cost`、`debug`、只有 BGP 使用的 community-list。它们仍由协议自己检查对错（因此会短暂启动进程），之后保留在配置里，协议启用时生效。
- `show modules` 把没有用到的协议显示为 `not in use`，与故障的 `down` 不同。对它们执行 `show` 得到的回答与没有配置该协议时相同，不会启动进程。
- 效果（同一台机器，各测 3 次）：空配置从 19 个进程、51 MB 降到 3 个进程、18 MB；只配置 BGP 时从 60 MB 降到 26 MB（各进程 PSS 之和）。空闲时输入 `router ospf`，连同启动进程约 10 毫秒。
- `-M ospfapi` 使 ospf 一直运行，因为客户端随时可能连接。`-x 名称` 完全去掉一个模块，它的语句会报错。
- 管理进程把需要的模块写入运行目录的 `modules` 文件并通知主进程；管理进程重启时，正在运行的协议不变。

## 对应关系

| 原版 | 这里 |
|---|---|
| zebra、bgpd、ospfd 等守护进程 | 子进程，各运行一个实现了 `module-api` 的 `Module` 的模块 |
| watchfrr | 主进程；`show modules`、`module restart NAME` |
| ZAPI、BFD 套接字 | `rib-api`、`bfd-api` 的 trait，经运行目录下的 `rib.sock` 等传输 |
| ZAPI 的 link state opaque 消息 | `ted-api`：OSPF、IS-IS 发布拓扑，只有使用者（`srte`）才连接 |
| vtysh 向各守护进程分发命令 | `frr-mgmt` 向各子进程分发，`vtysh` 只是终端 |
| mgmtd 的候选配置与提交 | `configure transaction`、`show \| compare`、`commit`、`commit check`、`commit confirmed 分钟`、`discard` |
| frr-reload.py | `configuration reload`、`configuration load replace FILE`、SIGHUP |
| 配置历史 | `show configuration archive`、`rollback configuration N`（保留 20 份） |

## 修改配置

| 命令 | 模式 |
|---|---|
| `configure`、`configure terminal`（`conf t`）、`configure immediately` | 即时（默认，与 FRR 相同）：每条语句立即生效并自动保存，不需要 `commit` 和 `write` |
| `configure transaction` | 事务：改动先收集起来，`commit` 后一起生效并保存，有一条失败就全部不生效。各用户的改动互不可见 |
| 以上任一种加 `exclusive`，如 `configure exclusive`、`configure transaction exclusive` | 独占：退出配置模式或断开之前，其他人（包括 NETCONF 等）不能修改配置 |

事务模式的命令：

```
(config)# show | compare          # 当前所在块修改前后的差异；- 为删除，+ 为新增
(config)# do show | compare       # 全部差异
(config)# show interface | compare    # 只看以这些词开头的语句
(config)# commit check            # 只试运行，报告错误，不生效
(config)# commit                  # 生效并保存
(config)# commit confirmed 5      # 生效但不保存，5 分钟内没有再次 commit 就自动回滚；不写数字为 10 分钟
(config)# commit cancel           # 立即回滚尚未确认的提交
(config)# discard                 # 放弃收集的改动
```

`commit confirmed` 之后、确认之前，各命令的作用（规则取自 RFC 6241 的 confirmed commit）：

| 操作 | 结果 |
|---|---|
| `commit`，没有新改动 | 确认，全部保留并保存。任何模式、任何用户都可以 |
| 改动后 `commit` | 新改动生效，并一起确认 |
| 改动后 `commit confirmed N` | 新改动生效，重新计时 N 分钟；到期回到**第一次** `commit confirmed` 之前，不是上一次 |
| `commit confirmed N`，没有新改动 | 只重新计时 |
| 改动后提交失败 | 新改动不生效，原来的倒计时继续 |
| `commit cancel` 或到期 | 回到第一次 `commit confirmed` 之前。期间用即时模式或 NETCONF 等改的配置也一起撤销；撤销前的完整配置在 `show configuration archive` 里，可用 `rollback configuration N` 找回 |
| 重启、断电 | 启动时载入的是第一次 `commit confirmed` 之前的配置：未确认的改动不写入文件，期间其他人的改动也一样。`write` 会被拒绝 |

- `show | compare` 和 `commit check` 在隔离的进程里试运行，因此显示的是提交后的真实结果：例如 `no neighbor X` 会列出随它一起消失的全部语句。在即时模式或 `configure` 之外，`show | compare` 比较的是运行配置与保存的文件。
- `commit confirmed` 等待期间，还剩 10、5、2、1 分钟和 30、10 秒时，会在所有已登录的终端上提醒，即使对方停在提示符前；回滚之后也会通知。管理进程或整个会话断开都不影响到期回滚，因此可以放心修改可能让自己断线的配置。
- 有未提交的改动时，`end`、`exit` 不会离开配置模式。
- 即时模式下，route-map 从进入到离开为一个整体：`exit`、`end`、`commit`、进入其他配置块或 vtysh 脚本结束时一次生效，有一条出错则整段不生效。此前原有的 route-map 继续有效，`show` 单独列出尚未生效的语句，`discard` 放弃它们；连接中断时丢弃。语法错误在输入时立即报告。
- 改动涉及多个列表，或列表与引用它的语句时，用 `configure transaction` 一次提交。

### 自动保存

`/etc/frr/frr.conf` 始终是最后一份**已确认**的运行配置，不需要 `write`。因此重启不再是撤销错误配置的办法：没有把握时用 `commit confirmed`，事后用 `rollback configuration N`。

- `commit`、`rollback`、`configuration load/apply` 写完文件（包括落盘）才返回。即时模式的语句合并保存：停止输入 1 秒后，持续输入时最多 5 秒一次；`end` 退出配置模式、重启模块、重新加载和停止服务之前立即保存。突然断电最多丢失这几秒的即时改动；管理进程崩溃不会丢失。
- 没有人改过配置就不会写文件。系统变化引起的配置更新随下一次改动保存。
- **手写的文件**：第一次自动保存会去掉注释和未被接受的语句，原文件保留为 `frr.conf.orig`，并写入日志。
- **文件被其他程序改过**（编辑器、Ansible）：不会被覆盖。所有终端上会提醒一次，之后改动只在内存中生效，直到 `configuration reload` 或 SIGHUP 采用文件里的内容（内存中未保存的配置进入归档），或者 `write` 用运行配置覆盖它（对方的版本保留为 `.orig`）。
- 无法保存时（磁盘满、只读），改动仍然生效，提交者和所有终端会收到提醒，每 30 秒重试。`show configuration status` 显示当前状态。
- 归档保留 20 份：每次提交前后各一份，10 分钟内的即时改动合为一份。见 `show configuration archive`。
- `write`、`copy running-config startup-config` 仍可使用，立即保存。`-f /dev/null` 表示不保存。

### 多人同时修改

所有修改（vtysh、telnet、NETCONF、gRPC、`configuration apply`、SIGHUP、到期回滚、保存）共用一把锁，每次修改从读取现状到最后一条语句都持有它，所以：

- 一次提交或替换不会与别人的语句交错，也不会撤销中途进来的语句。读取到的总是某次修改之前或之后的完整配置，写入文件的也是，旧版本不会盖住新版本。
- 两个事务各改各的，直接合并。如果提交会撤销别人在你开始之后所做的改动，第一次 `commit` 会拒绝并列出这些改动，再次 `commit` 才执行。这是在隔离的进程里试运行得出的；系统不允许时改为比较语句。
- 需要独占时用 `configure exclusive`。它与 NETCONF 对 running 的 `<lock>`、gRPC 的锁是同一把，互相有效，会话结束时释放；`show configuration status` 显示持有者，`clear configuration lock` 可强制解除。有待确认的提交时不能加锁。锁不影响未确认提交的到期回滚。
- 即时模式下两人改同一条语句，后一条生效，与 FRR 相同。

## 命令行（vtysh）

操作习惯以 FRR 10.7.1 的 vtysh 为准，从 FRR 换过来不需要重新适应。本节说明这些操作的具体行为，与 FRR 不同之处另见[差异说明](../../docs/frr-differences.md#命令行vtysh)。

### 缩写

每个词都可以缩写，规则与 FRR 相同：从左到右逐词比较，写全的关键字优先于缩写，关键字优先于名称；只有同样合适的语句不止一条时才提示 `Ambiguous command`。例如 `sh ip bgp su`、`conf t`、`int eth0`、`no shut`、`wr`。

- `configure transaction`、`commit`、`rollback` 等 FRR 没有的命令从不占用缩写：某个缩写既可以是 FRR 的命令，又可以是本程序新增的命令时，总是前者。
- `no` 之后只需写到能够确定是哪一条语句，不必写出参数。
- 内核或配置中不可用的语句不参与比较，因此不会使缩写产生歧义。

### 各模式通用的命令

| 命令 | 作用 |
|---|---|
| `exit`、`quit`（`q`） | 回到外一层；在 `#` 下退出 vtysh。各配置块的 `exit-address-family`、`exit-vrf` 等也可使用 |
| `end`、Ctrl-Z | 离开配置模式 |
| `do 命令` | 在任何配置块里执行运行状态命令；在 `#` 下也可以写，`do` 不起作用 |
| 外层的语句 | 当前块没有这条语句时，自动到外层查找并执行，例如在 `router bgp` 里直接输入 `interface eth0` 或 `ip route ...` |
| `enable`、`disable` | 进入或离开特权模式；`>` 提示符下只能查看运行状态 |
| `list [permutations]`、`find 正则表达式` | 列出当前模式的全部语句；在所有模式中查找语句，并显示它所在的模式 |
| `debug ...`、`no debug ...` | 在 `#` 下打开或停止调试输出，立即生效，不改变配置，保持到执行相反的命令或 frr 重新启动为止；在配置模式中则是配置的一部分。`no debug all` 停止全部，配置中的语句保留 |
| `ping`、`traceroute`、`mtrace` | 调用本机的同名程序（`mtrace` 为 `mtracebis`），Ctrl-C 停止 |
| `show history`、`terminal length N`、`output file FILE`、`clear` | 与 FRR 相同 |

`show` 等查看命令之后可以加 `| include`、`| exclude`、`| begin`、`| count`，后接正则表达式；这些词同样可以缩写。

### 按键

| 按键 | 作用 |
|---|---|
| Tab、`?` | 补全，包括接口、邻居、VRF、列表和 route-map 的名称；列出接下来可以输入的内容及说明 |
| Ctrl-C | 放弃当前行；命令正在输出时只停止输出，不离开 vtysh 和当前模式。命令在 2 秒内没有结束时给出提示，此时再按一次则离开 |
| Ctrl-D | 空行上相当于 `exit`，否则删除光标处的字符 |
| 上下方向键、Ctrl-P、Ctrl-N、Alt-`<`、Alt-`>` | 浏览历史记录；跳到最早、最新 |
| Ctrl-R、Ctrl-S | 向前、向后搜索历史记录，Ctrl-G 取消 |
| Alt-`.` | 插入上一条语句的最后一个词，重复按则取更早的 |
| Ctrl-A、Ctrl-E、Alt-B、Alt-F、Ctrl-左、Ctrl-右 | 移到行首、行尾；按词移动 |
| Ctrl-W、Alt-退格、Alt-D、Ctrl-K、Ctrl-U、Ctrl-Y | 删除词或行的一部分；取回删除的内容 |
| Ctrl-T、Ctrl-`_`、Ctrl-V、Ctrl-L | 交换字符；撤销；原样输入下一个字符（例如 `?`）；清屏 |

可以一次粘贴多行配置。超过终端宽度的行会折到下一行。telnet 使用同一个行编辑器。

### 历史记录

输入过的语句保存在 `~/.history_frr`，与 FRR 使用同一个文件，最多 1000 行。`-H FILE` 或环境变量 `VTYSH_HISTFILE` 指定其他文件，`/dev/null` 表示不保存。含有密码的语句不写入文件。

### 启动参数与脚本

`vtysh --help` 列出全部参数，名称和含义与 FRR 相同。与脚本有关的约定：

- `-c` 可以出现多次，也可以在一个参数里写多行。遇到错误的语句时停止，其后的不再执行，返回值为 1；`-n` 忽略错误，返回值为 0。运行状态命令没有做成（例如查询的对象不存在）不算错误。
- `-c 'show ip ?'` 列出接下来可以输入的内容。
- `-E` 在输出之前显示提示符和命令，`-t` 显示执行时间，`-u` 只能查看，`-d bgpd` 只显示该协议的配置。
- `-f FILE` 整体应用一个配置文件（`-` 为标准输入），文件由 vtysh 读取，因此只需要当前用户能够读取；`-b` 重新应用启动配置，`-w` 保存配置，`-C` 只检查配置文件，`-m` 为配置文件补上各配置块的结尾。
- 从标准输入读取命令时，出错后继续执行后面的语句，只要有一条失败，返回值就是 1。
- `VTYSH_PAGER` 指定分页程序，`VTYSH_LOG` 指定记录所执行命令的文件，`--exec-timeout` 或 `VTYSH_TIMEOUT` 设置无操作时自动退出的秒数。

### 重新连接

管理进程重新启动后，正在使用的 vtysh 自动重新连接并回到 `#`，不需要重新登录。未提交的改动和 `configure exclusive` 的锁随连接一起失效，vtysh 会说明；断开时正在执行的命令不会自动重做。

### 套接字协议

`vtysh` 只是终端，命令的解释全部由 `frr-mgmt` 完成。请求为一行文本；应答依次为输出、一个 NUL 字节、一个状态字符、提示符和换行，定义见 `src/server.rs`。

| 状态 | 含义 |
|---|---|
| `0` | 完成 |
| `1` | 失败 |
| `2` | 仍在进行：客户端用 `upgrade follow N` 询问第 N 行之后的进展，直到状态不再是 `2` |
| `3` | 运行状态命令没有做成；与 FRR 相同，脚本的返回值不受影响 |
| `9` | 会话结束 |

以控制字符开头的请求由客户端使用，不是命令：`\t` 补全，`0x01` 说明对方是终端，`0x03` 结束仍在进行的命令，`0x05` 只看一个协议，`0x06` 询问一条语句能否写入历史记录，`0x07` 应用随后发送的文件。输出中的控制字符一律显示为 `.`，因此来自其他路由器的名称和描述不会影响终端。

### 测试

| 测试 | 内容 |
|---|---|
| `cargo test -p frr --test habits` | 约 120 条常用的缩写，以全部协议的语法检查；每一种配置块中的 `q`、`ex` 和 `end` |
| `cargo test -p frr --test processes scripts` | 启动参数、返回值、输出文件 |
| `cargo test -p frr --test processes at_a_terminal` | 在伪终端中操作：按键、分页、粘贴、历史记录、管理进程重新启动 |

新增命令时，FRR 没有的命令写入 `src/session.rs` 的 `OURS`，再运行 `habits` 测试，确认没有占用已有的缩写。

## 查看配置与分页

配置模式里的 `show` 查看配置，`do show ...` 执行运行状态命令：

```
(config-router)# show                       # 当前所在块的配置；在最外层就是全部配置
(config-router)# show neighbor 192.0.2.1    # 当前块里以这些词开头的语句，包括各地址族里的；词可以缩写
(config-router)# show ip prefix             # 当前块没有这类语句时，到外层去找：所有 prefix-list
(config)# show router bgp 65000 network     # 逐层深入
(config)# show bgp summary                  # 不是配置语句的，仍作为状态命令执行
(config)# do show ip route                  # 总是状态命令
```

事务模式中尚未提交的语句另列在 `To be committed:` 之后。

终端上每输出 50 行暂停：空格下一屏，回车下一行，`a` 全部输出，`q` 结束。`terminal length N` 改变行数，0 为不暂停；单条命令可加 `| more` 或 `| no-more`。`vtysh -c`、管道和脚本不暂停。telnet 用户的默认行数为窗口高度。环境变量 `VTYSH_PAGER` 指定外部分页程序，例如 `less`。

## 在终端上看日志

`terminal monitor` 把各进程的日志实时显示在当前终端，`terminal monitor ospf` 只看一个协议（也可用 FRR 的名字，如 `ospfd`），`terminal no monitor` 停止。显示到哪个级别由配置 `log monitor 级别` 决定，默认全部；`debug ...` 的输出也在其中。没有人看时没有开销；终端来不及显示时丢弃多余的并注明条数，协议不会等待。

## 对本机的作用

- `hostname NAME` 同时修改本机的主机名和 `/etc/hostname`，配置中没有这一句时不改动。在单独的网络命名空间里运行时只影响自己（提示符、BGP、IS-IS）。
- `ip forwarding`、`ipv6 forwarding` 写入内核，包括此前被单独关闭转发的接口。
- `frr defaults datacenter` 改变 BGP 的默认值（计时器 3/9/10、不要求 eBGP 策略、`deterministic-med`、动态能力等）和 `ip nht resolve-via-default`。
- `show ip route` 只列本程序的路由和直连路由。系统或管理员自己的路由仍参与选路和下一跳解析，也可以 `redistribute kernel`，用 `show ip route kernel` 或指定地址、前缀查看；`ip route` 语句只增删本程序的静态路由。

## 与 FRR 的差别

见 [docs/frr-differences.md](../../docs/frr-differences.md)，其中也列出尚不支持的 FRR 命令。

## 删除配置

`no` 语句可以按任何顺序执行：

- 外层（如 `router bgp 65000`、`route-map RM`、`key chain KC`）删除后，再删它里面的语句不报错，也不会把外层重新建出来。要继续在里面添加语句，须先重新打开它，否则提示 `'router bgp 65000' has been removed`。
- 要删的东西本来就不存在时，提示 `Nothing to remove: ...`，但不算失败，`commit` 等整批操作不会因此撤销。
- BGP 邻居的 `remote-as` 删除后，如果它也没有从 peer-group 得到 AS，它的其余语句（包括各地址族里的）一并删除；删除 peer-group 时，成员和引用它的 `bgp listen range` 一并删除。与 FRR 相同。
- `configuration load replace`、`configuration apply`、`rollback` 和 SIGHUP 先删引用者，再删被引用者；添加时相反。

## telnet

默认关闭。`frr -P 2600` 在 127.0.0.1 的 2600 端口提供命令行，`-A 地址` 改监听地址，`-P frr` 打开原版各守护进程的全部端口（2601–2623）。每个端口都是同一个完整的命令行，不按协议区分。

- 必须配置 `password`，或在 `line vty` 下配置 `no login`，否则拒绝登录。
- 登录后只能执行 `show`，不能看配置；`enable` 之后不受限制，可用 `enable password` 另设密码。
- `service password-encryption` 把这两个密码保存为 SHA-512 散列；原版写出的 `password 8 ...` 可以直接使用。
- `access-class`、`ipv6 access-class`、`exec-timeout`、`banner motd`、`service terminal-length` 均有效。

telnet 不加密，不要在不可信的网络上开放。

## SNMP

配置 `agentx` 后，每个协议进程作为 AgentX 子代理连接系统的 SNMP 代理（net-snmp 的 `snmpd`，需要 `master agentx`），断开后自动重连。`agentx PATH` 或 `agentx tcp:地址:端口` 指定其他套接字。只能读取，不能通过 SNMP 修改配置。

模块从 `Instance::mib` 返回自己的 MIB（通常用 `module_api::snmp::Objects` 组成），用 `snmp::trap` 发送通知。内核路由表（IP-FORWARD-MIB）由 `snmpd` 自己提供，这里不重复。

OSPF、OSPFv3、IS-IS 提供 OSPF-MIB、OSPFV3-MIB、ISIS-MIB 及其通知，只显示默认 VRF 的第一个实例，与 FRR 相同。对比脚本为 `tools/interop_snmp.py`，其中列出了有意与 FRR 不同之处。

RIP 提供 RIPv2-MIB，LDP 提供 MPLS-LDP-STD-MIB 和会话上下线通知，对比脚本为 `tools/interop_snmp_rip_ldp.py`；EIGRP 提供 CISCO-EIGRP-MIB 及其通知（FRR 的 eigrpd 大多返回固定值，没有对比）。细节见各 crate 的 README。

## 快速重路由

| 协议 | 配置 | 备份路径 |
|---|---|---|
| IS-IS | `isis fast-reroute lfa` | 相邻路由器（RFC 5286） |
| IS-IS | `isis fast-reroute remote-lfa tunnel mpls-ldp` | 经 LDP 隧道到远处的路由器（RFC 7490），LDP 自动与它建立定向会话；对方需配置 `discovery targeted-hello accept` |
| IS-IS | `isis fast-reroute ti-lfa [node-protection [link-fallback]]` | 经 SR-MPLS 段（RFC 9855） |
| OSPFv2 | `fast-reroute ti-lfa [node-protection]` | 同上；没有节点保护路径的目的地改用链路保护 |

备份下一跳预先装入 RIB，接口断开或邻居失效时立即改用，不等 SPF 计算。`show ip route` 中标为 `backup`，IS-IS 另有 `show isis route backup` 和 `show isis fast-reroute summary`。

`tools/interop_lfa.py` 在与 FRR 混合的组网中断开链路并检查丢包（需要带 MPLS 的内核，见 `tools/vm.sh`）。FRR 10.7.1 自身的问题不计入结果：使用远程 LFA 时，断链后其 isisd 会崩溃；其 ospfd 在拓扑变化后丢失备份路径的标签。

## IS-IS 的 SRv6

```
segment-routing
 srv6
  locators
   locator L
    prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16
    behavior usid
router isis 1
 segment-routing srv6
  locator L
```

IS-IS 通告 locator、本机的 End（uN）SID 和每个邻居的 End.X（uA）SID，并装入内核；`show isis segment-routing srv6 node` 列出各路由器的能力。与 FRR 一样只用于默认 VRF。

- 邻居 SID 的功能号从自动分配范围的末尾往前取，BGP 从开头往后取，因此两者可以共用一个 locator。
- `interface IFNAME` 可以配置，但 SID 总是装在 `sr0` 上，它由 zebra 自动创建。
- 部分内核的 End.X 不能指定接口，邻居只有链路本地地址时该 SID 不能转发，FRR 也是如此。

`tools/interop_srv6.py` 与 FRR 混合组网对照。

## OpenFabric

配置用 `router openfabric`，路由在 RIB 里的来源是 `openfabric`，与 IS-IS 分开。除 IS-IS 的功能外：

- 首次同步：先和一个邻居交换完数据库，再与其他邻居建立邻接。
- 层级：叶子配置 `fabric-tier 0`，其余路由器在至少有两个叶子时自行算出层级，`show openfabric summary` 显示。
- 洪泛：收到新 LSP 后只让少数邻居继续转发，其余邻居收到标明不转发的副本（circuit-scoped LSP），再用 CSNP 补漏。`show openfabric flooding [LSPID]` 显示每个 LSP 发给了谁。
- 接口不必配 IPv4 地址，会使用环回口的地址。

## OSPF API

默认关闭。`frr -M ospfapi` 在 127.0.0.1:2607 打开（`-M ospfapi:端口`、`-M ospfapi:地址:端口` 可改），相当于原版 ospfd 的 `-a`、`-l`；原版默认监听所有地址，这里只监听本机。它不验证身份，不要在不可信的网络上开放。

- 报文与 FRR 相同，原版的 `ospfclient.py`、`ospfclient` 和 `libfrrospfapiclient` 可以直接连接。客户端能读取 OSPFv2 数据库、跟踪接口和邻居、发布自己的 opaque LSA；连接断开后它发布的 LSA 会撤回。
- 只针对默认 VRF 里没有编号的 OSPF 实例。
- `ospfclient HOST` 打印数据库的变化，参数与原版相同时还会发布一个 LSA。Rust 程序可以用 `ospf::api::net::Client`。

`tools/interop_api.py` 与 FRR 双向对照。

## 流量工程数据库

IS-IS、OSPFv2、OSPFv3 和 OpenFabric 把链路状态数据库整理成节点、链路和前缀，经 `ted-api` 提供给 SR policy、BGP-LS 等使用者；没有使用者时不计算。

- IS-IS：`mpls-te on` 加 `mpls-te export`，或 `distribute link-state`。OSPFv2：`mpls-te on` 加 `mpls-te export`。OSPFv3 和 OpenFabric 没有对应的命令，有使用者就提供。
- `show isis [vrf NAME] mpls-te <database|router|interface>`、`show ip ospf mpls-te database` 只要求 `mpls-te on`。
- 广播网络用伪节点表示；FRR 的数据库没有伪节点，因此 show 命令不显示它们。OSPF 的 show 还会列出 FRR 不收的末梢网段（掩码不是 /32 的）。

## NETCONF 与 gRPC

默认关闭。`frr -M netconf` 打开 NETCONF，`frr -M grpc` 在 127.0.0.1:50051 打开 gRPC（`-M grpc:端口`、`-M grpc:地址:端口` 可改），两者可同时使用。

NETCONF 经 OpenSSH 使用，在 `sshd_config` 中加入：

```
Subsystem netconf /usr/bin/vtysh --netconf
```

登录的用户需要是 root 或属于 `frrvty` 组。gRPC 与原版一样既不加密也不验证身份，不要在不可信的网络上开放。

程序用文件接管整份配置时可用 `configuration apply FILE [since 校验和] [check|confirmed 秒数|confirm]`，要么全部生效，要么不变。`confirmed` 之后用 `confirm` 或 `commit` 确认；两者都不写时，不影响正在等待确认的提交。

支持范围和限制见 `crates/northbound/README.md`。

## 只检查，不生效

事务模式里的 `commit check`、`configuration check FILE` 和 `frr -C` 另起一个进程，在独立的网络命名空间里运行全部模块并应用这份配置，因此每条语句由真正执行它的代码判断，进程结束后不留痕迹。命名空间里没有真实的接口和邻居，只在运行时才能发现的问题（例如端口被占用）查不出来。

## 隔离

| 故障 | 后果 |
|---|---|
| 协议 panic、abort、栈溢出或被杀 | 只有它的子进程重启并恢复配置，包括它引用的列表、route-map 和 key chain；内核中的路由保留，最长 5 分钟，等它重新提交 |
| 一条配置使协议崩溃 | 同上，并回到这条配置之前 |
| `show` 命令 panic | 只有这条命令失败 |
| zebra 退出 | zebra 重启；依赖它的协议也重启，`Module::survives_rib` 为真的除外。内核中的路由保留 |
| mgmt 退出 | 重启后接回正在运行的协议，协议不受影响 |
| 连续崩溃 | 重启间隔逐次加倍，最长 60 秒；其他协议照常运行 |
| 内存耗尽 | 内核优先结束子进程，而不是主进程 |
| 主进程被杀 | 子进程有序退出；systemd 重新启动 `frr`，它等旧的子进程都退出后才开始 |

`tools/frr.service` 用 `-r` 启动：程序退出后内核里的路由和过滤器都留着，由下一次启动替换。顺序是先规则后路由：

1. 管理进程先把全部配置交给 zebra，再调用 `Instance::loaded`。zebra 等 nftables 确认过滤器和策略路由都已写入才返回，其他协议此时才得到配置。
2. zebra 写入静态路由，随即撤销上一次运行留下的路由。
3. BGP 收齐 Flowspec（End-of-RIB）后调用 `RibClient::flows_complete`，zebra 整表替换旧的 Flowspec 过滤器，之后才写入 BGP 的路由。

`-g 秒数` 改为保留旧路由，直到各协议恢复完成，见根目录 README 的“服务重启”。子进程单独重启时路由总是保留。

启动和停止由配置决定，见[按需启动协议进程](#按需启动协议进程)。模块通过 `Module::demand` 说明哪些语句需要它；没有实现它的模块一直运行。
