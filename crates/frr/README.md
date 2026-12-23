# frr：单进程主程序与命令行

原版 FRR 每个协议是一个守护进程，再由 watchfrr、vtysh、mgmtd 串起来。这里只有一个进程 `frr`，所有协议都是链接在里面的模块。

```
frr -f /etc/frr/frr.conf        # 启动全部；-g 秒数：平滑重启；-r：退出时保留路由；-x 名称：不启动某模块
vtysh                           # 交互式命令行，Tab 补全，? 帮助，支持缩写
vtysh -c 'show ip route'
vtysh -c 'show running-config | include bgp'
vtysh -f changes.conf           # 整个文件作为一批应用
kill -HUP <pid>                 # 重新加载配置文件，只改动有差异的部分
```

systemd 单元：`tools/frr.service`。

## 对应关系

| 原版 | 这里 |
|---|---|
| zebra、bgpd、ospfd 等进程 | 模块，实现 `module-api` 的 `Module` |
| ZAPI 套接字 | 直接函数调用（`rib-api`、`bfd-api`） |
| watchfrr | 主程序内的监督线程，`show modules`、`module restart NAME` |
| vtysh 向各守护进程分发命令 | 主程序向各模块分发，`vtysh` 只是终端 |
| mgmtd 的候选配置与提交 | `configure private`、`commit`、`commit confirmed 分钟`、`discard` |
| frr-reload.py | `configuration reload`、`configuration load replace FILE`、SIGHUP |
| 配置历史 | `show configuration archive`、`rollback configuration N`（保留 20 份） |

## 隔离

| 故障 | 后果 |
|---|---|
| 模块线程 panic | 只重启该模块并恢复它的配置；内核中的路由保留，最长 5 分钟，等它重新提交 |
| 一条配置使模块 panic | 同上，并回到这条配置之前 |
| `show` 命令 panic | 只有这条命令失败 |
| zebra 模块 panic | zebra 和使用它的协议都重启，内核中的路由保留 |
| 连续崩溃 | 重启间隔逐次加倍，最长 60 秒；其他协议照常运行 |
| 栈溢出、内存耗尽、`unsafe` 代码出错 | **整个进程退出**，所有协议一起中断；由 systemd 拉起 |

最后一行是单进程相对多进程的代价。`tools/frr.service` 用 `-r -g 120` 启动，因此进程被拉起期间内核继续转发，协议恢复后再接管路由。邻居会话会断开，除非协议启用了 graceful restart。

模块没有配置时不开套接字、不建表，因此全部启动不会多占多少内存。

## 尚未实现

NETCONF/gRPC 等 YANG 接口、SNMP、telnet 端口（`line vty` 只为兼容而接受）、`commit check`。
