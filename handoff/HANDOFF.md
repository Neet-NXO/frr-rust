# 交接：旧内核适配与打包

交接日期 2026-12-25。这个目录只供接手使用，合并到 main 之前删除。

## 提交

| 内容 | 提交 |
|---|---|
| 旧内核适配（不含本目录） | `8aa5eae` |
| 打包（deb、rpm、Arch、CentOS 7、musl） | `9ef2b22` |

本分支的最后一个提交把两者合在一起，没有冲突，但合并结果没有编译和测试过。只要其中一份时，直接从上面的提交建分支。其他工作树没有未合并的提交。

`8aa5eae` 含 main 到 `748b2eb`（PR #68）。之后的 main（`61e1039`，PR #69–#72）还没有合并，与旧内核适配在三个文件里冲突：`crates/zebra/src/server.rs`、`crates/zebra/src/server/filter.rs`、`crates/zebra/tests/system.rs`。`filter.rs` 里两边都要保留：一条被内核拒绝的规则不连累其他规则，并且把错误报告给调用者（MLAG 靠它判断过滤是否生效）；`main` 上规则先于路由生效的改动。

## 旧内核：已完成

- 启动时在临时网络命名空间里逐项试用内核功能（`crates/zebra/src/probe.rs`），做不到的命令不显示、不读取（`crates/frr/src/capabilities.rs`），相应的协议进程不启动。说明见 `docs/kernels.md`。
- 没有下一跳对象的内核（5.3 以前）：`crates/zebra/src/inline.rs`。
- 被跳过的语句保留在 `frr.conf.full`、`.full.1`……，不丢失。
- VRF 里的 OSPF、RIP、BFD、BGP、VRRP、组播，MLAG、NHRP 在旧内核上的差别。
- CI 和 `tools/ci.sh` 各运行一次 `FRR_TEST_LACKS=nexthop-objects` 的测试。
- 差异已整体复查一遍，到 `7a0ae14` 为止。之后的提交（`e715262` 到 `8aa5eae`）没有复查。

## 旧内核：测试结果

全部系统测试（`handoff/sweep.sh`，QEMU，2026-12-25），内核没有的功能由测试自己跳过，跳过的也计为通过：

| 内核 | 结果 |
|---|---|
| CentOS 7，3.10.0-1160 | 全部通过 |
| Debian 8，3.16 | 全部通过 |
| Ubuntu 主线包，4.1.52 | 全部通过 |
| Debian 9，4.9 | 失败 1 个：rip `with_bfd`（10 秒内没有发现故障） |
| CentOS 8，4.18.0-348 | 失败 2 个：ldp `forwarding`、mlag `common_gateway` |
| Debian 10，4.19 | 全部通过 |
| Debian 11，5.10 | 全部通过 |

完整程序的路由测试（`handoff/route.sh`，即 `tools/vm-routing.sh`）在七个内核上全部通过。

这些失败的后续：

- rip `with_bfd`：原因在测试本身，`eec8aa0` 已修改。修改后没有重跑整个扫描。
- ldp `forwarding`：测试没有等回程的标签路径，`8aa5eae` 已修改。修改前单独循环 20 次没有重现，修改后没有在 el8 上重跑。
- 之后又改了 `crates/proto-rt/src/sock.rs`（`6b28414`，5.0 以前 VRF 里的 IPv6 BFD），在一个旧内核上手工确认会话能建立，没有重跑扫描。
- `tools/ci.sh` 最后一次全部通过是在 2026-12-25 00:23 UTC，早于 `7a0ae14` 之后的全部提交，需要重跑。

## 旧内核：未解决

1. **EL8 的 mlag `common_gateway` 偶尔失败**（单独循环时第 2 次失败，第 3 次通过）。`crates/mlag/tests/system.rs:283`：清空邻居表后 `ping 2001:db8::9`，8 秒后仍是 `INCOMPLETE`，而另一台此时也不知道这个地址；IPv4 正常。原因还没有找到。已看到的线索：在 el8 和 4.19 上，IPv6 邻居解析失败后每约 3 秒重新开始一次；另一台收到询问时，`mlag.neigh` 里可能还留着清空以前的记录，要查 `crates/zebra/src/server/mlag.rs` 里 `MlagNews::Ask` 和 `sought` 的处理。调试输出已经去掉。
2. 文档里有三个占位符要替换：`docs/kernels.md` 的 `DISTROS`（第 35 行）和 `RESULTS`（最后一行），`crates/mlag/README.md` 的 `TESTED`（第 119 行）。
3. 完整程序的 MLAG 测试（`crates/frr/tests/mlag.rs`）没有在旧内核上跑过。

## 旧内核：下一步

1. 找出 `common_gateway` 的原因。
2. 合并 main，解决上面三个文件的冲突。
3. `tools/ci.sh`，然后 `handoff/sweep.sh` 和 `handoff/route.sh` 在七个内核上重跑。
4. 替换占位符，复查 `7a0ae14` 之后的提交，删除本目录。

## 打包：现状

`packaging/` 里有构建（cargo-zigbuild，glibc 2.17 和 musl）、nfpm 配置、安装脚本、OpenRC 服务和发行版测试；CI 增加了 `portable`、`distributions` 两个任务。glibc 2.17 的构建可以链接，deb、rpm、Arch 包已经生成过（约 12 MB）。

没有做的：

1. 合并最新代码后重新构建 glibc 和 musl 版本；aarch64 没有试过。
2. 在各发行版里安装、运行、升级、卸载，包括有 systemd 的，以及替换已安装的 `frr`。
3. 在真实的 3.10 内核上（QEMU）验证 CentOS 7 的包。
4. README 两种语言的“安装”一节、发行版说明（firewalld、CentOS vault 软件源）。
5. 包名和文件名还没有与一键安装脚本 `install.sh` 的约定核对。

注意：配置会自动保存，服务必须能写 `/etc/frr`。

## 准备内核

软件包解开到 `target/kernels/<名称>/`，其中要有 `boot/vmlinuz-*` 和 `lib/modules/<版本>/`，然后运行 `depmod -b target/kernels/<名称> <版本>`。deb 用 `dpkg-deb -x`，rpm 用 `rpm2cpio FILE | cpio -idm`。

| 名称 | 软件包 |
|---|---|
| `el7` | https://vault.centos.org/7.9.2009/os/x86_64/Packages/kernel-3.10.0-1160.el7.x86_64.rpm |
| `el8` | https://vault.centos.org/8.5.2111/BaseOS/x86_64/os/Packages/ 下的 `kernel-core`、`kernel-modules`、`kernel-modules-extra`，版本都是 `4.18.0-348.7.1.el8_5.x86_64`；内核在 `lib/modules/<版本>/vmlinuz`，要放到 `boot/vmlinuz-<版本>` |
| `u41` | https://kernel.ubuntu.com/mainline/v4.1.52/linux-image-4.1.52-040152-generic_4.1.52-040152.201805290846_amd64.deb |
| `d316` | `linux-image-3.16.0-6-amd64_3.16.56-1+deb8u1_amd64.deb` |
| `d49` | `linux-image-4.9.0-13-amd64_4.9.228-1_amd64.deb` |
| `d419` | `linux-image-4.19.0-21-amd64_4.19.249-2_amd64.deb` |
| `d510` | `linux-image-5.10.0-32-amd64_5.10.223-1_amd64.deb` |

Debian 的包在 https://archive.debian.org/debian/pool/main/l/ 下的 `linux/` 或 `linux-signed-amd64/`。完整的新内核（`full`，Ubuntu 6.8.0-163）在 `~/vm/root`，见 `tools/vmroot.sh`。

## 脚本

都从仓库里的任何目录启动，日志在 `target/`。

| 脚本 | 用途 |
|---|---|
| `b.sh` | 编译全部测试，写出清单 `target/progs`；其他脚本需要它 |
| `sweep.sh "el7 d316 u41 d49 el8 d419 d510" ["CRATES"]` | 全部系统测试；`J` 同时运行几个虚拟机，`T` 超时秒数 |
| `st.sh` | 扫描进行到哪里、结果如何 |
| `kt.sh NAME "KERNELS" CRATE PROGRAM ARGS` | 一个测试程序，用 initramfs |
| `kr.sh NAME "KERNELS" CRATE PROGRAM ARGS` | 同上，用本机文件系统（CentOS 的内核没有 9p，不能用） |
| `route.sh KERNELS` | 完整程序；需要 `target/kernels/frr` 和 `vtysh`（`strip` 过的副本） |
| `vk.sh KERNEL PROGRAM ARGS` | 在一个内核上运行一个程序 |
| `loop.sh` | 在虚拟机里反复运行一个测试直到失败的例子，要按测试修改 |
