# 主线一致性复查与验收

2026-12-29 在 `3955cf1` 复现九项行为问题，另检查了异步请求链的边界。修复和测试截至 `3238c37`。以下序号沿用这次复查的顺序，与[前一份审查](review-c191b2c-fixes.md)的序号分开。

## 先分清名字、文件和已经打开的句柄

以 `/overlay/alias` 和 `/upper/alias` 为例。通过联合视图创建文件后，这两个名字可以指向同一份数据。如果只比较路径或者外层 inode 号，`mv` 可能把数据复制给自己，再把唯一的副本删掉。反过来，移除上层文件后再同名创建，名字相同，原来的句柄却必须继续指向原来的对象。

[目录项查找和删除](../kernel/src/fs/vfs.cpp)负责判断当前名字绑定了哪个对象。[OverlayFS](../kernel/src/fs/overlayfs.cpp)负责说明这个视图读写的后备对象，以及新文件将发布到哪里。两个 Shell 共用这些判断，无需认识 `/upper` 这个路径前缀。

| 复查项 | 处理方式 | 可重复的检查 |
| --- | --- | --- |
| 1．跨层别名移动 | `same_file` 固定后备对象后比较身份。`mv` 一直持有源句柄，目标同步完成后才调用 `unlink_matching`，在删除锁内复核源。 | 通过两个别名双向移动均被拒绝，普通跨目录移动成功。 |
| 2．正负目录项过期 | 记录后备挂载的名字和快照版本。版本变化后重查，只有后备对象相同时才能复用原 inode。删除上层前复核对象，失败时撤回新建的遮挡标记。 | 先查缺失名再在下层创建，同名替换上层，再用旧对象尝试删除。新名字读到新内容，旧句柄读到旧内容。 |
| 7．CowFS 克隆后原件身份分裂 | [CowFS](../kernel/src/fs/cowfs.cpp)在持锁查找时识别仍在使用的原 inode。 | 克隆后重开原件，两个句柄看到相同的文件尾，摘名后继续读原件，克隆内容保持独立。 |
| 9．摘名后原下层句柄无法写入 | 首次写入或替换前核对后备名字。已摘名或已被同名新对象取代的句柄共享无名副本。 | 测试写入、替换、同名重建，以及直接替换下层后先写旧句柄、最后才查联合视图的顺序。 |

额外复现了原位改写后的长度错误。把上层内容从 `a` 改为 `size-changed`，名字和 inode 都没变，单靠名字版本无法察觉长度变化。`file_size` 在持有后备引用时读取当前长度。原生及 Linux 的 stat、`SEEK_END`、内核 Shell 和程序装载都使用这条查询路径。实测联合视图长度从 1 变为 12。相关测试见 [filesystems.cpp](../kernel/src/tests/filesystems.cpp)。

## 在执行前检查冲突，在执行后决定是否发布

3. [共享路径处理](../shared/src/path.cpp)用 `absolute` 拼接工作目录，保留末尾斜杠、点和父目录。VFS 逐级检查路径。只有 `cd` 确认目录有效后才为提示符生成规范路径。`rm file/`、`rm file/.`、`rm missing/../file` 和 `mv file missing-dir/` 都保留源文件。
4. [内核 Shell](../kernel/src/shell/shell.cpp)与[用户 Shell](../user/src/ush.cpp)把内建命令的错误交给 `command_error`。它先标记失败，再经控制台或标准错误描述符输出诊断。标准输出仍先写入临时文件。命令失败时丢弃暂存内容，对 `>` 和 `>>` 都不创建缺失的目标，也不覆盖原目标。
5. [共享命令表](../shared/include/abi/builtins.hpp)在执行前检查可能受影响的参数。`cp` 和 `mv` 同时保护源和目标，`rm` 在删除第一项前先检查全部参数。已有文件比较后备对象，未创建的文件比较父目录和名字，并考虑上层将要发布的名字。上层父目录尚未创建时允许写到无关的有效路径。`cat file > file` 仍可先读完整内容再发布。

`mv /tmp/from /tmp/dest > /tmp/dest` 会在复制前被拒绝。测试同时检查源的内容和目标是否缺失。仅检查错误文本无法发现命令已经改动文件的情况。用 `make -s -j6 test-shell` 运行[用户态交互用例](../scripts/test_shell.py)，内核侧另有[硬链接和同步故障用例](../kernel/src/tests/shell.cpp)。

## 存储提交点与异步边界

- **6．MiniFS 截断**　[创建与截断](../kernel/src/fs/minifs.cpp)在写前日志提交前失败时保留原状。提交后即使回写原位置失败，打开也返回有效句柄。VFS 在操作前采样错误序号，原生和 Linux 打开接口共用这条路径。检查同一句柄的 `fsync`，修复设备故障后重试同步。已创建的空文件跳过重复截断。逐次中断写入的测试分别覆盖新建和已有文件。
- **8．直接 I/O**　[tmpfs 与 MiniFS 共用的读写路径](../kernel/src/fs/cache_io.cpp)只协调重叠的缓存页。冷读不填充页缓存，遇到脏页先撤销共享映射写权限并回写，失败时保留错误和未完成部分的偏移。直接写在后端接受数据后更新已存在的缓存页。MiniFS 在原块内越过旧文件尾时把数据和新长度放在同一笔日志里。测试遍历写故障点，并在[映射测试](../kernel/src/tests/reclaim.cpp)中检查相邻字节合并和私有副本隔离。
- **异步请求链**　[提交接口](../kernel/include/io/io_uring.hpp)要求整条链通过一次 `submit_batch` 提交。单项或批末带 LINK 时拒绝整批。完成队列暂满时保留链内取消状态，收割后继续处理。下一条独立请求不继承取消状态。见 [test_link_boundary](../kernel/src/tests/io.cpp)。

## 验收环境与边界

使用 Clang 23.1.8、QEMU 10.2.2、RV64GC 和仓库的 C++20 freestanding 配置。原版 `make -s -j6 test-all MEM=128M` 通过 70 个宿主测试和 117 项串口检查。新增测试先验证旧行为能够复现。最终版本从 `git archive 3238c37` 导出到新目录运行功能测试，静态检查在独立修复工作树运行。

| 实际命令 | 结果 |
| --- | --- |
| `make -s -j6 check-format check-constants check-flow check-layers check-contracts` | 格式、常量、条件检查通过，分层检查覆盖 193 个文件，6 组 C++20 正反例通过。 |
| `clang-tidy -p . -header-filter='.*' kernel/src/shell/shell.cpp user/src/ush.cpp` | 扩大检查范围后发现共享命令表有两段重复分支，合并后重跑无诊断。 |
| `make -s tidy` | 已将 `shared/include` 纳入常规检查。90 个翻译单元通过，仅有 2 处已有的 `NOLINT` 抑制。 |
| `python3 -B -m unittest scripts.test_shared.PathTests` | 3 个测试通过，包括恰好填满路径缓冲区和再多一个字节的情形。 |
| `make -s -j6 test-all MEM=128M` | 71 个宿主测试、122 项串口检查通过。另通过交互 Shell、HTTP、现代块设备与网卡、磁盘重启恢复及损坏元数据拒挂载检查。 |
| `make -s -j6 test-all MEM=4G` | 同样通过 71 个宿主测试、122 项串口检查和上述独立验收。 |
| `make -s -j6 test-linux test-pressure test-reclaim test-boot` | 1、4、8 核各通过 7 个 Linux ABI 对照用例。压力 12 项和回收 15 项通过。关闭启动探针后能正常引导关机。 |
| `make -s -j6 test-vma MEM=128M` | 14 项通过，覆盖 64、1024 和 16384 个映射。 |
| `make -s -j6 test-smp SMP=8` | 8/8 核上线。 |
| `make -s -j6 test-smp-wide` | 65/65 核上线，跨机器字处理器间中断通过。 |
| `make -s -j6 test-stress STRESS_ROUNDS=5 MEM=128M` | 1、4、8 核各 5 轮，15 份日志均含完整自检通过标记。 |
| `git diff --check 3955cf1 HEAD` | 无空白错误。 |

另外用原审查的本地脚本在新磁盘重放了 41 条命令。`A` 指向本次审查材料的 `report` 目录。脚本不随仓库分发，日常回归直接运行 `make -s -j6 test-shell` 即可。

```bash
make -s -j6 build INTERACTIVE=1 BUILD_DIR=build/interactive
MEM=128M PYTHONPATH=scripts python3 -B "$A/serial.py" "$A/guest.txt"
```

回放时 `move-proof` 三次可读，`x1`、`x2`、`x3` 均保留，四次错误重定向后均读到 `held`。移动与重定向冲突时，源仍含 `only-copy`，目标不存在。

### 保证范围

- 命令执行前的检查只能反映当时的名字绑定，无法为其他进程预留路径。删除源时另有锁内身份校验。跨文件系统移动分为复制、同步和删除三步，删除失败时可能保留两份。多参数 `rm` 已完成的删除不会因后续参数失败而撤销。
- 后备挂载上其他目录的名字变化也可能触发联合视图重新查找。这一选择简化失效规则，尚未测量额外查找成本。
- 本次验收覆盖 QEMU 主线内核。65 核只测上线和处理器间中断。没有在物理硬件或全部历史课程分支上复测，也没有穷举所有并发交错和真实断电时序。
