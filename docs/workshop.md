# 第 15 课 · execve 在哪一步真正替换了当前程序

第 05 课学过装载 ELF。现在进程已经有一个能运行的旧程序，必须先保证新程序可以接手。

## 按这个顺序读

1. [`user/src/ush.cpp`](../user/src/ush.cpp)　从用户态 `exec_single` 观察命令选择和用户态动作。
2. [`shared/include/abi/builtins.hpp`](../shared/include/abi/builtins.hpp)　对比内核和用户程序共用的命令登记表。
3. [`kernel/src/proc/exec.cpp`](../kernel/src/proc/exec.cpp)　先看 `replace_image`，再读 `PendingImage::prepare` 和 `commit`。
4. [`kernel/src/tests/user_exec.cpp`](../kernel/src/tests/user_exec.cpp)　检查程序异常后其他任务能否继续。
5. [`scripts/test_shell.py`](../scripts/test_shell.py)　跟踪传参、无效 ELF 和最后的关机命令。

## 为任务画两张地址空间图

初始状态是 `task.mm → 旧页表`。复制用户传来的路径与参数时，仍通过旧地址空间解释指针。准备阶段由 `PendingImage` 独占新地址空间。打开文件、读 ELF、布置新用户栈，任何一步失败都在旧程序仍可运行时返回。文件句柄按 `fs::close` 归还，未交付的新空间按 `mm_destroy` 归还。

进入提交阶段后不能再安排可能失败的读取或分配。先保存旧空间引用，再在本核关中断的区间内，把 `space_.release()` 交给 `task.mm`，写入 `satp` 并刷新地址转换。重置寄存器，把 `sepc` 指向新入口，`sp` 指向新栈，按本课约定设置 `a0`、`a1`。离开临界区后才销毁旧空间。

## 避免两种常见误解

`release()` 只解除持有者的回收责任，资源仍然活着。关本核中断也不会自动阻止其他核访问共享对象。这里依赖任务和地址空间的生命周期约定。成功的程序替换从新入口恢复执行，不能再按普通系统调用方式恢复旧程序的返回路径。

## 动手验证

```sh
make -j4 test-shell
make test-p9
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。观察串口用例里的 `execve argv`、`invalid ELF` 与 `SIGSEGV` 隔离。调试时在 `replace_image` 检查 `task.mm`，再看提交前后 `frame.sepc` 属于哪个映像。

## 合上代码再想一遍

如果把 `release()` 提前到读 ELF 之前，打开文件失败后由谁销毁新页表？没有新的明确所有者就会泄漏。把移交留在最后一次不可失败的提交中，可以从作用域直接判断谁负责清理。

---

在仓库根目录执行 `git diff --stat course/lesson-14..course/lesson-15` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
