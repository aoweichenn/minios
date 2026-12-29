# 第 05 课 · 先验证 ELF 加载计划，再向用户地址空间写入

文件偏移、用户虚拟地址、物理页框是三种不同的地址。先标单位和可读范围，再看谁负责出错后的回收。

## 按这个顺序读

1. [`kernel/include/proc/detail/elf_image.hpp`](../kernel/include/proc/detail/elf_image.hpp)　找 `valid_header` 和 `valid_segment`，手工构造一份刚好够长的输入。
2. [`kernel/src/proc/elf.cpp`](../kernel/src/proc/elf.cpp)　从 `load` 跟到 `valid_load_plan` 和 `map_segment_page`，区分检查与映射。
3. [`kernel/src/mm/vma.cpp`](../kernel/src/mm/vma.cpp)　比较 `mm_create`、`mm_destroy` 和 `mm_clone_cow` 对地址空间的责任。
4. [`kernel/include/lib/owner.hpp`](../kernel/include/lib/owner.hpp)　比较 `get()` 和 `release()`，看复制构造为什么被禁用。

## 两道边界题

ELF 描述一个程序需要哪些段、放到哪里、从哪里开始执行。一个文件头占 64 字节，紧接一个 56 字节的程序头，至少需要 120 字节。先检查起始偏移在文件内，再比较剩余空间是否足够。若先算 `offset + length` 再比较，总和可能已经回绕。字节序和目标机器也必须在加载前核对。

取 `p_offset=12`、`p_filesz=4`、`p_memsz=8`、`p_vaddr=4096`。文件长度 16 刚好，长度 15 就要失败。向新清零的页复制 `[12,16)`，内存的 `[4096,4100)` 来自文件，`[4100,4104)` 保持零。将 `p_memsz` 改成 3，又违反了文件部分不能超出内存段的约束。

## 把失败分成两类

先走一遍所有段可以在首个映射建立前拒绝已发现的非法布局。真正申请页框时仍可能内存不足。调用者应在独立地址空间中准备映像，持有者负责销毁未完成的结果。`ScopedOwner` 用模板参数绑定回收函数。借给辅助函数时用 `get()`，只有接收者承诺回收时才 `release()`。这也是第 15 课实现程序替换的基础。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_elf.py' -v
python3 -m unittest discover -s scripts -p 'test_owner.py' -v
make -j4 test-p5
make test-vma
make test-pressure
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。主机用例会穷举首个程序头之前的截断长度。`test-vma` 和 `test-pressure` 分别观察虚拟区间和内存压力，和文件格式验证分开定位。

## 合上代码再想一遍

一个段跨两页时要复制多少次？逐页求当前页和文件支持区间的交集。只有交集非空才拷贝。整页都在零填充尾部时，拷贝长度为零。

---

在仓库根目录执行 `git diff --stat course/lesson-04..course/lesson-05` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
