# 数据结构插件：红黑树 VMA 索引与 radix tree 页缓存索引

[容量、单位与验证方法](limits.md) · [工程约定](engineering.md)

主线保留两份可编译期切换的索引插件，默认开启：

| 构建变量 | 默认值 | 打开时的实现 | 关闭时的实现 |
| --- | ---: | --- | --- |
| `VMA_RB_TREE` | `1` | 侵入式红黑树，每个 `VmArea` 内嵌 `lib::RbNode` | AVL 树索引（原有实现） |
| `PAGE_CACHE_RADIX_TREE` | `1` | 8 叉自适应 radix tree，按页号索引 `CachedPage` | 遍历 `Inode::cached_pages` 链表 |

关闭示例：`make -s -j6 build VMA_RB_TREE=0 PAGE_CACHE_RADIX_TREE=0`。插件只在编译期选择，避免把两套结构同时放进内核；两个分支共享相同的 VMA 和页缓存生命周期规则。非法取值会在 Makefile 解析阶段报错。

## 红黑树插件

[红黑树实现](../kernel/include/lib/rb_tree.hpp)是不分配内存的侵入式模板 `lib::RbTree<T, Link, KeyPolicy>`。`KeyPolicy` 提供键类型和取键函数；节点包含父指针、左右孩子和红/黑颜色。接口提供 `insert`、`erase`、`find`、`floor`、`upper_bound`、`minimum`、`maximum`、`successor`、`clear`、`size`、`empty` 和只读的 `valid()` 检查。`valid()` 递归核对键顺序、父指针、红节点不能有红孩子和黑高一致。所有修改均为 O(log n) 最坏复杂度，不分配堆内存。

启用 `VMA_RB_TREE=1` 时：

- `MmStruct::vma_index` 持有树根；`VmArea` 内嵌一个 `lib::RbNode`。`mm_find_vma` 用 `floor` 找到覆盖地址的区域。
- 显式地址插入时，`insertion_position` 使用 `floor` 和 `upper_bound`，仍保留链表头尾快速路径；顺序创建不扫描前缀。
- 插入区域时，如果索引已经建立，则增量插入；与左侧合并时保留旧节点（起点不变），与右侧合并时先从树中删除右节点再插入合并后的节点。
- 拆分、`munmap`、`mprotect` 等改变 VMA 边界的路径调用 `clear_index` 清空树；下一次查询按链表重建。`first_gap` 自动选址和整段释放仍然扫描链表，这是后续可以把索引增强为带子树最大结束地址的优化点。
- 关闭插件时走原有 AVL 路径，行为与 `docs/limits.md` 中的旧描述一致。

红黑树的宿主自测覆盖顺序插入、重复拒绝、`floor`/`upper_bound`/`successor`、随机插入删除与参考数组逐项比较、每次操作后的 `valid()` 检查，见 [test_rb_tree.py](../scripts/test_rb_tree.py)。VMA 的 `test-vma` 在两种配置下都检查 64、1,024、16,384 个映射的插入、1,024 次查找、空洞和释放，以及树不变量；RISC-V QEMU 4 核、128 MiB 下两种配置均通过 15 项串口检查。

## Radix tree 插件

[radix tree 实现](../kernel/include/lib/radix_tree.hpp)是模板 `lib::RadixTree<T>`，把 64 位键映射到非拥有对象指针。每层 8 个槽位（3 位），根节点的 shift 随最大键增长或收缩，因此小页号只占一层，稀疏高页号才增加层级；树最多 22 层。插入、查找和删除为 O(层数)，删除会回收空节点并在根只剩第 0 个孩子时降低根高度。树节点由 `new` 分配，插入时若节点分配失败会删除已分配的临时节点并恢复原根，不改变树；值对象的生命周期仍由调用者管理。

启用 `PAGE_CACHE_RADIX_TREE=1` 时：

- `Inode` 增加 `page_cache_tree`，`get_page`、`prepare_direct` 和 `readahead` 通过树查找页号；命中时仍维护 inode 页链表和全局 LRU。
- 发布新页前先在树中插入；插入失败释放数据页和 `CachedPage`，向调用者报告内存错误。淘汰页时先从树中删除再摘链，`invalidate_inode`/`discard_inode` 清空树并清理页链表。链表的遍历、写回和失效逻辑保持不变。
- 关闭插件时，同一组辅助函数退回 `Inode::cached_pages` 线性扫描；页缓存对外语义和测试不变。

宿主自测见 [test_radix_tree.py](../scripts/test_radix_tree.py)，覆盖 0、1、7、8、63、64、4095、4096、`1 << 32`、`1 << 62`、`UINT64_MAX` 等跨越层级的键、根增长/收缩、随机插入删除和 `valid()` 不变量检查。内核 [filesystems.cpp](../kernel/src/tests/filesystems.cpp) 新增稀疏页号缓存测试，并在 `MINIOS_INIT_BOOT_TESTS_ENABLED` 下注入 radix 节点分配失败，检查错误码、页数、SLUB 活跃对象和 buddy 空闲页没有泄漏。

## 测量与复现

以下命令均在本目录根执行；`-s` 隐藏命令回显。先运行功能测试，再做基准：

```bash
make -s -j6 test-host
make -s -j6 check-format check-constants check-flow check-layers check-headers check-contracts
make -s -j6 test-all MEM=128M
make -s -j6 test-all MEM=128M BUILD_DIR=build/baseline VMA_RB_TREE=0 PAGE_CACHE_RADIX_TREE=0
make -s -j6 test-vma MEM=128M
make -s -j6 test-vma MEM=128M VMA_RB_TREE=0 BUILD_DIR=build/avl
```

页缓存查找基准在启动自检中输出一行 `[page-cache-bench]`：先填充 1,024 页，再做 4,096 次带置换地址的 `get_page`/`release_page`，计时只包围查找循环。分别构建两种配置后直接用相同 QEMU 参数运行即可：

```bash
make -s -j6 build BUILD_DIR=build/pc-radix PAGE_CACHE_BENCH=1
make -s -j6 build BUILD_DIR=build/pc-linear PAGE_CACHE_RADIX_TREE=0 PAGE_CACHE_BENCH=1
timeout 40 qemu-system-riscv64 -machine virt -bios default -nographic \
    -smp 4 -m 128M -kernel build/pc-radix/kernel.elf
timeout 40 qemu-system-riscv64 -machine virt -bios default -nographic \
    -smp 4 -m 128M -kernel build/pc-linear/kernel.elf
```

2026-12-30 在本机 QEMU 4 核、128 MiB 的一次实测中，线性扫描为 `ticks=61102`，radix tree 为 `ticks=8356`（10 MHz 时钟，约 6.11 ms 与 0.84 ms，校验和同为 `2095104`）。这是单次启动的原始计数，样本量和宿主机负载会影响绝对值；它只说明页号查找路径的差异，不代表整机文件吞吐。

## 边界

- 两套插件都是编译期选择，不是运行时热切换；关闭后需要重新构建内核。
- 红黑树索引在拆分、删除后仍会清空并按需重建；VMA 自动选址和大段释放仍然线性扫描链表。
- radix tree 节点分配在页缓存全局锁内进行，失败路径已回滚；页缓存的 `sync_inode`、失效和目录枚举仍遍历页链表，未改为树遍历。
- 页缓存宏和 VMA 宏可以独立开关；`test-host` 默认覆盖两个树实现，内核功能回归需要分别用默认和关闭配置运行。
