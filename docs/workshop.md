# 第 02 课 · 从 16 个 reg 字节推导可分配页

把解析分成三道检查。先证明字节可读，再解释节点含义，最后计算分配器真正能接收的区间。

## 按这个顺序读

1. [`kernel/include/mm/dtb.hpp`](../kernel/include/mm/dtb.hpp)　从调用者看 `FirmwareBlob` 和 `ParseResult`，先找出地址、可读长度、错误与输出。
2. [`kernel/include/mm/detail/dtb.hpp`](../kernel/include/mm/detail/dtb.hpp)　分清 `Bytes`、`Blob`、`Property` 的借用关系。它们共享原始存储。
3. [`kernel/src/mm/dtb_reader.cpp`](../kernel/src/mm/dtb_reader.cpp)　只关注大端读取、区间检查、名称终止符和推进游标。
4. [`kernel/src/mm/dtb.cpp`](../kernel/src/mm/dtb.cpp)　从 `parse` 进 `decode`，再看 `parse_nodes` 如何调用 `begin_node`、`apply_property`、`end_node`。
5. [`kernel/src/mm/page_plan.cpp`](../kernel/src/mm/page_plan.cpp)　跟踪可用区间、已占用区域与页描述符所需空间。
6. [`kernel/src/mm/buddy.cpp`](../kernel/src/mm/buddy.cpp)　找 `admit_range`，确认交给伙伴系统的初始块来自哪里。

## 手算一次从字节到地址

设备树中的一个 cell 是大端的 32 位整数。父节点规定 `#address-cells = 2`、`#size-cells = 2`。下面每行四个 cell，共 16 字节。先把前两个拼成起点，后两个拼成长度。

```text
00 00 00 00   80 00 00 00   00 00 00 00   08 00 00 00
```

起点为 `0x80000000`，长度为 `0x08000000`，即 128 MiB。区间采用左闭右开写法 `[0x80000000, 0x88000000)`，按 4096 字节一页，原始 RAM 有 32768 页。这是测试样例的输入。要得到可发放的页，还要扣掉保留区、内核和页描述符等占用。两段 RAM 之间可能有空洞，不能拿最高地址减最低地址当作容量。

试着把属性长度从 16 改成 15。结构块仍按 4 字节对齐，游标仍前进 16 字节，末尾那一字节仅作填充。`reg` 解码只能使用声明的 15 字节，凑不出四个完整 cell，必须拒绝。读名称也遵循同样原则，先在指定范围内找终止符。无界 `strlen` 可能一路读进下一个属性。

## 为什么等到节点结束才计数

`cpu@1` 先给 `device_type=cpu` 后给 `status=disabled`。读到类型立即加一会错算。`PendingCpu::record` 收集当前节点事实，`end_node` 才决定计不计数。主机测试还调换这两个属性的次序，并让 `cpu@2` 重复报告类型。最终只有 `cpu@0` 和 `cpu@2` 各计一次。

一个方法是否属于 `Tree`，看它维护谁的约束。`NodePath::is_cpu` 只读路径，放在路径类型上。`PendingCpu::record` 维护单节点状态，放在待处理对象上。`parse_nodes` 同时驱动输入流和多种状态，把它留在实现文件内即可。若以后需要从多个入口共同维护相同的深度约束，再把那组转换收进类型。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_dtb_parser.py' -v
make -j4 test-dtb
make test-p2
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。主机用例构造微型树，QEMU 用例改写临时 DTB。观察 `DTB 拒绝截断的 reg，未进入 Buddy 初始化`。该反例预期内核拒绝启动，脚本还检查没有打印 Buddy 就绪。正常镜像则应继续初始化内存。

## 合上代码再想一遍

把保留区设为 `[0x80000fff, 0x80001001)`，要扣几页？它横跨两页，各触及一个字节。保留区需要向两端扩展到页边界，可分配区只能向内收。若最后一个节点出错，先前读到的 RAM 也不能作为完整布局发布。

---

在仓库根目录执行 `git diff --stat course/lesson-01..course/lesson-02` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
