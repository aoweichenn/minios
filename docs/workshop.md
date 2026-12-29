# 第 10 课 · 给虚拟机打包时，先确认谁拥有输出目录

磁盘容量、主机实际占用和虚拟机内存分别计量。打包失败时，只回收由本次操作创建的文件。

## 按这个顺序读

1. [`Makefile`](../Makefile)　找到 `utm` 目标，核对它选择的交互内核和输出路径。
2. [`scripts/make_utm.py`](../scripts/make_utm.py)　从参数解析跟到 `write_bundle` 和独占创建目录。
3. [`scripts/test_utm.py`](../scripts/test_utm.py)　读成功、已有目录、非法参数和创建中途失败四种情况。
4. [`kernel/src/drivers/virtio_blk.cpp`](../kernel/src/drivers/virtio_blk.cpp)　回到目标机，找设备容量怎样换算成内核可寻址的块数。

## 先算容量，再看主机占用

测试设置 `DISK_GB=1`、`RAM_MB=512`、`CPU_CORES=3`。这组历史参数名在脚本中按二进制单位解释。磁盘文件逻辑长度为 `1 << 30` 字节，相当于 262144 个 4 KiB 块。`truncate` 设置的是逻辑长度，在支持稀疏文件的主机文件系统上，未写入的区域可以暂不分配实际磁盘块。内核元数据和日志还会占用部分容量。

## 用一次失败定义所有权

先创建新的顶层目录，`exist_ok=False` 令同名目录直接失败。只有创建成功，后面的异常清理才有权删除这个目录。测试第一次写入合法配置，再把磁盘内容换成 `keep`，第二次指向同一目录必须失败，而且旧内容仍是 `keep`。另一个用例把容量设到无法表示，检查新建的半成品是否清除。

打包器可以验证文件布局和配置，实际虚拟机还依赖固件、设备模型和主机版本。主机测试使用临时目录和占位内核，不能证明 UTM 已经启动。

## 动手验证

```sh
python3 -m unittest discover -s scripts -p 'test_utm.py' -v
make -j4 utm BUILD_DIR=build/package-check
```

`-j4` 允许 Make 同时执行至多四项构建任务，和模拟的 CPU 数量无关。`discover` 搜索测试，`-s scripts` 指定目录，`-p` 只选匹配的文件，`-v` 列出每个用例。第二条会生成真实的交互内核和 `build/package-check/minios.utm`。`BUILD_DIR` 隔离这次产物。重复实验请换一个全新的目录，已有包会被保护。

## 合上代码再想一遍

为什么不能一进入打包函数就把整段放到“失败时删除目标”的处理块里？因为第一步可能因用户的目录已经存在而失败，删除该目录会误伤原有虚拟机。

---

在仓库根目录执行 `git diff --stat course/lesson-09..course/lesson-10` 可比较两个提交的文件改动。去掉 `--stat` 并在末尾加 `-- 路径` 可只看一个文件的补丁。 工具路径和构建参数见[工程指南](engineering.md)。[回到子系统导读](subsystems.md)。
