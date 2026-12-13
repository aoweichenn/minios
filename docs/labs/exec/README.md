# 第 14 章实验 · 从构建配置到进程回收

在本版仓库根目录运行 [book_exec.py](../../../scripts/book_exec.py)。需要本地 Git 标签 `lesson-14`、`lesson-15`，Python 3.9 以上、Make、项目使用的 LLVM、LLD、clangd 和支持用户网络的 QEMU。示例数据来自 Homebrew Clang 23.1.7 和 QEMU 11.1.4。构建由两课自己的 Makefile 驱动，编译器默认在 `/opt/homebrew/opt/llvm/bin`。脚本借用 [book_machine.py](../../../scripts/book_machine.py) 展开标签，借用 [book_terminal.py](../../../scripts/book_terminal.py) 连接串口。

```bash
python3 scripts/book_exec.py shell
python3 scripts/book_exec.py stack
python3 scripts/book_exec.py live
```

`live` 在当前终端连接第 15 课原版交互构建。等到彩色提示符后键入 `hello "red blue" 42`，键入 `exit` 关机。退出后临时盘会被清理。自动执行的交互组也使用 4 核、128 MiB、私有 4 MiB 临时盘和受限虚拟网络。原版 `baseline` 保留各课测试脚本自带的 QEMU 配置。不要用含有需要保留的镜像的目录试跑原标签的 `make shell` 或 `make clean`。

省略参数会依次执行下面十一组，不进入手动终端。

| 参数 | 运行条件与断言 |
| --- | --- |
| `baseline` | 原样运行两课的 `make -j4 test-p9`，另查第 15 课安装记录、零参数自测、用户态写缺页和退出检查 |
| `database` | 对比真实构建计划与编译数据库中的 38、41 条 C++ 命令，另用 clangd 检查两个内核单元和一份用户程序 |
| `rebuild` | 切换配置后比较目标文件，强制更新后再查关机串。用临时标记文件和文件存在性检查代替原 Shell 目标的实际磁盘与 QEMU |
| `segments` | 比较内嵌边界和文件字节，解析 ELF 程序头，显示重定位、最终指令与字符串偏移 |
| `abi` | 核对 21 个调用号、13 个子命令，两套目标编译参数分别验证四种对象大小及各字段偏移 |
| `pages` | [compare.hpp](compare.hpp) 按候选页表逐字节验证装载段。[pages.hpp](pages.hpp) 检查首条用户指令前的叶项权限与预映射栈页 |
| `shell` | 原版交互内核。测试引号、内建与外部重定向、文本文件的装载失败、课程自带的 `crash` 和下一条外部命令 |
| `stack` | 插桩记录父子续执行地址、切换结果和每一个向量槽。主机重算栈指针，核对短命令、绝对路径、空词、长词及参数上限 |
| `lifetime` | 在临时构建中把程序读取请求限制为 4096 字节。[lifetime.hpp](lifetime.hpp) 同时翻译新旧入口与栈页，另查 `satp` 与任务记录 |
| `shortread` | 模拟读满第一页后提前结束。检查旧根保持、子进程退出 127，原 Shell 仍可执行内建命令 |
| `offset` | 将 [offset.hpp](offset.hpp) 插入临时的 `hello`。以 23 标识子读取成功。父进程读到 `DE` 或 `BC`，并核对两张文件表和文件对象的身份 |

日志中的 PID、页框和对象地址仅在给定运行中有意义。更换链接器或编译器可能改变段尺寸、PC、指令和目标文件字节。栈地址按标签常量和实际入参计算。测试没有改变工程中的内核、用户程序或个人镜像。参阅[第 14 课](../../lessons/lesson-14.md)和[第 15 课](../../lessons/lesson-15.md)。
