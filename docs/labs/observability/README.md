# 第 18 章实验

从本版仓库根目录运行。需要 Git、本地标签 `lesson-19` 和 `lesson-20`、Python 3.9+、项目 LLVM 工具链及带默认 OpenSBI 的 `qemu-system-riscv64`。实测 QEMU 11.1.4、Clang 23.1.7。Linux 路线只需再提供一份本地 RV64 内核镜像。脚本不会下载镜像、切换工作区或写入项目磁盘。

## 一　先排除环境差异

```sh
git tag -l lesson-19 lesson-20
python3 scripts/book_observe.py baseline
python3 scripts/book_observe.py subrange
python3 scripts/book_observe.py
```

不加参数时依次执行 27 组。`baseline` 在两个标签的独立副本中执行 `make test-all`，`serial` 用第 19 课原版串口比较两次 `bpf` 输出。其余 25 组在临时副本里初始化文件系统后进入探针，使用单核和新建的 4 MiB 磁盘。`common.hpp` 和同名探针追加在 `io_uring.cpp` 末尾，`boundary` 和 `admitted` 另加观测点。`staged` 是实验改造。工作区里的内核不会被重新编译进这些样本。

| 任选一个参数 | 重点 |
| --- | --- |
| `layout`、`borrow`、`registers` | 布局、对象引用、登记容量与缩表 |
| `subrange`、`spanning`、`clip`、`matrix` | 子区间、跨页和 1360 次边界组合 |
| `partial`、`staged`、`swap` | 更新中途失败、先完整校验、处理时查表 |
| `alias`、`overwrite`、`lifetime` | 重叠目标、领取前覆盖、文件引用 |
| `cancel`、`polling`、`backlog`、`transfer` | 取消传播、阻塞读、满 CQ、8195 字节双缓冲复制 |
| `coverage`、`events`、`boundary`、`bins` | 事件触发面、人工和真实事件、时间区间、直方图 |
| `epochs`、`collision`、`filter`、`admitted` | 挂接代次、共享键、每次增量、已进入的回调 |

`python3 scripts/book_observe.py --help` 列出全部入口。断言以脚本内的 `CASES` 和 `verify` 为准。真实耗时的桶分布允许变化。读[第 19 课](../../lessons/lesson-19.md)时一起对照同名源文件。

## 二　取得 Linux 镜像

已有能在 QEMU virt 上启动的 RV64 Linux `Image`，可直接给 `IMAGE` 赋绝对路径。需要 4 KiB 基页、串口、initrd、ELF 支持。固定缓冲区实验还需要可用的 io_uring。下面在独立临时目录取 [Debian trixie 网络启动镜像](https://deb.debian.org/debian/dists/trixie/main/installer-riscv64/current/images/netboot/)并对照同一发布目录的摘要，失败时不要继续运行。摘要核对用于检查下载一致性。

```sh
get_rv64_image() (
    set -eu
    dest=$(mktemp -d)
    cd "$dest"
    url=https://deb.debian.org/debian/dists/trixie/main/installer-riscv64/current/images
    rel=netboot/debian-installer/riscv64/linux
    curl -fsSL "$url/SHA256SUMS" -o SHA256SUMS
    curl -fsSL "$url/$rel" -o Image
    python3 - "$rel" <<'PY'
import hashlib, pathlib, sys
expected = [a for a,b in (s.split(maxsplit=1) for s in
            pathlib.Path("SHA256SUMS").read_text().splitlines() if s.strip())
            if b.removeprefix("./") == sys.argv[1]]
actual = hashlib.sha256(pathlib.Path("Image").read_bytes()).hexdigest()
if expected != [actual]:
    sys.exit("SHA256 mismatch or no matching release entry")
print(actual, file=sys.stderr)
PY
    printf '%s/Image\n' "$dest"
)
IMAGE=$(get_rv64_image) && printf '%s\n' "$IMAGE"
```

本书样本使用 `6.12.117+deb13-riscv64`，镜像长度 31167488，SHA256 为 `6666d20333fbc37f4ed797cbce0e790abb73abba0c9a6ca8734e676dbbc05127`。`current` 会更新，换版本请保留新摘要和启动行。镜像没有随书分发。

## 三　比较相同任务

```sh
python3 scripts/book_linux_fixed.py --linux "$IMAGE" --walk
python3 scripts/book_touch.py --walk
python3 scripts/book_touch.py --linux "$IMAGE" --walk
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39
python3 scripts/book_touch.py --linux "$IMAGE" --walk --sv39 --read-first
```

两种 Linux 实验都通过临时 newc 归档把程序作为客体 `/init` 运行。程序末尾的关机调用只用于关闭该客体。无需 root 和宿主目录共享。`book_touch.py` 在第 20 课副本放入特制的用户 ELF，保留 Phase 5 的 COW 检查，随后关机。去掉 `--walk` 仍检查程序结果，访存实验还会按当前 ELF 的符号过滤 QEMU 异常。加上它会使用临时 Unix 套接字控制客体，在用户指令执行前读取寄存器与客体物理页表。

- [fixedlog.txt](samples/fixedlog.txt) 对照 [linux_fixed.c](linux_fixed.c)。登记前缺项，登记后直到注销返回都能找到相同的可写页。请求 701 返回 5，内容 CDEFG，两边哨兵不变。页表不显示固定引用。
- [paired.txt](samples/paired.txt) 对照 [touch.S](touch.S)。两边三次写均为 1、0、1 次存储缺页。A、B 同步快照按物理页、权限和页首整数显示，`absent` 表示缺项。默认 CPU 下 Linux 样本为 Sv57。
- [read39.txt](samples/read39.txt) 在 Sv39 下先读后写。两次读后，miniOS 两页各自可写，Linux 两个地址共用只读零页。最后两边都应是 34 和 17，且物理页不同。

调试失败先检查工具版本、目标页大小、透明大页设置、镜像支持和控制台。模式不同、无法共享零页等情况下，脚本会因不符合样本假设而停止。若只有断点版失败，检查 QEMU 的 `info registers`、`xp /1gx` 输出格式和 Unix 套接字支持。需要内核源码断点时，另读[手动调试说明](../../../linux-lab/README.md)和[第 20 课](../../lessons/lesson-20.md)。
