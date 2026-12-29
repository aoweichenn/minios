#!/usr/bin/env python3
"""等待交互提示符，再经串口输入命令并检查回显与正常退出。"""

import os
import re
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command


def exercise(command):
    output = bytearray()
    deadline = time.monotonic() + 30
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as events:
        try:
            events.register(vm.stdout, selectors.EVENT_READ)
            while b"root@minios" not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not events.select(remaining):
                    raise TimeoutError("等待 Shell 提示符超时")
                chunk = os.read(vm.stdout.fileno(), 4096)
                if not chunk:
                    raise RuntimeError("Shell 提前退出")
                output.extend(chunk)
            # 同时跨过旧的 63 字节分量和 256 字节路径限制，验证写入和读取。
            name = b"/tmp/" + b"x" * 255
            # 先故意给出非法选项和过长路径，再执行同一条链上的正常命令。
            probes = (b"head -n\rwrite /tmp/from move-check\rmv /tmp/from /tmp/to\rcat /tmp/to\r"
                      b"cat /tmp/" + b"z" * 256 + b"\r")
            commands = probes + b'echo "q;ok"\recho missing >\r' + b"echo uart-ok\recho long-ok > " + name + b"\rcat " + name + b"\r"
            # 文件系统守卫：目录不能被 rm 删除、不能被 mv/cp 破坏，失败不能清空 cp 目标。
            commands += (b"mkdir /tmp/guarddir\rwrite /tmp/guarddir/child guard-child\r"
                         b"rm /tmp/guarddir\rcat /tmp/guarddir/child\r"
                         b"mv /tmp/guarddir /tmp/guardfile\rstat /tmp/guardfile\r"
                         b"write /tmp/guarddst guard-target\rcp /tmp/guarddir /tmp/guarddst\r"
                         b"cat /tmp/guarddst\r"
                         b"rm /tmp/guarddir/child\rrm /tmp/guarddir\rrm /tmp/guarddst\r")
            # 用较短的新内容覆盖 MiniFS 文件，再从同一文件系统复制回 tmpfs。
            commands += (b"write /tmp/copyin small-copy\rwrite /mnt/copyout larger-old-target\r"
                         b"cp /tmp/copyin /mnt/copyout\rfsync /mnt/copyout\rcat /mnt/copyout\r"
                         b"mv /mnt/copyout /tmp/copyback\rcat /tmp/copyback\r"
                         b"rm /tmp/copyin\rrm /tmp/copyback\rfsync /tmp/copyback\rstat /tmp/copyback\r")
            commands += (b"write /tmp/input raw23\rcat /tmp/input > /tmp/input\r"
                         b"cat /tmp/input >> /tmp/input\rcat /tmp/not-here > /tmp/input\rcat /tmp/input\r"
                         b"ls /tmp/input > /tmp/listing\rcat /tmp/listing\r")
            commands += b"mkdir /tmp/many\r"
            commands += b"".join(f"write /tmp/many/file{i:02} x\r".encode() for i in range(70))
            commands += b"ls /tmp/many > /tmp/entries\recho begin-entries\rcat /tmp/entries\recho end-entries\r"
            commands += (b"hello capture-first > /tmp/execout\rhello capture-last >> /tmp/execout\r"
                         b"echo start-capture\rcat /tmp/execout\recho end-capture\r"
                         b"write /tmp/bad-elf bogus\r/tmp/bad-elf > /tmp/execout\rcat /tmp/execout\r")
            # 单独验证 execve 替换映像后保留带空格的参数，并验证失败后仍能继续运行。
            commands += b'hello first "two words"\r/tmp/' + b'x' * 255 + b'\recho after-exec\rpoweroff\r'
            tail, _ = vm.communicate(commands, timeout=deadline - time.monotonic())
            output.extend(tail)
            prompt = output.index(b"root@minios")
            entries = re.search(rb"\nbegin-entries\r*\n(.*?)\nend-entries\r*\n", tail, re.S)
            if not entries or sorted(re.findall(rb"file\d\d", entries[1])) != [f"file{i:02}".encode() for i in range(70)]:
                raise RuntimeError("ls 分批枚举遗漏或重复")
            captured = re.search(rb"\nstart-capture\r*\n(.*?)\nend-capture\r*\n", tail, re.S)
            if not captured:
                raise RuntimeError("无法定位重定向内容")
            for arg in (b"capture-first", b"capture-last"):
                line = b"argv[1] = '" + arg + b"'"
                if line not in captured[1] or tail.count(line) != 2:
                    raise RuntimeError("外部命令重定向、追加或 exec 失败回滚错误")
            expected = (b"usage: head", b"invalid or overlong path")
            if any(marker not in tail for marker in expected):
                raise RuntimeError("参数或路径失败没有按约定返回")
            if not re.search(rb"\nmove-check\r*\n", tail):
                raise RuntimeError("write、mv、cat 链路失败")
            if not re.search(rb"\nraw23raw23\r*\n", tail):
                raise RuntimeError("cat 重定向、追加或读取失败时的保护失效")
            if not re.search(rb"\n/tmp/input\r*\n", tail):
                raise RuntimeError("ls 普通文件重定向失败")
            if b"[timer] tick #" in output[prompt:]:
                raise RuntimeError("时钟中断日志侵入 Shell 会话")
            if b"argv[2] = 'two words'" not in output:
                raise RuntimeError("execve 参数传递失败")
            if b"not a valid RISC-V ELF64" not in output or not re.search(rb"\nafter-exec\r*\n", output):
                raise RuntimeError("无效 ELF 的失败路径异常")
            if len(re.findall(rb"\nsmall-copy\r*\n", tail)) != 2:
                raise RuntimeError("cp 覆盖或 mv 跨文件系统复制失败")
            if tail.count(b"fsync:") != 1 or b"fsync: cannot open '/tmp/copyback'" not in tail:
                raise RuntimeError("fsync 对存在或缺失文件的处理错误")
            if b"cannot stat '/tmp/copyback'" not in tail:
                raise RuntimeError("fsync 意外重建已删除的文件")
            guard_markers = (b"rm: cannot remove '/tmp/guarddir'", b"source '/tmp/guarddir' is not a regular file",
                             b"cannot stat '/tmp/guardfile'")
            if any(marker not in tail for marker in guard_markers):
                raise RuntimeError("目录删除或 cp/mv 源类型检查失败")
            if not re.search(rb"\nguard-child\r*\n", tail):
                raise RuntimeError("rm 误删了目录子文件")
            if not re.search(rb"\nguard-target\r*\n", tail):
                raise RuntimeError("cp 失败破坏了原目标文件")
            if not re.search(rb"\nq;ok\r*\n", output) or b"invalid command" not in output:
                raise RuntimeError("分号引号或缺失重定向目标检查失败")
            if not re.search(rb"\nlong-ok\r*\n", output):
                raise RuntimeError("255 字节长名称读写失败")
            if vm.returncode or b"[KERNEL PANIC]" in output or not re.search(rb"\nuart-ok\r*\n", output):
                raise RuntimeError(f"串口命令未通过，QEMU 退出码 {vm.returncode}")
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            vm.kill()
            output.extend(vm.communicate()[0])
            print(output.decode(errors="replace"))
            sys.exit(f"[FAIL] {error}")
    print("[OK] Shell prompt, echo uart-ok, long filename, execve argv, invalid ELF, poweroff")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "disk.img"
        create_disk(disk)
        exercise(qemu_command(Path(sys.argv[1]), disk))
