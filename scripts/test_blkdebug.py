#!/usr/bin/env python3
"""Inject errors below VirtIO and cross-check QMP events, guest status and disk contents."""

import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command

MINIOS_TEST_BLKDEBUG_BLOCK_BYTES = 4096
MINIOS_TEST_BLKDEBUG_SECTOR_BYTES = 512
MINIOS_TEST_BLKDEBUG_TIMEOUT_SECONDS = 45


def boot(command):
    # Use a private socket pair so no monitor ports or paths escape this run.
    monitor, endpoint = socket.socketpair()
    with monitor, endpoint, tempfile.TemporaryFile() as serial:
        monitor.settimeout(MINIOS_TEST_BLKDEBUG_TIMEOUT_SECONDS)
        command.extend(["-S", "-no-shutdown", "-chardev", f"socket,id=labqmp,fd={endpoint.fileno()}",
                        "-mon", "chardev=labqmp,mode=control"])
        stats = None
        errors = []
        with subprocess.Popen(command, pass_fds=(endpoint.fileno(),), stdout=serial,
                              stderr=subprocess.STDOUT) as vm:
            endpoint.close()
            try:
                monitor.sendall(b'{"execute":"qmp_capabilities"}\n{"execute":"cont"}\n')
                with monitor.makefile("rb") as messages:
                    for line in messages:
                        msg = json.loads(line)
                        if "error" in msg:
                            raise RuntimeError(f"QMP 请求失败：{msg['error']}")
                        if msg.get("event") == "BLOCK_IO_ERROR":
                            errors.append((msg["data"]["operation"], msg["data"]["action"]))
                        if msg.get("event") == "SHUTDOWN":
                            # QMP may coalesce repeated BLOCK_IO_ERROR events.
                            # The device counters count every failed request.
                            monitor.sendall(b'{"execute":"query-blockstats","id":"stats"}\n')
                        if msg.get("id") == "stats":
                            stats = next(d["stats"] for d in msg["return"] if d["device"] == "hd0")
                            monitor.sendall(b'{"execute":"quit"}\n')
                            break
                vm.wait(timeout=MINIOS_TEST_BLKDEBUG_TIMEOUT_SECONDS)
            finally:
                if vm.poll() is None:
                    vm.kill()
                    vm.wait()
        serial.seek(0)
        text = serial.read().decode(errors="replace").replace("\r", "")
        if vm.returncode or "PANIC" in text or stats is None:
            raise RuntimeError(f"虚拟机启动或自检失败\n{text[-1200:]}")
    return text, errors, (stats["failed_rd_operations"], stats["failed_wr_operations"])


def run_case(kernel, operation, once, count, status, expected_byte):
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "media.img"
        create_disk(disk, size_mib=128)
        offset = disk.stat().st_size - MINIOS_TEST_BLKDEBUG_BLOCK_BYTES
        with disk.open("r+b") as image:
            image.seek(offset)
            image.write(b"\xa5" * MINIOS_TEST_BLKDEBUG_BLOCK_BYTES)
        command = qemu_command(kernel, disk)
        command[command.index("-m") + 1] = "128M"
        command[command.index("-smp") + 1] = "1"
        if operation:
            config = Path(directory) / "blkdebug.conf"
            config.write_text(f'[inject-error]\nevent = "{operation}_aio"\niotype = "{operation}"\nerrno = "5"\n'
                              f'sector = "{offset // MINIOS_TEST_BLKDEBUG_SECTOR_BYTES}"\n'
                              f'once = "{"on" if once else "off"}"\n')
            drive = command.index("-drive") + 1
            command[drive] = (f"file=blkdebug:{config}:{disk},if=none,format=raw,id=hd0,"
                              "rerror=report,werror=report")
        text, errors, counters = boot(command)
        expected = (count, 0) if operation == "read" else (0, count)
        if counters != expected or set(errors) != ({(operation, "report")} if count else set()):
            raise RuntimeError(f"块设备错误记录不匹配：{errors}，读写失败数 {counters}，预期 {expected}")
        if f"[blkdebug] {status}\n" not in text:
            raise RuntimeError(f"来宾结果不匹配：{text[-600:]}")
        with disk.open("rb") as image:
            image.seek(offset)
            if image.read() != bytes([expected_byte]) * MINIOS_TEST_BLKDEBUG_BLOCK_BYTES:
                raise RuntimeError("宿主镜像末块内容异常")
        print(f"[OK] {operation or 'control'} once={once} errors={count}: {status}")


def main(kernel):
    run_case(kernel, None, False, 0, "read and write succeeded", 0x5a)
    run_case(kernel, "read", True, 1, "read and write succeeded", 0x5a)
    run_case(kernel, "read", False, 2, "read failed, buffer unchanged", 0xa5)
    run_case(kernel, "write", True, 1, "write failed, original intact", 0xa5)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
