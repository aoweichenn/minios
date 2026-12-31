#!/ usr / bin / env python3
"""用同一份静态 ELF 分别启动 Linux 和第 20 课，逐个比较标准输出和退出状态。"""

import argparse
import gzip
import hashlib
import os
import re
import subprocess
import tempfile
from pathlib import Path

from disk import create_disk
from ipv6_peer import Peer
from prepare_linux import MINIOS_TEST_LINUX_PACKAGE_MODULES
from qemu_test import qemu_command


MINIOS_TEST_LINUX_CASE_LIST = (
    ("raw", "/raw", "raw-rv64", 37),
    ("musl", "/musl", "static-musl", 0),
    ("exit_group", "/musl exit-group", "exit-group", 23),
    ("echo", "/busybox echo busybox-echo", "busybox-echo", 0),
    ("cat", "/busybox cat /tmp/abi/input", "busybox-cat", 0),
    ("ls", "/busybox ls -1 --color=never /tmp/abi", "input", 0),
    ("paths", "/musl paths", "paths-ok", 0),
    ("mmap", "/musl mmap", "mmap-ok", 0),
    ("symlinks", "/musl symlinks", "symlinks-ok", 0),
    ("permissions", "/musl permissions", "permissions-ok", 0),
    ("timestamps", "/musl timestamps", "timestamps-ok", 0),
    ("capabilities", "/musl capabilities", "capabilities-ok", 0),
    ("xattr", "/musl xattr", "xattr-ok", 0),
    ("filecaps", "/musl filecaps", "filecaps-ok", 0),
    ("procinfo", "/musl procinfo", "procinfo-ok", 0),
    ("securebits", "/musl securebits", "securebits-ok", 0),
    ("userns", "/musl userns", "userns-ok", 0),
    ("sysvipc", "/musl sysvipc", "sysvipc-ok", 0),
    ("dynamic", "/musl dynamic", "dyn-ok\ndynamic-ok", 0),
    ("compile", "/musl compile", "guest-c-ok\ncompile-ok", 0),
    ("tty", "/musl tty", "tty-ok", 0),
    ("ipv6", "/musl ipv6", "ipv6-ok", 0),
    ("pipes", "/musl pipes", "pipe-ok", 0),
    ("faults", "/musl faults", "faults-ok", 0),
    ("short", "/musl short", "short-ok", 0),
    ("bulk", "/musl bulk", "bulk-ok", 0),
    ("records", "/musl records", "records-ok", 0),
    ("http", "/musl http", "http-ok", 0),
    ("tail", "/musl tail", "tail-ok", 0),
    ("routes", "/musl routes", "routes-ok", 0),
    ("rename", "/musl rename", "rename-ok", 0),
    ("signals","/musl signals","signals-ok",0),
    ("realtime","/musl realtime","realtime-ok",0),
    ("jobs","/musl jobs","jobs-ok",0),
    ("orphan","/musl orphan","orphan-ok",0),
    ("execleader","/musl execleader","exec-ok",0),
    ("execworker","/musl execworker","exec-ok",0),
    ("threadfork","/musl threadfork","threadfork-ok",0),
    ("spread", "/musl spread", "spread-ok", 0),
    ("recycle", "/musl recycle", "recycle-ok", 0),
    ("sh", "/busybox sh -c 'echo busybox-shell'", "busybox-shell", 0),
    ("pipeline", "/busybox sh -c 'exec 2>/tmp/err; /bin/cat /tmp/colors | /bin/grep red | /bin/wc -l > /tmp/count && test ! -s /tmp/err && /bin/cat /tmp/count'", "2", 0),
    ("sqlite", "/sqlite", "sqlite-ok", 0),
)


MINIOS_TEST_LINUX_TCC_FILE_MAP = (
    ("usr/bin/tcc", "linux_tcc_bin", 0o100755),
    ("usr/lib/libtcc.so", "linux_tcc_lib", 0o100755),
    ("usr/lib/libtcc1.a", "linux_tcc_lib1", 0o100644),
    ("usr/lib/libc.a", "linux_tcc_libc", 0o100644),
    ("usr/lib/crt1.o", "linux_tcc_crt1", 0o100644),
    ("usr/lib/crti.o", "linux_tcc_crti", 0o100644),
    ("usr/lib/crtn.o", "linux_tcc_crtn", 0o100644),
    ("usr/include/unistd.h", "linux_tcc_unistd_h", 0o100644),
    ("usr/include/string.h", "linux_tcc_string_h", 0o100644),
    ("usr/include/strings.h", "linux_tcc_strings_h", 0o100644),
    ("usr/include/features.h", "linux_tcc_features_h", 0o100644),
    ("usr/include/bits/alltypes.h", "linux_tcc_alltypes_h", 0o100644),
    ("usr/include/bits/posix.h", "linux_tcc_posix_h", 0o100644),
)


def initramfs(programs, dynamic_files, tool_files):
#newc 的每个头部含 13 个定长十六进制字段。文件名和载荷分别对齐至 4 字节。
    archive = bytearray()

    def entry(name, mode, data=b"", major=0, minor=0):
        fields = (len(archive) + 1, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0)
        archive.extend(("070701" + "".join(f"{value:08x}" for value in fields) + name + "\0").encode())
        archive.extend(bytes(-len(archive) % 4))
        archive.extend(data)
        archive.extend(bytes(-len(archive) % 4))

    script = ["#!/busybox sh", "export PATH=/"]
    for module in ("virtio_ring", "virtio", "virtio_mmio", "failover", "net_failover", "virtio_net", "overlay"):
        script.append(f"/busybox insmod /lib/modules/{module}.ko")
    script.extend(["/busybox mount -t proc proc /proc", "/busybox mount -t sysfs sys /sys",
                   "echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad",
                   "echo 0 > /proc/sys/net/ipv6/conf/eth0/accept_dad",
                   "/busybox ip link set lo up", "/busybox ip link set eth0 up",
                   "/busybox ip -6 addr add fd00::1/64 dev eth0", "/busybox sleep 3",
                   "/busybox mount -t devpts devpts /dev/pts"])
    for name, command, _, _ in MINIOS_TEST_LINUX_CASE_LIST:
        script.extend([f"echo '[abi] begin {name}'", command, 'echo "[abi] exit $?"'])
        if name == "tail":
            script.append("/bin/cat /tmp/abi/tail-report")
    script.append("/busybox poweroff -f")
    for path in ("dev", "dev/pts", "proc", "sys", "tmp", "tmp/abi", "mnt", "usr", "usr/bin", "usr/lib",
                 "usr/include", "usr/include/bits"):
        entry(path, 0o040755)
    entry("dev/console", 0o020600, major=5, minor=1)
    entry("dev/tty", 0o020666, major=5, minor=0)
    entry("dev/ptmx", 0o020666, major=5, minor=2)
    entry("dev/null", 0o020666, major=1, minor=3)
    entry("dev/zero", 0o020666, major=1, minor=5)
    entry("dev/urandom", 0o020666, major=1, minor=9)
    entry("dev/random", 0o020666, major=1, minor=8)
    entry("bin", 0o040755)
    entry("lib", 0o040755)
    entry("lib/modules", 0o040755)
    entry("lib/libc.musl-riscv64.so.1", 0o120777, b"ld-musl-riscv64.so.1")
    for applet in ("cat", "grep", "wc"):
        entry(f"bin/{applet}", 0o120777, b"/busybox")
    entry("tmp/colors", 0o100644, b"red\nblue\nred\n")
    entry("tmp/linux-sample", 0o100644)
    entry("tmp/abi/input", 0o100644, b"busybox-cat\n")
    entry("init", 0o100755, ("\n".join(script) + "\n").encode())
    for name, path in programs.items():
        entry(name, 0o100755, path.read_bytes())
    for name, path in dynamic_files.items():
        entry(name, 0o100755, path.read_bytes())
    for name, (path, mode) in tool_files.items():
        entry(name, mode, path.read_bytes())
    entry("TRAILER!!!", 0)
    return archive


def check_pipe_samples(text, log):
    samples = {}
    for line in text.splitlines():
        if line.startswith("[abi-perf] "):
            _, key, *fields = line.split()
            samples[key] = {k: int(v) for k, v in (field.split("=") for field in fields)}
    for name, allocations, writes in (("short", 1, 1), ("bulk", 1, 2048),
                                      ("records", 8, 2 * 48 * 5), ("pipeline", 2, 3)):
        sample = samples.get(name, {})
        if (sample.get("allocations"), sample.get("all_writes")) != (allocations, writes):
            raise RuntimeError(f"{name} 暂存分配或全部管道提交次数异常 {sample}，见 {log}")
        if not 1 <= sample["pages"] <= min(allocations, 2):
            raise RuntimeError(f"{name} 在用暂存页峰值异常 {sample}，见 {log}")
#records 每种尺寸有 2 × 48 条，最大的是 4097 字节，恰好需要两次后端提交。
    for name, size, writes in (("short", 1024, 1), ("bulk", 8 << 20, 2048),
                               ("records", 2 * 48 * 4097, 2 * 48 * 2), ("pipeline", 13, 1)):
        sample = samples.get(name, {})
        if (sample.get("bytes"), sample.get("writes")) != (size, writes):
            raise RuntimeError(f"{name} 数据量或提交次数异常 {sample}，见 {log}")
        if not 0 < sample["peak"] <= 65536 or not 0 < sample["transfer"] <= sample["total"]:
            raise RuntimeError(f"{name} 峰值或时间异常 {sample}，见 {log}")
        print(f"[measure] {name} {sample}")


def boot(command, log, cpus=None):
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
    except subprocess.TimeoutExpired as error:
        log.write_bytes(error.stdout or b"")
        raise RuntimeError(f"启动超时，见 {log}") from error
    log.write_bytes(result.stdout)
    result.check_returncode()
    text = result.stdout.decode(errors="replace").replace("\r", "")
    if cpus is not None:
        if f"[smp] Online CPUs: {cpus} / {cpus} " not in text or "All Phases 0..9 self-checks PASSED!" not in text:
            raise RuntimeError(f"CPU 数量或关机前自检不匹配，见 {log}")
    if "[KERNEL PANIC]" in text or ": FAIL" in text:
        raise RuntimeError(f"内核异常，见 {log}")
    if cpus is not None:
        check_pipe_samples(text, log)
        spread = re.search(r"^\[sched-perf\] spread calls=(\d+) cpus=(\d+) peak=(\d+)", text, re.M)
        if not spread or int(spread[1]) != 16 * 256:
            raise RuntimeError(f"调度操作计数错误，见 {log}")
        print(spread[0])
    values = re.findall(r"^\[abi\] begin (\w+)\n(.*?)^\[abi\] exit (-?\d+)$", text, re.M | re.S)
    reports = [line for line in text.splitlines() if line.startswith("[tail-perf] ")]
    if len(reports) != 1:
        raise RuntimeError(f"缺少或重复的尾延迟报告 {reports}，见 {log}")
    report = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", reports[0])}
    expected_fast = 32
    expected_requests = 512
    if (report.get("fast_connections"), report.get("requests"), report.get("slow_bytes"), report.get("timeouts")) != (
            expected_fast, expected_requests, 262144, 0):
        raise RuntimeError(f"尾延迟报告字段异常 {report}，见 {log}")
    if not 0 < report.get("p50_us", 0) <= report.get("p99_us", 0) <= report.get("max_us", 0):
        raise RuntimeError(f"尾延迟分位异常 {report}，见 {log}")
    print(reports[0], flush=True)
    if cpus is not None:
        usages = re.findall(r"^\[socket-usage\] tail (.*)$", text, re.M)
        if len(usages) != 1:
            raise RuntimeError(f"缺少或重复的套接字内存样本 {usages}，见 {log}")
        usage = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", usages[0])}
        peak_delta = usage.get("peak", 0) - usage.get("base", -1)
        rx_peak_delta = usage.get("rx_peak", 0) - usage.get("rx_base", -1)
        expected_peak = 2 * (expected_fast + 1) + 1
        if usage.get("active", -1) < usage.get("base", 0) or peak_delta != expected_peak or rx_peak_delta != expected_peak:
            raise RuntimeError(f"套接字内存样本异常 {usage}，见 {log}")
        fixed = peak_delta * usage["socket_bytes"] + rx_peak_delta * usage["ring_bytes"]
        per_connection = usage["socket_bytes"] + usage["ring_bytes"]
        print(f"[measure] tail-memory {usage} peak_delta={peak_delta} fixed_bytes={fixed} "
              f"per_connection_bytes={per_connection}", flush=True)
    return [(name, data, int(status)) for name, data, status in values]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="解包后的 Alpine riscv64 根目录")
    parser.add_argument("--build", type=Path, default=Path("build/linux"))
    args = parser.parse_args()
    root = args.root.resolve()
    build = args.build
    build.mkdir(parents=True, exist_ok=True)
    lib = root / "usr/lib"
    busybox = root / "bin/busybox.static"
    kernel = root / "boot/vmlinuz-lts"
    loader = root / "lib/ld-musl-riscv64.so.1"
    for path in (busybox, kernel, lib / "libc.a", lib / "crt1.o", loader):
        if not path.is_file():
            parser.error(f"缺少 {path}，请参考 docs/linux-abi.md")
    compiler = Path(os.getenv("LLVM_BIN") or "/usr/bin")
    subprocess.run(["make", "--no-print-directory", f"BUILD_DIR={build}", str(build / "linux_raw.elf")], check=True)
    sources = ("hello", "pipe", "http", "process", "fs", "mmap", "tty", "ipv6", "tail", "compile", "sysvipc")
    for source in sources:
        optimization = "-Os" if source in {"ipv6", "fs"} else "-O2"
        subprocess.run([compiler / "clang++", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d",
                        "-std=c++20", "-nostdinc++", "-fno-exceptions", "-fno-rtti", optimization, "--sysroot", root,
                        "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I.", "-c", f"linux-lab/{source}.cpp",
                        "-o", build / f"{source}.o"], check=True)
    subprocess.run([compiler / "ld.lld", "-static", "-o", build / "linux_musl.elf", lib / "crt1.o",
                    lib / "crti.o", *(build / f"{source}.o" for source in sources), lib / "libc.a", lib / "crtn.o"], check=True)
    subprocess.run([compiler / "llvm-strip", "--strip-all", build / "linux_musl.elf"], check=True)
    engine_flags = [compiler / "clang++", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d",
                    "-std=c++20", "-nostdinc++", "-fno-exceptions", "-fno-rtti", "-O2", "--sysroot", str(root),
                    "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I."]
    subprocess.run([*engine_flags, "-fPIC", "-c", "linux-lab/dynlib.cpp", "-o", build / "dynlib.o"], check=True)
    subprocess.run([compiler / "ld.lld", "-shared", "-soname", "libdyn.so", "-o", build / "linux_dyn_lib.so",
                    build / "dynlib.o"], check=True)
    subprocess.run([*engine_flags, "-fPIE", "-c", "linux-lab/dyn.cpp", "-o", build / "dyn.o"], check=True)
    for name, interpreter_path in (("linux_dyn.elf", "/lib/ld-musl-riscv64.so.1"),
                                   ("linux_dyn_missing.elf", "/lib/ld-missing.so")):
        subprocess.run([compiler / "ld.lld", "-pie", f"--dynamic-linker={interpreter_path}",
                        "-o", build / name, lib / "crt1.o", lib / "crti.o", build / "dyn.o",
                        build / "linux_dyn_lib.so", lib / "crtn.o", loader], check=True)
    (build / "linux_ld_musl.so").write_bytes(loader.read_bytes())
    sqlite_root = Path(os.getenv("SQLITE_ROOT") or Path.home() / ".cache/minios/sqlite-amalgamation-3500400")
    sqlite_source = sqlite_root / "sqlite3.c"
    sqlite_header = sqlite_root / "sqlite3.h"
    if not sqlite_source.is_file() or not sqlite_header.is_file():
        parser.error(f"缺少 SQLite amalgamation，请在 {sqlite_root} 运行 make prepare-sqlite")
    subprocess.run([compiler / "clang", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d", "-Os",
                    "--sysroot", str(root), "-I", str(sqlite_root), "-w", "-ffunction-sections", "-fdata-sections",
                    "-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION",
                    "-DSQLITE_OMIT_SHARED_CACHE", "-DSQLITE_DISABLE_LFS", "-DSQLITE_OMIT_DEPRECATED",
                    "-DSQLITE_OMIT_GET_TABLE", "-DSQLITE_OMIT_TRACE", "-DSQLITE_OS_UNIX=1", "-c", str(sqlite_source),
                    "-o", build / "sqlite3.o"], check=True)
    subprocess.run([compiler / "clang++", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d",
                    "-std=c++20", "-nostdinc++", "-fno-exceptions", "-fno-rtti", "-Os", "--sysroot", str(root),
                    "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I.", "-I", str(sqlite_root), "-c",
                    "linux-lab/sqlite_test.cpp", "-o", build / "sqlite_test.o"], check=True)
    subprocess.run([compiler / "ld.lld", "-static", "--gc-sections", "-o", build / "linux_sqlite.elf", lib / "crt1.o",
                    lib / "crti.o", build / "sqlite_test.o", build / "sqlite3.o", lib / "libc.a", lib / "crtn.o"],
                   check=True)
    subprocess.run([compiler / "llvm-strip", "--strip-all", str(build / "linux_sqlite.elf")], check=True)
    tcc_root = Path(os.getenv("TCC_ROOT") or Path.home() / ".cache/minios/rv64-tcc-0.9.27")
    tool_files = {}
    for guest_path, build_name, mode in MINIOS_TEST_LINUX_TCC_FILE_MAP:
        source_path = tcc_root / guest_path
        if not source_path.is_file():
            parser.error(f"缺少 {source_path}，请先运行 make prepare-tcc")
        target_path = build / build_name
        target_path.write_bytes(source_path.read_bytes())
        tool_files[guest_path] = (target_path, mode)
    for module_path in MINIOS_TEST_LINUX_PACKAGE_MODULES:
        source_path = root / module_path
        if not source_path.is_file():
            parser.error(f"缺少 {source_path}，请先运行 make prepare-linux")
        target_path = build / Path(module_path).name
        target_path.write_bytes(gzip.decompress(source_path.read_bytes()))
        tool_files[f"lib/modules/{Path(module_path).stem}"] = (target_path, 0o100644)
    (build / "linux_busybox.elf").write_bytes(busybox.read_bytes())
    programs = {name: build / f"linux_{name}.elf" for name in ("raw", "musl", "busybox")}
    dynamic_files = {
        "dyn": build / "linux_dyn.elf",
        "dyn_missing": build / "linux_dyn_missing.elf",
        "lib/libdyn.so": build / "linux_dyn_lib.so",
        "lib/ld-musl-riscv64.so.1": build / "linux_ld_musl.so",
        "sqlite": build / "linux_sqlite.elf",
    }
    for name, path in programs.items():
        print(f"{name} SHA256 {hashlib.sha256(path.read_bytes()).hexdigest()}", flush=True)
    image = kernel.read_bytes()
    (build / "Image").write_bytes(gzip.decompress(image) if image.startswith(b"\x1f\x8b") else image)
    (build / "initramfs").write_bytes(initramfs(programs, dynamic_files, tool_files))
    with Peer(ipv4=False) as peer:
        linux = boot([os.getenv("QEMU") or "qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-nographic",
                      "-m", "512M", "-kernel", build / "Image", "-initrd", build / "initramfs",
                      "-append", "console=ttyS0 rdinit=/init quiet panic=-1",
                      "-netdev", "user,id=net0,ipv6=off",
                      "-netdev", f"socket,id=net1,udp=127.0.0.1:{peer.port},localaddr=127.0.0.1:0",
                      "-netdev", "hubport,id=hub0,hubid=0",
                      "-netdev", "hubport,id=hub1,hubid=0,netdev=net0",
                      "-netdev", "hubport,id=hub2,hubid=0,netdev=net1",
                      "-device", "virtio-net-device,netdev=hub0"], build / "linux.log")
    expected = [(key, text + "\n", status) for key, _, text, status in MINIOS_TEST_LINUX_CASE_LIST]
    if linux != expected:
        raise RuntimeError(f"Linux 参考输出异常 {linux!r}，见 {build}/linux.log")
    subprocess.run(["make", "--no-print-directory", f"BUILD_DIR={build}", "LINUX_TEST=1", "build"], check=True)
    with tempfile.TemporaryDirectory() as directory:
        for cpus in (1, 4, 8):
            disk = Path(directory) / f"disk-{cpus}.img"
            create_disk(disk)
            command = qemu_command(build / "kernel.elf", disk)
            command[command.index("-smp") + 1] = str(cpus)
            with Peer(ipv4=False) as peer:
                netdev = command.index("-netdev")
                command[netdev:netdev + 4] = [
                    "-netdev", "user,id=net0,ipv6=off",
                    "-netdev", f"socket,id=net1,udp=127.0.0.1:{peer.port},localaddr=127.0.0.1:0",
                    "-netdev", "hubport,id=hub0,hubid=0",
                    "-netdev", "hubport,id=hub1,hubid=0,netdev=net0",
                    "-netdev", "hubport,id=hub2,hubid=0,netdev=net1",
                    "-device", "virtio-net-device,netdev=hub0",
                ]
                log = build / ("minios.log" if cpus == 4 else f"minios-{cpus}.log")
                actual = boot(command, log, cpus)
            if actual != linux:
                raise RuntimeError(f"minios 与 Linux 输出或退出码不同 {actual!r}，见 {log}")
            print(f"[OK] {cpus} CPUs, {len(actual)} Linux ABI cases")
    for key, output, code in actual:
        print(f"[OK] Linux = minios {key} stdout={output!r} exit={code}")


if __name__ == "__main__":
    main()
