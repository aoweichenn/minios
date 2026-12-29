"""独立启动关闭课程自测的内核。只能使用本程序创建的临时磁盘。"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from lesson import MINIOS_TEST_COURSE_LESSON_ID
from qemu_test import qemu_command


def main():
    kernel = Path(sys.argv[1])
    os.environ["MEM"] = "128M"
    with tempfile.TemporaryDirectory(prefix="minios-boot-") as folder:
        disk = Path(folder) / "boot.img"
        if MINIOS_TEST_COURSE_LESSON_ID >= 6:
            from disk import create_disk
            create_disk(disk)
        result = subprocess.run(qemu_command(kernel, disk), capture_output=True, timeout=45)
    output = (result.stdout + result.stderr).decode(errors="replace")
    forbidden = ("[KERNEL PANIC]", "[timer] tick #", "[phase1]", "[phase3]", "[phase4]", "[phase5]", "[phase6]",
                 "[phase7]", "[phase8]", "[phase9]", "[deep-mm]", "[abi] begin", ": PASS")
    required = ("[mm] Sv39 paging enabled", "Startup probes disabled. Shutting down via OpenSBI")
    unexpected = [marker for marker in forbidden if marker in output]
    missing = [marker for marker in required if marker not in output]
    if result.returncode or unexpected or missing:
        print(output)
        sys.exit(f"[FAIL] 启动退出码 {result.returncode}，多出 {unexpected}，缺少 {missing}")
    print("[OK] 128 MiB 启动、页表就绪、未运行课程探针、正常关机")


if __name__ == "__main__":
    main()
