"""测试宿主机的验收逻辑。通过替身模拟 QEMU 失败和重启。"""

import io
import os
import py_compile
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import qemu_test as runner
from check_constants import MINIOS_TEST_CONSTANT_NAME_PATTERN, source_names
from disk import MINIOS_TEST_DISK_DEFAULT_MIB, MINIOS_TEST_DISK_MIB_BYTES, create_disk


class TestConstantNames(unittest.TestCase):
    def test_project_and_fields(self):
        for name in ("MINIOS_MM_PAGE_SIZE_BYTES", "MINIOS_ARCH_SBI_GET_SPEC_VERSION_FID"):
            self.assertIsNotNone(MINIOS_TEST_CONSTANT_NAME_PATTERN.fullmatch(name))
        for name in ("OTHER_MM_PAGE_SIZE_BYTES", "MINIOS_MM_PAGE_BYTES", "MINIOS_MM_PAGE__BYTES",
                     "MINIOS_MM_Page_SIZE_BYTES", "oldConstant"):
            self.assertIsNone(MINIOS_TEST_CONSTANT_NAME_PATTERN.fullmatch(name))

    def test_cpp_declarations(self):
        source = """// constexpr u32 ignored = 1;
constexpr auto size() { return 0; }
static constexpr u64 bad[] = {1, 2};
enum class State : u8 { First = 0, Second };
const FileOps ops = {};
void run() {
    const auto count = size();
    constexpr const char* label = "constexpr auto fake = 1;";
}
extern const u8 _binary_user_hello_start[];
"""
        self.assertEqual(sorted(source_names(Path("sample.hpp"), source)),
                         [(3, "bad"), (4, "First"), (4, "Second"), (5, "ops"), (8, "label")])

    def test_shared_and_build_constants(self):
        examples = {
            "start.S": ("#define CALL(x) x\n#define LIMIT 64\n.equ STACK, 4096", [(2, "LIMIT"), (3, "STACK")]),
            "kernel.ld": ("BASE = 42;\n__kernel_end = .;", [(1, "BASE")]),
            "Makefile": ("MEM ?= 4G\nCXXFLAGS += -DOLD_FLAG=1", [(2, "OLD_FLAG")]),
            "config.py": ("LEFT, RIGHT = 1, 2\ndef f():\n    value = 3", [(1, "LEFT"), (1, "RIGHT")]),
        }
        for file, (source, expected) in examples.items():
            with self.subTest(file=file):
                self.assertEqual(list(source_names(Path(file), source)), expected)


class TestRunner(unittest.TestCase):
    def test_memory_argument(self):
        for memory in ("", "128M", "8G"):
            with self.subTest(memory=memory), patch.dict(os.environ, MEM=memory):
                command = runner.qemu_command("kernel.elf", "test.img")
                self.assertEqual(command[command.index("-m") + 1], memory or "4G")

    def setUp(self):
        self.output = io.StringIO()
        capture = redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def test_make_image_paths(self):
        # 直接读取 Make 展开后的值，避免立即展开时 BUILD_DIR 尚未赋值。
        env = {k: v for k, v in os.environ.items()
               if k not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "BUILD_DIR", "INTERACTIVE"}}
        for directory in ("build", "build/sandbox"):
            options = [] if directory == "build" else [f"BUILD_DIR={directory}"]
            output = subprocess.check_output([
                "make", "-s", "--no-print-directory", "--eval",
                "show-images:;@echo $(RUN_IMG) $(SHELL_IMG)", "show-images", *options,
            ], cwd=Path(__file__).resolve().parents[1], env=env, text=True)
            expected = [f"{directory}/run-{runner.MINIOS_TEST_COURSE_LESSON_ID:02}.img"]
            if runner.MINIOS_TEST_COURSE_LESSON_ID >= 9:
                expected.append(f"{directory}/disk-{runner.MINIOS_TEST_COURSE_LESSON_ID:02}.img")
            self.assertEqual(output.split(), expected)

    def test_sparse_disk_preserves_existing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.img"
            create_disk(disk, 128)
            self.assertEqual(disk.stat().st_size, 128 * MINIOS_TEST_DISK_MIB_BYTES)
            disk.write_bytes(b"saved")
            with self.assertRaises(FileExistsError):
                create_disk(disk, 128)
            self.assertEqual(disk.read_bytes(), b"saved")

    def test_same_second_lesson_switch(self):
        # 两个分支的 lesson.py 字节数相同，Git 也可能在同一秒更新文件。
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "lesson.py"
            for number in (0, 1):
                profile.write_text(
                    f"MINIOS_TEST_COURSE_LESSON_ID = {number}\nMINIOS_TEST_COURSE_EXTRA_CHECKS = ()\n"
                )
                os.utime(profile, (1_700_000_000, 1_700_000_000))
                if number == 0:
                    py_compile.compile(str(profile), doraise=True,
                                       invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            self.assertEqual(runner.load_lesson(profile), (1, ()))

    def test_literal_regex_and_missing_output(self):
        checks = [("[ok]", "literal"), (re.compile(r"ticks=\d+"), "regex")]
        self.assertTrue(runner.verify("[ok] ticks=5", checks))
        self.assertFalse(runner.verify("ok ticks=5", checks))
        self.assertFalse(runner.verify("[ok] ticks=?", checks))
        self.assertFalse(runner.verify("[ok] ticks=5 [KERNEL PANIC]", checks))

    @patch("qemu_test.subprocess.run")
    def test_nonzero_exit_overrides_success_message(self, command):
        command.return_value = subprocess.CompletedProcess([], 1, b"OK")
        self.assertFalse(runner.boot(["qemu"], 1, [("OK", "boot")]))

    @patch("qemu_test.subprocess.run")
    def test_timeout_keeps_partial_serial_log(self, command):
        command.side_effect = subprocess.TimeoutExpired([], 1, output=b"booting")
        self.assertFalse(runner.boot(["qemu"], 1, []))
        self.assertIn("booting", self.output.getvalue())

    @patch("qemu_test.MINIOS_TEST_COURSE_LESSON_ID", 6)
    @patch("qemu_test.import_module")
    @patch("qemu_test.subprocess.run")
    def test_reboot_shares_one_temporary_disk(self, command, load):
        load.return_value = SimpleNamespace(
            MINIOS_TEST_PHASE_BOOT_CHECKS=[("write", "boot 1")],
            MINIOS_TEST_PHASE_REBOOT_CHECKS=[("read", "boot 2")],
        )
        disks = []

        def fake_boot(args, **kwargs):
            drive = args[args.index("-drive") + 1]
            disk = Path(drive.split(",")[0].removeprefix("file="))
            self.assertTrue(disk.is_file())
            disks.append(disk)
            if "virtio-blk-pci,drive=hd0" in args:
                self.assertNotEqual(disk, disks[0])
                output = (b"Found VirtIO-PCI 1.0\n[phase6] VirtIO block reset and readback: PASS\n"
                          b"All Phases 0..9 self-checks PASSED!")
                return subprocess.CompletedProcess(args, 0, output)
            if len(disks) == 1:
                size_mib = int(os.getenv("DISK_MIB") or MINIOS_TEST_DISK_DEFAULT_MIB)
                self.assertEqual(disk.stat().st_size, size_mib * MINIOS_TEST_DISK_MIB_BYTES)
                disk.write_bytes(b"read")
                return subprocess.CompletedProcess(args, 0, b"write")
            return subprocess.CompletedProcess(args, 0, disk.read_bytes())

        command.side_effect = fake_boot
        self.assertTrue(runner.run("kernel.elf", 1, [6]))
        self.assertEqual(len(disks), 3)
        self.assertEqual(disks[0], disks[2])
        self.assertNotEqual(disks[0], disks[1])
        self.assertFalse(any(disk.exists() for disk in disks))

    @patch("qemu_test.MINIOS_TEST_COURSE_LESSON_ID", 7)
    def test_devices_match_kernel_even_for_early_phases(self):
        command = runner.qemu_command("kernel.elf", "test.img")
        self.assertEqual(command[command.index("-smp") + 1], "4")
        self.assertIn("-netdev", command)
        self.assertIn("-drive", command)

    def test_backtrace_uses_half_open_text_range(self):
        from test_phase1 import frame_in_text

        text = "  .text   : 0xffffffc080200000 .. 0xffffffc080211000\n"
        self.assertTrue(frame_in_text(0, text + "  #0: ra=0xffffffc080210b3e fp=0x0100"))
        self.assertFalse(frame_in_text(0, text + "  #0: ra=0xffffffc080211000 fp=0x0100"))
        self.assertFalse(frame_in_text(0, text + "  #0: ra=0xffffffc0801ffffe fp=0x0100"))
