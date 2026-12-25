"""测试宿主机的验收逻辑。通过替身模拟 QEMU 失败和重启。"""

import io
import re
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import qemu_test as runner


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        capture = redirect_stdout(self.output)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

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

    @patch("qemu_test.LESSON", 6)
    @patch("qemu_test.import_module")
    @patch("qemu_test.subprocess.run")
    def test_reboot_shares_one_temporary_disk(self, command, load):
        load.return_value = SimpleNamespace(CHECKS=[("write", "boot 1")], REBOOT_CHECKS=[("read", "boot 2")])
        disks = []

        def fake_boot(args, **kwargs):
            drive = args[args.index("-drive") + 1]
            disk = Path(drive.split(",")[0].removeprefix("file="))
            self.assertTrue(disk.is_file())
            disks.append(disk)
            if len(disks) == 1:
                self.assertEqual(disk.stat().st_size, 4 * 1024 * 1024)
                disk.write_bytes(b"read")
                return subprocess.CompletedProcess(args, 0, b"write")
            return subprocess.CompletedProcess(args, 0, disk.read_bytes())

        command.side_effect = fake_boot
        self.assertTrue(runner.run("kernel.elf", 1, [6]))
        self.assertEqual(len(disks), 2)
        self.assertEqual(disks[0], disks[1])
        self.assertFalse(disks[0].exists())

    @patch("qemu_test.LESSON", 7)
    def test_devices_match_kernel_even_for_early_phases(self):
        command = runner.qemu_command("kernel.elf", "test.img")
        self.assertEqual(command[command.index("-smp") + 1], "4")
        self.assertIn("-netdev", command)
        self.assertIn("-drive", command)
