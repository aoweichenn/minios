"""只使用临时目录和稀疏文件，不接触已有虚拟机。"""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest


class UtmTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bundle = Path(tmp.name) / "guest.utm"
        self.kernel = Path(tmp.name) / "guest.elf"
        self.kernel.write_bytes(b"kernel")

    def build(self, **overrides):
        env = dict(os.environ, DISK_GB="1", RAM_MB="512", CPU_CORES="3")
        env.update(overrides)
        tool = Path(__file__).with_name("make_utm.py")
        args = [sys.executable, tool, self.bundle, "--kernel", self.kernel]
        return subprocess.run(args, env=env, capture_output=True, timeout=10)

    def test_bundle_and_overwrite(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        config = plistlib.loads((self.bundle / "config.plist").read_bytes())
        self.assertEqual(config["System"]["CPUCount"], 3)
        self.assertEqual(config["System"]["MemorySize"], 512)
        data = self.bundle / "Data"
        self.assertEqual((data / "kernel.elf").read_bytes(), b"kernel")
        disk = data / "disk.img"
        self.assertEqual(disk.stat().st_size, 1 << 30)
        disk.write_bytes(b"keep")
        self.assertNotEqual(self.build().returncode, 0)
        self.assertEqual(disk.read_bytes(), b"keep")

    def test_invalid_parameters_leave_no_bundle(self):
        for name in ("DISK_GB", "CPU_CORES", "RAM_MB"):
            with self.subTest(name=name):
                self.assertNotEqual(self.build(**{name: "0"}).returncode, 0)
                self.assertFalse(self.bundle.exists())

    def test_failed_creation_cleans_only_its_own_output(self):
        self.assertNotEqual(self.build(DISK_GB=str(1 << 70)).returncode, 0)
        self.assertFalse(self.bundle.exists())
