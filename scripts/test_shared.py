"""针对两端共用的代码编译本地主机驱动，不启动内核。"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


MINIOS_TEST_PATH_DRIVER_SOURCE = r"""
#include <abi/path.hpp>
#include <abi/limits.hpp>
#include <cstdio>
#include <cstdlib>

int main(int argc, char** argv) {
    if (argc != 4) { return 2; }
    char out[abi::MINIOS_ABI_FILE_PATH_BYTES]{'!'};
    const auto capacity = std::strtoull(argv[3], nullptr, 10);
    const auto ok = paths::normalize(argv[1], argv[2], out, capacity);
    std::printf("%d/%s", ok, out);
}
"""


def compile_driver(directory, name, driver):
    binary = Path(directory) / name
    command = [os.environ.get("HOST_CXX", "c++"), "-std=c++20", "-Wall", "-Wextra", "-Werror",
               "-Ishared/include", f"shared/src/{name}.cpp", "-x", "c++", "-", "-o", binary]
    subprocess.run(command, input=driver, text=True, check=True, cwd=Path(__file__).resolve().parents[1])
    return binary


class PathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        storage = tempfile.TemporaryDirectory()
        cls.addClassCleanup(storage.cleanup)
        cls.driver = compile_driver(storage.name, "path", MINIOS_TEST_PATH_DRIVER_SOURCE)

    def normalize(self, cwd, path, capacity=4096):
        return subprocess.check_output([self.driver, cwd, path, str(capacity)], text=True)

    def test_zero_capacity_does_not_touch_output(self):
        self.assertEqual(self.normalize("/", "a", 0), "0/!")
        self.assertEqual(self.normalize("/", "a", 1), "0/")

    def test_normalization_and_invalid_cwd(self):
        self.assertEqual(self.normalize("/a/b", ".././c//d"), "1//a/c/d")
        self.assertEqual(self.normalize("/", "/../../etc"), "1//etc")
        self.assertEqual(self.normalize("relative", "file"), "0/")
        self.assertEqual(self.normalize("/", "a"*256), "0/")
