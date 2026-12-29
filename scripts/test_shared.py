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
    if (argc != 4 && argc != 5) { return 2; }
    char out[abi::MINIOS_ABI_FILE_PATH_BYTES]{'!'};
    const auto capacity = std::strtoull(argv[3], nullptr, 10);
    const auto resolve = argc == 5 ? paths::absolute : paths::normalize;
    const auto ok = resolve(argv[1], argv[2], out, capacity);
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

    def test_vfs_path_retains_components_and_rejects_truncation(self):
        def absolute(cwd, path, capacity=4096):
            return subprocess.check_output([self.driver, cwd, path, str(capacity), "raw"], text=True)

        self.assertEqual(absolute("/tmp", "missing/../x/."), "1//tmp/missing/../x/.")
        self.assertEqual(absolute("/tmp", "/dir/x/"), "1//dir/x/")
        self.assertEqual(absolute("/", "./file"), "1//./file")
        self.assertEqual(absolute("/tmp", ""), "1//tmp")
        self.assertEqual(absolute("/", "x" * 256 + "/.."), "0/")
        self.assertEqual(absolute("/tmp", "x", 1), "0/")
        self.assertEqual(absolute("/", "/", 0), "0/!")
        largest = "x/" * 2047
        self.assertEqual(absolute("/", largest), "1//" + largest)
        self.assertEqual(absolute("/", largest + "x"), "0/")

    def test_normalization_and_invalid_cwd(self):
        self.assertEqual(self.normalize("/a/b", ".././c//d"), "1//a/c/d")
        self.assertEqual(self.normalize("/", "/../../etc"), "1//etc")
        self.assertEqual(self.normalize("relative", "file"), "0/")
        self.assertEqual(self.normalize("/", "a"*256), "0/")


MINIOS_TEST_COMMAND_DRIVER_SOURCE = r"""
#include <abi/command.hpp>
#include <abi/number.hpp>
#include <cstdio>

int main(int argc, char** argv) {
    if (argc != 3) {return 2;}
    if (argv[1][0] == 'n') {
        std::printf("%d", numbers::parse_uint(argv[2], -1));
        return 0;
    }
    if (argv[1][0] == 'i') {
        uint32_t address = 7;
        const auto valid = numbers::parse_ipv4(argv[2], address);
        std::printf("%d/%u", valid, address);
        return 0;
    }
    command::Reader reader(argv[2]);
    command::ParsedCmd cmd;
    for (;;) {
        const auto status = reader.next(cmd);
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_END) {return 0;}
        if (status == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_INVALID) {
            std::puts("invalid");
            return 0;
        }
        for (int32_t i=0; i<cmd.argc; ++i) {std::printf("[%s]",cmd.argv[i]);}
        if (cmd.redir_path) {
            const auto append = cmd.redirect == command::Redirect::MINIOS_ABI_COMMAND_REDIRECT_APPEND;
            std::printf("%s%s",append ? ">>" : ">",cmd.redir_path);
        }
        std::puts("");
    }
}
"""


class CommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        storage = tempfile.TemporaryDirectory()
        cls.addClassCleanup(storage.cleanup)
        cls.driver = compile_driver(storage.name, "command", MINIOS_TEST_COMMAND_DRIVER_SOURCE)

    def read(self, text, mode="command"):
        return subprocess.check_output([self.driver, mode, text], text=True, timeout=3).rstrip("\n")

    def test_arguments_and_delimiters(self):
        self.assertEqual(self.read(" ; echo 'a;b' \"\">out;cat out;;"), "[echo][a;b][]>out\n[cat][out]")
        self.assertEqual(self.read('echo a" b"c>>"x y"'), "[echo][a bc]>>x y")
        self.assertEqual(self.read('echo ">"'), "[echo][>]")

    def test_invalid_input_has_no_partial_command(self):
        for text in ("echo '", 'echo >""', "echo >", "echo >x >y", "echo >>>foo", "> foo", "echo >; true"):
            with self.subTest(text=text):
                self.assertEqual(self.read(text), "invalid")

    def test_argument_limit(self):
        self.assertEqual(self.read("a "*128), "[a]"*128)
        self.assertEqual(self.read("a "*129), "invalid")

    def test_integer_and_ipv4_boundaries(self):
        self.assertEqual(self.read("2147483647", "number"), "2147483647")
        for item in ("", "0", "-1", "15z", "2147483648", "9"*100):
            self.assertEqual(self.read(item, "number"), "-1")
        self.assertEqual(self.read("127.0.0.1", "ip"), "1/2130706433")
        for item in ("", "1.2.3", "0.0.0.256", "1..2.3", "1.2.3.4.5"):
            self.assertEqual(self.read(item, "ip"), "0/7")
