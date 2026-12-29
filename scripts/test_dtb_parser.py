"""在宿主机上运行真正的 DTB 解析器，传入真实缓冲区长度。"""

import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

MINIOS_TEST_DTB_DRIVER_SOURCE = r"""
#include <iostream>
#include <iterator>
#include <vector>

#include <mm/dtb.hpp>



int main() {
    constexpr paddr_t MINIOS_TEST_DTB_PHYSICAL_ADDRESS = 0x81000000;
    const std::vector<u8> bytes(std::istreambuf_iterator<char>(std::cin), {});
    const auto info = mm::dtb::parse({bytes.data(), bytes.size(), MINIOS_TEST_DTB_PHYSICAL_ADDRESS});
    if (info.error != mm::dtb::ParseError::MINIOS_MM_DTB_PARSE_SUCCESS) {
        if (info.memory.ram.size() || info.memory.usable.size()) {
            return 1;
        }
        std::cout << "invalid " << mm::dtb::error_message(info.error) << '\n';
        return 0;
    }
    std::cout << info.cpu_count << ' ' << info.memory.ram.size_bytes() << '\n';
    for (const auto range : info.memory.usable) {
        std::cout << range.start << ' ' << range.end << '\n';
    }
}
"""


class TestDtbParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        include = Path(tmp.name)
        cls.driver = include / "dtb"
        root = Path(__file__).resolve().parents[1]
        compiler = os.getenv("HOST_CXX", "clang++")
        command = [compiler, "-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror",
                   "-Ikernel/include", "kernel/src/mm/memory_map.cpp",
                   "kernel/src/mm/dtb_reader.cpp", "kernel/src/mm/dtb.cpp",
                   "-x", "c++", "-", "-o", cls.driver]
        subprocess.run(command, cwd=root, input=MINIOS_TEST_DTB_DRIVER_SOURCE, text=True, check=True)

    def setUp(self):
        self.names = bytearray()

    @staticmethod
    def aligned(data):
        return data + bytes(-len(data) % 4)

    def node(self, name, contents):
        return struct.pack(">I", 1) + self.aligned(name.encode() + b"\0") + contents + struct.pack(">I", 2)

    def prop(self, name, value):
        offset = len(self.names)
        self.names.extend(name.encode() + b"\0")
        return struct.pack(">III", 3, len(value), offset) + self.aligned(value)

    def blob(self, children, *, cpu=b"cpu\0", size_cells=2, reservations=b"", extra_cpus=b""):
        config = self.prop("#address-cells", struct.pack(">I", 2))
        config += self.prop("#size-cells", struct.pack(">I", size_cells))
        cpu_node = self.node("cpu@0", self.prop("device_type", cpu))
        root = self.node("", config + children + self.node("cpus", cpu_node + extra_cpus))
        nodes = root + struct.pack(">I", 9)
        reserve = reservations + bytes(16)
        start = 40 + len(reserve)
        strings = start + len(nodes)
        total = strings + len(self.names)
        header = struct.pack(">10I", 0xD00DFEED, total, start, strings, 40, 17, 16, 0, len(self.names), len(nodes))
        return header + reserve + nodes + self.names

    def parse(self, blob):
        result = subprocess.run([self.driver], input=blob, stdout=subprocess.PIPE, check=True, timeout=5)
        if result.stdout.startswith(b"invalid "):
            return None
        return [tuple(map(int, row.split())) for row in result.stdout.splitlines()]

    def test_count_cpu_once_after_its_last_property(self):
        ram = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 4096)))
        kind = self.prop("device_type", b"cpu\0")
        disabled = self.prop("status", b"disabled\0")
        for fields in (kind + disabled, disabled + kind):
            extra = self.node("cpu@1", fields) + self.node("cpu@2", kind + kind)
            self.assertEqual(self.parse(self.blob(ram, extra_cpus=extra))[0], (2, 4096))

    def test_header_version_and_alignment(self):
        ram = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 4096)))
        for offset, value in ((20, 16), (24, 18), (16, 41), (8, 57)):
            blob = bytearray(self.blob(ram))
            struct.pack_into(">I", blob, offset, value)
            with self.subTest(offset=offset):
                self.assertIsNone(self.parse(blob))

    def test_only_complete_disabled_string_skips_region(self):
        reg = self.prop("reg", struct.pack(">QQ", 0x80000000, 4096))
        active = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80002000, 4096)))
        for status in (b"disabled\0", b"disabled-test\0", b"disabled", b"disable", b"disabled\0x"):
            with self.subTest(status=status):
                candidate = self.node("memory@80000000", reg + self.prop("status", status))
                rows = self.parse(self.blob(candidate + active))
                expected = 4096 if status == b"disabled\0" else 8192
                self.assertEqual(rows[0], (1, expected))

    def test_multiple_ranges_and_unaligned_reservations(self):
        reg = struct.pack(">4Q", 0x80000000, 0x4000, 0x82000001, 0x2FFF)
        memory = self.node("memory", self.prop("reg", reg))
        firmware = self.node("fw", self.prop("reg", struct.pack(">QQ", 0x80002001, 1)))
        reserved = self.node("reserved-memory", firmware)
        table = struct.pack(">QQ", 0x80000FFF, 2)
        self.assertEqual(self.parse(self.blob(reserved + memory, reservations=table)), [
            (1, 0x6000), (0x80003000, 0x80004000), (0x82001000, 0x82003000),
        ])

    def test_64_bit_size_and_blob_exclusion(self):
        memory = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 1 << 32)))
        self.assertEqual(self.parse(self.blob(memory)), [
            (1, 1 << 32), (0x80000000, 0x81000000), (0x81001000, 0x180000000),
        ])

    def test_single_size_cell_and_node_name(self):
        reg = self.prop("reg", struct.pack(">QI", 0x80000000, 4096))
        good = self.node("memory@80000000", reg)
        self.assertEqual(self.parse(self.blob(good, size_cells=1))[0], (1, 4096))
        self.assertIsNone(self.parse(self.blob(self.node("memory-test", reg), size_cells=1)))

    def test_padding_cannot_complete_a_truncated_reg(self):
        value = struct.pack(">QQ", 0x80000000, 4096)
        self.assertIsNone(self.parse(self.blob(self.node("memory", self.prop("reg", value[:-1])))))

    def test_reject_invalid_blocks_and_names(self):
        memory = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 4096)))
        source = self.blob(memory)
        nodes = struct.unpack_from(">I", source, 8)[0]
        first_name_offset = nodes + 8 + 8
        for offset in (0, 8, 12, 16, 32, 36, first_name_offset):
            with self.subTest(offset=offset):
                malformed = bytearray(source)
                struct.pack_into(">I", malformed, offset, 0xFFFFFFFF)
                self.assertIsNone(self.parse(malformed))
        self.assertIsNone(self.parse(source[:-1] + b"x"))

    def test_reserved_memory_cannot_redefine_parent_cells(self):
        memory = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 4096)))
        width = self.prop("#address-cells", struct.pack(">I", 1))
        self.assertIsNone(self.parse(self.blob(self.node("reserved-memory", width) + memory)))

    def test_ranges_at_capacity_and_split_failure(self):
        pairs = b"".join(struct.pack(">QQ", 0x80000000 + i * 0x4000, 0x3000) for i in range(32))
        memory = self.node("memory", self.prop("reg", pairs))
        self.assertEqual(len(self.parse(self.blob(memory))) - 1, 32)
        split = struct.pack(">QQ", 0x80001000, 0x1000)
        self.assertIsNone(self.parse(self.blob(memory, reservations=split)))

    def test_reject_region_crossing_direct_map_limit(self):
        reg = self.prop("reg", struct.pack(">QQ", (128 << 30) - 4096, 8192))
        self.assertIsNone(self.parse(self.blob(self.node("memory", reg))))

    def test_reject_invalid_cell_count_and_cpu_value(self):
        reg = self.prop("reg", struct.pack(">QQ", 0x80000000, 4096))
        memory = self.node("memory", reg)
        self.assertIsNone(self.parse(self.blob(memory, size_cells=3)))
        self.assertIsNone(self.parse(self.blob(memory, cpu=b"cpu")))

    def test_reject_unterminated_reservation_table(self):
        # 结构块优先紧接保留表，即使后续字节恰好是零也不允许跨块寻找终止项。
        reg = self.prop("reg", struct.pack(">QQ", 0x80000000, 4096))
        blob = bytearray(self.blob(self.node("memory", reg)))
        start = struct.unpack_from(">I", blob, 16)[0]
        struct.pack_into(">QQ", blob, start, 0x80010000, 4096)
        self.assertIsNone(self.parse(blob))

    def test_reject_duplicate_root(self):
        reg = self.prop("reg", struct.pack(">QQ", 0x80000000, 4096))
        blob = bytearray(self.blob(self.node("memory", reg)))
        extra = self.node("", b"")
        total, nodes, strings = struct.unpack_from(">III", blob, 4)
        struct.pack_into(">I", blob, 4, total + len(extra))
        struct.pack_into(">I", blob, 12, strings + len(extra))
        struct.pack_into(">I", blob, 36, strings - nodes + len(extra))
        blob[strings - 4:strings - 4] = extra
        self.assertIsNone(self.parse(blob))

    def test_errors_are_specific_and_never_publish_partial_layout(self):
        ram = self.node("memory", self.prop("reg", struct.pack(">QQ", 0x80000000, 4096)))
        short = self.node("memory", self.prop("reg", bytes(15)))
        good = self.blob(ram)
        for data, reason in [
            (good[:20], "invalid DTB header or block bounds"),
            (good[:-1], "invalid DTB header or block bounds"),
            (self.blob(ram + short), "invalid reg length"),
            (self.blob(ram, cpu=b"gpu\0"), "no CPU found"),
            (self.blob(ram, size_cells=3), "unsupported cell width"),
            (self.blob(b""), "no RAM found"),
        ]:
            with self.subTest(reason=reason):
                output = subprocess.check_output([self.driver], input=data, timeout=5)
                self.assertEqual(output.decode().strip(), "invalid " + reason)
