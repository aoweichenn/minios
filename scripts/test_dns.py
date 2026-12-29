"""Host-side tests use the same bounded DNS decoder as the RV64 kernel."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

MINIOS_TEST_DNS_DRIVER_SOURCE = r"""
#include <net/detail/dns.hpp>
#include <cstdio>

int main() {
    u8 data[512]{};
    const auto length=std::fread(data,1,sizeof(data),stdin);
    u32 address=7;
    const auto ok=net::dns::read_address(data,length,42,address);
    std::printf("%d/%u",ok,address);
}
"""


class DnsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.driver = Path(folder.name) / "dns"
        command = [os.environ.get("HOST_CXX", "c++"), "-std=c++20", "-Wall", "-Wextra", "-Werror",
                   "-Ikernel/include", "kernel/src/net/dns_wire.cpp", "-x", "c++", "-", "-o", cls.driver]
        subprocess.run(command, input=MINIOS_TEST_DNS_DRIVER_SOURCE, text=True, check=True,
                       cwd=Path(__file__).resolve().parents[1])

    def decode(self, packet):
        return subprocess.check_output([self.driver], input=packet)

    @staticmethod
    def reply(txid=42, flags=0x8180, name=b"\x01a\x00", prefix=b""):
        header = struct.pack("!6H", txid, flags, 1, 1 + bool(prefix), 0, 0)
        question = name + struct.pack("!HH", 1, 1)
        answer = struct.pack("!HHHIH4B", 0xc00c, 1, 1, 60, 4, 127, 0, 0, 1)
        return header + question + prefix + answer

    def test_complete_and_truncated_reply(self):
        reply = self.reply()
        self.assertEqual(self.decode(reply), b"1/2130706433")
        for end in range(len(reply)):
            with self.subTest(end=end):
                self.assertEqual(self.decode(reply[:end]), b"0/7")

    def test_skip_non_address_record(self):
        alias = struct.pack("!HHHIHH", 0xc00c, 5, 1, 60, 2, 0xc00c)
        self.assertEqual(self.decode(self.reply(prefix=alias)), b"1/2130706433")

    def test_wrong_transaction_flags_and_labels(self):
        for packet in (self.reply(txid=41), self.reply(flags=0x0100), self.reply(flags=0x8183),
                       self.reply(name=b"\x40" + b"a" * 64 + b"\0")):
            self.assertEqual(self.decode(packet), b"0/7")
