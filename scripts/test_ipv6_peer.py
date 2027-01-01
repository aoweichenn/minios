"""Packet-level checks for the offline IPv6 peer, without sockets or timers."""

import socket
import struct
import unittest
from unittest.mock import Mock

import ipv6_peer as peer


class NeighborAdvertisementTest(unittest.TestCase):
    def test_router_role_survives_neighbor_refresh(self):
        guest = socket.inet_pton(socket.AF_INET6, "fe80::1")
        guest_mac = bytes.fromhex("020000000001")
        for target, flags in ((peer.MINIOS_IPV6_PEER_LL_ADDR, 0xE0000000),
                              (peer.MINIOS_IPV6_PEER_ECHO_ADDR, 0x60000000)):
            with self.subTest(target=target):
                endpoint = Mock(spec=peer.Peer)
                solicitation = bytearray(struct.pack("!BBHI16sBB6s", 135, 0, 0, 0, target, 1, 1, guest_mac))
                checksum = peer.ipv6_checksum(guest, target, 58, solicitation)
                struct.pack_into("!H", solicitation, 2, checksum)
                peer.Peer._handle_icmpv6(endpoint, guest, target, bytes(solicitation), None, guest_mac)
                endpoint._ipv6_send.assert_called_once()
                src, dst, protocol, reply, mac, _ = endpoint._ipv6_send.call_args.args
                self.assertEqual((src, dst, protocol, mac), (target, guest, 58, guest_mac))
                self.assertEqual(peer.ipv6_checksum(src, dst, protocol, reply), 0)
                self.assertEqual((reply[0], reply[8:24]), (136, target))
                self.assertEqual(struct.unpack_from("!I", reply, 4)[0], flags)
