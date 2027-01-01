#!/usr/bin/env python3
"""Phase 7 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[phase7] TCP control and UDP queue boundaries: PASS", "TCP state and UDP queue limits"),
    ("[phase7] private TCP UDP ICMP and host port reuse: PASS", "container network isolation"),
    ("[phase7] IPv4 and IPv6 forwarding with IPsec: PASS", "unicast forwarding and IPsec policy"),
    ("[phase7] IPv6 multicast across an authenticated tunnel: PASS", "source-specific multicast forwarding"),
    ("[phase7] VirtIO network reset and round trip: PASS", "VirtIO network reset and round trip"),
    ("[limits] somaxconn 4096 + queue 65: PASS", "somaxconn 4096 + queue 65"),
    ("[virtio-net] Found VirtIO-Net", "Real VirtIO-Net MMIO discovery"),
    ("[phase7] ICMP ping 127.0.0.1: PASS", "ICMP loopback ping"),
    ("[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS", "Real VirtIO-Net ARP + ICMP ping to SLIRP gateway"),
    ("[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS", "UDP over SkBuff"),
    ("[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS", "TCP 3-way/Echo/4-way FIN over VFS Socket"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(7))
