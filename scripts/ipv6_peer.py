"""Offline Ethernet peer for IPv4 self-tests and IPv6 NDP/DNS/UDP case."""

import socket
import struct
import threading

MINIOS_IPV6_PEER_GUEST_IPV4 = bytes((10, 0, 2, 2))
MINIOS_IPV6_PEER_PEER_MAC = bytes((0x02, 0x00, 0x00, 0x00, 0x00, 0x02))
MINIOS_IPV6_PEER_DNS_ADDR = bytes.fromhex("fd000000000000000000000000000053")
MINIOS_IPV6_PEER_ECHO_ADDR = bytes.fromhex("fd000000000000000000000000001234")
MINIOS_IPV6_PEER_GATEWAY_ADDR = bytes.fromhex("fd000000000000000000000000000002")
MINIOS_IPV6_PEER_STATIC_PREFIX = socket.inet_pton(socket.AF_INET6, "fd00::")
MINIOS_IPV6_PEER_SLAAC_PREFIX = socket.inet_pton(socket.AF_INET6, "fd00:2::")
MINIOS_IPV6_PEER_SLAAC_DNS_ADDR = socket.inet_pton(socket.AF_INET6, "fd00:2::53")
MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR = socket.inet_pton(socket.AF_INET6, "fd00:2::1234")
MINIOS_IPV6_PEER_ROUTED_ECHO_ADDR = socket.inet_pton(socket.AF_INET6, "fd00:3::1234")
MINIOS_IPV6_PEER_AGING_PREFIX = socket.inet_pton(socket.AF_INET6, "fd00:4::")
MINIOS_IPV6_PEER_AGING_ECHO_ADDR = socket.inet_pton(socket.AF_INET6, "fd00:4::1234")
MINIOS_IPV6_PEER_CONTROL_ADDR = socket.inet_pton(socket.AF_INET6, "fd00::c0de")
MINIOS_IPV6_PEER_LL_ADDR = socket.inet_pton(socket.AF_INET6, "fe80::ff:fe00:2")
MINIOS_IPV6_PEER_NA_FLAGS = 0x60000000
MINIOS_IPV6_PEER_DNS_PORT = 53
MINIOS_IPV6_PEER_ECHO_PORT = 5353
MINIOS_IPV6_PEER_TCP_PORT = 5354
MINIOS_IPV6_PEER_CONTROL_PORT = 5355
MINIOS_IPV6_PEER_AGING_LIFETIME_SECONDS = 2
MINIOS_IPV6_PEER_ETH_IPV4 = 0x0800
MINIOS_IPV6_PEER_ETH_ARP = 0x0806
MINIOS_IPV6_PEER_ETH_IPV6 = 0x86DD
MINIOS_IPV6_PEER_EXT_ECHO_PAYLOAD = b"ext-echo"
MINIOS_IPV6_PEER_AH_ECHO_PAYLOAD = b"ah-echo"
MINIOS_IPV6_PEER_ESP_ECHO_PAYLOAD = b"esp-echo"
MINIOS_IPV6_PEER_FRAGMENT_ECHO_PAYLOAD = b"fragmented-echo"
MINIOS_IPV6_PEER_FRAGMENT_ID = 0x12345678
MINIOS_IPV6_PEER_FRAGMENT_SPLIT_BYTES = 24
MINIOS_IPV6_PEER_MULTICAST_GROUP = socket.inet_pton(socket.AF_INET6, "ff02::1234")
MINIOS_IPV6_PEER_MLD_GROUP = socket.inet_pton(socket.AF_INET6, "ff02::5678")
MINIOS_IPV6_PEER_MLD_V1_GROUP = socket.inet_pton(socket.AF_INET6, "ff02::9abc")
MINIOS_IPV6_PEER_SSM_GROUP = socket.inet_pton(socket.AF_INET6, "ff02::89ab")
MINIOS_IPV6_PEER_BLOCK_GROUP = socket.inet_pton(socket.AF_INET6, "ff02::89ac")
MINIOS_IPV6_PEER_SSM_SOURCE = socket.inet_pton(socket.AF_INET6, "fd00::1")
MINIOS_IPV6_PEER_MULTICAST_MAC = bytes((0x33, 0x33, 0x00, 0x00, 0x12, 0x34))
MINIOS_IPV6_PEER_MULTICAST_PORT = 54545
MINIOS_IPV6_PEER_MULTICAST_REQUEST = b"mcast-req"
MINIOS_IPV6_PEER_MULTICAST_RESPONSE = b"mcast-echo"
MINIOS_IPV6_PEER_MLD_QUERY_DEST = socket.inet_pton(socket.AF_INET6, "ff02::1")
MINIOS_IPV6_PEER_MLD_REPORT_DEST = socket.inet_pton(socket.AF_INET6, "ff02::16")
MINIOS_IPV6_PEER_MLD_QUERY_MAC = bytes((0x33, 0x33, 0x00, 0x00, 0x00, 0x01))
MINIOS_IPV6_PEER_MLD_MAX_RESPONSE_CODE = 5


def checksum(data):
    if len(data) & 1:
        data = data + b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv6_checksum(src, dst, next_header, payload):
    pseudo = src + dst + struct.pack("!I", len(payload)) + b"\0\0\0" + bytes((next_header,))
    return checksum(pseudo + payload)


class Peer:
    def __init__(self, ipv4=True):
        self.ipv4 = ipv4
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.running = threading.Event()
        self.running.set()
        self.tcp_connections = {}
        self.aging_started = False
        self.mld_active = False
        self.mld_query_pending = False
        self.mld_query_reports = 0
        self.mld_v1_seen = False
        self.mld_v1_query_pending = False
        self.mld_v1_query_reports = 0
        self.mld_v1_join_seen = False
        self.mld_v1_done_seen = False
        self.mld_v2_after_v1 = False
        self.mld_source_join_seen = False
        self.mld_source_block_seen = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self):
        self.running.clear()
        self.thread.join(timeout=2)
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _serve(self):
        while self.running.is_set():
            try:
                frame, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self._handle(frame, addr)
            except (IndexError, ValueError, struct.error):
                continue

    def _send(self, frame, addr):
        try:
            self.sock.sendto(frame, addr)
        except OSError:
            pass

    def _ethernet(self, dst_mac, src_mac, eth_type, payload):
        return dst_mac + src_mac + struct.pack("!H", eth_type) + payload

    def _handle(self, frame, addr):
        if len(frame) < 14:
            return
        dst_mac = frame[0:6]
        src_mac = frame[6:12]
        eth_type = struct.unpack("!H", frame[12:14])[0]
        payload = frame[14:]
        if eth_type == MINIOS_IPV6_PEER_ETH_ARP:
            if self.ipv4:
                self._handle_arp(payload, addr, src_mac)
        elif eth_type == MINIOS_IPV6_PEER_ETH_IPV4:
            if self.ipv4:
                self._handle_ipv4(payload, addr, src_mac)
        elif eth_type == MINIOS_IPV6_PEER_ETH_IPV6:
            self._handle_ipv6(payload, addr, src_mac)

    def _handle_arp(self, payload, addr, src_mac):
        if len(payload) < 28:
            return
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", payload[:8])
        if htype != 1 or ptype != MINIOS_IPV6_PEER_ETH_IPV4 or hlen != 6 or plen != 4 or oper != 1:
            return
        sha = payload[8:14]
        spa = payload[14:18]
        tpa = payload[24:28]
        if tpa != MINIOS_IPV6_PEER_GUEST_IPV4:
            return
        arp = struct.pack("!HHBBH", 1, MINIOS_IPV6_PEER_ETH_IPV4, 6, 4, 2)
        arp += MINIOS_IPV6_PEER_PEER_MAC + MINIOS_IPV6_PEER_GUEST_IPV4 + sha + spa
        self._send(self._ethernet(src_mac, MINIOS_IPV6_PEER_PEER_MAC, MINIOS_IPV6_PEER_ETH_ARP, arp), addr)

    def _handle_ipv4(self, payload, addr, src_mac):
        if len(payload) < 20:
            return
        ihl = (payload[0] & 0x0F) * 4
        if ihl < 20 or len(payload) < ihl:
            return
        total_len = struct.unpack("!H", payload[2:4])[0]
        if total_len < ihl or total_len > len(payload):
            return
        proto = payload[9]
        src_ip = payload[12:16]
        dst_ip = payload[16:20]
        body = payload[ihl:total_len]
        if proto != 1 or dst_ip != MINIOS_IPV6_PEER_GUEST_IPV4 or len(body) < 8 or body[0] != 8:
            return
        reply = bytearray(body)
        reply[0] = 0
        reply[2] = 0
        reply[3] = 0
        reply[2:4] = struct.pack("!H", checksum(bytes(reply)))
        ip = bytearray(payload[:ihl])
        ip[12:16], ip[16:20] = dst_ip, src_ip
        ip[8] = 64
        ip[10] = 0
        ip[11] = 0
        ip[10:12] = struct.pack("!H", checksum(bytes(ip)))
        self._send(self._ethernet(src_mac, MINIOS_IPV6_PEER_PEER_MAC, MINIOS_IPV6_PEER_ETH_IPV4,
                                  bytes(ip) + bytes(reply)), addr)

    def _strip_ipv6_extensions(self, next_header, body):
        for _ in range(8):
            if next_header in (0, 43, 60):
                if len(body) < 8:
                    return None, b""
                header_bytes = (body[1] + 1) * 8
                if header_bytes > len(body):
                    return None, b""
                next_header = body[0]
                body = body[header_bytes:]
                continue
            if next_header == 44:
                if len(body) < 8:
                    return None, b""
                fragment = struct.unpack("!H", body[2:4])[0]
                if fragment & 0xFFF8:
                    return None, b""
                next_header = body[0]
                body = body[8:]
                continue
            return next_header, body
        return None, b""

    def _handle_ipv6(self, payload, addr, src_mac):
        if len(payload) < 40:
            return
        if (payload[0] >> 4) != 6:
            return
        payload_len = struct.unpack("!H", payload[4:6])[0]
        next_header = payload[6]
        src = payload[8:24]
        dst = payload[24:40]
        body = payload[40:40 + payload_len]
        if len(body) < payload_len:
            return
        next_header, body = self._strip_ipv6_extensions(next_header, body)
        if next_header is None:
            return
        if next_header == 58:
            self._handle_icmpv6(src, dst, body, addr, src_mac)
        elif next_header == 17:
            self._handle_udp6(src, dst, body, addr, src_mac)
        elif next_header == 6:
            self._handle_tcp6(src, dst, body, addr, src_mac)

    def _ipv6_send(self, src, dst, next_header, body, dst_mac, addr, hop_limit=255, extensions=b"",
                   first_next_header=0):
        payload = extensions + body
        header_next = first_next_header if extensions else next_header
        header = struct.pack("!IHBB", 0x60000000, len(payload), header_next, hop_limit) + src + dst
        frame = self._ethernet(dst_mac, MINIOS_IPV6_PEER_PEER_MAC, MINIOS_IPV6_PEER_ETH_IPV6, header + payload)
        self._send(frame, addr)

    def _ipv6_extension_chain(self, upper_next_header):
#Hop - by - Hop->Routing(segments_left = 0)->atomic Fragment->Destination Options->upper layer。
        hop_by_hop = bytes((43, 0, 1, 4, 0, 0, 0, 0))
        routing = bytes((44, 0, 0, 0, 0, 0, 0, 0))
        fragment = bytes((60, 0, 0, 0, 0, 0, 0, 1))
        destination = bytes((upper_next_header, 0, 1, 4, 0, 0, 0, 0))
        return hop_by_hop + routing + fragment + destination, 0

    def _mld_query_response_seen(self):
        self.mld_active = True
        if self.mld_query_pending:
            self.mld_query_pending = False
            self.mld_query_reports += 1

    def _mld_active_seen(self):
        self.mld_active = True

    def _handle_mldv2_report(self, body):
        if len(body) < 8:
            return
        if self.mld_v1_seen:
            self.mld_v2_after_v1 = True
        count = struct.unpack("!H", body[6:8])[0]
        offset = 8
        for _ in range(count):
            if offset + 20 > len(body):
                return
            record_type = body[offset]
            aux_bytes = body[offset + 1] * 4
            sources = struct.unpack("!H", body[offset + 2:offset + 4])[0]
            group = body[offset + 4:offset + 20]
            next_offset = offset + 20 + aux_bytes + sources * 16
            if next_offset > len(body):
                return
            source_list = body[offset + 20:offset + 20 + sources * 16]
            record_sources = [source_list[i * 16:(i + 1) * 16] for i in range(sources)]
            if group == MINIOS_IPV6_PEER_SSM_GROUP and record_type in (1, 3, 5):
                if MINIOS_IPV6_PEER_SSM_SOURCE in record_sources:
                    self.mld_source_join_seen = True
            if group == MINIOS_IPV6_PEER_BLOCK_GROUP and record_type == 6:
                if MINIOS_IPV6_PEER_SSM_SOURCE in record_sources:
                    self.mld_source_block_seen = True
            if group == MINIOS_IPV6_PEER_MLD_GROUP:
                if record_type == 2:
                    self._mld_query_response_seen()
                elif record_type in (4, 5):
                    self._mld_active_seen()
                elif record_type == 1:
                    if sources:
                        self._mld_query_response_seen()
                    else:
                        self.mld_active = False
                elif record_type == 3:
                    self.mld_active = False
            offset = next_offset

    def _send_mldv2_query(self, addr):
        body = bytearray(28)
        body[0] = 130
        body[4:6] = struct.pack("!H", MINIOS_IPV6_PEER_MLD_MAX_RESPONSE_CODE)
        csum = ipv6_checksum(MINIOS_IPV6_PEER_LL_ADDR, MINIOS_IPV6_PEER_MLD_QUERY_DEST, 58, bytes(body))
        body[2:4] = struct.pack("!H", csum)
        hop_by_hop = bytes((58, 0, 5, 2, 0, 0, 1, 0))
        self._ipv6_send(MINIOS_IPV6_PEER_LL_ADDR, MINIOS_IPV6_PEER_MLD_QUERY_DEST, 58, bytes(body),
                        MINIOS_IPV6_PEER_MLD_QUERY_MAC, addr, hop_limit=1, extensions=hop_by_hop,
                        first_next_header=0)

    def _send_mldv1_query(self, addr):
        body = bytearray(24)
        body[0] = 130
        body[4:6] = struct.pack("!H", 5)
        csum = ipv6_checksum(MINIOS_IPV6_PEER_LL_ADDR, MINIOS_IPV6_PEER_MLD_QUERY_DEST, 58, bytes(body))
        body[2:4] = struct.pack("!H", csum)
        hop_by_hop = bytes((58, 0, 5, 2, 0, 0, 1, 0))
        self._ipv6_send(MINIOS_IPV6_PEER_LL_ADDR, MINIOS_IPV6_PEER_MLD_QUERY_DEST, 58, bytes(body),
                        MINIOS_IPV6_PEER_MLD_QUERY_MAC, addr, hop_limit=1, extensions=hop_by_hop,
                        first_next_header=0)

    def _handle_icmpv6(self, src, dst, body, addr, src_mac):
        if len(body) < 8:
            return
        if ipv6_checksum(src, dst, 58, body) != 0:
            return
        msg_type = body[0]
        if msg_type == 143:
            self._handle_mldv2_report(body)
            return
        if msg_type == 131 and len(body) >= 24:
            if body[8:24] == MINIOS_IPV6_PEER_MLD_GROUP:
                self._mld_query_response_seen()
                if self.mld_v1_query_pending:
                    self.mld_v1_query_reports += 1
                    self.mld_v1_query_pending = False
            elif body[8:24] == MINIOS_IPV6_PEER_MLD_V1_GROUP:
                self.mld_v1_join_seen = True
            return
        if msg_type == 132 and len(body) >= 24:
            if body[8:24] == MINIOS_IPV6_PEER_MLD_GROUP:
                self.mld_active = False
            elif body[8:24] == MINIOS_IPV6_PEER_MLD_V1_GROUP:
                self.mld_v1_done_seen = True
            return
        if msg_type == 133:
            if not self.aging_started:
                self._send_ra(addr, src_mac)
        elif msg_type == 135 and len(body) >= 32:
            target = body[8:24]
#静态回退网关 fd00::2 不在离线 peer 上提供邻居应答；默认路由是否可用只由 RA 生命周期决定。
            if target not in (MINIOS_IPV6_PEER_DNS_ADDR, MINIOS_IPV6_PEER_ECHO_ADDR,
                              MINIOS_IPV6_PEER_SLAAC_DNS_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR,
                              MINIOS_IPV6_PEER_ROUTED_ECHO_ADDR, MINIOS_IPV6_PEER_LL_ADDR,
                              MINIOS_IPV6_PEER_AGING_ECHO_ADDR, MINIOS_IPV6_PEER_CONTROL_ADDR):
                return
            if target in (MINIOS_IPV6_PEER_SLAAC_DNS_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR):
                if src[:8] != MINIOS_IPV6_PEER_SLAAC_PREFIX[:8]:
                    return
            response_dst = src if any(src) else bytes.fromhex("ff020000000000000000000000000001")
            na = bytearray(32)
            na[0] = 136
            na[1] = 0
            na[4:8] = struct.pack("!I", MINIOS_IPV6_PEER_NA_FLAGS)
            na[8:24] = target
            na[24] = 2
            na[25] = 1
            na[26:32] = MINIOS_IPV6_PEER_PEER_MAC
            csum = ipv6_checksum(target, response_dst, 58, bytes(na))
            na[2:4] = struct.pack("!H", csum)
            peer_mac = bytes((0x33, 0x33, 0x00, 0x00, 0x00, 0x01)) if not any(src) else src_mac
            self._ipv6_send(target, response_dst, 58, bytes(na), peer_mac, addr)
        elif msg_type == 128 and len(body) >= 8:
            reply = bytearray(body)
            reply[0] = 129
            reply[1] = 0
            reply[2:4] = b"\0\0"
            reply[2:4] = struct.pack("!H", ipv6_checksum(dst, src, 58, bytes(reply)))
            self._ipv6_send(dst, src, 58, bytes(reply), src_mac, addr, 64)

    def _send_ra(self, addr, guest_mac=None, router_lifetime=1800,
                 prefix=MINIOS_IPV6_PEER_SLAAC_PREFIX, valid_lifetime=3600, preferred_lifetime=1800):
        body = bytearray(56)
        body[0] = 134
        body[4] = 64
        body[6:8] = struct.pack("!H", router_lifetime)
        body[16] = 1
        body[17] = 1
        body[18:24] = MINIOS_IPV6_PEER_PEER_MAC
        body[24] = 3
        body[25] = 4
        body[26] = 64
        body[27] = 0xC0
        body[28:32] = struct.pack("!I", valid_lifetime)
        body[32:36] = struct.pack("!I", preferred_lifetime)
        body[40:56] = prefix
        dst = bytes.fromhex("ff020000000000000000000000000001")
        mac = bytes((0x33, 0x33, 0x00, 0x00, 0x00, 0x01))
        for target, target_mac in ((dst, mac), (bytes.fromhex("fd000000000000000000000000000001"), guest_mac)):
            if target_mac is None:
                continue
            body[2:4] = b"\0\0"
            csum = ipv6_checksum(MINIOS_IPV6_PEER_LL_ADDR, target, 58, bytes(body))
            body[2:4] = struct.pack("!H", csum)
            self._ipv6_send(MINIOS_IPV6_PEER_LL_ADDR, target, 58, bytes(body), target_mac, addr)

    def _handle_udp6(self, src, dst, body, addr, src_mac):
        if len(body) < 8:
            return
        sport, dport, ulen, csum = struct.unpack("!HHHH", body[:8])
        if ulen < 8 or ulen > len(body):
            return
        payload = body[8:ulen]
        if csum != 0 and ipv6_checksum(src, dst, 17, body[:ulen]) != 0:
            return
        if dst == MINIOS_IPV6_PEER_MULTICAST_GROUP and dport == MINIOS_IPV6_PEER_MULTICAST_PORT:
            if payload == MINIOS_IPV6_PEER_MULTICAST_REQUEST:
                self._send_udp6(MINIOS_IPV6_PEER_ECHO_ADDR, MINIOS_IPV6_PEER_MULTICAST_GROUP,
                                MINIOS_IPV6_PEER_MULTICAST_PORT, MINIOS_IPV6_PEER_MULTICAST_PORT,
                                MINIOS_IPV6_PEER_MULTICAST_RESPONSE, MINIOS_IPV6_PEER_MULTICAST_MAC, addr)
            return
        if dst == MINIOS_IPV6_PEER_CONTROL_ADDR and dport == MINIOS_IPV6_PEER_CONTROL_PORT:
            if payload == b"ra-short":
                self.aging_started = True
                self._send_ra(addr, src_mac, MINIOS_IPV6_PEER_AGING_LIFETIME_SECONDS,
                              MINIOS_IPV6_PEER_AGING_PREFIX, MINIOS_IPV6_PEER_AGING_LIFETIME_SECONDS,
                              MINIOS_IPV6_PEER_AGING_LIFETIME_SECONDS)
                return
            if payload == b"mld-active":
                reply = b"mld-yes" if self.mld_active else b"mld-no"
            elif payload == b"mld-query":
                self.mld_query_pending = True
                self.mld_query_reports = 0
                self._send_mldv2_query(addr)
                reply = b"mld-sent"
            elif payload == b"mld-query-status":
                reply = b"mld-query-yes" if self.mld_query_reports else b"mld-query-no"
            elif payload == b"mld-v1-query":
                self.mld_v1_seen = True
                self.mld_v2_after_v1 = False
                self.mld_v1_query_pending = True
                self.mld_v1_query_reports = 0
                self.mld_v1_join_seen = False
                self.mld_v1_done_seen = False
                self._send_mldv1_query(addr)
                reply = b"mld-v1-sent"
            elif payload == b"mld-v1-query-status":
                reply = b"mld-v1-query-yes" if self.mld_v1_query_reports else b"mld-v1-query-no"
            elif payload == b"mld-v1-join-status":
                reply = b"mld-v1-join-yes" if self.mld_v1_join_seen else b"mld-v1-join-no"
            elif payload == b"mld-v1-done-status":
                reply = b"mld-v1-done-yes" if self.mld_v1_done_seen else b"mld-v1-done-no"
            elif payload == b"mld-v2-after-v1-status":
                reply = b"mld-v2-after-v1-yes" if self.mld_v2_after_v1 else b"mld-v2-after-v1-no"
            elif payload == b"mld-source-reset":
                self.mld_source_join_seen = False
                self.mld_source_block_seen = False
                reply = b"mld-source-reset-ok"
            elif payload == b"mld-source-join-status":
                reply = b"mld-source-join-yes" if self.mld_source_join_seen else b"mld-source-join-no"
            elif payload == b"mld-source-block-status":
                reply = b"mld-source-block-yes" if self.mld_source_block_seen else b"mld-source-block-no"
            else:
                return
            self._send_udp6(MINIOS_IPV6_PEER_CONTROL_ADDR, src, MINIOS_IPV6_PEER_CONTROL_PORT, sport,
                            reply, src_mac, addr)
            return
        is_slaac = dst in (MINIOS_IPV6_PEER_SLAAC_DNS_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR)
        if is_slaac and src[:8] != MINIOS_IPV6_PEER_SLAAC_PREFIX[:8]:
            return
        if dst == MINIOS_IPV6_PEER_AGING_ECHO_ADDR and dport == MINIOS_IPV6_PEER_ECHO_PORT:
            if src[:8] != MINIOS_IPV6_PEER_AGING_PREFIX[:8]:
                return
            self._send_udp6(dst, src, dport, sport, payload, src_mac, addr)
            return
        source_prefix = src[:8]
        is_local_source = source_prefix in (MINIOS_IPV6_PEER_STATIC_PREFIX[:8], MINIOS_IPV6_PEER_SLAAC_PREFIX[:8])
        if dst in (MINIOS_IPV6_PEER_DNS_ADDR, MINIOS_IPV6_PEER_SLAAC_DNS_ADDR) and dport == MINIOS_IPV6_PEER_DNS_PORT:
            answer = MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR if dst == MINIOS_IPV6_PEER_SLAAC_DNS_ADDR else MINIOS_IPV6_PEER_ECHO_ADDR
            reply = self._dns_response(payload, answer)
            self._send_udp6(dst, src, dport, sport, reply, src_mac, addr)
        elif dst in (MINIOS_IPV6_PEER_ECHO_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR) and dport == MINIOS_IPV6_PEER_ECHO_PORT:
            if payload == MINIOS_IPV6_PEER_FRAGMENT_ECHO_PAYLOAD:
                self._send_udp6_fragmented(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_AH_ECHO_PAYLOAD:
                self._send_udp6_ah(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_ESP_ECHO_PAYLOAD:
                self._send_udp6_esp(dst, src, dport, sport, payload, src_mac, addr)
            else:
                self._send_udp6(dst, src, dport, sport, payload, src_mac, addr,
                                extensions=payload == MINIOS_IPV6_PEER_EXT_ECHO_PAYLOAD)
        elif dst == MINIOS_IPV6_PEER_ROUTED_ECHO_ADDR and dport == MINIOS_IPV6_PEER_ECHO_PORT and is_local_source:
            self._send_udp6(dst, src, dport, sport, payload, src_mac, addr)

    def _send_udp6(self, src, dst, sport, dport, payload, dst_mac, addr, extensions=False):
        udp = struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
        csum = ipv6_checksum(src, dst, 17, udp)
        if csum == 0:
            csum = 0xFFFF
        udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
        if extensions:
            extension_bytes, first_next = self._ipv6_extension_chain(17)
            self._ipv6_send(src, dst, 17, udp, dst_mac, addr, 64, extension_bytes, first_next)
        else:
            self._ipv6_send(src, dst, 17, udp, dst_mac, addr, 64)

    def _udp6_datagram(self, src, dst, sport, dport, payload):
        udp = struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
        csum = ipv6_checksum(src, dst, 17, udp)
        if csum == 0:
            csum = 0xFFFF
        return udp[:6] + struct.pack("!H", csum) + udp[8:]

    def _send_udp6_ah(self, src, dst, sport, dport, payload, dst_mac, addr):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
#AH : next header, payload len = 1(12 bytes), reserved, SPI, sequence number.
        ah = bytes((17, 1, 0, 0, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 1))
        self._ipv6_send(src, dst, 51, ah + udp, dst_mac, addr, 64)

    def _send_udp6_esp(self, src, dst, sport, dport, payload, dst_mac, addr):
#ESP without a matching SA : SPI / sequence plus opaque encrypted payload.
        esp = struct.pack("!II", 0x11223344, 1) + payload
        self._ipv6_send(src, dst, 50, esp, dst_mac, addr, 64)

    def _send_udp6_fragmented(self, src, dst, sport, dport, payload, dst_mac, addr):
        udp = struct.pack("!HHHH", sport, dport, len(payload) + 8, 0) + payload
        csum = ipv6_checksum(src, dst, 17, udp)
        if csum == 0:
            csum = 0xFFFF
        udp = udp[:6] + struct.pack("!H", csum) + udp[8:]
#Hop - by - Hop 在分片首部之前，Destination Options 属于可分片部分。
        hop_by_hop = bytes((44, 0, 1, 4, 0, 0, 0, 0))
        destination = bytes((17, 0, 1, 4, 0, 0, 0, 0))
        fragmentable = destination + udp
        split = MINIOS_IPV6_PEER_FRAGMENT_SPLIT_BYTES
        fragments = ((fragmentable[:split], 1), (fragmentable[split:], (split // 8) << 3))
#乱序发送：先发送非零偏移的尾分片，再发送首分片。
        for chunk, field in reversed(fragments):
            fragment = bytes((60, 0)) + struct.pack("!H", field) + struct.pack("!I", MINIOS_IPV6_PEER_FRAGMENT_ID)
            self._ipv6_send(src, dst, 17, fragment + chunk, dst_mac, addr, 64, hop_by_hop, 0)

    def _send_tcp6(self, src, dst, sport, dport, seq, ack, flags, payload, dst_mac, addr):
        offset = 5 << 4
        header = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                             offset, flags, 65535, 0, 0)
        segment = header + payload
        csum = ipv6_checksum(src, dst, 6, segment)
        segment = segment[:16] + struct.pack("!H", csum) + segment[18:]
        self._ipv6_send(src, dst, 6, segment, dst_mac, addr, 64)

    def _handle_tcp6(self, src, dst, body, addr, src_mac):
        if len(body) < 20:
            return
        if ipv6_checksum(src, dst, 6, body) != 0:
            return
        sport, dport, seq, ack = struct.unpack("!HHII", body[:12])
        data_offset = (body[12] >> 4) * 4
        flags = body[13]
        if data_offset < 20 or data_offset > len(body):
            return
        payload = body[data_offset:]
        key = (src, dst, sport, dport)
        is_slaac = dst == MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR
        if is_slaac and src[:8] != MINIOS_IPV6_PEER_SLAAC_PREFIX[:8]:
            return
        if dst not in (MINIOS_IPV6_PEER_ECHO_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR) or dport != MINIOS_IPV6_PEER_TCP_PORT:
            if flags & 0x04:
                return
            self._send_tcp6(dst, src, dport, sport, 0, (seq + 1) & 0xFFFFFFFF, 0x14, b"", src_mac, addr)
            return
        if flags & 0x02 and not flags & 0x10:
            server_seq = 0x40000000 + sport
            self.tcp_connections[key] = {"client_next": (seq + 1) & 0xFFFFFFFF,
                                         "server_next": (server_seq + 1) & 0xFFFFFFFF}
            self._send_tcp6(dst, src, dport, sport, server_seq, (seq + 1) & 0xFFFFFFFF, 0x12, b"", src_mac, addr)
            return
        if flags & 0x04:
            return
        conn = self.tcp_connections.get(key)
        if conn is None:
            if flags & 0x02:
                server_seq = 0x40000000 + sport
                self.tcp_connections[key] = {"client_next": (seq + 1) & 0xFFFFFFFF,
                                             "server_next": (server_seq + 1) & 0xFFFFFFFF}
                self._send_tcp6(dst, src, dport, sport, server_seq, (seq + 1) & 0xFFFFFFFF, 0x12, b"", src_mac, addr)
            return
        if flags & 0x01:
            conn["client_next"] = (seq + len(payload) + 1) & 0xFFFFFFFF
            self._send_tcp6(dst, src, dport, sport, conn["server_next"], conn["client_next"], 0x11, b"",
                            src_mac, addr)
            conn["server_next"] = (conn["server_next"] + 1) & 0xFFFFFFFF
            self.tcp_connections.pop(key, None)
            return
        if payload:
            conn["client_next"] = (seq + len(payload)) & 0xFFFFFFFF
            self._send_tcp6(dst, src, dport, sport, conn["server_next"], conn["client_next"], 0x18, payload,
                            src_mac, addr)
            conn["server_next"] = (conn["server_next"] + len(payload)) & 0xFFFFFFFF
            return
        if flags & 0x10:
            conn["client_next"] = (seq + len(payload)) & 0xFFFFFFFF

    def _dns_response(self, query, answer_addr):
        if len(query) < 12:
            return b""
        ident, flags, qdcount = struct.unpack("!HHH", query[:6])
        if qdcount != 1:
            return b""
        offset = 12
        while offset < len(query) and query[offset] != 0:
            label_len = query[offset]
            offset += 1 + label_len
        if offset + 5 > len(query):
            return b""
        qtype, qclass = struct.unpack("!HH", query[offset + 1:offset + 5])
        question = query[12:offset + 5]
        answer_type = qtype
        if qtype == 28:
            rdata = answer_addr
        elif qtype == 1:
            rdata = bytes((127, 0, 0, 1))
            answer_type = 1
        else:
            return struct.pack("!HHHHHH", ident, 0x8180, 1, 0, 0, 0) + question
        header = struct.pack("!HHHHHH", ident, 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", answer_type, 1, 60, len(rdata)) + rdata
        return header + question + answer
