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
MINIOS_IPV6_PEER_NA_ROUTER_FLAG = 0x80000000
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
MINIOS_IPV6_PEER_IPSEC_AH_SPI = 0x11223344
MINIOS_IPV6_PEER_IPSEC_ESP_SPI = 0x22334455
MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_SPI = 0x22334456
MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_SPI = 0x22334457
MINIOS_IPV6_PEER_IPSEC_AH_KEY = bytes.fromhex("3031323334353637383961626364656630313233343536373839616263646566")
MINIOS_IPV6_PEER_IPSEC_ESP_AUTH_KEY = bytes.fromhex("6162636465666768696a6b6c6d6e6f707172737475767778797a303132333435")
MINIOS_IPV6_PEER_IPSEC_ESP_CRYPT_KEY = b"minios-ipsec-key"
MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_AUTH_KEY = bytes.fromhex("30313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566")
MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_CRYPT_KEY = bytes.fromhex("6d696e696f732d69707365632d6165733235362d6b65792d3031323334353637")
MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_AUTH_KEY = bytes.fromhex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f")
MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_CRYPT_KEY = bytes.fromhex("202122232425262728292a2b2c2d2e2f3031323334353637")
MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES = 16
MINIOS_IPV6_PEER_IPSEC_STRONG_AUTH_BYTES = 32
MINIOS_IPV6_PEER_IPSEC_MEDIUM_AUTH_BYTES = 24
MINIOS_IPV6_PEER_IPSEC_AH_ECHO_PAYLOAD = b"ipsec-ah-echo"
MINIOS_IPV6_PEER_IPSEC_ESP_ECHO_PAYLOAD = b"ipsec-esp-echo"
MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_PAYLOAD = b"ipsec-strong-esp"
MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_PAYLOAD = b"ipsec-medium-esp"
MINIOS_IPV6_PEER_IPSEC_BAD_AH_PAYLOAD = b"ipsec-bad-ah"
MINIOS_IPV6_PEER_IPSEC_BAD_ESP_PAYLOAD = b"ipsec-bad-esp"
MINIOS_IPV6_PEER_IPSEC_REPLAY_AH_PAYLOAD = b"ipsec-replay-ah"
MINIOS_IPV6_PEER_IPSEC_REPLAY_ESP_PAYLOAD = b"ipsec-replay-esp"
MINIOS_IPV6_PEER_IPSEC_TUNNEL_AH_ECHO_PAYLOAD = b"ipsec-tunnel-ah-echo"
MINIOS_IPV6_PEER_IPSEC_TUNNEL_ESP_ECHO_PAYLOAD = b"ipsec-tunnel-esp-echo"
MINIOS_IPV6_PEER_IPSEC_ESN_AH_PAYLOAD = b"ipsec-esn-ah"
MINIOS_IPV6_PEER_IPSEC_ESN_ESP_PAYLOAD = b"ipsec-esn-esp"
MINIOS_IPV6_PEER_IPSEC_ESN_REPLAY_AH_PAYLOAD = b"ipsec-esn-replay-ah"
MINIOS_IPV6_PEER_IPSEC_ESN_REPLAY_ESP_PAYLOAD = b"ipsec-esn-replay-esp"
MINIOS_IPV6_PEER_POLICY_PROBE_PAYLOAD = b"policy-probe"
MINIOS_IPV6_PEER_POLICY_PLAIN_RESPONSE = b"policy-plain"
MINIOS_IPV6_PEER_POLICY_IPSEC_RESPONSE = b"policy-ipsec"
MINIOS_IPV6_PEER_NAT_T_PORT = 4500
MINIOS_IPV6_PEER_NAT_T_MAPPING_PORT = 4501
MINIOS_IPV6_PEER_NAT_T_MAPPING_PAYLOAD = b"nat-t-mapping"
MINIOS_IPV6_PEER_IPSEC_AH_NEXT_HEADER = 51
MINIOS_IPV6_PEER_IPSEC_ESP_NEXT_HEADER = 50
MINIOS_IPV6_PEER_IPSEC_ESP_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
MINIOS_IPV6_PEER_IPSEC_AH_SEQUENCE = 1
MINIOS_IPV6_PEER_IPSEC_ESP_SEQUENCE = 1
MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX = 0xFFFFFFFF
MINIOS_IPV6_PEER_IPSEC_ESN_INITIAL_SEQUENCE = 0xFFFFFFFE
MINIOS_IPV6_PEER_IPSEC_ESN_LOW_MASK = 0xFFFFFFFF
MINIOS_IPV6_PEER_IPSEC_ESN_HIGH_SHIFT = 32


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


def ipv6_hmac(key, data, hash_name):
    import hashlib
    import hmac
    return hmac.new(key, data, getattr(hashlib, hash_name)).digest()


def ipv6_hmac_sha256(key, data):
    return ipv6_hmac(key, data, "sha256")


def _aes_gf_mul(left, right):
    result = 0
    for _ in range(8):
        if right & 1:
            result ^= left
        high = left & 0x80
        left = (left << 1) & 0xFF
        if high:
            left ^= 0x1B
        right >>= 1
    return result


def _aes_build_sboxes():
    forward = []
    inverse = [0] * 256
    for value in range(256):
        inverse_value = 0
        if value:
            for candidate in range(1, 256):
                if _aes_gf_mul(value, candidate) == 1:
                    inverse_value = candidate
                    break
        rotated = [
            inverse_value,
            ((inverse_value << 1) | (inverse_value >> 7)) & 0xFF,
            ((inverse_value << 2) | (inverse_value >> 6)) & 0xFF,
            ((inverse_value << 3) | (inverse_value >> 5)) & 0xFF,
            ((inverse_value << 4) | (inverse_value >> 4)) & 0xFF,
        ]
        mapped = 0x63
        for item in rotated:
            mapped ^= item
        forward.append(mapped)
        inverse[mapped] = value
    return forward, inverse


MINIOS_IPV6_PEER_AES_SBOX, MINIOS_IPV6_PEER_AES_INV_SBOX = _aes_build_sboxes()
MINIOS_IPV6_PEER_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes_xtime(value):
    return ((value << 1) ^ 0x1B) & 0xFF if value & 0x80 else (value << 1) & 0xFF


def _aes_expand_key(key):
    key_words = len(key) // 4
    if len(key) % 4 or key_words not in (4, 6, 8):
        raise ValueError("unsupported AES key length")
    rounds = key_words + 6
    words = [byte for byte in key]
    while len(words) < 16 * (rounds + 1):
        base = len(words) - 4
        source = len(words) - 4 * key_words
        temp = words[base:base + 4]
        word_index = len(words) // 4
        if word_index % key_words == 0:
            temp = [MINIOS_IPV6_PEER_AES_SBOX[temp[1]], MINIOS_IPV6_PEER_AES_SBOX[temp[2]],
                    MINIOS_IPV6_PEER_AES_SBOX[temp[3]], MINIOS_IPV6_PEER_AES_SBOX[temp[0]]]
            temp[0] ^= MINIOS_IPV6_PEER_AES_RCON[word_index // key_words - 1]
        elif key_words > 6 and word_index % key_words == 4:
            temp = [MINIOS_IPV6_PEER_AES_SBOX[value] for value in temp]
        for index in range(4):
            words.append(words[source + index] ^ temp[index])
    return bytes(words)


def _aes_shift_rows(state):
    copy = list(state)
    for row in range(4):
        for column in range(4):
            state[row + column * 4] = copy[row + ((column + row) % 4) * 4]


def _aes_inv_shift_rows(state):
    copy = list(state)
    for row in range(4):
        for column in range(4):
            state[row + column * 4] = copy[row + ((column - row) % 4) * 4]


def _aes_mix_columns(state):
    for column in range(4):
        offset = column * 4
        a, b, c, d = state[offset:offset + 4]
        mixed = a ^ b ^ c ^ d
        state[offset] = a ^ mixed ^ _aes_xtime(a ^ b)
        state[offset + 1] = b ^ mixed ^ _aes_xtime(b ^ c)
        state[offset + 2] = c ^ mixed ^ _aes_xtime(c ^ d)
        state[offset + 3] = d ^ mixed ^ _aes_xtime(d ^ a)


def _aes_inv_mix_columns(state):
    for column in range(4):
        offset = column * 4
        a, b, c, d = state[offset:offset + 4]
        a2, b2, c2, d2 = _aes_xtime(a), _aes_xtime(b), _aes_xtime(c), _aes_xtime(d)
        a4, b4, c4, d4 = _aes_xtime(a2), _aes_xtime(b2), _aes_xtime(c2), _aes_xtime(d2)
        a8, b8, c8, d8 = _aes_xtime(a4), _aes_xtime(b4), _aes_xtime(c4), _aes_xtime(d4)
        state[offset] = (a8 ^ a4 ^ a2) ^ (b8 ^ b2 ^ b) ^ (c8 ^ c4 ^ c) ^ (d8 ^ d)
        state[offset + 1] = (a8 ^ a) ^ (b8 ^ b4 ^ b2) ^ (c8 ^ c2 ^ c) ^ (d8 ^ d4 ^ d)
        state[offset + 2] = (a8 ^ a4 ^ a) ^ (b8 ^ b) ^ (c8 ^ c4 ^ c2) ^ (d8 ^ d2 ^ d)
        state[offset + 3] = (a8 ^ a2 ^ a) ^ (b8 ^ b4 ^ b) ^ (c8 ^ c) ^ (d8 ^ d4 ^ d2)


def _aes_crypt_block(key, block, decrypt=False):
    rounds = len(key) // 4 + 6
    round_keys = _aes_expand_key(key)
    state = list(block)
    if decrypt:
        for index in range(16):
            state[index] ^= round_keys[rounds * 16 + index]
        for round_index in range(rounds - 1, 0, -1):
            _aes_inv_shift_rows(state)
            state = [MINIOS_IPV6_PEER_AES_INV_SBOX[value] for value in state]
            for index in range(16):
                state[index] ^= round_keys[round_index * 16 + index]
            _aes_inv_mix_columns(state)
        _aes_inv_shift_rows(state)
        state = [MINIOS_IPV6_PEER_AES_INV_SBOX[value] for value in state]
        for index in range(16):
            state[index] ^= round_keys[index]
    else:
        for index in range(16):
            state[index] ^= round_keys[index]
        for round_index in range(1, rounds):
            state = [MINIOS_IPV6_PEER_AES_SBOX[value] for value in state]
            _aes_shift_rows(state)
            _aes_mix_columns(state)
            for index in range(16):
                state[index] ^= round_keys[round_index * 16 + index]
        state = [MINIOS_IPV6_PEER_AES_SBOX[value] for value in state]
        _aes_shift_rows(state)
        for index in range(16):
            state[index] ^= round_keys[rounds * 16 + index]
    return bytes(state)


def aes_cbc_encrypt(key, iv, data):
    result = bytearray()
    chain = iv
    for offset in range(0, len(data), 16):
        block = bytes(data[offset + index] ^ chain[index] for index in range(16))
        encrypted = _aes_crypt_block(key, block, False)
        result.extend(encrypted)
        chain = encrypted
    return bytes(result)


def aes_cbc_decrypt(key, iv, data):
    result = bytearray()
    chain = iv
    for offset in range(0, len(data), 16):
        ciphertext = data[offset:offset + 16]
        decrypted = _aes_crypt_block(key, ciphertext, True)
        result.extend(decrypted[index] ^ chain[index] for index in range(16))
        chain = ciphertext
    return bytes(result)


def aes128_cbc_encrypt(key, iv, data):
    return aes_cbc_encrypt(key, iv, data)


def aes128_cbc_decrypt(key, iv, data):
    return aes_cbc_decrypt(key, iv, data)


def ipv6_ah_icv(header, ah_bytes, payload, key, esn_high=None):
    mutable = bytearray(header)
    mutable[0] = 0x60
    mutable[1] = 0
    mutable[2] = 0
    mutable[3] = 0
    mutable[7] = 0
    zeroed_ah = bytearray(ah_bytes)
    zeroed_ah[12:] = b"\0" * (len(zeroed_ah) - 12)
    data = bytes(mutable) + bytes(zeroed_ah) + payload
    if esn_high is not None:
        data += struct.pack("!I", esn_high)
    return ipv6_hmac_sha256(key, data)[:MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES]


def ipv6_esp_config(spi):
    if spi == MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_SPI:
        return ("sha512", MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_AUTH_KEY, MINIOS_IPV6_PEER_IPSEC_STRONG_AUTH_BYTES,
                MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_CRYPT_KEY)
    if spi == MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_SPI:
        return ("sha384", MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_AUTH_KEY, MINIOS_IPV6_PEER_IPSEC_MEDIUM_AUTH_BYTES,
                MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_CRYPT_KEY)
    return ("sha256", MINIOS_IPV6_PEER_IPSEC_ESP_AUTH_KEY, MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES,
            MINIOS_IPV6_PEER_IPSEC_ESP_CRYPT_KEY)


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
        self.ipsec_ah_sequence = MINIOS_IPV6_PEER_IPSEC_AH_SEQUENCE
        self.ipsec_esp_sequence = MINIOS_IPV6_PEER_IPSEC_ESP_SEQUENCE
        self.ipsec_esn_ah_sequence = MINIOS_IPV6_PEER_IPSEC_ESN_INITIAL_SEQUENCE
        self.ipsec_esn_esp_sequence = MINIOS_IPV6_PEER_IPSEC_ESN_INITIAL_SEQUENCE
        self.inbound_ipsec = False
        self.inbound_esn = False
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

    def _handle_ipv6(self, payload, addr, src_mac, tunnel=False):
        if not tunnel:
            self.inbound_ipsec = False
            self.inbound_esn = False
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
        if next_header == MINIOS_IPV6_PEER_IPSEC_AH_NEXT_HEADER:
            if not self._verify_inbound_ah(payload[:40], body):
                return
            ah_length = (body[1] + 2) * 4
            if ah_length < 12 or ah_length > len(body):
                return
            next_header = body[0]
            body = body[ah_length:]
            self.inbound_ipsec = True
        elif next_header == MINIOS_IPV6_PEER_IPSEC_ESP_NEXT_HEADER:
            result = self._decrypt_inbound_esp(body)
            if result is None:
                return
            next_header, body = result
            self.inbound_ipsec = True
        if next_header == 41:
            self._handle_ipv6(body, addr, src_mac, True)
            return
        if next_header == 58:
            self._handle_icmpv6(src, dst, body, addr, src_mac)
        elif next_header == 17:
            self._handle_udp6(src, dst, body, addr, src_mac)
        elif next_header == 6:
            self._handle_tcp6(src, dst, body, addr, src_mac)

    def _verify_inbound_ah(self, header, body):
        if len(body) < 12 + MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES:
            return False
        ah_length = (body[1] + 2) * 4
        if ah_length != 12 + MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES or ah_length > len(body):
            return False
        if struct.unpack("!I", body[4:8])[0] != MINIOS_IPV6_PEER_IPSEC_AH_SPI:
            return False
        received = body[12:12 + MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES]
        expected = ipv6_ah_icv(header, body[:ah_length], body[ah_length:], MINIOS_IPV6_PEER_IPSEC_AH_KEY)
        if expected == received:
            self.inbound_esn = False
            return True
        expected_esn = ipv6_ah_icv(header, body[:ah_length], body[ah_length:],
                                   MINIOS_IPV6_PEER_IPSEC_AH_KEY, 0)
        if expected_esn == received:
            self.inbound_esn = True
            return True
        return False

    def _decrypt_inbound_esp(self, body):
        if len(body) < 8:
            return None
        spi = struct.unpack("!I", body[:4])[0]
        hash_name, auth_key, icv_len, crypt_key = ipv6_esp_config(spi)
        prefix = 8 + 16
        if len(body) < prefix + 16 + icv_len:
            return None
        authenticated = body[:-icv_len]
        received = body[-icv_len:]
        expected = ipv6_hmac(auth_key, authenticated, hash_name)[:icv_len]
        if expected == received:
            self.inbound_esn = False
        else:
            expected_esn = ipv6_hmac(
                auth_key, authenticated + struct.pack("!I", 0), hash_name)[:icv_len]
            if expected_esn != received:
                return None
            self.inbound_esn = True
        ciphertext = body[prefix:-icv_len]
        plaintext = aes_cbc_decrypt(crypt_key, body[8:24], ciphertext)
        if len(plaintext) < 2:
            return None
        padding = plaintext[-2]
        next_header = plaintext[-1]
        if padding > len(plaintext) - 2:
            return None
        return next_header, plaintext[:len(plaintext) - padding - 2]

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
            # Losing the R bit during neighbor refresh withdraws the default
            # router even while the lifetime advertised in the RA is valid.
            flags = MINIOS_IPV6_PEER_NA_FLAGS
            if target == MINIOS_IPV6_PEER_LL_ADDR:
                flags |= MINIOS_IPV6_PEER_NA_ROUTER_FLAG
            na[4:8] = struct.pack("!I", flags)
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
        if dst == MINIOS_IPV6_PEER_ECHO_ADDR and dport == MINIOS_IPV6_PEER_NAT_T_PORT:
            self._handle_nat_t_udp6(src, src_mac, addr, payload)
            return
        if dst == MINIOS_IPV6_PEER_MULTICAST_GROUP and dport == MINIOS_IPV6_PEER_MULTICAST_PORT:
            if payload == MINIOS_IPV6_PEER_MULTICAST_REQUEST:
                self._send_udp6(MINIOS_IPV6_PEER_ECHO_ADDR, MINIOS_IPV6_PEER_MULTICAST_GROUP,
                                MINIOS_IPV6_PEER_MULTICAST_PORT, MINIOS_IPV6_PEER_MULTICAST_PORT,
                                MINIOS_IPV6_PEER_MULTICAST_RESPONSE, MINIOS_IPV6_PEER_MULTICAST_MAC, addr)
            return
        if (
            payload == MINIOS_IPV6_PEER_POLICY_PROBE_PAYLOAD
            and dst in (MINIOS_IPV6_PEER_ECHO_ADDR, MINIOS_IPV6_PEER_SLAAC_ECHO_ADDR)
            and dport == MINIOS_IPV6_PEER_ECHO_PORT
        ):
            reply = (
                MINIOS_IPV6_PEER_POLICY_IPSEC_RESPONSE
                if self.inbound_ipsec
                else MINIOS_IPV6_PEER_POLICY_PLAIN_RESPONSE
            )
            self._send_udp6(dst, src, dport, sport, reply, src_mac, addr)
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
            elif payload == MINIOS_IPV6_PEER_IPSEC_AH_ECHO_PAYLOAD:
                self._send_udp6_ipsec_ah(dst, src, dport, sport, payload, src_mac, addr, False)
            elif payload == MINIOS_IPV6_PEER_IPSEC_BAD_AH_PAYLOAD:
                self._send_udp6_ipsec_ah(dst, src, dport, sport, payload, src_mac, addr, True)
            elif payload == MINIOS_IPV6_PEER_IPSEC_ESP_ECHO_PAYLOAD:
                self._send_udp6_ipsec_esp(dst, src, dport, sport, payload, src_mac, addr, False)
            elif payload == MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_PAYLOAD:
                self._send_udp6_ipsec_esp(dst, src, dport, sport, payload, src_mac, addr, False)
            elif payload == MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_PAYLOAD:
                self._send_udp6_ipsec_esp(dst, src, dport, sport, payload, src_mac, addr, False)
            elif payload == MINIOS_IPV6_PEER_IPSEC_BAD_ESP_PAYLOAD:
                self._send_udp6_ipsec_esp(dst, src, dport, sport, payload, src_mac, addr, True)
            elif payload == MINIOS_IPV6_PEER_IPSEC_REPLAY_AH_PAYLOAD:
                self._send_udp6_ipsec_ah(dst, src, dport, sport, payload, src_mac, addr, False, True)
            elif payload == MINIOS_IPV6_PEER_IPSEC_REPLAY_ESP_PAYLOAD:
                self._send_udp6_ipsec_esp(dst, src, dport, sport, payload, src_mac, addr, False, True)
            elif payload == MINIOS_IPV6_PEER_IPSEC_TUNNEL_AH_ECHO_PAYLOAD:
                self._send_udp6_ipsec_tunnel_ah(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_IPSEC_TUNNEL_ESP_ECHO_PAYLOAD:
                self._send_udp6_ipsec_tunnel_esp(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_IPSEC_ESN_AH_PAYLOAD:
                if self.inbound_esn:
                    self._send_udp6_ipsec_esn_ah(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_IPSEC_ESN_ESP_PAYLOAD:
                if self.inbound_esn:
                    self._send_udp6_ipsec_esn_esp(dst, src, dport, sport, payload, src_mac, addr)
            elif payload == MINIOS_IPV6_PEER_IPSEC_ESN_REPLAY_AH_PAYLOAD:
                if self.inbound_esn:
                    self._send_udp6_ipsec_esn_ah(dst, src, dport, sport, payload, src_mac, addr, True)
            elif payload == MINIOS_IPV6_PEER_IPSEC_ESN_REPLAY_ESP_PAYLOAD:
                if self.inbound_esn:
                    self._send_udp6_ipsec_esn_esp(dst, src, dport, sport, payload, src_mac, addr, True)
            else:
                self._send_udp6(dst, src, dport, sport, payload, src_mac, addr,
                                extensions=payload == MINIOS_IPV6_PEER_EXT_ECHO_PAYLOAD)
        elif dst == MINIOS_IPV6_PEER_ROUTED_ECHO_ADDR and dport == MINIOS_IPV6_PEER_ECHO_PORT and is_local_source:
            self._send_udp6(dst, src, dport, sport, payload, src_mac, addr)

    def _handle_nat_t_udp6(self, src, src_mac, addr, payload):
        result = self._decrypt_inbound_esp(payload)
        if result is None:
            return
        next_header, inner = result
        if next_header != 17 or len(inner) < 8:
            return
        client_port, echo_port, inner_len, inner_csum = struct.unpack("!HHHH", inner[:8])
        if inner_len < 8 or inner_len > len(inner):
            return
        if inner_csum != 0 and ipv6_checksum(src, MINIOS_IPV6_PEER_ECHO_ADDR, 17, inner[:inner_len]) != 0:
            return
        inner_payload = inner[8:inner_len]
        outer_source_port = MINIOS_IPV6_PEER_NAT_T_PORT
        if inner_payload == MINIOS_IPV6_PEER_NAT_T_MAPPING_PAYLOAD:
            outer_source_port = MINIOS_IPV6_PEER_NAT_T_MAPPING_PORT
        self._send_udp6_nat_t_esp(src, src_mac, addr, echo_port, client_port, inner_payload, outer_source_port)

    def _send_udp6_nat_t_esp(self, guest_src, dst_mac, addr, sport, dport, payload, outer_source_port):
        inner = self._udp6_datagram(MINIOS_IPV6_PEER_ECHO_ADDR, guest_src, sport, dport, payload)
        unpadded = len(inner) + 2
        padding = (16 - (unpadded % 16)) % 16
        plaintext = inner + b"\0" * padding + bytes((padding, 17))
        iv = MINIOS_IPV6_PEER_IPSEC_ESP_IV
        ciphertext = aes128_cbc_encrypt(MINIOS_IPV6_PEER_IPSEC_ESP_CRYPT_KEY, iv, plaintext)
        sequence = self.ipsec_esp_sequence
        self.ipsec_esp_sequence = sequence + 1 if sequence < MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX else 1
        esp = struct.pack("!II", MINIOS_IPV6_PEER_IPSEC_ESP_SPI, sequence) + iv + ciphertext
        icv = ipv6_hmac_sha256(MINIOS_IPV6_PEER_IPSEC_ESP_AUTH_KEY, esp)[:MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES]
        esp_payload = esp + icv
        outer = struct.pack("!HHHH", outer_source_port, MINIOS_IPV6_PEER_NAT_T_PORT,
                            len(esp_payload) + 8, 0) + esp_payload
        csum = ipv6_checksum(MINIOS_IPV6_PEER_ECHO_ADDR, guest_src, 17, outer)
        if csum == 0:
            csum = 0xFFFF
        outer = outer[:6] + struct.pack("!H", csum) + outer[8:]
        self._ipv6_send(MINIOS_IPV6_PEER_ECHO_ADDR, guest_src, 17, outer, dst_mac, addr, 64)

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

    def _send_udp6_ipsec_ah(self, src, dst, sport, dport, payload, dst_mac, addr, corrupt, duplicate=False):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        icv_len = MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES
        ah_length = 12 + icv_len
        sequence = self.ipsec_ah_sequence
        self.ipsec_ah_sequence = sequence + 1 if sequence < MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX else 1
        ah = bytearray(struct.pack("!BBHII", 17, ah_length // 4 - 2, 0, MINIOS_IPV6_PEER_IPSEC_AH_SPI, sequence))
        ah.extend(b"\0" * icv_len)
        header = struct.pack("!IHBB", 0x60000000, ah_length + len(udp), 51, 64) + src + dst
        icv = ipv6_ah_icv(header, bytes(ah), udp, MINIOS_IPV6_PEER_IPSEC_AH_KEY)
        ah[12:12 + icv_len] = icv
        if corrupt:
            ah[-1] ^= 0x5A
        self._ipv6_send(src, dst, 51, bytes(ah) + udp, dst_mac, addr, 64)
        if duplicate:
            self._ipv6_send(src, dst, 51, bytes(ah) + udp, dst_mac, addr, 64)

    def _send_udp6_ipsec_esp(self, src, dst, sport, dport, payload, dst_mac, addr, corrupt, duplicate=False):
        if payload == MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_PAYLOAD:
            spi = MINIOS_IPV6_PEER_IPSEC_STRONG_ESP_SPI
        elif payload == MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_PAYLOAD:
            spi = MINIOS_IPV6_PEER_IPSEC_MEDIUM_ESP_SPI
        else:
            spi = MINIOS_IPV6_PEER_IPSEC_ESP_SPI
        hash_name, auth_key, icv_len, crypt_key = ipv6_esp_config(spi)
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        unpadded = len(udp) + 2
        padding = (16 - (unpadded % 16)) % 16
        plaintext = udp + b"\0" * padding + bytes((padding, 17))
        iv = MINIOS_IPV6_PEER_IPSEC_ESP_IV
        ciphertext = aes_cbc_encrypt(crypt_key, iv, plaintext)
        sequence = self.ipsec_esp_sequence
        self.ipsec_esp_sequence = sequence + 1 if sequence < MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX else 1
        esp = struct.pack("!II", spi, sequence) + iv + ciphertext
        icv = ipv6_hmac(auth_key, esp, hash_name)[:icv_len]
        if corrupt:
            icv = icv[:-1] + bytes((icv[-1] ^ 0x5A,))
        self._ipv6_send(src, dst, 50, esp + icv, dst_mac, addr, 64)
        if duplicate:
            self._ipv6_send(src, dst, 50, esp + icv, dst_mac, addr, 64)

    def _next_esn_sequence(self, ah):
        if ah:
            sequence = self.ipsec_esn_ah_sequence
            self.ipsec_esn_ah_sequence = (sequence + 1) & 0xFFFFFFFFFFFFFFFF
            return sequence
        sequence = self.ipsec_esn_esp_sequence
        self.ipsec_esn_esp_sequence = (sequence + 1) & 0xFFFFFFFFFFFFFFFF
        return sequence

    def _send_udp6_ipsec_esn_ah(self, src, dst, sport, dport, payload, dst_mac, addr, duplicate=False):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        icv_len = MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES
        ah_length = 12 + icv_len
        sequence = self._next_esn_sequence(True)
        low = sequence & MINIOS_IPV6_PEER_IPSEC_ESN_LOW_MASK
        high = sequence >> MINIOS_IPV6_PEER_IPSEC_ESN_HIGH_SHIFT
        ah = bytearray(struct.pack("!BBHII", 17, ah_length // 4 - 2, 0, MINIOS_IPV6_PEER_IPSEC_AH_SPI, low))
        ah.extend(b"\0" * icv_len)
        header = struct.pack("!IHBB", 0x60000000, ah_length + len(udp), 51, 64) + src + dst
        icv = ipv6_ah_icv(header, bytes(ah), udp, MINIOS_IPV6_PEER_IPSEC_AH_KEY, high)
        ah[12:12 + icv_len] = icv
        self._ipv6_send(src, dst, 51, bytes(ah) + udp, dst_mac, addr, 64)
        if duplicate:
            self._ipv6_send(src, dst, 51, bytes(ah) + udp, dst_mac, addr, 64)

    def _send_udp6_ipsec_esn_esp(self, src, dst, sport, dport, payload, dst_mac, addr, duplicate=False):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        unpadded = len(udp) + 2
        padding = (16 - (unpadded % 16)) % 16
        plaintext = udp + b"\0" * padding + bytes((padding, 17))
        iv = MINIOS_IPV6_PEER_IPSEC_ESP_IV
        ciphertext = aes128_cbc_encrypt(MINIOS_IPV6_PEER_IPSEC_ESP_CRYPT_KEY, iv, plaintext)
        sequence = self._next_esn_sequence(False)
        low = sequence & MINIOS_IPV6_PEER_IPSEC_ESN_LOW_MASK
        high = sequence >> MINIOS_IPV6_PEER_IPSEC_ESN_HIGH_SHIFT
        esp = struct.pack("!II", MINIOS_IPV6_PEER_IPSEC_ESP_SPI, low) + iv + ciphertext
        icv = ipv6_hmac_sha256(MINIOS_IPV6_PEER_IPSEC_ESP_AUTH_KEY, esp + struct.pack("!I", high))[
            :MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES]
        self._ipv6_send(src, dst, 50, esp + icv, dst_mac, addr, 64)
        if duplicate:
            self._ipv6_send(src, dst, 50, esp + icv, dst_mac, addr, 64)

    def _send_udp6_ipsec_tunnel_ah(self, src, dst, sport, dport, payload, dst_mac, addr):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        inner = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp
        icv_len = MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES
        ah_length = 12 + icv_len
        sequence = self.ipsec_ah_sequence
        self.ipsec_ah_sequence = sequence + 1 if sequence < MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX else 1
        ah = bytearray(struct.pack("!BBHII", 41, ah_length // 4 - 2, 0, MINIOS_IPV6_PEER_IPSEC_AH_SPI, sequence))
        ah.extend(b"\0" * icv_len)
        header = struct.pack("!IHBB", 0x60000000, ah_length + len(inner), 51, 64) + src + dst
        icv = ipv6_ah_icv(header, bytes(ah), inner, MINIOS_IPV6_PEER_IPSEC_AH_KEY)
        ah[12:12 + icv_len] = icv
        self._ipv6_send(src, dst, 51, bytes(ah) + inner, dst_mac, addr, 64)

    def _send_udp6_ipsec_tunnel_esp(self, src, dst, sport, dport, payload, dst_mac, addr):
        udp = self._udp6_datagram(src, dst, sport, dport, payload)
        inner = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp
        unpadded = len(inner) + 2
        padding = (16 - (unpadded % 16)) % 16
        plaintext = inner + b"\0" * padding + bytes((padding, 41))
        iv = MINIOS_IPV6_PEER_IPSEC_ESP_IV
        ciphertext = aes128_cbc_encrypt(MINIOS_IPV6_PEER_IPSEC_ESP_CRYPT_KEY, iv, plaintext)
        sequence = self.ipsec_esp_sequence
        self.ipsec_esp_sequence = sequence + 1 if sequence < MINIOS_IPV6_PEER_IPSEC_SEQUENCE_MAX else 1
        esp = struct.pack("!II", MINIOS_IPV6_PEER_IPSEC_ESP_SPI, sequence) + iv + ciphertext
        icv = ipv6_hmac_sha256(MINIOS_IPV6_PEER_IPSEC_ESP_AUTH_KEY, esp)[:MINIOS_IPV6_PEER_IPSEC_AUTH_BYTES]
        self._ipv6_send(src, dst, 50, esp + icv, dst_mac, addr, 64)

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
