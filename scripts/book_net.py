#!/usr/bin/env python3
"""Chapter 9. Instrument Git tag lesson-07 in disposable QEMU builds."""
import argparse
import re
import struct

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot

MINIOS_BOOK_NET_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/net"


def equal(got, expected, what):
    if got != expected:
        raise SystemExit(f"{what}: got {got!r}, expected {expected!r}")


def rows(log, prefix):
    return [x for x in log.splitlines() if x.startswith("[" + prefix + "]")]


def report(log, group, expected):
    got = rows(log, group)
    equal(got, ["[" + group + "] " + s for s in expected], group)
    print(*got, sep="\n")


def build(d, main, source=None):
    kmain = d / "kernel/init/kmain.cpp"
    code = kmain.read_text()
    start = code.index("    sched::run_selftests();")
    end = code.index('    kprintf("\\n[minios] Self-checks complete', start)
    kmain.write_text('extern "C" void book_net();\n' + code[:start] + main + "\n" + code[end:])
    if source:
        with (d / "kernel/net/tcp_socket.cpp").open("a") as out:
            out.write("\n" + (MINIOS_BOOK_NET_LAB_DIR / source).read_text())
    run(d, "make", "-j4", "build")


def boot(d, nic=False):
    options = ["-nic", "none"]
    if nic:
        options = ["-netdev", "user,id=net0,restrict=on", "-device",
                   "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56",
                   "-object", "filter-dump,id=book,netdev=net0,file=frames.pcap"]
    log = run(d, "qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-nographic",
              "-smp", "1", "-m", "128M", *options, "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, "Self-checks complete")
    return log


def packets(path):
    data = path.read_bytes()
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[data[:4]]
    equal(struct.unpack_from(order + "I", data, 20)[0], 1, "Ethernet capture")
    pos = 24
    while pos < len(data):
        _, _, n, original = struct.unpack_from(order + "IIII", data, pos)
        pos += 16
        equal(n, original, "full capture")
        frame = data[pos:pos+n]
        equal(len(frame), n, "frame length")
        yield frame
        pos += n


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    acc = sum(x[0] for x in struct.iter_unpack("!H", data))
    while acc >> 16:
        acc = (acc >> 16) + (acc & 65535)
    return (~acc) & 65535


def baseline(d):
    log = run(d, "make", "-j4", "test-p7")
    print(*rows(log, "phase7"), sep="\n")
    print(check(log, r"\[OK\].*").group())


def wire(d):
    driver = d / "kernel/drivers/virtio_net.cpp"
    tx = "    g_txq.last_used_idx = g_txq.used->idx;"
    replace(driver, tx, tx + r'''
    kprintf("[tx] n=%u desc=%u frame=%lu\n", static_cast<u32>(g_txq.last_used_idx),
            g_txq.desc[0].len, static_cast<u64>(len));''')
    replace(driver, "    return frame_len;", r'''    kprintf("[rx] n=%u slot=%u id=%u total=%u frame=%lu avail=%u\n",
            static_cast<u32>(g_rxq.last_used_idx), static_cast<u32>(slot), desc_id, total_len,
            static_cast<u64>(frame_len), static_cast<u32>(g_rxq.avail->idx));
    return frame_len;''')
    build(d, r'''    net::init();
    KASSERT(net::ping(net::IP_LOOPBACK, 1, 50) >= 0, "loop");
    KASSERT(net::ping(net::IP_LOCAL, 2, 50) >= 0, "local");
    kprintf("[wire] local done\n");
    for (u16 i = 3; i <= 11; ++i) {
        KASSERT(net::ping(net::IP_GATEWAY, i, 200) >= 0, "gateway");
    }''')
    log = boot(d, True)
    capture = list(packets(d / "frames.pcap"))
    print(*[l for l in log.splitlines() if l.startswith(("[tx]", "[rx]", "[wire]"))], sep="\n")
    equal(len(capture), 20, "one ARP exchange, nine echo exchanges")
    equal(log.index("[wire]") < log.index("[tx]"), True, "local path")
    version = int(check(log, r"Found VirtIO-Net v([12])")[1])
    h = 10 if version == 1 else 12
    src, dst = bytes.fromhex("0a00020f"), bytes.fromhex("0a000202")
    host, gw = bytes.fromhex("525400123456"), capture[1][6:12]
    equal(capture[0], bytes([255])*6 + host + bytes.fromhex("08060001080006040001")
          + host + src + bytes(6) + dst, "ARP question")
    equal(capture[1][:42], host + gw + bytes.fromhex("08060001080006040002")
          + gw + dst + host + src, "ARP answer")
    equal((len(rows(log, "tx")), len(rows(log, "rx"))), (10, 10), "request counts")
    for i in range(10):
        tx, rx = capture[2*i:2*i+2]
        equal(rows(log, "tx")[i], f"[tx] n={i+1} desc={len(tx)+h} frame={len(tx)}", "TX")
        m = check(rows(log, "rx")[i], r"n=(\d+) slot=(\d+) id=(\d+) total=(\d+) frame=(\d+) avail=(\d+)")
        num, slot, did, total, size, avail = map(int, m.groups())
        equal((num, slot, did < 8, total, size, avail),
              (i+1, i%8, True, len(rx)+h, len(rx), i+9), "RX")
        if not i:
            continue
        for request, frame in ((True, tx), (False, rx)):
            equal(frame[:14], (gw+host if request else host+gw)+b"\x08\x00", "L2")
            ip = frame[14:34]
            equal((ip[0], ip[2:4], ip[9], ip[12:20], checksum(ip)),
                  (0x45, b"\x00\x2c", 1, (src+dst if request else dst+src), 0), "IPv4")
            if request:
                equal(int.from_bytes(ip[4:6], "big"), i+4, "IP ID including local traffic")
            msg = frame[34:58]
            equal((msg[:2], msg[4:], checksum(msg)),
                  (bytes([8 if request else 0, 0]), struct.pack("!HH", 0x1337, i+2)
                   + b"minios-icmp-ping", 0), "echo")
    for f in capture[:4]:
        print(len(f), f.hex())


def local(d, name):
    build(d, "    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);\n    book_net();", name + ".hpp")
    return boot(d)


def buffers(d):
    log = local(d, "buffers")
    report(log, "buf", [f"data={i} tail={j} size={j-i} room={1800-j}"
                        for i, j in ((128, 128), (128, 133), (108, 133), (88, 133),
                                     (74, 133), (74, 133), (128, 133))])
    data = bytes((17 + i*31) % 256 for i in range(1672))
    fp = 0
    for n in range(len(data)+1):
        fp = ((fp * 65599) ^ checksum(data[:n])) & 0xffffffff
    report(log, "sum", [f"lengths=1673 fingerprint={fp:08x} odd={checksum(b'HELLO'):04x} twice=fffe"])


def datagram(d):
    log = local(d, "datagram")
    report(log, "udp", ["first=ABC second=XYZ from=7f000001/40000 events=4/5/5/4",
                        "empty=0 after=4 fits=1672 larger=-1 absent=1 ready=4"])


def stream(d):
    log = local(d, "stream")
    report(log, "stream", ["listen=0/1/0 client=4 server=4",
                           "data=ABC/DEXYZ/END events=17/17 eof=0 reply=-1"])


def observe(d, linger):
    path = d / "kernel/net/tcp_socket.cpp"
    replace(path, "    return ipv4_send(dst_ip, IPPROTO_TCP, skb);", (MINIOS_BOOK_NET_LAB_DIR/"trace.hpp").read_text())
    replace(path, "    unregister_socket(s);", r'''    kprintf("[drop] port=%u state=%u una=%u nxt=%u rcv=%u\n",
            static_cast<u32>(s->local.port), static_cast<u32>(s->tcp_state), s->snd_una,
            s->snd_nxt, s->rcv_nxt);
    unregister_socket(s);''')
    replace(path, "    if (!exact) {", r'''    if (!exact) {
        kprintf("[unmatched] sport=%u dport=%u flags=%02x\n", static_cast<u32>(sport),
                static_cast<u32>(dport), static_cast<u32>(flags));''')
    if linger:
        retain(path)
    build(d, r'''    net::init();
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    net::run_phase7_selftests();''')
    log = boot(d)
    check(log, "loopback-only")
    check(log, "4-way FIN .*PASS")
    print(*[x for x in log.splitlines() if x.startswith(("[tcp]", "[drop]", "[unmatched]", "[kept]"))], sep="\n")
    payload = b"minios-tcp-3way-handshake-ok!"
    cli, srv = 40001, 8080
    packets = [
        (1, cli, srv, 2, 1000, 0, 8192, b""),
        (2, srv, cli, 18, 5000, 1001, 8192, b""),
        (3, cli, srv, 16, 1001, 5001, 8192, b""),
        (1, cli, srv, 24, 1001, 5001, 8192, payload),
        (2, srv, cli, 16, 5001, 1030, 8163, b""),
        (1, srv, cli, 24, 5001, 1030, 8192, payload),
        (2, cli, srv, 16, 1030, 5030, 8163, b""),
        (1, cli, srv, 17, 1030, 5030, 4096, b""),
        (2, srv, cli, 16, 5030, 1031, 8192, b""),
        (1, srv, cli, 17, 5030, 1031, 4096, b""),
    ]
    if linger:
        packets.append((2, cli, srv, 16, 1031, 5031, 8192, b""))
        equal(rows(log, "unmatched"), [], "matched last FIN")
        equal(rows(log, "kept"), ["[kept] state=6", "[kept] final=9 una=1031 rcv=5031"], "retention")
        check(log, r"\[drop\] port=8080 state=0 una=5031 nxt=5031 rcv=1031")
    else:
        equal(rows(log, "unmatched"), ["[unmatched] sport=8080 dport=40001 flags=11"], "FIN")
        check(log, r"\[drop\] port=40001 state=5 una=1031 nxt=1031 rcv=5030")
        check(log, r"\[drop\] port=8080 state=8 una=5030 nxt=5031 rcv=1031")
    equal(len(rows(log, "tcp")), len(packets), "segment count")
    for row, (dep, src, dst, flags, seq, ack, win, data) in zip(rows(log, "tcp"), packets):
        pseudo = bytes.fromhex("7f0000017f0000010006") + struct.pack("!H", 20+len(data))
        tcp = struct.pack("!HHIIBBHHH", src, dst, seq, ack, 0x50, flags, win, 0, 0)
        value = checksum(pseudo + tcp + data)
        equal(row, f"[tcp] depth={dep} sport={src} dport={dst} flags={flags:02x} seq={seq}"
              f" ack={ack} win={win} len={len(data)} sum={value:04x}", "segment")


def trace(d):
    observe(d, False)


def retain(path):
    replace(path, "Socket* g_sockets[MAX_SOCKETS]{};",
            "Socket* g_sockets[MAX_SOCKETS]{};\nSocket* book_kept = nullptr;")
    replace(path, "    kprintf(\"[drop]", r'''    if (s->tcp_state == TcpState::FinWait2) {
        book_kept = s;
        kprintf("[kept] state=%u\n", static_cast<u32>(s->tcp_state));
        return;
    }
    kprintf("[drop]''')
    marker = "        if (exact->tcp_state == TcpState::SynSent"
    replace(path, marker, (MINIOS_BOOK_NET_LAB_DIR/"fin.hpp").read_text() + "\n" + marker)
    anchor = '    kprintf("[phase7] TCP 3-way'
    replace(path, anchor, r'''    KASSERT(book_kept, "missing retained state");
    kprintf("[kept] final=%u una=%u rcv=%u\n", static_cast<u32>(book_kept->tcp_state),
            book_kept->snd_una, book_kept->rcv_nxt);
    unregister_socket(book_kept);
    delete book_kept;
    book_kept = nullptr;
''' + anchor)


def linger(d):
    observe(d, True)


def window(d):
    log = local(d, "window")
    report(log, "ring", ["sent=8192 h=0 t=0 count=8192 nxt=9193 una=9193 rcv=9193 cwnd=10220",
                         "after=1 nxt=9194 una=9194 rcv=9194 events=5",
                         "sent=8193 h=0 t=0 count=8192 nxt=9194 una=9193 rcv=9193 cwnd=10220",
                         "after=0 nxt=9195 una=9193 rcv=9193 events=4"])
    report(log, "grow", [f"acked={i} cwnd={1460*(i+1) if i<12 else 17776}" for i in range(1, 13)])
    report(log, "wrap", ["nxt=00000004 una=fffffffc rcv=00000004 cwnd=1460"])


def pending(d):
    path = d / "kernel/net/net.cpp"
    marker = "bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb) {"
    replace(path, marker, (MINIOS_BOOK_NET_LAB_DIR/"hold.hpp").read_text() + "\n" + marker)
    replace(path, "        ipv4_input(skb);\n        return true;", r'''        static bool hold = true;
        if (hold && proto == IPPROTO_TCP && skb->len() == 40 && skb->data[33] == 0x10) {
            book_ack = skb;
            hold = false;
            return true;
        }
        ipv4_input(skb);
        return true;''')
    path = d / "kernel/net/tcp_socket.cpp"
    replace(path, "namespace net {", "namespace net {\nextern SkBuff* book_ack;\nvoid book_deliver_ack();")
    log = local(d, "pending")
    report(log, "pending", ["queued=1 listener=1 child=3 client=4",
                            "queued=2 first=4 second=4", "peer=40000/40001 queued=0 listener=0"])


def readers(d):
    log = local(d, "readers")
    report(log, "wait", [f"queued={q} runnable={r} done={done} mask={mask}"
                         for q, r, done, mask in ((2, 0, 0, 4), (0, 2, 0, 5), (1, 0, 1, 4),
                                                  (0, 1, 1, 5), (0, 0, 2, 4))])


    for retry in (False, True):
        with snapshot("07") as other:
            contest(other, retry)


def contest(d, retry):
    path = d / "kernel/net/tcp_socket.cpp"
    text = path.read_text()
    start = text.index("    sched::sleep_until", text.index("isize sock_recvfrom("))
    end = text.index("    usize copy_len", start)
    body = text[start:end]
    old = "    SkBuff* skb = nullptr;"
    body = body.replace(old, "    book_gap();\n" + old)
    if retry:
        # Retry only if there is no node. A zero-length datagram still has a node.
        body = body.replace(old + "\n", "").split("    if (!skb)")[0]
        body = old + "\n    while (!skb) {\n" + "".join(
            "    " + x + "\n" if x else "\n" for x in body.splitlines()) + "    }\n\n"
    replace(path, text[start:end], body)
    replace(path, "namespace net {", "namespace net {\nvoid book_gap();")
    log = local(d, "contest")
    report(log, "contest", ["requeued=1 first=1/B second=A mask=4 rest=-" if retry else
                             "requeued=0 first=0/- second=A mask=5 rest=B"])


def install_credit(d):
    # Only for the lossless, in-order, single-core loopback experiment.
    path = d / "kernel/net/tcp_socket.cpp"
    replace(path, "    u32 ssthresh = 16384;", "    u32 ssthresh = 16384;\n    u32 peer_win = 0;")
    replace(path, "            if ((flags & TCP_ACK) && ack > exact->snd_una) {",
            (MINIOS_BOOK_NET_LAB_DIR/"advance.hpp").read_text().rstrip())
    replace(path, "            seq = s->snd_nxt;\n            s->snd_nxt += static_cast<u32>(chunk);",
            (MINIOS_BOOK_NET_LAB_DIR/"guard.hpp").read_text().rstrip())
    replace(path, "    usize got = 0;", "    usize got = 0;\n    u32 seq = 0, ack = 0;\n    u16 win = 0;")
    replace(path, "            --s->rx_count;\n        }\n    }\n    return static_cast<isize>(got);",
            r'''            --s->rx_count;
        }
        if (got && s->tcp_state == TcpState::Established) {
            win = static_cast<u16>(SOCK_RX_CAP - s->rx_count);
            seq = s->snd_nxt;
            ack = s->rcv_nxt;
        }
    }
    if (win) {
        tcp_send_segment(s->peer.ip, s->local.port, s->peer.port, seq, ack, TCP_ACK, win);
    }
    return static_cast<isize>(got);''')


def credit(d):
    install_credit(d)
    log = local(d, "credit")
    report(log, "credit", ["sent=8192 blocked=0 peer=0 nxt=9193 una=9193",
                           "reopened=1 last=1 count=8192 head=1 tail=1",
                           "peer=8192 nxt=9194 una=9194 rcv=9194 count=0",
                           "wrap=00000004/00000004/00000004"])


def transplant(d):
    # Bring only the task handoff protocol forward. Leave the WaitQueue callbacks at 07.
    for name in ("include/sched/task.hpp", "sched.cpp"):
        path = "kernel/sched/" + name
        source = run(MINIOS_BOOK_LABS_ROOT_DIR, "git", "show", "lesson-13:" + path)
        dest = d / path
        if name == "sched.cpp":
            orig = dest.read_text()
            a = "void WaitQueueHead::wake_one("
            b = "// Public Scheduler API"
            source = source[:source.index(a)] + orig[orig.index(a):orig.index(b)] + source[source.index(b):]
        dest.write_text(source)


def handoff(d):
    for patched in (False, True):
        if patched:
            transplant(d)
            run(d, "make", "clean")
        # Keep kmain and the probe intact across both builds.
        if not patched:
            log = local(d, "handoff")
        else:
            run(d, "make", "-j4", "build")
            log = boot(d)
        print("task handoff from", "13" if patched else "07")
        report(log, "handoff", ["state=1 cpu=1 linked=0", "state=2 cpu=1 linked=0",
                                f"state=0 cpu=1 linked={int(not patched)}",
                                "state=1 cpu=1 linked=0" if patched else "state=0 cpu=1 linked=1"])


def delayed(d, limited):
    if limited:
        install_credit(d)
    path = d / "kernel/net/net.cpp"
    marker = "bool ipv4_send(u32 dst_ip, u8 proto, SkBuff* skb) {"
    replace(path, marker, r'''bool book_holding = false;
u32 book_n = 0;
SkBuff* book_acks[4]{};
void book_release() {
    book_holding = false;
    for (u32 i = 0; i < book_n; ++i) {
        ipv4_input(book_acks[i]);
        book_acks[i] = nullptr;
    }
    book_n = 0;
}
''' + marker)
    replace(path, "        ipv4_input(skb);\n        return true;", r'''        if (book_holding && proto == IPPROTO_TCP && skb->len() == 40 && skb->data[33] == 0x10) {
            KASSERT(book_n < 4, "ACK buffer");
            book_acks[book_n++] = skb;
            return true;
        }
        ipv4_input(skb);
        return true;''')
    path = d / "kernel/net/tcp_socket.cpp"
    replace(path, "namespace net {", "namespace net {\nextern bool book_holding;\n"
            "extern u32 book_n;\nvoid book_release();")
    log = local(d, "flight")
    if limited:
        report(log, "flight", ["first=1460 held=2 flight=1460 received=1460 cwnd=1460",
                               "released una=2461 flight=0 cwnd=4380",
                               "rest=2740 received=4200 una=5201"])
    else:
        report(log, "flight", ["first=4200 held=3 flight=4200 received=4200 cwnd=1460",
                               "released una=5201 flight=0 cwnd=5840",
                               "rest=0 received=4200 una=5201"])


def flight(d):
    delayed(d, False)
    with snapshot("07") as limited:
        delayed(limited, True)


if __name__ == "__main__":
    groups = (wire, buffers, datagram, stream, trace, pending, window, credit, flight,
              linger, readers, handoff, baseline)
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("group", choices=["all", "single"] + [f.__name__ for f in groups], default="all", nargs="?")
    group = args.parse_args().group
    for f in groups:
        if group in ("all", f.__name__) or (group == "single" and f != baseline):
            print("---", f.__name__, flush=True)
            with snapshot("07") as folder:
                f(folder)
