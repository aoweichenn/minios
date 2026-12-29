#!/usr/bin/env python3
"""Chapter 13. Exercise the UART, TCP and application protocols in private QEMU guests."""
import argparse
import os
import select
import subprocess
import time
from contextlib import contextmanager

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool
from book_net import equal, packets, report

MINIOS_BOOK_TERMINAL_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/terminal"
MINIOS_BOOK_TERMINAL_TCP_PATH = "kernel/net/tcp_socket.cpp"
MINIOS_BOOK_TERMINAL_NET_PATH = "kernel/net/net.cpp"
MINIOS_BOOK_TERMINAL_HTTP_PATH = "kernel/net/dns_http.cpp"
MINIOS_BOOK_TERMINAL_QEMU_ARGS = ["qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-m", "128M",
        "-display", "none", "-monitor", "none", "-serial", "stdio"]
MINIOS_BOOK_TERMINAL_NIC_ARGS = ["-netdev", "user,id=net0,restrict=on", "-device",
       "virtio-net-device,netdev=net0,mac=52:54:00:12:34:56"]


def build(d, *flags):
    log = run(d, "make", "-j4", "build", *flags)
    for line in log.splitlines():
        if "warning:" in line:
            print(line)


def install(d, name, unit, setup="", prefix=""):
    main = d / "kernel/init/kmain.cpp"
    code = main.read_text()
    start = code.index("    sched::run_selftests();")
    main.write_text('extern "C" void book_probe();\n' + code[:start] + setup + r'''
    book_probe();
    kprintf("[term] done\n");
    sbi::shutdown();
}
''')
    with (d / unit).open("a") as stream:
        stream.write("\n" + prefix + "\n" + (MINIOS_BOOK_TERMINAL_LAB_DIR / (name + ".hpp")).read_text())
    build(d)


def guest(d, *args):
    log = run(d, *MINIOS_BOOK_TERMINAL_QEMU_ARGS, "-smp", "1", *(args or ["-nic", "none"]),
        "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, r"\[term\] done")
    return log


@contextmanager
def interactive(d, *args):
    proc = subprocess.Popen([*MINIOS_BOOK_TERMINAL_QEMU_ARGS, *args, "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH],
        cwd=d, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    pending = bytearray()

    def exchange(marker, data=b""):
        if data:
            equal(proc.stdin.write(data), len(data), "host input")
        deadline = time.monotonic() + 40
        while marker not in pending:
            wait = deadline - time.monotonic()
            if wait <= 0 or not select.select([proc.stdout], [], [], wait)[0]:
                raise SystemExit(f"Timeout awaiting {marker!r}: {pending[-900:]!r}")
            chunk = os.read(proc.stdout.fileno(), 8192)
            if not chunk:
                raise SystemExit(f"Console closed: {pending[-900:]!r}")
            pending.extend(chunk)
        end = pending.index(marker) + len(marker)
        result = bytes(pending[:end])
        del pending[:end]
        return result

    try:
        yield exchange
        equal(proc.wait(timeout=10), 0, "QEMU exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()


def baseline():
    for tag in ("12", "13"):
        with snapshot(tag) as d:
            log = run(d, "make", "-j4", "test-p9")
            print(tag, check(log, r"\[virtio-net\] Found .*").group())
            if tag == "13":
                print(check(log, r"\[phase7\] Reliable TCP .*PASS").group())
            print(check(log, r"\[OK\] Phase 9 .*").group())


def uart():
    with snapshot("12") as d:
        unit = "kernel/drivers/uart.cpp"
        p = d / unit
        replace(p, "usize g_rx_count = 0;", "usize g_rx_count = 0;\nu64 book_irqs = 0, book_bytes = 0;")
        replace(p, "u8 ch = reg(REG_RBR);", """u8 ch = reg(REG_RBR);
        __atomic_fetch_add(&book_bytes, 1, __ATOMIC_RELAXED);""")
        replace(p, "void on_irq() {", "void on_irq() {\n    ++book_irqs;")
        install(d, "uart", unit)
        with interactive(d, "-smp", "1", "-nic", "none") as io:
            io(b"[term] polled ready\r\n")
            io(b"[term] irq ready\r\n", b"@")
            a = io(b"count=24\r\n", bytes(65 + i % 26 for i in range(1033)))
            b = io(b"[term] done\r\n", bytes(range(34)) + b"\xff")
            log = (a+b).decode()
            check(log, r"irq=[1-9]\d* bytes=1034 head=1 tail=1 count=1024 dropped=9")
            check(log, r"resume head=1001 tail=1 count=24")
            check(log, r"refill head=1001 tail=36 count=59")
            check(log, r"empty head=36 tail=36 count=0 last=255")
            print(log.strip())


def editor():
    with snapshot("12") as d:
        build(d, "INTERACTIVE=1")
        with (d / "build/test.img").open("xb") as disk:
            disk.truncate(4 << 20)
        with interactive(d, "-smp", "4", "-drive", "file=build/test.img,if=none,format=raw,id=hd",
                         "-device", "virtio-blk-device,drive=hd", *MINIOS_BOOK_TERMINAL_NIC_ARGS) as io:
            prompt = b"\x1b[0m# "
            io(prompt)

            def line(keys, output, *signals):
                data = io(b"\r\n\x1b[1;32mroot@minios\x1b[0m:\x1b[1;34m/\x1b[0m# ", keys + b"\r")
                for item in [b"\r\n" + output + b"\r\n", *signals]:
                    if item not in data:
                        raise SystemExit(f"Expected {item!r} from {keys!r}: {data!r}")
                print(f"keys={keys[:38]!r} len={len(keys)} output={output[:30]!r} bytes={len(output)}")

            line(b"echo ac\x1b[Db", b"abc", b"\r\x1b[K", b"echo abc\x1b[1D")
            line(b"echo draft\x1b[A\x1b[B", b"draft", b"echo abc")
            line(b"echo draft", b"draft")
            line(b"history", b"    1  echo abc\r\n    2  echo draft\r\n    3  history")
            line(b"echo stale\x17fresh", b"fresh")
            line(b"echo axb\x02\x02\x1b[3~", b"ab")
            check(io(prompt, b"echo off\x03").decode(), r"\^C\r\n")
            line(b"ec\ton", b"on", b"echo ")
            line(b"echo zx\x7fy", b"zy", b"\x08 \x08")
            line(b'echo "A; B">/tmp/s13;echo C>>/tmp/s13;cat /tmp/s13', b"A; B\r\nC")
            line(b"cat /tmp/s1\t", b"A; B\r\nC", b"cat /tmp/s13 ")
            line(b"echo " + b"x"*249 + b"y", b"x"*249 + b"y")
            line(b"echo " + b"x"*249 + b"\x02y", b"x"*249)
            io(b"Shutting down cleanly", b"exit\r")


def assembly():
    with snapshot("13") as d:
        build(d)
        asm = run(d, tool("llvm-objdump"), "-d", "-C", MINIOS_BOOK_MACHINE_ELF_PATH)
        symbols = run(d, tool("llvm-nm"), "-C", "-S", MINIOS_BOOK_MACHINE_ELF_PATH)
        print(check(symbols, r"(?m)^.*::g_napi_scheduled.*$").group())
        start = asm.index("<net::(anonymous namespace)::net_napi_thread(void*)>:")
        stop = asm.index("<net::poll_rx()>:", start)
        print(asm[start:stop].rsplit("\n", 1)[0])


def napi():
    with snapshot("13") as d:
        with (d / "kernel/drivers/virtio_net.cpp").open("a") as f:
            f.write(r'''
namespace drivers::virtio_net {
extern "C" u32 book_rx(unsigned field) {
    arch::fence_iorw_iorw();
    if (field == 0) return g_rxq.used->idx;
    if (field == 1) return g_rxq.last_used_idx;
    if (field == 2) return g_rxq.avail->idx;
    return g_rxq.avail->flags;
}
}
''')
        install(d, "napi", MINIOS_BOOK_TERMINAL_NET_PATH)
        log = guest(d, *MINIOS_BOOK_TERMINAL_NIC_ARGS, "-object", "filter-dump,id=book,netdev=net0,file=frames.pcap")
        report(log, "napi", [
            f"work={work} used={used} last={last} avail={64+last} mask={mask} polls={polls}"
            for work, used, last, mask, polls in [
                (0, 0, 0, 0, 0), (0, 1, 0, 1, 0), (64, 64, 64, 1, 1), (0, 64, 64, 1, 1),
                (2, 69, 66, 1, 2), (2, 69, 68, 1, 3), (1, 69, 69, 1, 4), (0, 69, 69, 1, 4)]])
        print(check(log, r"\[term\] interrupts=[1-9]\d* frames=69 tx=69").group())
        frames = list(packets(d / "frames.pcap"))
        equal(len(frames), 138, "ARP capture")
        for op, src, dst in [(1, 15, 2), (2, 2, 15)]:
            batch = [frame for frame in frames if frame[12:14] == b"\x08\x06"
                     and frame[20:22] == bytes([0, op])]
            equal(len(batch), 69, "ARP opcode")
            for frame in batch:
                equal((frame[28:32], frame[38:42]),
                      (bytes([10, 0, 2, src]), bytes([10, 0, 2, dst])), "ARP peer")
        print("pcap: 69 requests, 69 replies")


def worker():
    with snapshot("13") as d:
        p = d / MINIOS_BOOK_TERMINAL_NET_PATH
        replace(p, "void net_napi_thread(void*) {", """lib::Atomic<bool> book_done{false};
void net_napi_thread(void*) {
    bool sent = false;
    u64 before = 0;""")
        replace(p, "        int done = napi_poll(NAPI_BUDGET);", r'''        int done = napi_poll(NAPI_BUDGET);
        if (sent && !book_done.load()) {
            u64 ticks = arch::timer::ticks() - before;
            kprintf("[worker] after work=%d ticks=%lu pending=%u\n",
                    done, ticks, unsigned(drivers::virtio_net::has_pending_rx()));
            KASSERT(done == 1 && ticks >= 1, "timed sleep");
            book_done.store(true);
        }''')
        replace(p, "        // Sleep briefly (1 tick", r'''        if (!sent) {
            sent = true;
            arp_send_request(IP_GATEWAY);
            u64 limit = arch::read_time() + arch::timer::TIMEBASE_HZ;
            while (!g_napi_scheduled.load()) KASSERT(arch::read_time() < limit, "irq");
            kprintf("[worker] before scheduled=1 pending=%u empty=%u\n",
                    unsigned(drivers::virtio_net::has_pending_rx()), unsigned(g_napi_wq.waiters.empty()));
            before = arch::timer::ticks();
        }
        // Sleep briefly (1 tick''')
        install(d, "worker", MINIOS_BOOK_TERMINAL_NET_PATH)
        log = guest(d, *MINIOS_BOOK_TERMINAL_NIC_ARGS)
        print(check(log, r"\[worker\] before scheduled=1 pending=1 empty=1").group())
        print(check(log, r"\[worker\] after work=1 ticks=[1-9]\d* pending=0").group())



def run_tcp(fair):
    with snapshot("13") as d:
        replace(d / MINIOS_BOOK_TERMINAL_TCP_PATH, "void tcp_timer_tick() {",
            "static u64 book_now;\nvoid tcp_timer_tick() {")
        replace(d / MINIOS_BOOK_TERMINAL_TCP_PATH, "    u64 now = arch::timer::ticks();", "    u64 now = book_now;")
        if fair:
            replace(d / MINIOS_BOOK_TERMINAL_TCP_PATH, "            ++head->retries;",
                    "            if (nbatch == MAX_BATCH) continue;\n            ++head->retries;")
        install(d, "tcp", MINIOS_BOOK_TERMINAL_TCP_PATH, prefix='#include "arch/csr.hpp"')
        log = guest(d)
        report(log, "seq", [
            "off=8 next=fffffffa acked=0 queued=1 ready=0 eof=0",
            "off=4 next=fffffffa acked=0 queued=2 ready=0 eof=0",
            "off=4 next=fffffffa acked=0 queued=2 ready=0 eof=0",
            "off=0 next=7 acked=13 queued=0 ready=12 eof=1",
            "body=abcdefghijkl count=2 fin_seq=6"])
        report(log, "fast", [
            "sent=1400 una=0 flight=1400 dup=0 cwnd=2920 thresh=32768 retryQ=1 ooo=0",
            "sent=2800 una=0 flight=2800 dup=1 cwnd=2920 thresh=32768 retryQ=2 ooo=1",
            "sent=4200 una=0 flight=4200 dup=2 cwnd=2920 thresh=32768 retryQ=3 ooo=2",
            "sent=5600 una=5600 flight=0 dup=0 cwnd=7592 thresh=2920 retryQ=0 ooo=0"])
        report(log, "rto", [
            "t=19 rto=20 cwnd=2920 retry=0 flight=5 ready=0",
            "t=20 rto=40 cwnd=1460 retry=1 flight=5 ready=0",
            "t=59 rto=40 cwnd=1460 retry=1 flight=5 ready=0",
            "t=60 rto=20 cwnd=2920 retry=2 flight=0 ready=5"])
        elapsed = 0
        delays = []
        for i in range(7):
            elapsed += min(300, 20 << i)
            delays.append(f"t={elapsed} rto={min(300, 40 << i)} queue={int(i<6)} "
                          f"closed={int(i==6)} sent={min(6, i+1)}")
        report(log, "limit", delays)
        batch = []
        for t in (20, 21, 59, 60):
            ready = int(t >= (21 if fair else 60))
            debit = int(not ready and not fair)
            batch.append(f"t={t} sent={8+ready} tail_ready={ready} retries={debit} rto={20<<debit}")
        report(log, "batch", batch)
        report(log, "life", ["held=2 table=1", "closed=1 table=0 eof=1"])


def tcp():
    run_tcp(False)


def reserve():
    run_tcp(True)



def run_http(require_end):
    with snapshot("13") as d:
        p = d / MINIOS_BOOK_TERMINAL_HTTP_PATH
        # The tag defines two different types with this name. Select the one visible at http_get.
        replace(p, "bool http_get(", "using BookDecoder = ChunkDecoder;\nbool http_get(")
        replace(p, "dns_query_server(hostname, IP_DNS,", "dns_query_server(hostname, IP_LOOPBACK,")
        replace(p, "dns_query_server(hostname, make_ipv4(8, 8, 8, 8),",
                "dns_query_server(hostname, IP_LOOPBACK,")
        replace(p, "    if (!header_done && hdr_len > 0) {", r'''    kprintf("[app] total=%lu sep=%u state=%u remaining=%lu\n", total_bytes,
            unsigned(header_done), unsigned(chunk_dec.state), chunk_dec.chunk_rem);
    if (!header_done && hdr_len > 0) {''')
        if require_end:
            replace(p, "    return total_bytes > 0;", """    return total_bytes > 0 && header_done &&
            (head_only || !is_chunked || chunk_dec.state == ChunkDecoder::Done);""")
        install(d, "application", MINIOS_BOOK_TERMINAL_HTTP_PATH, "    fs::init();\n    net::init();")
        log = guest(d)
        report(log, "app", ["wire=32 cuts=561 decoded=13", "dns=25/41 id=1200 peer=40000",
                            "total=79 sep=1 state=4 remaining=0",
                            "run=0 ok=1 n=13 data=abc0123456789 queries=1",
                            "total=67 sep=1 state=1 remaining=5",
                            f"run=1 ok={int(not require_end)} n=8 data=abc01234 queries=1"])


def application():
    run_http(False)


def complete():
    run_http(True)


def watch():
    for tag in ("12", "13"):
        with snapshot(tag) as d:
            print("lesson-" + tag)
            install(d, "watch", "kernel/fs/epoll.cpp")
            report(guest(d), "watch", [f"pass=0 registered=33 ready={32 if tag == '12' else 33}",
                                       "pass=1 registered=32 ready=32"])


MINIOS_BOOK_TERMINAL_TEST_CASES = [baseline, uart, editor, watch, napi, worker, tcp, reserve, application, complete]


def main():
    options = {fn.__name__: fn for fn in MINIOS_BOOK_TERMINAL_TEST_CASES}
    options["assembly"] = assembly
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", default="all", choices=["all", *options])
    case = parser.parse_args().case
    for fn in MINIOS_BOOK_TERMINAL_TEST_CASES if case == "all" else [options[case]]:
        print("---", fn.__name__, "---", flush=True)
        fn()


if __name__ == "__main__":
    main()
