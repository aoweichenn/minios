#!/usr/bin/env python3
"""Chapter 10. Pipe, epoll and page-cache experiments on disposable lesson-08 builds."""
import argparse

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_net import install_credit
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot

MINIOS_BOOK_EVENTS_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/events"
MINIOS_BOOK_EVENTS_EPOLL_PATH = "kernel/fs/epoll.cpp"
MINIOS_BOOK_EVENTS_SHOWN_WARNINGS = set()


def fragment(name):
    return (MINIOS_BOOK_EVENTS_LAB_DIR / (name + ".hpp")).read_text()


def verify(d, name, expected):
    k = d / "kernel/init/kmain.cpp"
    s = k.read_text()
    start = s.index("    sched::run_selftests();")
    end = s.index('    kprintf("\\n[minios] Self-checks complete', start)
    setup = "    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);\n"
    k.write_text('extern "C" void book_events();\n' + s[:start] +
                 "    fs::init();\n" + setup + "    book_events();\n" + s[end:])
    with (d / MINIOS_BOOK_EVENTS_EPOLL_PATH).open("a") as out:
        out.write("\n" + fragment("common") + fragment(name))
    build = run(d, "make", "-j4", "build")
    for line in build.splitlines():
        if "warning:" in line and line not in MINIOS_BOOK_EVENTS_SHOWN_WARNINGS:
            print(line)
            MINIOS_BOOK_EVENTS_SHOWN_WARNINGS.add(line)
    log = run(d, "qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-nographic",
              "-smp", "1", "-m", "128M", "-nic", "none", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, "Self-checks complete")
    lines = [x for x in log.splitlines() if x.startswith("[book] ")]
    actual = [x[7:] for x in lines]
    print(*actual, sep="\n")
    if actual != expected:
        raise SystemExit(f"Unexpected observations for {name}, expected {expected!r}")


def baseline(d):
    log = run(d, "make", "-j4", "test-p8")
    print(*[x for x in log.splitlines() if x.startswith("[phase8]")], sep="\n")
    print(check(log, r"\[OK\].*").group())


def ring(d):
    p = d / "kernel/fs/pipe.cpp"
    replace(p, '#include "lib/string.hpp"', '#include "lib/string.hpp"\n#include "lib/kprintf.hpp"')
    for tag, trigger in [("r", "        p->poll_wq.wake_all(POLLOUT);"),
                         ("w", "            p->poll_wq.wake_all(POLLIN);")]:
        replace(p, trigger, f'        kprintf("[book] {tag} h=%lu t=%lu n=%lu\\n", '
                "p->head, p->tail, p->count);\n" + trigger)
    verify(d, "ring", ["w h=0 t=4094 n=4094", "r h=4092 t=4094 n=2", "w h=4092 t=2 n=6",
                       "r h=2 t=2 n=0", "w h=2 t=2 n=4096", "[mask] full=1/0",
                       "[mask] one_ref=1", "r h=2 t=2 n=0", "[mask] closed=17/17 eof=0",
                       "[mask] broken=12 write=-1"])


def pressure(d):
    verify(d, "pressure", ["[pressure] first=2 stream=XZY", "[pressure] closed first=1 mask=8 next=-1"])
    with snapshot("08") as other:
        path = other / "kernel/fs/pipe.cpp"
        replace(path, "    usize written = 0;", """    usize written = 0;
    const usize need = len <= PAGE_SIZE ? len : 1;""")
        replace(path, "return p->count < PAGE_SIZE ||", "return PAGE_SIZE - p->count >= need ||")
        replace(path, "                while (written + chunk < len",
                "                if (PAGE_SIZE - p->count < need) continue;\n"
                "                while (written + chunk < len")
        replace(other / MINIOS_BOOK_EVENTS_EPOLL_PATH, "namespace fs {", "#define WHOLE_WRITE 1\nnamespace fs {")
        verify(other, "pressure", ["[pressure] first=2 stream=ZXY", "[pressure] closed first=-1 mask=12 next=-1"])


def modes(d):
    states = [(0, 0, 0, 0, 0, 0), (1, 1, 1, 1, 71, 1), (1, 1, 1, 1, 71, 1),
              (1, 1, 1, 1, 72, 0), (1, 0, 0, 0, 0, 0), (1, 1, 1, 1, 72, 0),
              (0, 0, 0, 0, 0, 0), (0, 1, 0, 0, 0, 0), (17, 1, 1, 17, 72, 0), (17, 0, 0, 0, 0, 0)]
    verify(d, "modes", [f"[mode] mask={m} before={b} n={n} flags={f} id={i} after={a}"
                        for m, b, n, f, i, a in states])


def batch(d):
    verify(d, "batch", ["[batch] n=32 first=0 last=31 left=33",
                        "[batch] n=32 first=32 last=63 left=1",
                        "[batch] n=1 first=64 last=64 left=0"] +
           [f"[lt] pair={p} left=3" for p in ("01", "20", "12")])


def stale(d):
    stale_trial(d, False)
    with snapshot("08") as other:
        stale_trial(other, True)


def stale_trial(other, repair):
    if repair:
        p = other / MINIOS_BOOK_EVENTS_EPOLL_PATH
        old = "        if (timeout_ticks == 0) {\n            return 0;"
        replace(p, old, """        if (timeout_ticks == 0) {
            if (ncand) continue;
            return 0;""")
    verify(other, "stale", [
        f"[stale] start={n} max={limit} first={int(hit)} left={left} second={int(not hit)} id={n}"
        for n, limit in ((2, 1), (2, 2), (33, 33), (34, 32))
        for hit in [repair or n <= min(limit, 32)]
        for left in [0 if hit else n-min(limit, 32)]])


def fanout(d):
    verify(d, "fanout", ["[fan] callbacks=33 reported=32 last=31"]*2 +
           ["[fan] callbacks=32 reported=32 last=32"])
    # Raise only the callback limit. The temporary stack cost rises by one pointer.
    with snapshot("08") as other:
        path = other / "kernel/sched/sched.cpp"
        replace(path, "WaitEntry* cbs[MAX_BATCH];", "WaitEntry* cbs[MAX_BATCH+1];")
        replace(path, "if (ncbs < MAX_BATCH)", "if (ncbs < MAX_BATCH+1)")
        verify(other, "fanout", ["[fan] callbacks=33 reported=33 last=32"]*2 +
               ["[fan] callbacks=32 reported=32 last=32"])


def cost(d):
    p = d / MINIOS_BOOK_EVENTS_EPOLL_PATH
    replace(p, "struct EventPoll;", """struct EventPoll;
struct Counts { u32 add, cb, link, live, mod, del; };
Counts stats{};""")
    for field, line in [
        ("add", "        sched::WaitQueueHead* target_wq = nullptr;"),
        ("cb", "    auto* item = static_cast<EpItem*>(entry->priv);"),
        ("link", "            notify = true;"),
        ("live", "            EpItem* item = candidates[i];"),
        ("mod", "            EpItem* item = lib::container_of(cur, &EpItem::item_link);"),
        ("del", "                EpItem* item = lib::container_of(cur, &EpItem::item_link);")]:
        replace(p, "\n" + line, f"\n    ++stats.{field};\n" + line)
    verify(d, "cost", ["[layout] item=120 wait=40 ep=64 event=16 items_off=88 ready_off=104"] + [
        f"[cost] n={n} add={n} cb=4 link=1 live=1 mod={n} del={n}" for n in (1, 16, 128)])


def gap_trial(d, repair):
    p = d / MINIOS_BOOK_EVENTS_EPOLL_PATH
    replace(p, "struct EventPoll;", "struct EventPoll;\nFile* inject = nullptr;")
    key = "        if (target_wq) {"
    replace(p, key, """        if (inject) {
            KASSERT(write(inject, "A", 1) == 1, "between probe and add");
            inject = nullptr;
        }
""" + key)
    if repair:
        key = "            target_wq->add(&item->wait_entry);"
        replace(p, key, key + "\n            revents = target_file->fops->poll(target_file, nullptr);")
        key = "            if ((revents & (item->interest | EPOLLERR | EPOLLHUP)) != 0) {"
        replace(p, key, key.replace("if (", "if (!item->in_ready_list && "))
    n = int(repair)
    verify(d, "gap", [f"[gap] mask=1 queued={n} first={n} mod=1 tag=18"])


def gap(d):
    gap_trial(d, False)
    with snapshot("08") as other:
        gap_trial(other, True)


def blocking_trial(d, repair):
    if repair:
        p = d / MINIOS_BOOK_EVENTS_EPOLL_PATH
        # Record publication inside the critical section. Notify only after dropping ep->lock.
        s = p.read_text()
        begin = s.index("    if (op == EPOLL_CTL_ADD)")
        end = s.index("    if (op == EPOLL_CTL_DEL)")
        changes = s[begin:end]
        changes = changes.replace("        if (!ev) return false;", "        if (!ev) return false;\n        bool notify = false;")
        changes = changes.replace("item->in_ready_list = true;", "notify = item->in_ready_list = true;")
        changes = changes.replace("        return true;\n    }\n\n    if (op == EPOLL_CTL_MOD)",
                                  "        if (notify) ep->wq.wake_all(POLLIN);\n        return true;\n    }\n\n    if (op == EPOLL_CTL_MOD)")
        changes = changes.replace("        bool notify = false;\n        sync::IrqLockGuard",
                                  "        bool notify = false;\n        bool found = false;\n        {\n        sync::IrqLockGuard")
        changes = changes.replace("                return true;", "                found = true;\n                break;")
        changes = changes.replace("        return false;\n    }\n\n",
                                  "        }\n        if (notify) ep->wq.wake_all(POLLIN);\n        return found;\n    }\n\n")
        p.write_text(s[:begin] + changes + s[end:])
    verify(d, "blocking", [f"[block] mode={i} before={int(i!=3)} after={int(i in (1,2) and not repair)}"
                            f" timer={int(i==3)} ready=1 runnable={int(i==0 or (repair and i!=3))}"
                            for i in range(4)])


def blocking(d):
    blocking_trial(d, False)
    with snapshot("08") as other:
        blocking_trial(other, True)


def identity(d):
    verify(d, "identity", ["[links] refs=1 items=2 callbacks=2 ready=2",
                           "[links] refs=1 items=2 callbacks=2 ready=0",
                           "[links] refs=1 items=1 callbacks=1 ready=0",
                           "[tags] first=103,102 second=102"])


def offsets(d):
    expected = []
    for pos, steps, file in [
            (4093, [(3, 3), (4096, 4096), (3, 3)], 8190),
            (8190, [(2, 2), (8, 8)], 8200), (8200, [], 8200),
            (4093, [(3, 2), (1, 0)], 8200), (4095, [(1, 1), (7, 7)], 8200),
            (4093, [(3, -1)], 8200), (4093, [(3, 3), (7, -1)], 8200),
            (4093, [(3, 3)], 8200), (4096, [], 8200), (4096, [(7, 7)], 8200)]:
        start = pos
        for n, take in steps:
            expected.append(f"[slice] pos={pos} n={n} take={take}")
            pos += max(take, 0)
        expected.append(f"[pos] ret={pos-start} file={file} cursor={pos} calls={len(steps)}")
    verify(d, "offsets", expected)


def pin(d):
    verify(d, "pin", ["[pin] page=0 ref=1 cached=1 byte=11 loads=2",
                      "[pin] page=1 ref=1 cached=1 byte=12 loads=3",
                      "[pin] cached=0 loads=3"])


def copies(d):
    shared = """#pragma once
#include "lib/types.hpp"
struct BookBytes { u64 staged, skb, ring, input; };
inline BookBytes measured{};
"""
    (d / "kernel/fs/book.hpp").write_text(shared)
    for rel in (MINIOS_BOOK_EVENTS_EPOLL_PATH, "kernel/net/tcp_socket.cpp", "kernel/fs/vfs.cpp"):
        path = d / rel
        path.write_text('#include "../fs/book.hpp"\n' + path.read_text())
    p = d / "kernel/fs/vfs.cpp"
    line = "        memcpy(dst + done, reinterpret_cast<const u8*>(cp->data_pa) + page_off, chunk);"
    replace(p, line, line + "\n        measured.staged += chunk;")
    p = d / "kernel/net/tcp_socket.cpp"
    line = "        if (!skb->put_bytes(payload, payload_len)) {"
    at = p.read_text().index(line)
    block = p.read_text()[at:].split("        }", 1)[0] + "        }"
    replace(p, block, block + r'''
        measured.skb += payload_len;
        kprintf("[book] [segment] n=%lu\n", payload_len);''')
    for line, count in [("exact->rx_count += take;", "measured.ring += take;"),
                        ("--s->rx_count;", "++measured.input;")]:
        replace(p, line, line + "\n            " + count)
    expected = []
    for method, lengths in ((0, [6144]), (1, [4096, 2048]), (1, [4096, 4096, 1])):
        for n in lengths:
            while n:
                expected.append(f"[segment] n={min(n, 1400)}")
                n -= min(n, 1400)
        count = sum(lengths)
        accepted = min(count, 8192)
        expected.append(f"[copy] method={method} pos={count} staged={0 if method else count}"
                        f" skb={count} ring={accepted} reader={accepted} reads={accepted//512}")
    verify(d, "copies", expected)


def reactor(d):
    verify(d, "reactor", ["[loop] listener=1 accepted=6 ready=6",
                          "[loop] pass=0 have=1 total=0 readable=0 extra=0",
                          "[loop] pass=1 have=4 total=5 readable=6 extra=0",
                          "[loop] turn=1 have=2 total=4 again=63",
                          "[loop] turn=2 have=0 total=0 again=0",
                          "[loop] reads=24 records=12 bytes=54"])


def resume_trial(d, stage):
    # The network layer is identical at lesson-07 and lesson-08. Reuse chapter 9's controlled flow.
    install_credit(d)
    path = d / "kernel/net/tcp_socket.cpp"
    if stage >= 1:
        replace(path, "if (s->tcp_state == TcpState::Established) events |= fs::POLLOUT;",
                """if (s->tcp_state == TcpState::Established) {
                const u32 flight = s->snd_nxt - s->snd_una;
                if (flight < s->cwnd && flight < s->peer_win) events |= fs::POLLOUT;
            }""")
    if stage == 2:
        replace(path, "if (acceptable) exact->peer_win = ntohs(th->window);",
                """if (acceptable) {
                const bool was_zero = exact->peer_win == 0;
                exact->peer_win = ntohs(th->window);
                if (was_zero && exact->peer_win != 0) wake_events |= fs::POLLOUT;
            }""")
    expected = [f"[resume] sent=8192 pos=8192 buffered=8192 mask={4 if not stage else 0}"]
    if stage < 2:
        expected += ["[resume] stalled pos=8192 mask=4 ready=0",
                     "[resume] read=8192 pending=11811 file=20003"]
    else:
        expected += [f"[resume] sent=3000 pos={pos} buffered=8192 mask=0" for pos in (11192, 14192, 17192)]
        expected += ["[resume] sent=2811 pos=20003 buffered=8003 mask=4",
                     "[resume] read=20003 pending=0 file=20003"]
    verify(d, "resume", expected)


def resume(d):
    resume_trial(d, 0)
    for stage in (1, 2):
        with snapshot("08") as other:
            resume_trial(other, stage)


if __name__ == "__main__":
    groups = (ring, pressure, modes, batch, stale, fanout, cost, gap, blocking, identity, offsets, pin, copies, reactor, resume, baseline)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["all", "single"] + [f.__name__ for f in groups],
                        default="all", nargs="?")
    group = parser.parse_args().group
    for f in groups:
        if group in ("all", f.__name__) or (group == "single" and f != baseline):
            print("---", f.__name__, flush=True)
            with snapshot("08") as folder:
                f(folder)
