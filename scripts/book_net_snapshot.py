#!/usr/bin/env python3
"""Inspect a paused lesson-07 VM, using symbol and field offsets from its own ELF."""
import argparse
import json
import re
import socket
import subprocess

from book_labs import run
from book_net import transplant
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, snapshot, tool

MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE = 0x80000000
MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES = 128 << 20


def call(stream, command, **kwargs):
    stream.write(json.dumps(dict(execute=command, arguments=kwargs)).encode() + b"\n")
    while True:
        msg = json.loads(stream.readline())
        if "error" in msg:
            raise RuntimeError(msg["error"])
        if "return" in msg:
            return msg["return"]


def fields(d, name):
    dump = run(d, tool("llvm-dwarfdump"), "--name=" + name, "--show-children", MINIOS_BOOK_MACHINE_ELF_PATH)
    for section in dump.split("DW_TAG_structure_type"):
        if not re.search(r'DW_AT_name\s+\("' + name + r'"\)', section):
            continue
        out = {}
        for body in section.split("DW_TAG_member")[1:]:
            member = re.search(r'DW_AT_name\s+\("(\w+)"\)', body)
            offset = re.search(r'DW_AT_data_member_location\s+\((0x\w+)\)', body)
            if member and offset:
                out[member[1]] = int(offset[1], 16)
        if out:
            return out
    raise SystemExit("Missing DWARF members for " + name)


def inspect(d, log):
    print("Last line:", log.splitlines()[-1] if log.splitlines() else "(silent)")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(12)
        sock.connect(str(d / "q"))
        with sock.makefile("rwb", buffering=0) as stream:
            json.loads(stream.readline())
            call(stream, "qmp_capabilities")
            call(stream, "stop")
            live = []
            for i in range(4):
                registers = call(stream, "human-monitor-command",
                                 **{"command-line": "info registers", "cpu-index": i})
                match = re.search(r"\bpc\s+([0-9a-f]{8,16})", registers)
                regs = {k: int(v, 16) for k, v in re.findall(
                    r"x\d+/(tp|s0|s1|s2|sp|fp)\s+([a-f0-9]{16})", registers)}
                print(" ".join(f"{k}={v:x}" for k, v in regs.items()))
                if "tp" in regs:
                    live.append((i, regs))
                if match:
                    pc = int(match[1], 16)
                    if (
                        MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE <= pc
                        < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES
                    ):
                        # Starting at pc-12 could split a 32-bit RISC-V instruction.
                        asm = run(d, tool("llvm-objdump"), "-d", MINIOS_BOOK_MACHINE_ELF_PATH).splitlines()
                        loc = next((j for j, line in enumerate(asm)
                                    if line.lstrip().startswith(f"{pc:x}:")), None)
                        if loc is not None:
                            print("\n".join(asm[max(loc-4, 0):loc+4]))
                    at = run(d, tool("llvm-addr2line"), "-f", "-C", "-e", MINIOS_BOOK_MACHINE_ELF_PATH, "0x"+match[1])
                    print(f"hart={i} pc={match[1]} {at.splitlines()[0]} {at.splitlines()[1].split('/')[-1]}")
            call(stream, "pmemsave", val=MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE,
                size=MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES, filename="ram.bin")
    data = (d/"ram.bin").read_bytes()
    (d/"ram.bin").unlink()
    if len(data) != MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES:
        raise SystemExit("incomplete guest RAM")
    nm = run(d, tool("llvm-nm"), "-C", MINIOS_BOOK_MACHINE_ELF_PATH)
    def symbol(name):
        return int(re.search(r"(?m)^([0-9a-f]+) \w .*::" + name + "$", nm)[1], 16)

    def get(address, size=8):
        off = address-MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE
        if off < 0 or off + size > MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES:
            raise SystemExit(f"address outside guest RAM: {address:x}")
        return int.from_bytes(data[off:off+size], "little")

    task, sk = fields(d, "Task"), fields(d, "Socket")
    print(f"DWARF Task.on_cpu={task['on_cpu']:#x} Task.all_link={task['all_link']:#x}")
    for i, regs in live:
        tp = regs["tp"]
        if (
            MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE <= tp
            < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES-64
        ):
            print(f"hart={i} current={get(tp+32):x} irq_depth={get(tp+24)}")
        fp = regs.get("s0", regs.get("fp", 0))
        for _ in range(6):
            if (
                not MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+16 <= fp
                < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES
            ):
                break
            ra = get(fp-8)
            if (
                not MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE < ra
                < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES
            ):
                break
            at = run(d, tool("llvm-addr2line"), "-C", "-f", "-e", MINIOS_BOOK_MACHINE_ELF_PATH, hex(ra-1))
            print("   ", at.splitlines()[0], at.splitlines()[1].split("/")[-1])
            fp = get(fp-16)
    head = symbol("g_all_tasks")
    node = get(head)
    for _ in range(64):
        if node == head:
            break
        p = node-task["all_link"]
        start = p+task["name"]-MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE
        name = data[start:start+32].split(b"\0")[0].decode(errors="replace")
        state = get(p+task["state"], 1)
        saved = get(p+task["ctx"])
        print(f"task={name} at={p:x} state={state} oncpu={get(p+task['on_cpu'],1)} saved_ra={saved:x}")
        if state == 2 and get(p + task["on_cpu"], 1) == 0:
            fp = get(p+task["ctx"]+16)
            for _ in range(10):
                if (
                    not MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+16 <= fp
                    < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES
                ):
                    break
                ra = get(fp-8)
                if (
                    not MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE < ra
                    < MINIOS_BOOK_NET_SNAPSHOT_RAM_BASE+MINIOS_BOOK_NET_SNAPSHOT_RAM_BYTES
                ):
                    break
                print("   ", run(d, tool("llvm-addr2line"), "-C", "-f", "-e",
                    MINIOS_BOOK_MACHINE_ELF_PATH, hex(ra-1)).splitlines()[0])
                fp = get(fp-16)
        node = get(node)
    base = symbol("g_sockets")
    for i in range(64):
        p = get(base + 8*i)
        if not p:
            continue
        print(f"socket[{i}] at={p:x}", *[f"{k}={get(p+sk[k],n)}" for k, n in
              (("tcp_state", 1), ("snd_nxt", 4), ("snd_una", 4), ("rcv_nxt", 4),
               ("rx_count", 8), ("peer_closed", 1), ("accept_count", 8))])


def sample(d, count, seconds):
    for idx in range(count):
        with (d/"serial").open("w") as out:
            proc = subprocess.Popen(["qemu-system-riscv64", "-machine", "virt", "-bios", "default",
                "-nographic", "-smp", "4", "-m", "128M", "-netdev", "user,id=net0",
                "-device", "virtio-net-device,netdev=net0", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH,
                "-qmp", "unix:q,server=on,wait=off"], cwd=d, stdout=out, stderr=subprocess.STDOUT)
            try:
                proc.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                print(f"boot={idx+1} observed at {seconds}s")
                inspect(d, (d/"serial").read_text(errors="replace"))
                return
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
        text = (d/"serial").read_text(errors="replace")
        if proc.returncode or "4-way FIN (VFS Socket): PASS" not in text:
            raise SystemExit(text)
        print(f"boot={idx+1} echo test passed", flush=True)
    print("No long-running sample observed in this series.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--boots", type=int, default=4)
    p.add_argument("--seconds", type=int, default=20)
    p.add_argument("--handoff", action="store_true", help="compare the lesson-13 task handoff")
    a = p.parse_args()
    if a.boots < 1 or a.seconds < 1:
        p.error("boots and seconds must be positive")
    with snapshot("07") as d:
        if a.handoff:
            transplant(d)
        run(d, "make", "-j4", "build")
        sample(d, a.boots, a.seconds)
