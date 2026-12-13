"""Chapter 18. Stop only at our guest program's own store labels and walk its page tables."""
from contextlib import contextmanager
import json
import re
import socket
import subprocess
import time


@contextmanager
def channel(path, process):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(35)
        for _ in range(150):
            try:
                stream.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if process.poll() is not None:
                    raise SystemExit("guest terminated at startup")
                time.sleep(0.02)
        else:
            raise SystemExit("guest debugger did not start")
        yield stream


def monitor(stream):
    reader = stream.makefile("rb")
    if "QMP" not in json.loads(reader.readline()):
        raise SystemExit("missing QMP greeting")

    def send(hmp):
        command = ({"execute": "human-monitor-command", "arguments": {"command-line": hmp}}
                   if hmp else {"execute": "qmp_capabilities"})
        stream.sendall(json.dumps(command).encode()+b"\n")
        while True:
            result = json.loads(reader.readline())
            if "error" in result:
                raise SystemExit(result)
            if "return" in result:
                return result["return"]
    send(None)
    return send


def remote(s, message):
    # QEMU's private GDB socket. Only continue and set/remove guest breakpoints.
    data = message.encode("ascii")
    s.sendall(b"$"+data+b"#%02x" % (sum(data)&255))
    with s.makefile("rb", buffering=0) as f:
        if f.read(1) != b"+" or f.read(1) != b"$":
            raise SystemExit("bad debugger packet")
        raw = bytearray()
        while True:
            c = f.read(1)
            if not c:
                raise SystemExit("guest left before breakpoint")
            if c == b"#":
                break
            raw += c
        if int(f.read(1)+f.read(1),16) != sum(raw)&255:
            raise SystemExit("debugger checksum")
        s.sendall(b"+")
    return raw.decode("ascii")


def registers(send, fixed):
    text = send("info registers")

    def get(key):
        hit = re.search(r"\b"+key+r"\s+([0-9a-fA-F]+)", text)
        if not hit:
            raise SystemExit("missing register "+key+"\n"+text)
        return int(hit[1],16)
    return get("pc"), get("a0" if fixed else "s0"), get("s1"), get("satp")


def physical_word(send, addr):
    line = send(f"xp /1gx 0x{addr:x}")
    match = re.search(r":\s*(0x[0-9a-fA-F]+)", line)
    if not match:
        raise SystemExit(line)
    return int(match[1], 16)


def walk(send, satp, va, verbose=True, raw=False):
    count = {8: 3, 9: 4, 10: 5}[satp >> 60]
    base = (satp & ((1 << 44)-1)) << 12
    for level in reversed(range(count)):
        index = (va >> (12+level*9)) & 511
        addr = base + 8*index
        pte = physical_word(send, addr)
        if verbose:
            print(f" L{level} index={index} addr={addr:#x} pte={pte:#x}")
        if not pte & 1:
            return None
        base = ((pte >> 10) & ((1 << 44)-1)) << 12
        if pte & 14:
            if level or pte & 0x13 != 0x13:
                raise SystemExit("expected readable 4 KiB user leaf")
            return (base, pte) if raw else (base, bool(pte & 4))
    raise SystemExit("last level non-leaf")


def trace(d, command, symbols, mini, sv39, fixed=False):
    args = [*command, "-S", "-chardev", "socket,path=debug,id=db,server=on,wait=off",
            "-gdb", "chardev:db", "-qmp", "unix:monitor,server=on,wait=off"]
    with (d / "console").open("wb") as out:
        vm = subprocess.Popen(args, cwd=d, stdout=out, stderr=subprocess.STDOUT)
        try:
            with channel(d/"debug",vm) as dbg, channel(d/"monitor",vm) as qmp:
                send = monitor(qmp)
                initial = {}
                final = {}
                for name in symbols:
                    bp = f"1,{symbols[name]:x},4"
                    if remote(dbg, "Z"+bp) != "OK":
                        raise SystemExit("guest breakpoint")
                    if remote(dbg, "c")[:3] not in ("T05","S05"):
                        raise SystemExit("trap expected")
                    pc, a, b, satp = registers(send, fixed)
                    if fixed:
                        print(f"[{name}] pc={pc:#x} va={a:#x} satp={satp:#x}")
                        if pc != symbols[name] or a % 4096:
                            raise SystemExit("unexpected stop")
                        page = walk(send, satp, a)
                        if name == "before_register":
                            if page is not None:
                                raise SystemExit("already mapped")
                        elif page is None or not page[1]:
                            raise SystemExit("expected writable page")
                        else:
                            final[name] = (a,page[0])
                            print(f" page={page[0]:#x}")
                        if remote(dbg,"z"+bp) != "OK":
                            raise SystemExit("remove guest breakpoint")
                        continue
                    print(f"[{name}] pc={pc:#x} va={a:#x}/{b:#x} satp={satp:#x}")
                    if pc != symbols[name] or b != a+4096 or a%4096:
                        raise SystemExit("unexpected stop")
                    if sv39 and satp >> 60 != 8:
                        raise SystemExit("expected Sv39")
                    key = "a" if name in ("load_a", "first", "repeat") else "b"
                    page = walk(send, satp, a if key == "a" else b)
                    other = walk(send, satp, b if key == "a" else a, verbose=False)
                    pair = (page, other) if key == "a" else (other, page)
                    expected = {"load_a": (None, None), "load_b": (0, None),
                                "first": (0, 0), "repeat": (17, 0),
                                "second": (34, 0), "check_data": (34, 17)}[name]
                    if "load_a" not in symbols:
                        expected = tuple(x or None for x in expected)
                    words = tuple(physical_word(send, x[0]) if x else None for x in pair)
                    def describe(x, word):
                        if x is None:
                            return "absent"
                        return f"{x[0]:#x}/{'rw' if x[1] else 'ro'}/{word}"
                    print(" A="+describe(pair[0], words[0])+" B="+describe(pair[1], words[1]))
                    if words != expected:
                        raise SystemExit(f"expected physical words {expected}, got {words}")
                    if name == "first" and "load_a" in symbols:
                        if (pair[0][0] == pair[1][0]) == mini or pair[1][1] != mini:
                            raise SystemExit("unexpected pair after loads")
                        before_b = pair[1]
                    if name in ("repeat", "second") and "load_a" in symbols and pair[1] != before_b:
                        raise SystemExit("unmodified page B changed")
                    if name in ("second", "check_data") and pair[0] != (final["a"], True):
                        raise SystemExit("page A changed after first store")
                    if name in ("repeat", "check_data"):
                        if page is None or not page[1]:
                            raise SystemExit("expected private writable mapping")
                        final[key] = page[0]
                    elif "load_a" in symbols and name in ("first", "second"):
                        if not page or page[1] != mini:
                            raise SystemExit("unexpected first-read permissions")
                        initial[key] = page[0]
                    elif page is not None:
                        raise SystemExit("unexpected prior mapping")
                    if page is not None:
                        print(f" page={page[0]:#x} writable={int(page[1])}")
                    if remote(dbg,"z"+bp) != "OK":
                        raise SystemExit("remove guest breakpoint")
                if fixed and len(set(final.values())) != 1:
                    raise SystemExit("unexpected mapping change")
                if not fixed and final["a"] == final["b"]:
                    raise SystemExit("writes should leave distinct pages")
                if initial and (initial != final if mini else
                                initial["a"] != initial["b"] or initial["a"] in final.values()):
                    raise SystemExit("unexpected page reuse")
                if remote(dbg,"D") != "OK":
                    raise SystemExit("detach")
                vm.wait(timeout=25)
                if vm.returncode:
                    raise SystemExit("guest failed")
        except BaseException:
            print((d / "console").read_text()[-850:])
            raise
        finally:
            if vm.poll() is None:
                vm.terminate()
                try:
                    vm.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    vm.kill()
                    vm.wait()
    return (d / "console").read_text()
