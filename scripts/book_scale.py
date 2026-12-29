#!/usr/bin/env python3
"""Chapter 12. Private QEMU disks and independent minifs-v3 decoding."""
import argparse
import plistlib
import struct
import zlib

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot

MINIOS_BOOK_SCALE_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/scale"
MINIOS_BOOK_SCALE_BLOCK_BYTES = 4096
MINIOS_BOOK_SCALE_GIB_BYTES = 1 << 30
MINIOS_BOOK_SCALE_MINIFS_PATH = "kernel/fs/minifs.cpp"
MINIOS_BOOK_SCALE_DRIVER_PATH = "kernel/drivers/virtio_blk.cpp"


def expect(actual, wanted):
    if actual != wanted:
        raise SystemExit(f"expected {wanted!r}, observed {actual!r}")


class Image:
    """Read only the teaching images produced here. No host mount."""
    def __init__(self, path):
        self.path = path
        self.blocks = path.stat().st_size // MINIOS_BOOK_SCALE_BLOCK_BYTES
        sb = struct.unpack_from("<IIQQIIIIQQQQII", self.block(0))
        magic, version, self.usable, self.inodes, self.bpg, self.ipg, self.itbl, self.ng, \
            self.gdt, self.gdt_len, log, log_len, root, _ = sb
        expect((magic, version, self.usable, self.bpg, self.gdt, log, log_len, root),
               (0x4D494E49, 3, self.blocks - 1, 32768, 33, 1, 32, 1))
        expect((self.ng, self.gdt_len, self.inodes, self.ipg),
               ((self.usable + 32767) // 32768, (self.ng + 63) // 64, self.ng * self.ipg, 32 * self.itbl))

    def block(self, n):
        if not 0 <= n < self.blocks:
            raise SystemExit(f"block outside image {n}")
        with self.path.open("rb") as f:
            f.seek(n * MINIOS_BOOK_SCALE_BLOCK_BYTES)
            data = f.read(MINIOS_BOOK_SCALE_BLOCK_BYTES)
        expect(len(data), MINIOS_BOOK_SCALE_BLOCK_BYTES)
        return data

    def group(self, g):
        if not 0 <= g < self.ng:
            raise SystemExit(f"invalid group {g}")
        return struct.unpack_from("<4Q6IQ", self.block(self.gdt + g // 64), (g % 64) * 64)[:9]

    def inode(self, ino):
        g, index = divmod(ino - 1, self.ipg)
        blk = self.group(g)[2] + index // 32
        off = index % 32 * 128
        data = self.block(blk)[off:off + 128]
        number, typ, links, size = struct.unpack_from("<IB3xI4xQ", data)
        expect(number, ino)
        return typ, links, size, data[48:], blk, off

    def extents(self, ino):
        raw = self.inode(ino)[3]
        magic, count, capacity, depth = struct.unpack_from("<4H", raw)
        expect((magic, capacity), (0xf30a, 4))
        if count > 4 or depth > 1:
            raise SystemExit("unexpected extent root")
        rows, leaves = [], []
        if depth == 0:
            rows = [struct.unpack_from("<IHHQ", raw, 16 + 16*i) for i in range(count)]
        else:
            for i in range(count):
                key, ptr = struct.unpack_from("<I4xQ", raw, 16 + 16*i)
                leaf = self.block(ptr)
                tag, n, limit, level = struct.unpack_from("<4H", leaf)
                expect((tag, limit, level, 0 < n <= limit), (0xf30a, 255, 0, True))
                leaves.append((key, ptr, n))
                expect(struct.unpack_from("<I", leaf, 16)[0], key)
                rows += [struct.unpack_from("<IHHQ", leaf, 16 + 16*j) for j in range(n)]
        mapping = {}
        prev = -1
        for start, length, flags, phys in rows:
            expect((start > prev, 1 <= length <= 32768, flags, 0 < phys <= self.usable - length),
                   (True, True, 0, True))
            prev = start + length - 1
            mapping.update((start+j, phys+j) for j in range(length))
        return mapping, leaves, rows

    def directory(self, ino=1):
        expect(self.inode(ino)[0], 2)
        out = {}
        for pn in self.extents(ino)[0].values():
            for number, kind, name in struct.iter_unpack("<IB59s", self.block(pn)):
                if number:
                    key = name.split(b"\0")[0].decode()
                    expect(key in out, False)
                    expect(self.inode(number)[0], kind)
                    out[key] = number
        return out

    def contents(self, ino):
        typ, _, size = self.inode(ino)[:3]
        expect(typ, 1)
        pages = self.extents(ino)[0]
        return b"".join(self.block(pages[i]) if i in pages else bytes(MINIOS_BOOK_SCALE_BLOCK_BYTES)
                        for i in range((size + MINIOS_BOOK_SCALE_BLOCK_BYTES - 1)
                            // MINIOS_BOOK_SCALE_BLOCK_BYTES))[:size]

    def marker(self):
        expect(self.directory(), {"boot_marker.txt": 2})
        expect(self.contents(2), b"minifs-persisted-ok")
        group = self.group(0)
        for bitmap in group[:2]:
            expect(self.block(bitmap), b"\x03" + bytes(MINIOS_BOOK_SCALE_BLOCK_BYTES - 1))
        expect(self.extents(1)[0], {0: group[3]})
        expect(self.extents(2)[0], {0: group[3] + 1})
        print(f"root={group[2]}:0 dir={group[3]} marker={group[2]}:128 data={group[3]+1} bytes=19")


def build(d):
    log = run(d, "make", "-j4", "build")
    for line in log.splitlines():
        if "warning:" in line:
            print(line)


def disk(d, size, name="private.img"):
    path = d / "build" / name
    with path.open("xb") as f:
        f.truncate(size)
    return path


def boot(d, path, smp=1, ram="128M", pci=True, slot=None, finish=r"\[scale\] done"):
    dev = "virtio-blk-pci" if pci else "virtio-blk-device"
    args = dev + ",drive=hd0" + (",addr=" + slot if slot else "")
    log = run(d, "qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-nographic",
              "-m", ram, "-smp", str(smp), "-nic", "none", "-drive",
              f"file=build/{path.name},if=none,format=raw,id=hd0",
              "-device", args, "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, finish)
    check(log, "Found VirtIO-" + ("PCI" if pci else "MMIO"))
    return log


def full(d, path, smp=4, ram="128M", pci=False):
    log = boot(d, path, smp, ram, pci, finish="All Phases 0..9 self-checks PASSED!")
    check(log, rf"Online CPUs: {smp} / {smp}")
    for x in log.splitlines():
        if x.startswith(("[minios] DTB", "[mm] Buddy", "[smp] Online", "[phase3] TicketSpinLock",
                         "[phase3] PerCpuCounter", "[virtio-blk]", "[minifs]", "[phase6] minifs")):
            print(x)
    return log


def baseline():
    for tag in ("10", "11"):
        with snapshot(tag) as d:
            log = run(d, "make", "-j4", "test-p6")
            print(tag, check(log, r"\[minifs\] Formatted .*").group())
            print(check(log, r"\[OK\].*").group())
            if tag == "11":
                image = Image(d / "build/disk_phase6.img")
                expect((image.ng, image.ipg, image.itbl), (1, 480, 15))
                image.marker()


def large():
    with snapshot("11") as d:
        build(d)
        path = disk(d, 64 * MINIOS_BOOK_SCALE_GIB_BYTES)
        for n in range(2):
            log = full(d, path, 8, "8G", True)
            check(log, r"total=2097152 pages")
            check(log, r"16777216 blocks")
            check(log, r"coalesces=5, tree_splits=1")
            check(log, r"Formatted v3" if not n else r"persistence across reboot: PASS .*19 B")
            image = Image(path)
            expect((image.ng, image.ipg, image.itbl, image.gdt_len), (512, 8192, 256, 8))
            image.marker()
            free = sum(image.group(g)[5] for g in range(image.ng))
            expect(free, 16645076)
            print("free blocks", free)
            for g, expected in [
                (0, (41, 42, 43, 299, 32469, 32467, 8190, 0, 1)),
                (1, (32768, 32769, 32770, 33026, 32510, 32510, 8192, 0, 1)),
                (511, (16744448, 16744449, 16744450, 16744706, 32509, 32509, 8192, 3, 0))
            ]:
                expect(image.group(g), expected)
                print("group", g, expected)
            print("host allocated bytes", path.stat().st_blocks * 512)


def bundle():
    with snapshot("10") as d:
        run(d, "make", "-j4", "utm", "CPU_CORES=8", "RAM_MB=8192", "DISK_GB=64")
        base = d / "build/minios.utm"
        cfg = plistlib.loads((base / "config.plist").read_bytes())
        system = cfg["System"]
        expect((system["CPUCount"], system["MemorySize"], system["Target"], system["Architecture"]),
               (8, 8192, "virt", "riscv64"))
        expect((base / "Data/disk.img").stat().st_size, 64 * MINIOS_BOOK_SCALE_GIB_BYTES)
        expect((base / "Data/kernel.elf").read_bytes(), (d / MINIOS_BOOK_MACHINE_ELF_PATH).read_bytes())
        expect([x["ImageName"] for x in cfg["Drive"]], ["kernel.elf", "disk.img"])
        print("UTM config and ELF verified, 8 CPUs, 8192 MiB, 64 GiB disk")


def install(d, name, unit=MINIOS_BOOK_SCALE_DRIVER_PATH, prefix="", early=False, only_blk=False):
    p = d / "kernel/init/kmain.cpp"
    s = p.read_text()
    start = s.index("    mm::run_selftests();" if early else "    sched::run_selftests();")
    setup = "    (void)sys_info;\n" if early else "    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);\n"
    if not early:
        setup += "    drivers::virtio_blk::init();\n" if only_blk else "    fs::init();\n"
    p.write_text('#include "drivers/virtio_blk.hpp"\nextern "C" void book_scale();\n' +
                 s[:start] + setup + """    book_scale();
    kprintf("[scale] done\\n");
    sbi::shutdown();
}
""")
    with (d / unit).open("a") as f:
        f.write('\n#include "lib/panic.hpp"\n' + prefix + "\n"
            + (MINIOS_BOOK_SCALE_LAB_DIR / (name + ".hpp")).read_text() +
                '\nextern "C" void book_scale() { scale::inspect(); }\n')


def show(log):
    lines = [s[8:] for s in log.splitlines() if s.startswith("[scale] ")]
    print(*lines, sep="\n")
    expect(lines[-1], "done")
    return lines[:-1]


def memory():
    with snapshot("10") as d:
        install(d, "ram", "kernel/mm/sv39.cpp", early=True)
        replace(d / "kernel/mm/buddy.cpp", "    auto add_free_range =", r'''    kprintf("[scale] page=%lu reserved=%lu dtb=%lu..%lu\n",
            sizeof(Page), reserved_pfns, dtb_pfn_start, dtb_pfn_end);
    auto add_free_range =''')
        replace(d / "kernel/mm/mm.cpp", "    BuddyStats bst = buddy::stats();", r'''    BuddyStats bst = buddy::stats();
    for (usize i = 0; i <= BUDDY_MAX_ORDER; ++i)
        kprintf("[scale] order=%lu n=%lu\n", i, bst.free_blocks[i]);''')
        build(d)
        for ram, total in [("128M", 32768), ("8G", 2097152)]:
            log = run(d, "qemu-system-riscv64", "-machine", "virt", "-bios", "default",
                      "-nographic", "-smp", "1", "-m", ram, "-nic", "none", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
            lines = show(log)
            size, reserved, start, end = map(int, check(log, r"page=(\d+) reserved=(\d+) dtb=(\d+)\.\.(\d+)").groups())
            expect(size, 48)
            free = total - reserved - (end - start)
            check(log, rf"total={total} pages, managed={free} pages")
            # Count aligned intervals wholly contained in either free range.
            # A maximal interval has no available parent (order 10 is the cap).
            fits = [sum(max(0, b // (1 << o) - ((a + (1 << o) - 1) >> o))
                        for a, b in [(reserved, start), (end, total)]) for o in range(11)] + [0]
            counts = [fits[o] - 2 * fits[o+1] for o in range(11)]
            expect(lines[1:12], [f"order={o} n={c}" for o, c in enumerate(counts)])
            expect(sum(n << o for o, n in enumerate(counts)), free)
            big, mid, small, tables = map(int, check(log, r"leaves=(\d+)/(\d+)/(\d+) tables=(\d+)").groups())
            expect(big, 7 if ram == "8G" else 0)
            expect(big * 262144 + mid * 512 + small, total - 512 + (3+16)*512 + 9)
            expect(lines[-1], "copy+fill cases=3136")
            print(f"managed={free} insertions={sum(counts)} table_bytes={tables*MINIOS_BOOK_SCALE_BLOCK_BYTES}")


def pci():
    with snapshot("10") as d:
        install(d, "pci", only_blk=True)
        p = d / MINIOS_BOOK_SCALE_DRIVER_PATH
        replace(p, "        // Assign 32-bit", r'''        kprintf("[scale] cfg=%lx vendor=%x device=%x\n", cfg, unsigned(vendor), unsigned(devid));
        // Assign 32-bit''')
        replace(p, "            next_bar_pa += size;", r'''            kprintf("[scale] bar=%u mask=%x size=%lu pa=%lx va=%lx\n",
                    b, mask, size, next_bar_pa, bar_va[b]);
            next_bar_pa += size;''')
        replace(p, "                    if (cfg_type == 1U", r'''                    kprintf("[scale] cap=%x type=%u bar=%u off=%x va=%lx\n",
                            unsigned(cap), unsigned(cfg_type), unsigned(bar_idx), bar_off, addr);
                    if (cfg_type == 1U''')
        build(d)
        for slot, ram in [(None, "128M"), ("1", "128M"), ("5", "8G"), ("6", "8G")]:
            if slot == "6":
                allocation = "mm::buddy::alloc_pages(1, /*zeroed=*/true);"
                replace(p, "    paddr_t q_pa = " + allocation,
                        (MINIOS_BOOK_SCALE_LAB_DIR / "high.hpp").read_text() + "    paddr_t q_pa = high_pair();")
                replace(p, "    paddr_t dma_pa = " + allocation, r'''    paddr_t dma_pa = high_pair();
    kprintf("[scale] held=%lu\n", held_count);
    while (held_count) mm::buddy::free_pages(held[--held_count], 1);'''.replace('\\\\n', '\\n'))
                (d / "build/kernel/drivers/virtio_blk.o").unlink()
                (d / MINIOS_BOOK_MACHINE_ELF_PATH).unlink()
                build(d)
            path = disk(d, 64 * MINIOS_BOOK_SCALE_GIB_BYTES if ram == "8G" else 4 << 20, f"slot-{slot}.img")
            log = boot(d, path, ram=ram, pci=bool(slot), slot=slot)
            lines = show(log)
            q, a, u, dma = (int(x, 16) for x in check(log, r"desc=(\w+) avail=(\w+) used=(\w+) dma=(\w+)").groups())
            expect((a-q, u-q, q % 8192, dma % 8192), (128, 4096, 0, 0))
            if slot:
                cfg = 0x2030000000 + (int(slot) << 15)
                check(log, rf"cfg={cfg:x} vendor=1af4 device=(1001|1042)")
                check(log, r"status=15 queue=8 ")
                for kind in range(1, 5):
                    check(log, rf" type={kind} bar=")
                bars = {}
                for line in lines:
                    if line.startswith("bar="):
                        b, _, size, pa, va = (word.split("=")[1] for word in line.split())
                        bars[b] = int(va, 16)
                        expect((bars[b] - int(pa, 16), int(pa, 16) % int(size)), (0x2000000000, 0))
                    if line.startswith("cap="):
                        _, _, b, off, va = (word.split("=")[1] for word in line.split())
                        expect(int(va, 16), bars[b]+int(off, 16))
                if slot == "6":
                    expect((q > 0xffffffff, dma > 0xffffffff), (True, True))
            blocks = path.stat().st_size // MINIOS_BOOK_SCALE_BLOCK_BYTES
            for i in [0, 4]:
                sec = (blocks - 5 + i) * 8
                for op in (0, 1):
                    k = 2*i + op
                    check(log, rf"slot={k%8} used={k+1} sector={sec} data_flags={1+2*op}")
                with path.open("rb") as f:
                    f.seek(sec * 512)
                    expect(f.read(MINIOS_BOOK_SCALE_BLOCK_BYTES),
                        bytes([i]) + bytes((3 + j*17) % 256 for j in range(1, MINIOS_BOOK_SCALE_BLOCK_BYTES)))
            expect(lines[-1], "rejected past-end idx=10")


def format_io():
    with snapshot("11") as d:
        install(d, "empty")
        replace(d / MINIOS_BOOK_SCALE_DRIVER_PATH, "    if (g_crashed) {",
                '    kprintf("[scale] write=%lu\\n", block_no);\n    if (g_crashed) {')
        build(d)
        for size in [4 << 20, 128 << 20, 256 << 20, 8 * MINIOS_BOOK_SCALE_GIB_BYTES,
            9 * MINIOS_BOOK_SCALE_GIB_BYTES, 64 * MINIOS_BOOK_SCALE_GIB_BYTES]:
            path = disk(d, size, f"{size}.img")
            log = boot(d, path)
            check(log, "Formatted v3")
            writes = [int(x.split("=")[1]) for x in show(log)]
            image = Image(path)
            start = 33 + image.gdt_len
            expect(writes, [0, 1, 2, start, start+1, start+2, start+1, start+2] + list(range(33, start)))
            expect(image.inode(1)[:3], (2, 2, 0))
            print(f"MiB={size >> 20} groups={image.ng} gdt={image.gdt_len} "
                  f"writes={len(writes)} distinct={len(set(writes))} data={image.group(0)[3]}")
            again = boot(d, path)
            check(again, "Mounted existing disk")
            expect(show(again), [])


def groups():
    with snapshot("11") as d:
        install(d, "groups", MINIOS_BOOK_SCALE_MINIFS_PATH)
        build(d)
        path = disk(d, 256 << 20)
        log = boot(d, path)
        expect(show(log), [
            "start flags=3 zero=0", "mkdir flags=1 zero=1 blocks=32509 inodes=8191",
            "i=0 ino=8194 flags=0 zero=1 dirblocks=1", "i=30 ino=8224 flags=0 zero=1 dirblocks=1",
            "i=31 ino=8225 flags=0 zero=2 dirblocks=1", "i=62 ino=8256 flags=0 zero=2 dirblocks=1",
            "i=63 ino=8257 flags=0 zero=3 dirblocks=1", "i=64 ino=8258 flags=0 zero=3 dirblocks=2",
            "reuse free=32506/8126"])
        image = Image(path)
        expect(image.directory(), {"sub": 8193})
        names = {f"f{i:02}": 8194 + i for i in range(65) if i != 12}
        expect(image.directory(8193), dict(names, reuse=8206))
        expect(image.contents(8206), b"ok")
        expect(image.extents(8193)[2], [(0, 2, 0, 33026)])
        expect(image.inode(8193)[2], 8192)
        expect(image.block(32768), b"\x07" + bytes(MINIOS_BOOK_SCALE_BLOCK_BYTES-1))
        expect(image.block(32769), b"\xff"*8 + b"\x03" + bytes(MINIOS_BOOK_SCALE_BLOCK_BYTES-9))
        print("sub=8193 entries=65 inode=8206 data=ok")


def version():
    with snapshot("10") as old, snapshot("11") as new:
        run(old, "make", "-j4", "test-p6")
        original = old / "build/disk_phase6.img"
        saved = original.read_bytes()
        expect(struct.unpack_from("<II", saved), (0x4D494E49, 2))
        install(new, "empty")
        build(new)
        copy = new / "build/copy.img"
        copy.write_bytes(saved)
        check(boot(new, copy), "Formatted v3")
        expect(Image(copy).directory(), {})
        expect(original.read_bytes(), saved)
        print("source v2 unchanged, v3 root in disposable copy is empty")


def merge():
    with snapshot("11") as d:
        install(d, "merge", MINIOS_BOOK_SCALE_MINIFS_PATH)
        build(d)
        expect(show(boot(d, disk(d, 4 << 20))), [
            "lb=1 entries=1 first=1/1/901", "lb=0 entries=1 first=0/2/900",
            "lb=3 entries=2 first=0/2/900", "lb=2 entries=2 first=0/3/900",
            "lb=4 entries=3 first=0/3/900", "lb=32768 entries=2 first=0/32768/100"])


def extent():
    stride_test(256)
    stride_test(636)


def stride_test(count):
    with snapshot("11") as d:
        install(d, "extent", MINIOS_BOOK_SCALE_MINIFS_PATH, f"#define BOOK_EXTENTS {count}")
        build(d)
        path = disk(d, 4 << 20)
        wanted = ["n=4 depth=0 entries=4 splits=0", "n=5 depth=1 entries=1 splits=1",
                  "n=255 depth=1 entries=1 splits=1", "n=256 depth=1 entries=2 splits=2"]
        layout = [(0, 127), (254, 129)]
        if count == 636:
            wanted += ["n=383 depth=1 entries=3 splits=3", "n=510 depth=1 entries=4 splits=4",
                       "n=636 depth=1 entries=4 splits=4",
                       "rejected=637 free=331->330 memory=1273 disk=1271"]
            layout = [(0, 127), (254, 127), (508, 127), (762, 255)]
        expect(show(boot(d, path)), wanted)
        image = Image(path)
        expect(image.directory(), {"stride": 2})
        mapping, leaves, rows = image.extents(2)
        print("leaves", leaves, "edge", rows[126:129], "last", rows[-1])
        expect([(key, n) for key, ptr, n in leaves], layout)
        expect(list(mapping), list(range(0, 2 * count, 2)))
        used = count + len(layout) + 1
        expect(image.group(0)[4] - image.group(0)[5], used)
        expect(int.from_bytes(image.block(34), "little"), (1 << used) - 1)
        content = image.contents(2)
        expect(len(content), (2 * count - 1) * MINIOS_BOOK_SCALE_BLOCK_BYTES)
        for i in range(2 * count - 1):
            value = 0 if i % 2 else i // 2 % 251 + 1
            expect(content[i*MINIOS_BOOK_SCALE_BLOCK_BYTES:(i+1)*MINIOS_BOOK_SCALE_BLOCK_BYTES]
                == bytes([value])*MINIOS_BOOK_SCALE_BLOCK_BYTES, True)
        expect(show(boot(d, path)), [f"reboot verified={count} holes={count - 1}"])


def checkpoint():
    crash_matrix(False)


def ordered():
    crash_matrix(True)


def crash_matrix(data_first):
    with snapshot("11") as d:
        prefix = r'''namespace drivers::virtio_blk {
u32 book_cutoff() {
    static u8 tmp[4096];
    KASSERT(read_block(total_blocks() - 1, tmp), "read stop number");
    return tmp[0];
}
}'''
        install(d, "checkpoint", MINIOS_BOOK_SCALE_MINIFS_PATH, prefix)
        replace(d / MINIOS_BOOK_SCALE_DRIVER_PATH, "    if (g_crashed) {", r'''    if (g_crash_countdown || g_crashed) {
        kprintf("[scale] try=%lu\n", block_no);
    }
    if (g_crashed) {''')
        if data_first:
            replace(d / MINIOS_BOOK_SCALE_MINIFS_PATH, """        if (!journal::commit_tx()) return false;
    }

    bool ok = drivers::virtio_blk::write_block(pblk, buf);""",
                    """        if (!drivers::virtio_blk::write_block(pblk, buf)) {
            journal::abort_tx();
            return false;
        }
        return journal::commit_tx();
    }

    bool ok = drivers::virtio_blk::write_block(pblk, buf);""")
        build(d)
        shift = int(data_first)
        sequence = [2, 3, 4, 5, 6, 34, 33, 36, 2, 1]
        sequence.insert(0 if data_first else 10, 52)
        for n in range(1, 13):
            path = disk(d, 4 << 20, f"trial-{n}.img")
            with path.open("r+b") as f:
                f.seek(-MINIOS_BOOK_SCALE_BLOCK_BYTES, 2)
                f.write(bytes([n]))
            lines = show(boot(d, path))
            # The last two journal cleanup results are ignored by commit_tx.
            success = n >= (10 if data_first else 12)
            expect(lines, [f"try={b}" for b in sequence[:n if n <= 8 + shift else 11]]
                   + [f"stop={n} fsync={int(success)}"])
            before = Image(path)
            # The bitmap, group counter and inode change at distinct home writes.
            expect(before.block(34)[0], 3 if n > 6 + shift else 1)
            expect(before.group(0)[5], 970 if n > 7 + shift else 971)
            expect(before.inode(2)[2], MINIOS_BOOK_SCALE_BLOCK_BYTES if n > 8 + shift else 0)
            expect(before.extents(2)[0], {0: 52} if n > 8 + shift else {})
            hdr = before.block(2)[:144]
            replay = int(6 + shift <= n <= 9 + shift)
            if replay:
                magic, count, seq, *targets = struct.unpack("<IIQ16Q", hdr)
                expect((magic, count, seq, targets), (0x54584844, 3, 2, [34, 33, 36] + [0]*13))
                crc = zlib.crc32(hdr + b"".join(before.block(b) for b in [3, 4, 5]))
                expect(struct.unpack_from("<IIQI", before.block(6)), (0x5458434D, crc, 2, 3))
            expected_byte = 85 if n > sequence.index(52) + 1 else 0
            expect(before.block(52) == bytes([expected_byte])*MINIOS_BOOK_SCALE_BLOCK_BYTES, True)
            after = boot(d, path)
            check(after, rf"replayed {replay} WAL tx")
            size = MINIOS_BOOK_SCALE_BLOCK_BYTES if n >= 6 + shift else 0
            value = expected_byte if size else 0
            expect(show(after), [f"reboot size={size} value={value}"])
            image = Image(path)
            expect(image.contents(2) == bytes([value])*size, True)
            expect(image.extents(2)[0], {0: 52} if size else {})
            expect(image.block(34)[0], 3 if size else 1)
            expect(image.block(2), bytes(MINIOS_BOOK_SCALE_BLOCK_BYTES))
            expect(image.group(0)[4] - image.group(0)[5], 1 + int(size > 0))
            print(f"cut={n} ok={int(success)} replay={replay} raw={expected_byte} size={size} value={value}")


def wake():
    with snapshot("10") as d:
        unit = "kernel/sched/sched.cpp"
        p = d / unit
        replace(p, "RunQueue g_rqs[MAX_CPUS];", r'''RunQueue g_rqs[MAX_CPUS];
Task* g_subject = nullptr;
u32 g_phase = 0;
void sample(Task* t, const char* label) {
    kprintf("[scale] %u %s state=%u cpu=%u rq=%u linked=%u\n",
            g_phase, label, unsigned(t->state), unsigned(t->on_cpu.load()),
            unsigned(t->on_rq), unsigned(!t->rq_link.empty()));
}''')
        replace(p, "        bool need_enqueue = false;", r'''        if (prev == g_subject && g_phase == 1) wake_up_task(prev);
        bool need_enqueue = false;''')
        replace(p, "        if (need_enqueue) {", r'''        if (prev == g_subject) {
            sample(prev, "finish");
            if (g_phase == 2) wake_up_task(prev);
        }
        if (need_enqueue) {''')
        replace(p, "            enqueue_locked(rq, prev);", r'''            enqueue_locked(rq, prev);
            if (prev == g_subject) sample(prev, "finish-linked");''')
        replace(p, "    if (should_enqueue) {", r'''    if (task == g_subject) sample(task, "wake");
    if (should_enqueue) {''')
        replace(p, "            enqueue_locked(g_rqs[target], task);", r'''            enqueue_locked(g_rqs[target], task);
            if (task == g_subject) sample(task, "wake-linked");''')
        install(d, "wake", unit)
        build(d)
        lines = show(boot(d, disk(d, 4 << 20)))
        expect(lines, ["0 wake state=0 cpu=1 rq=0 linked=0",
                       "1 wake state=0 cpu=1 rq=0 linked=0",
                       "1 finish state=0 cpu=0 rq=1 linked=0",
                       "1 finish-linked state=0 cpu=0 rq=1 linked=1",
                       "2 finish state=2 cpu=0 rq=0 linked=0",
                       "2 wake state=0 cpu=0 rq=1 linked=0",
                       "2 wake-linked state=0 cpu=0 rq=1 linked=1"])



MINIOS_BOOK_SCALE_TEST_CASES = [
    baseline, memory, pci, wake, format_io, groups, version, merge, extent, checkpoint, ordered, large,
]


def main():
    options = {f.__name__: f for f in MINIOS_BOOK_SCALE_TEST_CASES}
    options['bundle'] = bundle
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", default="all", choices=["all", *options])
    case = parser.parse_args().case
    for action in MINIOS_BOOK_SCALE_TEST_CASES if case == "all" else [options[case]]:
        print("---", action.__name__, "---", flush=True)
        action()


if __name__ == "__main__":
    main()
