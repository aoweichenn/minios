#!/usr/bin/env python3
"""Chapter 8. Build only from lesson-06 and use temporary, disposable raw disks."""
import argparse
import re
import struct
import zlib

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot

MINIOS_BOOK_STORAGE_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/storage"
MINIOS_BOOK_STORAGE_BLOCK_BYTES = 4096
MINIOS_BOOK_STORAGE_EMPTY_IMAGE = bytes(MINIOS_BOOK_STORAGE_BLOCK_BYTES * 1024)


def expect(got, wanted, label):
    if got != wanted:
        raise SystemExit(f"{label}: expected {wanted}, got {got}")


def frames(d):
    f = d / "Makefile"
    f.write_text(f.read_text().replace("-std=c++20", "-std=c++20 -fstack-usage"))
    for mode in ("original", "static"):
        if mode == "static":
            replace(d / "kernel/fs/vfs.cpp", "u8 old_blk[4096]", "static u8 old_blk[4096]")
        run(d, "make", "clean")
        run(d, "make", "-j4", "build")
        usage = "".join(p.read_text() for p in (d / "build/kernel/fs").glob("*.su"))
        sizes = [int(check(usage, name + r"[^\t\n]*\t(\d+)\tstatic").group(1))
                 for name in ("run_phase6_selftests", "mini_lookup")]
        print(mode, "caller=%d lookup=%d subtotal=%d budget=16384" % (*sizes, sum(sizes)))
    log = run(d, "make", "test-p6")
    check(log, "Across-reboot persistence on VirtIO-Blk")
    print(check(log, r"\[OK\].*").group())


def prepare(d, name, source):
    f = d / "kernel/init/kmain.cpp"
    text = f.read_text()
    a = text.index("    sched::run_selftests();")
    b = text.index('    kprintf("\\n[minios] Self-checks complete', a)
    f.write_text('extern "C" void book_storage();\n' + text[:a] +
                 "    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);\n"
                 "    book_storage();\n\n" + text[b:])
    with (d / "kernel" / source).open("a") as out:
        out.write("\n" + (MINIOS_BOOK_STORAGE_LAB_DIR / (name + ".hpp")).read_text())
    run(d, "make", "-j4", "build")


def boot(d, image=MINIOS_BOOK_STORAGE_EMPTY_IMAGE, mode=0, cut=0):
    disk = d / "lab.img"
    disk.write_bytes(image)
    if mode:
        with disk.open("r+b") as f:
            f.seek(1023 * MINIOS_BOOK_STORAGE_BLOCK_BYTES)
            f.write(bytes([mode, cut]))
    log = run(d, "qemu-system-riscv64", "-machine", "virt", "-bios", "default",
              "-nographic", "-smp", "1", "-m", "128M", "-drive",
              "file=lab.img,if=none,format=raw,id=hd0", "-device",
              "virtio-blk-device,drive=hd0", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, "Found VirtIO-MMIO")
    check(log, "Self-checks complete")
    return log, disk.read_bytes()


def block(img, n):
    return img[n * MINIOS_BOOK_STORAGE_BLOCK_BYTES:(n + 1) * MINIOS_BOOK_STORAGE_BLOCK_BYTES]


def uniform(img, n):
    data = block(img, n)
    expect(len(set(data)), 1, f"block {n} uniformity")
    return data[0]


def dma(d):
    path = "drivers/virtio_blk.cpp"
    anchor = "    g_last_used_idx = g_used->idx;"
    replace(d / "kernel" / path, anchor, anchor + "\n" + (MINIOS_BOOK_STORAGE_LAB_DIR / "trace.hpp").read_text())
    prepare(d, "dma", path)
    log, image = boot(d)
    rows = re.findall(r"\[ring\].*", log)
    expect(len(rows), 10, "requests")
    for i, row in enumerate(rows, 1):
        expect(row, f"[ring] avail={i} slot={(i-1)%8} head=0 flags={1 if i%2 else 3}"
                    f" sector=560 used={i} id=0 status=0", "ring")
        print(row)
    check(log, r"\[dma\] end=10")
    expect(uniform(image, 70), 5, "host block 70")


def homes(image):
    return "%02x/%02x" % (uniform(image, 70), uniform(image, 71))


def header(image, present):
    raw = block(image, 2)
    if present:
        expect(struct.unpack_from("<IIQ8Q", raw), (0x54584844, 2, 1, 70, 71) + (0,) * 6, "header")
    else:
        expect(uniform(image, 2), 0, "empty header")


def instrument_wal(d):
    driver = d / "kernel/drivers/virtio_blk.cpp"
    replace(driver, "bool g_crashed = false;", "bool g_crashed = false;\nbool book_once = false;")
    replace(driver, "g_crashed = true;", "g_crashed = !book_once;")
    with driver.open("a") as out:
        out.write('\nextern "C" void book_one_failure() { drivers::virtio_blk::book_once = true; }\n')
    prepare(d, "wal", "fs/journal.cpp")


def wal(d):
    instrument_wal(d)
    print("cut ok committed before seq replay after")
    for n in range(1, 10):
        log, image = boot(d, mode=1, cut=n)
        ok, committed = int(n >= 7), int(n >= 5)
        check(log, rf"\[tx\] ok={ok} committed={committed} aborted={1-committed} blocks={2*committed}")
        header(image, 2 <= n <= 7)
        seq, = struct.unpack_from("<Q", block(image, 1), 8)
        expect(seq, 1 + int(n == 9), "sequence")
        expect(uniform(image, 3), 0x99 if n >= 3 else 0, "logged A")
        expect(uniform(image, 4), 0xaa if n >= 4 else 0, "logged B")
        if n == 6:
            partial = image
        if n < 5:
            expect(uniform(image, 5), 0, "missing commit")
        else:
            commit = struct.unpack_from("<IIQII", block(image, 5))
            if n == 5:
                saved = image
                crc = zlib.crc32(block(image, 2)[:80] + block(image, 3) + block(image, 4))
            expect(commit, (0x5458434d, crc, 1, 2, 0), "commit record")
        expect(homes(image), "11/22" if n <= 5 else "99/22" if n == 6 else "99/aa", "before")
        log, after = boot(d, image, 2)
        redo = int(5 <= n <= 7)
        check(log, rf"\[redo\] n={redo}")
        header(after, False)
        expect(homes(after), "99/aa" if committed else "11/22", "after")
        print(n, ok, committed, homes(image), seq, redo, homes(after))
    print(f"crc={crc:08x}")
    damaged = bytearray(saved)
    damaged[3 * MINIOS_BOOK_STORAGE_BLOCK_BYTES + 123] ^= 1
    log, image = boot(d, damaged, 2)
    check(log, r"\[redo\] n=0")
    header(image, False)
    expect(homes(image), "11/22", "CRC mismatch")
    print("corrupt: redo=0 homes=11/22")
    damaged = bytearray(partial)
    damaged[3 * MINIOS_BOOK_STORAGE_BLOCK_BYTES + 123] ^= 1
    log, image = boot(d, damaged, 2)
    check(log, r"\[redo\] n=0")
    header(image, False)
    expect(homes(image), "99/22", "CRC after partial checkpoint")
    print("corrupt after A: redo=0 homes=99/22")
    image = saved
    for cut, replay, pair in ((2, 1, "99/22"), (0, 1, "99/aa"), (0, 0, "99/aa")):
        log, image = boot(d, image, 2, cut)
        check(log, rf"\[redo\] n={replay}")
        header(image, cut == 2)
        expect(homes(image), pair, "restart during recovery")
        print(f"replay cut={cut} n={replay} homes={pair}")
    image = saved
    for mode, cut, redo in ((4, 2, 1), (2, 0, 0)):
        log, image = boot(d, image, mode, cut)
        check(log, rf"\[redo\] n={redo}")
        header(image, False)
        expect(homes(image), "99/22", "transient failure during replay")
        print(f"one-shot cut={cut} n={redo} header=0 homes=99/22")
    log, _ = boot(d, saved, 3)
    print(check(log, r"\[full\].*").group())


def retry(d):
    # A lab-only return value for write errors, used only by the test caller.
    source = d / "kernel/fs/journal.cpp"
    replace(source, "        drivers::virtio_blk::write_block(hdr.target_blocks[i], g_tx_bufs[i]);",
            "        if (!drivers::virtio_blk::write_block(hdr.target_blocks[i], g_tx_bufs[i]))"
            " return 2;")
    replace(source, "    drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk);\n\n"
            "    ++g_stats.tx_replayed;",
            "    if (!drivers::virtio_blk::write_block(g_jstart + 1, g_scratch_blk)) return 2;\n\n"
            "    ++g_stats.tx_replayed;")
    instrument_wal(d)
    _, saved = boot(d, mode=1, cut=5)
    header(saved, True)
    expect(homes(saved), "11/22", "initial")
    for cut, pair in ((1, "11/22"), (2, "99/22"), (3, "99/aa")):
        log, image = boot(d, saved, 4, cut)
        check(log, r"\[redo\] n=2")
        header(image, True)
        expect(homes(image), pair, "recovery stopped")
        for result in (1, 0):
            log, image = boot(d, image, 2)
            check(log, rf"\[redo\] n={result}")
            header(image, False)
            expect(homes(image), "99/aa", "recovery retry")
        print(f"failed write={cut} stopped={pair} header=1 retry=99/aa next=0")


def observe(d, name, expected):
    prepare(d, name, "fs/vfs.cpp")
    log, _ = boot(d)
    for row in expected:
        check(log, re.escape(row) + r"\r?\n")
        print(row)


def names(d):
    observe(d, "names", ("[names] misses=1 rcu=3 negative=1",
                         "[fd] text=ABCA offsets=3/3/1 refs=2 links=2",
                         "[unlink] text=ABCADE refs=1 links=0",
                         "[copy] lower=xxz upper=xYz prior=xYz",
                         "[whiteout] prior_after_delete=-1 prior_after_recreate=Q"))


def cache(d):
    observe(d, "cache", ("[pin] cached=65 dirty=65 reclaimed=0",
                         "[batch] ok=1 calls=64 dirty=1",
                         "[batch] ok=1 calls=65 dirty=0",
                         "[fail] calls=67 counted=66 cached=0 dirty=0",
                         "[miss] cached=2 outer=9 next=0"))


def layout(d):
    prepare(d, "layout", "fs/vfs.cpp")
    for mode in (1, 2):
        log, image = boot(d, mode=mode)
        size = 49154 if mode == 1 else 4
        print(check(log, rf"\[layout\] size={size} dirty={mode-1}").group())
        expect(struct.unpack_from("<IIQIIQQQ", image),
               (0x4D494E49, 1, 1024, 256, 1, 1, 32, 43), "super")
        expect(block(image, 33)[0], 7, "inode bits")
        end = 47 if mode == 1 else 45
        expect(int.from_bytes(block(image, 34), "little"), (1 << end)-1, "block bits")
        table = block(image, 35)
        expect(struct.unpack_from("<I", table, 128+24)[0], 43, "root direct")
        ent = struct.unpack_from("<IBB58s", block(image, 43))
        expect((ent[0], ent[2], ent[3].rstrip(b"\0")), (2, 4, b"note"), "directory")
        ino, length, *pointers = struct.unpack_from("<I12xQ13I", table, 256)
        expect((ino, length), (2, size), "inode")
        if mode == 1:
            expect(pointers, [0]*11+[44, 45], "addresses")
            expect(block(image, 44) == bytes(4094)+b"AB", True, "direct")
            expect(block(image, 45) == struct.pack("<I", 46)+bytes(4092), True, "indirect")
            expect(block(image, 46) == b"CD"+bytes(4094), True, "indirect payload")
            row = "[read] prefix=0 data=ABCD offset=49154"
        else:
            expect(pointers, [44]+[0]*12, "one block")
            expect(uniform(image, 44), 0, "failed payload")
            row = "[read] size=4 zeros=4"
        print("disk inode", ino, "pointers", pointers)
        log, _ = boot(d, image, mode+2)
        check(log, "Mounted existing disk")
        print(check(log, re.escape(row)).group())


if __name__ == "__main__":
    groups = (frames, dma, wal, names, cache, layout, retry)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", nargs="?", choices=["all"] + [g.__name__ for g in groups],
                        default="all")
    arg = parser.parse_args().experiment
    for group in groups:
        if arg in ("all", group.__name__):
            with snapshot("06") as tmp:
                print("---", group.__name__, flush=True)
                group(tmp)
