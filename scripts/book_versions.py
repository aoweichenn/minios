#!/usr/bin/env python3
"""Chapter 16. Check cowfs ownership, direct reads and readahead on lesson-17."""
import argparse
import re

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build
from book_version_disk import model

MINIOS_BOOK_VERSIONS_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/versions"


def baseline():
    with snapshot("17") as d:
        log = run(d, "make", "-j4", "test-all")
        for pattern in (r"\[topic-a\] A3 .*PASS", r"\[topic-a\] A4 .*PASS",
                        r"\[ALL PASS\].*0 \.\. 9"):
            print(check(log, pattern).group())


def boot(d):
    log = run(d, *MINIOS_BOOK_TERMINAL_QEMU_ARGS, "-smp", "1", "-nic", "none",
              "-drive", "file=book.img,if=none,format=raw,id=hd",
              "-device", "virtio-blk-device,drive=hd", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, r"\[virtio-blk\] Found VirtIO-")
    check(log, r"\[version\] done")
    print("\n".join(s for s in log.splitlines() if s.startswith("[version]")))
    return log


def experiment(name):
    with snapshot("17") as d:
        with (d / "book.img").open("xb") as disk:
            disk.truncate(4 << 20)
        main = d / "kernel/init/kmain.cpp"
        src = main.read_text().split("    sched::run_selftests();", 1)[0]
        main.write_text('extern "C" void book_probe();\n' + src + r'''
    fs::init();
    book_probe();
    kprintf("[version] done\n");
    sbi::shutdown();
}
''')
        source = prepare(d, name)
        with (d / "kernel/fs/cowfs.cpp").open("a") as unit:
            for part in (["common", "io", source] if name in MINIOS_BOOK_VERSIONS_IO_CASES else ["common", source]):
                unit.write("\n" + (MINIOS_BOOK_VERSIONS_LAB_DIR / (part + ".hpp")).read_text())
            unit.write("\n}\n")
        build(d)
        log = boot(d)
        if name == "restart":
            log += boot(d)
        if name == "turnover" and re.findall(r"live=. index=(\d+)", log) != list("012012"):
            raise SystemExit("unexpected block reuse order")
        if name == "direct" and log.count("off=4095 n=2 ret=2 end=4097 pages=2 reads=4 same=1 mask=0 window=0 dma_bytes=16384") != 2:
            raise SystemExit("unexpected repeated direct read")
        if source in ("stream", "stride", "drain"):
            replay(name, log)
        for pattern in MINIOS_BOOK_VERSIONS_TEST_CASES[name]:
            check(log, pattern)


def replay(name, log):
    """Independent LRU model for one unpinned eight-page file, no concurrent IO."""
    demand = list(range(8))
    if name == "stride":
        demand = [0, 0, 1, 1, 5, 6, 2, 3, 7, 0]
    if name == "drain":
        demand = demand[:4]
    capacity = 3 if name in ("tiny", "small", "cap") else 64
    limit = 0 if name in ("skip", "tiny") else (2 if name == "cap" else 4)
    lru = []  # oldest first
    last = None
    window = 0
    expected = []
    for i in demand:
        hit = int(i in lru)
        if hit:
            lru.remove(i)
        lru.append(i)
        ahead = 0
        evict = 0
        if len(lru) > capacity:
            lru.pop(0)
            evict += 1
        if i != last:
            if last is None or i != last + 1:
                window = 0
            else:
                window = min(4, max(1, 2 * window))
            last = i
            for j in range(i+1, min(8, i+1+min(window, limit))):
                if j in lru:
                    continue
                ahead += 1
                lru.append(j)
                if len(lru) > capacity:
                    lru.pop(0)
                    evict += 1
        pages = 1 - hit + ahead
        mask = sum(1 << p for p in lru)
        expected.append(f"i={i} window={window} hit={hit} miss={pages} ahead={ahead} "
                        f"pages={pages} reads={2*pages} evict={evict} mask={mask:x}")
    actual = re.findall(r"\[version\] (i=.*)", log)
    if actual != expected:
        raise SystemExit(f"LRU replay mismatch\nexpected={expected}\nactual={actual}")


MINIOS_BOOK_VERSIONS_IO_CASES = {"direct", "mixed", "stream", "skip", "stride", "files", "small", "pinned",
    "failure", "strict", "partial", "warm", "drain", "tiny", "cap"}


def prepare(d, name):
    cow = d / "kernel/fs/cowfs.cpp"
    if name in ("boundary", "whole"):
        replace(cow, "u64 g_allocated_blocks = 0;", "u64 g_allocated_blocks = 0;\nu64 book_copied = 0;")
        replace(cow, "if (init_data != nullptr) {", "if (init_data != nullptr) {\n                book_copied += PAGE_SIZE;")
    if name == "whole":
        replace(cow, "i32 fresh_blk = alloc_block_locked(init_src);",
                "i32 fresh_blk = alloc_block_locked(chunk == PAGE_SIZE ? nullptr : init_src);")
        return "boundary"
    if name == "wired":
        replace(cow, "Inode *make_vfs_inode(u64 ino, u64 size) {", """void cow_truncate(Inode *, u64);
const InodeOps file_ops = {.truncate = cow_truncate};
Inode *make_vfs_inode(u64 ino, u64 size) {""")
        replace(cow, "node->fops = &g_cow_fops;", "node->fops = &g_cow_fops;\n    node->iops = &file_ops;")
        return "trunc"
    if name in MINIOS_BOOK_VERSIONS_IO_CASES:
        vfs = d / "kernel/fs/vfs.cpp"
        mini = d / "kernel/fs/minifs.cpp"
        drv = d / "kernel/drivers/virtio_blk.cpp"
        for unit, decl in ((mini, "bool book_page(u64, void *);"),
                           (drv, "void book_block();")):
            unit.write_text('#include <lib/types.hpp>\nextern "C" ' + decl + "\n" + unit.read_text())
        replace(mini, "bool mini_read_page(Inode *ino, u64 page_idx, void *buf) {",
                "bool mini_read_page(Inode *ino, u64 page_idx, void *buf) {\n"
                "    if (!book_page(page_idx, buf)) return false;")
        replace(drv, "bool read_block(u64 block_no, void *buf) {",
                "bool read_block(u64 block_no, void *buf) {\n    book_block();")
        if name == "direct":
            drv.write_text('extern "C" void book_dma();\n' + drv.read_text())
            replace(drv, "memcpy(buf, g_dma_buf, BLOCK_SIZE);",
                    "memcpy(buf, g_dma_buf, BLOCK_SIZE);\n        book_dma();")
        if name in ("small", "tiny", "cap"):
            replace(vfs, "page_cache::init(/*max_pages=*/64);", "page_cache::init(3);")
        if name in ("skip", "tiny"):
            replace(vfs, "page_cache::readahead(ino, page_idx + 1, file->ra_window);", "(void)0;")
            return "stream"
        if name in ("small", "cap"):
            if name == "cap":
                replace(vfs, "page_cache::readahead(ino, page_idx + 1, file->ra_window);",
                        "page_cache::readahead(ino, page_idx + 1, file->ra_window > 2 ? 2 : file->ra_window);")
            return "stream"
        if name == "pinned":
            replace(vfs, "page_cache::init(/*max_pages=*/64);", "page_cache::init(2);")
        if name == "strict":
            begin, rest = vfs.read_text().split("isize pc_file_read(", 1)
            reader, end = rest.split("isize pc_file_write(", 1)
            if reader.count("/*create_zero_if_eof=*/true") != 1:
                raise SystemExit("unexpected read path")
            reader = reader.replace("/*create_zero_if_eof=*/true", "/*create_zero_if_eof=*/false")
            vfs.write_text(begin + "isize pc_file_read(" + reader + "isize pc_file_write(" + end)
            return "failure"
    return name


MINIOS_BOOK_VERSIONS_TEST_CASES = {
    "graph": ["pin gen=3 slot=0 roots=2 nodes=2 blocks=2 shared=0 splits=0 head=2 edges=1/1/0/0",
              "patch gen=4 .*shared=1 .*edges=1/2/1/0",
              "clone gen=5 .*blocks=3 shared=2 .*edges=1/3/2/0",
              "branch gen=6 .*nodes=4 blocks=4 shared=2 .*edges=1/4/2/1",
              "back gen=7 .*nodes=3 blocks=4 shared=1 .*edges=1/3/1/1",
              "again gen=8 .*nodes=1 blocks=2 shared=0 .*edges=1/1/0/0",
              "restored=8192 ino=5000/5001 object_sizes=280/152/16"],
    "turnover": ["rewrite gen=8 .*blocks=2 shared=0 splits=5"],
    "boundary": ["off=4094 n=2 copied=4096 split=1 blocks=3",
                 "off=4095 n=2 copied=8192 split=2 blocks=5",
                 "off=4096 n=4096 copied=4096 split=1 blocks=5"],
    "whole": ["off=4094 n=2 copied=4096 split=1 blocks=3",
              "off=4095 n=2 copied=8192 split=2 blocks=5",
              "off=4096 n=4096 copied=0 split=1 blocks=5"],
    "sparse": ["size=8196 zeros=8195 blocks=1 eof=0",
               "cross .*blocks=3 shared=1 splits=0",
               "live=xy old=00 size=8196"],
    "handles": ["appended=ABCDE offsets=5/4/5 same_inode=1",
                "cached=5 returned=0 offset=5 refreshed=3",
                "current=ABC! offset=4"],
    "names": ["listed=3 last=negative/positive negative_open=0 positive=A",
              "listed=1 cached_open=1 held_read=0 held_write=-1"],
    "trunc": ["trunc_callback=0 gen_delta=0 size=3",
              "live=xbc n=3",
              "end gen=4 .*splits=1"],
    "wired": ["trunc_callback=1 gen_delta=1 size=0",
              "live=x n=1",
              "end gen=5 .*splits=0"],
    "limits": ["empty=0 last=1 next=0 offset=65536 size=65536 gen_delta=2",
               "full .*head=17",
               "directory .*nodes=32 blocks=1 .*edges=32/0/0/0",
               "snapshots=16 reflinks=31"],
    "pool": ["ready gen=33 .*blocks=255 shared=0",
             "prefix gen=34 .*blocks=256 shared=14",
             "zero gen=35 .*blocks=255 shared=15",
             "retry gen=36 .*blocks=256 shared=14",
             "counts=4096/0/4096 middle=ZB final=ZZ"],
    "restart": ["first disk=M cow=C cow_sync_callback=0 gen=3 snaps=1",
                "second disk=M cow_present=0 gen=1 snaps=0"],
    "direct": ["off=4094 n=2 ret=2 end=4096 pages=1 reads=2",
               "off=12285 n=8 ret=3 end=12288 pages=1 reads=2",
               "off=12288 n=1 ret=0 end=12288 pages=0 reads=0"],
    "mixed": ["clean cache=A direct=A dirty=0",
              "cached_write cache=X direct=A dirty=1",
              "sync cache=X direct=X dirty=0",
              "flagged_write cache=Y direct=X dirty=1",
              "end cache=Y direct=Y dirty=0"],
    "stream": ["sum hits=6 miss=8 ahead=6 pages=8 reads=16 evict=0"],
    "skip": ["sum hits=0 miss=8 ahead=0 pages=8 reads=16 evict=0"],
    "stride": ["i=6 window=1 .*mask=e7",
               "i=2 window=0 hit=1 .*mask=e7"],
    "files": ["before windows=0/0 offsets=1/4097",
              "after windows=2/1 offsets=8193/8193 alias_offset=8193 shared_inode=1"],
    "small": ["sum hits=5 miss=12 ahead=9 pages=12 reads=24 evict=9"],
    "tiny": ["sum hits=0 miss=8 ahead=0 pages=8 reads=16 evict=5"],
    "cap": ["sum hits=6 miss=8 ahead=6 pages=8 reads=16 evict=5"],
    "pinned": ["borrowed=1/1 ahead=2 resident=3 mask=b",
               "removed=1 mask=3"],
    "failure": ["direct returned=0 byte=7e pages=1 reads=0 mask=0",
                "demand returned=1 byte=0 pages=1 reads=0 mask=2",
                "retry returned=1 byte=0 pages=0 reads=0 mask=2",
                "reload returned=1 byte=42 pages=1 reads=2 mask=2"],
    "strict": ["direct returned=0 byte=7e pages=1 reads=0 mask=0",
               "demand returned=0 byte=7e pages=1 reads=0 mask=0",
               "retry returned=1 byte=42 pages=1 reads=2 mask=2"],
    "partial": ["direct n=2 off=4096 pages=2 reads=2",
                "i=1 window=1 hit=0 miss=2 ahead=0 pages=2 reads=2 evict=0 mask=3",
                "i=2 window=2 hit=0 miss=2 ahead=1 pages=2 reads=4 evict=0 mask=f"],
    "warm": ["n=8193 last=2 window=2 hit=1 miss=5 ahead=3 pages=5 reads=10 mask=1f",
             "i=2 window=2 hit=1 miss=0",
             "i=3 window=4 hit=1 miss=3"],
    "drain": ["stop cached=8",
              "evicted=8 writebacks=0"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cases = ["baseline", "model", *MINIOS_BOOK_VERSIONS_TEST_CASES]
    parser.add_argument("case", nargs="?", choices=["all", *cases], default="all")
    chosen = parser.parse_args().case
    for name in cases if chosen == "all" else [chosen]:
        print("---", name, "---", flush=True)
        if name == "baseline":
            baseline()
        elif name == "model":
            model()
        else:
            experiment(name)


if __name__ == "__main__":
    main()
