"""本课编号决定 QEMU 的设备配置。第 10 课起补充同一 Phase 内的新增检查。"""

import re

MINIOS_TEST_COURSE_LESSON_ID = 20
MINIOS_TEST_COURSE_EXTRA_CHECKS = (
    ("[abi] exit 37", "RV64 Linux write and exit"),
    ("[minifs] Formatted v3-ext4 disk", "minifs v3"),
    (re.compile(r"^\[phase6\] minifs v3 ext4 .*: PASS", re.MULTILINE), "minifs extents"),
    (re.compile(r"^\[virtio-net\].*64-desc NAPI", re.MULTILINE), "VirtIO-Net NAPI"),
    (re.compile(r"^\[phase7\] Reliable TCP .*: PASS", re.MULTILINE), "TCP RTO, OOO, Reno"),
    ("[phase9] U-Mode /bin/hello + /bin/crash SIGSEGV hardware isolation: PASS", "U-Mode SIGSEGV isolation"),
    (re.compile(r"^\[deep-mm\] B1 rmap .*: PASS", re.MULTILINE), "Reverse mapping & swap"),
    (re.compile(r"^\[deep-mm\] B1 OOM Killer .*: PASS", re.MULTILINE), "OOM scoring"),
    (re.compile(r"^\[deep-mm\] B2 File-Backed mmap .*: PASS", re.MULTILINE), "File-backed mmap"),
    (re.compile(r"^\[deep-mm\] B2 2 MiB HugePage .*: PASS", re.MULTILINE), "Huge pages & mprotect"),
    (re.compile(r"^\[deep-mm\] B3 Mini-KASAN .*: PASS", re.MULTILINE), "Mini-KASAN"),
    (re.compile(r"^\[topic-a\] A3 CoW FS .*: PASS", re.MULTILINE), "Snapshots & reflinks"),
    (re.compile(r"^\[topic-a\] A4 O_DIRECT .*: PASS", re.MULTILINE), "Direct I/O & readahead"),
    (re.compile(r"^\[topic-c\] C1 EEVDF .*: PASS", re.MULTILINE), "EEVDF & priority inheritance"),
    (re.compile(r"^\[topic-c\] C2 MCS .*: PASS", re.MULTILINE), "MCS & MPMC"),
    (re.compile(r"^\[topic-c\] C3 Container .*: PASS", re.MULTILINE), "Namespaces & cgroups"),
    (re.compile(r"^\[topic-d\] D2 io_uring .*: PASS", re.MULTILINE), "io_uring fixed buffers"),
    (re.compile(r"^\[topic-d\] D3 Dynamic eBPF .*: PASS", re.MULTILINE), "eBPF tracepoint"),
)
