"""本课编号决定 QEMU 的设备配置。第 10 课起补充同一 Phase 内的新增检查。"""

import re

MINIOS_TEST_COURSE_LESSON_ID = 15
MINIOS_TEST_COURSE_EXTRA_CHECKS = (
    ("[minifs] Formatted v3-ext4 disk", "minifs v3"),
    (re.compile(r"^\[phase6\] minifs v3 ext4 .*: PASS", re.MULTILINE), "minifs extents"),
    (re.compile(r"^\[virtio-net\].*64-desc NAPI", re.MULTILINE), "VirtIO-Net NAPI"),
    (re.compile(r"^\[phase7\] Reliable TCP .*: PASS", re.MULTILINE), "TCP RTO, OOO, Reno"),
    ("[phase9] U-Mode /bin/hello + /bin/crash SIGSEGV hardware isolation: PASS", "U-Mode SIGSEGV isolation"),
)
