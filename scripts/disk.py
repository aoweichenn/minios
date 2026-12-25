"""按课创建稀疏虚拟盘，只允许新建，已有镜像原样保留。"""

import os
import runpy
import sys
from pathlib import Path

MINIOS_TEST_COURSE_LESSON_ID = runpy.run_path(
    str(Path(__file__).with_name("lesson.py"))
)["MINIOS_TEST_COURSE_LESSON_ID"]

MINIOS_TEST_DISK_MIB_BYTES = 1024 * 1024
MINIOS_TEST_DISK_DEFAULT_MIB = 128 if MINIOS_TEST_COURSE_LESSON_ID < 10 else 1024


def create_disk(path, size_mib=None):
    if size_mib is None:
        size_mib = int(os.getenv("DISK_MIB") or MINIOS_TEST_DISK_DEFAULT_MIB)
    # 早期 minifs 只有一页位图，最多索引 32768 个 4 KiB 块。
    if size_mib < 4 or (MINIOS_TEST_COURSE_LESSON_ID < 10 and size_mib > 128):
        raise ValueError("磁盘至少 4 MiB，第 06 至 09 课最多 128 MiB")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as image:
        image.truncate(size_mib * MINIOS_TEST_DISK_MIB_BYTES)


if __name__ == "__main__":
    try:
        create_disk(Path(sys.argv[1]))
    except FileExistsError:
        if not Path(sys.argv[1]).is_file():
            raise
    except (ValueError, OSError) as error:
        sys.exit(str(error))
