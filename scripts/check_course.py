#!/usr/bin/env python3
"""逐课导出已提交的分支，在临时目录独立编译和验收。不会切换或修改工作区。"""

import argparse
import io
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MINIOS_TEST_COURSE_ROOT_PATH = Path(__file__).resolve().parents[1]


def check_lesson(number, jobs):
    branch = f"course/lesson-{number:02}"
    with tempfile.TemporaryDirectory(prefix=f"lesson-{number:02}-") as directory:
        archive = subprocess.check_output(
            ["git", "archive", "--format=zip", f"refs/heads/{branch}"], cwd=MINIOS_TEST_COURSE_ROOT_PATH,
        )
        with zipfile.ZipFile(io.BytesIO(archive)) as files:
            files.extractall(directory)
        result = subprocess.run(
            ["make", "-s", f"-j{jobs}", "test-all"], cwd=directory,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
        )
        if result.returncode or f"[OK] Lesson {number:02} " not in result.stdout:
            print(result.stdout, file=sys.stderr)
            return False
        print(f"[OK] {branch}", flush=True)
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lessons", nargs="*", type=int, help="课号 0 到 20，默认全部")
    parser.add_argument("-j", "--jobs", type=int, default=4, help="每课编译并发数")
    args = parser.parse_args()
    if args.jobs < 1 or any(n not in range(21) for n in args.lessons):
        parser.error("并发数至少为 1，课号范围为 0 到 20")
    lessons = args.lessons or list(range(21))
    failed = []
    for number in lessons:
        try:
            if check_lesson(number, args.jobs):
                continue
        except (OSError, subprocess.CalledProcessError) as error:
            print(error, file=sys.stderr)
        print(f"[FAIL] course/lesson-{number:02}", file=sys.stderr)
        failed.append(number)
    print(f"{len(lessons) - len(failed)}/{len(lessons)} 课通过")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
