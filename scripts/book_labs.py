#!/usr/bin/env python3
"""Build the book's instrumented experiments in disposable lesson snapshots."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

MINIOS_BOOK_LABS_ROOT_DIR = Path(__file__).resolve().parents[1]
MINIOS_BOOK_LABS_PROBES_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/probes"
MINIOS_BOOK_LABS_LESSON_IDS = ("00", "01", "02", "03", "04", "05", "18")
MINIOS_BOOK_LABS_LESSON_PATCHES = {
    "01": ("01-wide",),
    "02": ("02-walk",),
    "04": ("04-a-pair", "04-b-trio"),
    "18": ("18-pair",),
    "05": ("05-a-trace", "05-b-511"),
}


def run(directory, *command):
    result = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=90)
    if result.returncode:
        raise SystemExit(result.stdout)
    return result.stdout


def check(output, pattern):
    match = re.search(pattern, output)
    if not match:
        raise SystemExit(f"Observation missing: {pattern}\n{output}")
    return match


def experiment(directory, lesson):
    tag = "lesson-" + lesson
    print(f"--- {tag} ---", flush=True)
    archive = directory / "lesson.tar"
    run(MINIOS_BOOK_LABS_ROOT_DIR, "git", "archive", "--format=tar", "-o", str(archive), tag)
    run(directory, "tar", "-xf", str(archive))
    target = "test" if lesson == "00" else "test-p" + lesson[-1]
    if lesson == "18":
        target = "test-p4"
    baseline = run(directory, "make", "-j4", target)
    print(check(baseline, r"\[OK\].*").group())
    if lesson == "00":
        print(check(baseline, r"PerCpu bound.*").group())
        symbols = run(directory, "make", "readelf")
        for line in symbols.splitlines():
            if re.search(r"\.(bss|text)\s+(NOBITS|PROGBITS)", line):
                print(line)
        return
    if lesson == "01":
        print(check(baseline, r"Breakpoint handled.*insn_len=[24] bytes.").group())
    if lesson == "03":
        run(directory, "make", "dump")
        asm = (directory / "build/kernel.asm").read_text()
        start = check(asm, r"<sync::rcu::read_lock\(\)>:")
        body = re.split(r"(?m)^[0-9a-f]+ <[^.]", asm[start.end():], maxsplit=1)[0]
        print(start.group() + body.rstrip())
        return
    if lesson == "05":
        print(check(baseline, r"\[phase5\].*faults=2.*cow=1.*").group())
    for name in MINIOS_BOOK_LABS_LESSON_PATCHES[lesson]:
        patch = MINIOS_BOOK_LABS_PROBES_DIR / (name + ".patch")
        print(patch.stem, flush=True)
        run(directory, "git", "apply", str(patch))
        # Some make versions compare only whole seconds across patch applications.
        run(directory, "make", "clean")
        run(directory, "make", "-j4", "build")
        if lesson in ("04", "18"):
            output = run(directory, "make", "run", "SMP=1")
            check(output, r"online \(1 CPUs, 100 Hz\)")
            if lesson == "04":
                check(output, r"Self-checks complete")
            counts = check(output, r"\[lab\] ticks A=(\d+) B=(\d+) C=(\d+)")
            ticks = tuple(map(int, counts.groups()))
            expected = (100, 100, 0) if name.endswith("pair") else (100, 50, 50)
            if abs(sum(ticks) - 200) > 2 or any(abs(a-b) > 2 for a, b in zip(ticks, expected)):
                raise SystemExit("Timing window missed: " + counts.group())
        else:
            output = run(directory, "make", target)
        for line in output.splitlines():
            if "[lab]" in line or "Breakpoint handled" in line or "faults=" in line:
                print(line)
        if lesson == "01":
            check(output, "insn_len=4 bytes")
        if lesson == "02":
            check(output, r"\[lab\] alias unmapped, remaining table cost=2 pages")
        if lesson == "05":
            check(output, r"refs=2.*copy")
            check(output, r"refs=1.*reuse")
            expected = 1 if "511" in patch.name else 2
            check(output, rf"\[phase5\].*faults={expected}.*cow=1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lesson", choices=(*MINIOS_BOOK_LABS_LESSON_IDS, "all"), default="all", nargs="?")
    args = parser.parse_args()
    for number in MINIOS_BOOK_LABS_LESSON_IDS if args.lesson == "all" else (args.lesson,):
        with tempfile.TemporaryDirectory(prefix="minios-lab-") as scratch:
            experiment(Path(scratch), number)
