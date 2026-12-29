#!/usr/bin/env python3
"""Recompute page coverage from the saved Linux experiment without running a guest."""
import argparse
from pathlib import Path
import re

MINIOS_BOOK_FORK_AUDIT_SAMPLE_PATH = Path(__file__).resolve().parents[1]/"docs/labs/fork/span.txt"
MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES = 4096


def coverage(offset, length):
    if offset < 0 or length <= 0 or length > 8*MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES - offset:
        raise ValueError("out of range")
    first = offset // MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES
    last = (offset + length - 1) // MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES
    return ((1 << (last - first + 1)) - 1) << first


def pages(line, name):
    fields = line.split()
    if len(fields) != 9 or fields[0] != name:
        raise ValueError("page list")
    data = [int(x, 16) for x in fields[1:]]
    if len(set(data)) != 8 or any(x <= 0 or x % MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES for x in data):
        raise ValueError("unaligned or duplicate page")
    return data


def audit(text):
    lines = text.splitlines()
    if not lines or len(lines) % 4:
        raise ValueError("incomplete four-line record")
    rows = {}
    for i in range(0, len(lines), 4):
        h, p, c, tail = lines[i:i+4]
        m = re.fullmatch(r"(held|released) start=(\d+) len=(\d+) cover=([0-9a-f]{2}) "
                         r"diff=([0-9a-f]{2}) child_w=([0-9a-f]{2}) parent_w=([0-9a-f]{2})", h)
        if not m or not re.fullmatch(r"  Linux version \S+ words=4096 OK", tail):
            raise ValueError("invalid record or missing data check")
        mode, off, n, cover, diff, cw, pw = m.groups()
        expected = coverage(int(off), int(n))
        if expected != int(cover, 16):
            raise ValueError("wrong interval mask")
        parent, child = pages(p, "parent"), pages(c, "child")
        observed = 0
        for j, (old, new) in enumerate(zip(parent, child)):
            if new != old:
                if new in parent:
                    raise ValueError("cross-slot alias")
                observed |= 1 << j
        if observed != int(diff, 16):
            raise ValueError("page list disagrees with diff")
        if not (int(pw, 16) == int(cw, 16) == observed):
            raise ValueError("write mask mismatch")
        if observed != (expected if mode == "held" else 0):
            raise ValueError("unexpected fork policy")
        key = (int(off), int(n))
        pair = rows.setdefault(key, {})
        if mode in pair:
            raise ValueError("duplicate control")
        pair[mode] = (observed, tail.split()[2])
    for key, pair in rows.items():
        if set(pair) != {"held", "released"} or pair["held"][1] != pair["released"][1]:
            raise ValueError(f"unpaired controls for {key}")
    return rows


def negative_controls(text):
    lines = text.splitlines()
    p = lines[1].split()
    c = lines[2].split()
    changed = next(i for i in range(1, 9) if c[i] != p[i])
    same = next(i for i in range(1, 9) if c[i] == p[i])
    replaced = c.copy()
    replaced[changed] = p[changed]
    swapped = c.copy()
    swapped[changed], swapped[same] = swapped[same], swapped[changed]
    cases = [
        ("page list disagrees with diff", 2, " ".join(replaced)),
        ("cross-slot alias", 2, " ".join(swapped)),
        ("write mask mismatch", 0, re.sub(r"child_w=..", "child_w=00", lines[0])),
        ("wrong interval mask", 0, lines[0].replace("len=1 ", "len=4097 ")),
    ]
    for reason, line, value in cases:
        trial = lines.copy()
        trial[line] = value
        try:
            audit("\n".join(trial))
        except ValueError as error:
            if str(error) == reason:
                continue
            raise
        raise ValueError(f"missed {reason}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file", nargs="?", type=Path, default=MINIOS_BOOK_FORK_AUDIT_SAMPLE_PATH)
    args = ap.parse_args()
    raw = args.file.read_text()
    records = audit(raw)
    for (offset, length), pair in records.items():
        mask = pair["held"][0]
        count = bin(mask).count("1")
        print(f"{offset:5} {length:5} mask={mask:02x} held={count}"
              f" released=0 bytes={count*MINIOS_BOOK_FORK_AUDIT_PAGE_BYTES}")
    if args.file == MINIOS_BOOK_FORK_AUDIT_SAMPLE_PATH:
        negative_controls(raw)
        print("rejected 4 inconsistent records")
    print(len(records), "pairs OK")
