"""A chapter 16 teaching model. No devices, files or guest memory are accessed."""
from struct import Struct
from zlib import crc32

MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES = 512
MINIOS_BOOK_VERSION_DISK_PAYLOAD_FORMAT = Struct("<4sQII")
MINIOS_BOOK_VERSION_DISK_CRC_FORMAT = Struct("<I")
MINIOS_BOOK_VERSION_DISK_PAGE_SECTORS = 8


def record(kind, gen, index, digest):
    raw = MINIOS_BOOK_VERSION_DISK_PAYLOAD_FORMAT.pack(kind, gen, index, digest).ljust(
        MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES - MINIOS_BOOK_VERSION_DISK_CRC_FORMAT.size, b"\0")
    return raw + MINIOS_BOOK_VERSION_DISK_CRC_FORMAT.pack(crc32(raw))


def decode(raw, kind):
    if len(raw) != MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES or raw[:4] != kind:
        return None
    if crc32(raw[:-MINIOS_BOOK_VERSION_DISK_CRC_FORMAT.size]) != MINIOS_BOOK_VERSION_DISK_CRC_FORMAT.unpack(
        raw[-MINIOS_BOOK_VERSION_DISK_CRC_FORMAT.size:])[0]:
        return None
    return MINIOS_BOOK_VERSION_DISK_PAYLOAD_FORMAT.unpack_from(raw)[1:]


def transaction(gen, slot, root, start, value):
    page = bytes([value]) * MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES * MINIOS_BOOK_VERSION_DISK_PAGE_SECTORS
    meta = record(b"ROOT", gen, start, crc32(page))
    chunks = [
        (start+i, page[i*MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES:(i+1)*MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES])
        for i in range(MINIOS_BOOK_VERSION_DISK_PAGE_SECTORS)
    ]
    return chunks + [(root, meta), (slot, record(b"SLOT", gen, root, crc32(meta)))]


def recover(disk):
    """Pick the highest generation whose whole reachable graph checks out."""
    candidates = []
    for sector in (0, 1):
        superblock = decode(disk[sector], b"SLOT")
        if superblock is None:
            continue
        gen, root, expected = superblock
        if root not in (2, 3) or crc32(disk[root]) != expected:
            continue
        fields = decode(disk[root], b"ROOT")
        if fields is None:
            continue
        current, start, digest = fields
        if current != gen or start not in (4, 12):
            continue
        data = b"".join(disk[start:start+MINIOS_BOOK_VERSION_DISK_PAGE_SECTORS])
        if crc32(data) == digest:
            candidates.append((gen, data))
    return max(candidates, default=None)


def verify(condition, what):
    if not condition:
        raise SystemExit("disk model mismatch: " + what)


def model():
    base = [bytes(MINIOS_BOOK_VERSION_DISK_SECTOR_BYTES) for _ in range(20)]
    for sector, content in transaction(1, 0, 2, 4, ord("A")):
        base[sector] = content
    old = (1, b"A" * 4096)
    new = (2, b"X" * 4096)
    steps = transaction(2, 1, 3, 12, ord("X"))
    full = (1 << len(steps)) - 1
    old_count = new_count = slot_only = no_data_check = 0
    for mask in range(full + 1):
        disk = base.copy()
        for i, (sector, data) in enumerate(steps):
            if mask & (1 << i):
                disk[sector] = data
        result = recover(disk)
        verify(result == (new if mask == full else old), f"mask={mask:x}")
        new_count += result == new
        old_count += result == old
        if decode(disk[1], b"SLOT") and result == old:
            slot_only += 1
            if decode(disk[3], b"ROOT"):
                no_data_check += 1
    print(f"[model] subsets={full+1} old={old_count} new={new_count} "
          f"slot_only_wrong={slot_only} no_data_check_wrong={no_data_check}")
    verify((old_count, new_count, slot_only, no_data_check) == (1023, 1, 511, 255), "counts")
    # Ordered, durable prefixes. One lost/corrupt sector after a complete commit.
    disk = base.copy()
    prefix = [recover(disk)[0]]
    for sector, content in steps:
        disk[sector] = content
        prefix.append(recover(disk)[0])
    verify(prefix == [1] * 10 + [2], "ordered prefixes")
    for sector, _ in steps:
        broken = disk.copy()
        raw = bytearray(broken[sector])
        raw[4] ^= 1
        broken[sector] = bytes(raw)
        verify(recover(broken) == old, f"damaged sector {sector}")
    print("[model] prefix=" + "".join(map(str, prefix)) + " flipped=10 fallback=10")
    # A negative control: use the old data location for the first new sector.
    broken = base.copy()
    broken[4] = steps[0][1]
    verify(recover(broken) is None, "old data overwritten")
    print("[model] inplace_after_one_sector=unrecoverable")
