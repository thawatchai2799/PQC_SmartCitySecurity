"""Rewrite Fabric block files the way the peer writes them: one block record at a time, appended to the
file and followed by fsync (Fabric's block file writer syncs after every block). On a file system with
transparent compression this shows the extents that the peer itself would produce.

Usage: python3 append_sync.py <destination directory> blockfile_000000 [more block files]
"""
import os
import sys


def varint(b, i):
    r = s = 0
    while True:
        c = b[i]
        r |= (c & 0x7F) << s
        i += 1
        if not c & 0x80:
            return r, i
        s += 7


def main(dst, files):
    n = 0
    for p in files:
        b = open(p, "rb").read()
        fd = os.open(os.path.join(dst, os.path.basename(p)), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            i = 0
            while i < len(b):
                ln, j = varint(b, i)
                os.write(fd, b[i:j + ln])
                os.fsync(fd)
                i = j + ln
                n += 1
        finally:
            os.close(fd)
        if os.path.getsize(os.path.join(dst, os.path.basename(p))) != len(b):
            raise SystemExit(f"size mismatch for {p}")
    print(f"appended {n} block records with fsync after each")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
