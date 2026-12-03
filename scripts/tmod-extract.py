#!/usr/bin/env python3
"""Extract the managed .dll files of a tModLoader .tmod package, or list its entries.

    tmod-extract.py MOD.tmod OUT_DIR     write every .dll entry under OUT_DIR (created, or must be empty)
    tmod-extract.py --list MOD.tmod      print every entry: stored size, uncompressed size, kind, path

Layout, as tModLoader writes it: "TMOD", a 7-bit-length string (tModLoader version), a 20-byte hash, a 256-byte
signature, an int32 data length, then the mod name, the mod version, an int32 file count and, per file, its path,
uncompressed length and stored length. The file data follows the table in the same order. An entry is raw deflate
when its stored length is smaller than its uncompressed length, and stored as-is otherwise.

Nothing in the package is executed or trusted. Every entry path is checked before anything is written: no absolute
path, no drive letter, no backslash, no NUL, no empty, "." or ".." component. A path listed twice is written
once when both copies are identical and refused otherwise; a case-only twin is written on Linux and refused by the
exclusive create on a case-insensitive file system. A bad .dll path, a truncated file or a deflate stream that does not
match its declared size stops the extraction with exit status 2, and the files already written for that package are
removed again. Only .dll entries are written; the hash and signature are read past, not verified. Standard library only.
"""
import argparse
import hashlib
import os
import shutil
import struct
import sys
import zlib

MAGIC = b"TMOD"
MAX_STRING = 64 * 1024
MAX_ENTRIES = 1_000_000
MAX_ENTRY_BYTES = 512 * 1024 * 1024


class TmodError(Exception):
    pass


class Entry:
    __slots__ = ("path", "length", "stored", "offset")

    def __init__(self, path, length, stored, offset):
        self.path = path
        self.length = length
        self.stored = stored
        self.offset = offset

    @property
    def is_dll(self):
        return self.path.lower().endswith(".dll")


class Reader:
    def __init__(self, fh, size):
        self.fh = fh
        self.size = size

    def take(self, n):
        pos = self.fh.tell()
        if n < 0 or pos + n > self.size:
            raise TmodError(f"truncated at byte {pos}: {n} more bytes needed")
        data = self.fh.read(n)
        if len(data) != n:
            raise TmodError(f"short read at byte {pos}")
        return data

    def int32(self):
        return struct.unpack("<i", self.take(4))[0]

    def uint7(self):
        result, shift = 0, 0
        for _ in range(5):
            b = self.take(1)[0]
            result |= (b & 0x7F) << shift
            if b < 0x80:
                return result
            shift += 7
        raise TmodError("bad 7-bit length prefix")

    def string(self):
        n = self.uint7()
        if n > MAX_STRING:
            raise TmodError(f"string of {n} bytes is over the {MAX_STRING} byte limit")
        try:
            return self.take(n).decode("utf-8")
        except UnicodeDecodeError as ex:
            raise TmodError(f"string is not UTF-8: {ex}") from None


def read_package(path):
    """Return (header info, entries). Validates the table and the stored data bounds, not the paths."""
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        r = Reader(fh, size)
        if r.take(4) != MAGIC:
            raise TmodError("not a .tmod package (no TMOD magic)")
        info = {"tmlVersion": r.string()}
        r.take(20)   # hash, not verified here
        r.take(256)  # signature, not verified here
        info["dataLength"] = r.int32()
        info["modName"] = r.string()
        info["modVersion"] = r.string()
        count = r.int32()
        if not 0 <= count <= MAX_ENTRIES:
            raise TmodError(f"file count {count} is out of range")
        table = []
        for _ in range(count):
            name = r.string()
            length = r.int32()
            stored = r.int32()
            if not (0 <= stored <= length <= MAX_ENTRY_BYTES):
                raise TmodError(f"{name!r}: sizes {stored}/{length} are out of range")
            table.append((name, length, stored))
        offset = fh.tell()
        entries = []
        for name, length, stored in table:
            entries.append(Entry(name, length, stored, offset))
            offset += stored
        if offset > size:
            raise TmodError(f"file data needs {offset} bytes but the package has {size}")
    return info, entries


def check_path(name):
    """Return the path parts when the entry name is a plain relative path, otherwise raise."""
    if not name or "\x00" in name or "\\" in name:
        raise TmodError(f"unsafe entry path {name!r}")
    if name.startswith("/") or ":" in name:
        raise TmodError(f"unsafe entry path {name!r}")
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise TmodError(f"unsafe entry path {name!r}")
    return parts


def inflate(blob, length):
    d = zlib.decompressobj(-15)
    data = d.decompress(blob, length + 1)
    if not d.eof or d.unconsumed_tail or d.unused_data or len(data) != length:
        raise TmodError(f"deflate data does not match its declared size of {length} bytes")
    return data


def list_package(path):
    info, entries = read_package(path)
    print(f"{info['modName']} {info['modVersion']} (tModLoader {info['tmlVersion']}), {len(entries)} entries")
    for e in entries:
        flag = "dll" if e.is_dll else "-"
        try:
            check_path(e.path)
        except TmodError:
            flag += " BAD-PATH"
        print(f"{e.stored:>12} {e.length:>12} {flag:<12} {e.path}")
    return 0


def prepare_out(out_dir):
    if os.path.lexists(out_dir):
        if not os.path.isdir(out_dir) or os.path.islink(out_dir):
            raise TmodError(f"{out_dir} is not a plain directory")
        if os.listdir(out_dir):
            raise TmodError(f"{out_dir} is not empty")
    else:
        os.makedirs(out_dir)
    return os.path.realpath(out_dir)


def extract(path, out_dir):
    info, entries = read_package(path)
    dlls = [e for e in entries if e.is_dll]
    for e in dlls:  # validate every .dll path before the first write
        check_path(e.path)

    out_real = prepare_out(out_dir)
    written, digests, skipped = [], {}, []
    try:
        with open(path, "rb") as fh:
            for e in dlls:
                fh.seek(e.offset)
                blob = fh.read(e.stored)
                if len(blob) != e.stored:
                    raise TmodError(f"{e.path!r}: truncated data")
                data = blob if e.stored == e.length else inflate(blob, e.length)
                digest = hashlib.sha256(data).hexdigest()
                if e.path in digests:  # the same path listed twice: fine only when the bytes match
                    if digests[e.path] != digest:
                        raise TmodError(f"{e.path!r} is listed twice with different contents")
                    skipped.append(e.path)
                    continue
                target = os.path.join(out_real, *check_path(e.path))
                parent = os.path.dirname(target)
                os.makedirs(parent, exist_ok=True)
                real_parent = os.path.realpath(parent)
                if os.path.commonpath([real_parent, out_real]) != out_real:
                    raise TmodError(f"{e.path!r} resolves outside the output directory")
                # "xb" never overwrites: on a case-insensitive file system a case-only twin fails here
                with open(target, "xb") as out:
                    out.write(data)
                digests[e.path] = digest
                written.append((e.path, len(data)))
    except BaseException:
        for child in os.listdir(out_real):
            full = os.path.join(out_real, child)
            if os.path.isdir(full) and not os.path.islink(full):
                shutil.rmtree(full)
            else:
                os.remove(full)
        raise
    return info, written, skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--list", action="store_true", help="print the entries instead of extracting")
    ap.add_argument("tmod", help="path of the .tmod package (read only)")
    ap.add_argument("out", nargs="?", help="empty directory to receive the .dll files")
    args = ap.parse_args(argv)
    try:
        if args.list:
            return list_package(args.tmod)
        if not args.out:
            ap.error("OUT_DIR is required unless --list is given")
        info, written, skipped = extract(args.tmod, args.out)
        for name, size in written:
            print(f"{size:>12} {name}")
        for name in skipped:
            print(f"skipped identical repeat of {name}")
        print(f"{len(written)} .dll file(s) from {info['modName']} {info['modVersion']} written to {args.out}")
        return 0
    except TmodError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 2
    except OSError as ex:
        print(f"error: {ex}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
