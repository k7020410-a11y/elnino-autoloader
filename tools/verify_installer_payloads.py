#!/usr/bin/env python3
"""Verify bundled payload bytes and, when requested, their bytes inside installer ELF."""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "/elnino/elfldr.elf": {
        "file": ROOT / "third_party/elnino/elfldr.elf",
        "size": 394568,
        "sha256": "504d6d572bd2d84e57464ffb81a4d6cbedbdafbcd0a0126654874ed23fe24bd3",
    },
    "/elnino/pldmgr-ng_v0.7.8.elf": {
        "file": ROOT / "third_party/elnino/pldmgr-ng_v0.7.8.elf",
        "size": 3713528,
        "sha256": "51d2048c2cb21637759525e18423a967e1aaea33f39a04b8b816dc6201c3ed80",
    },
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_checks(source_only: bool) -> None:
    for resource, spec in EXPECTED.items():
        data = spec["file"].read_bytes()
        if len(data) != spec["size"] or sha256(data) != spec["sha256"]:
            raise ValueError(f"source {resource} does not match the pinned v0.1 bytes")
        staged = ROOT / "frontend/dist" / resource.lstrip("/")
        if not source_only and staged.exists() and staged.read_bytes() != data:
            raise ValueError(f"staged resource {staged} differs byte-for-byte from its source")
        print(f"OK source {resource}: {len(data)} bytes sha256={sha256(data)}")


def parse_sections(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("installer artifact is not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("expected a 64-bit little-endian ELF installer")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != 62:
        raise ValueError(f"expected x86-64 ELF registry container, got machine {machine}")
    shoff = struct.unpack_from("<Q", data, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 58)
    if shentsize < 64 or shnum == 0 or shstrndx >= shnum:
        raise ValueError("invalid ELF section table")

    raw_sections = []
    for index in range(shnum):
        offset = shoff + index * shentsize
        if offset + 64 > len(data):
            raise ValueError("truncated ELF section table")
        fields = struct.unpack_from("<IIQQQQIIQQ", data, offset)
        raw_sections.append({
            "name_offset": fields[0], "type": fields[1], "flags": fields[2],
            "addr": fields[3], "offset": fields[4], "size": fields[5],
            "link": fields[6], "info": fields[7], "align": fields[8],
            "entsize": fields[9],
        })
    names_section = raw_sections[shstrndx]
    names = data[names_section["offset"]:names_section["offset"] + names_section["size"]]
    for section in raw_sections:
        start = section["name_offset"]
        end = names.find(b"\0", start)
        section["name"] = names[start:end].decode("ascii", "replace") if end >= 0 else ""
    return raw_sections


def va_to_offset(sections, address: int, size: int) -> int:
    for section in sections:
        if section["type"] == 8:  # SHT_NOBITS
            continue
        start = section["addr"]
        end = start + section["size"]
        if start <= address and address + size <= end:
            return section["offset"] + address - start
    raise ValueError(f"ELF virtual address 0x{address:x} is not file-backed")


def extract_resource(data: bytes, sections, resource_path: str) -> bytes:
    rela_sections = [s for s in sections if s["name"].startswith(".rela")]
    relocations = []
    for section in rela_sections:
        entsize = section["entsize"] or 24
        if entsize < 24:
            continue
        start = section["offset"]
        for offset in range(start, start + section["size"], entsize):
            if offset + 24 > len(data):
                raise ValueError("truncated ELF relocation section")
            r_offset, r_info, addend = struct.unpack_from("<QQq", data, offset)
            if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                relocations.append((r_offset, addend))

    path_bytes = resource_path.encode("ascii") + b"\0"
    path_va = None
    for section in sections:
        if section["type"] == 8:
            continue
        start = section["offset"]
        end = start + section["size"]
        match = data.find(path_bytes, start, end)
        if match >= 0:
            path_va = section["addr"] + match - start
            break
    if path_va is None:
        raise ValueError(f"resource path string not found: {resource_path}")

    path_entries = [where for where, addend in relocations if addend == path_va]
    if len(path_entries) != 1:
        raise ValueError(f"expected one resource registry entry for {resource_path}, found {len(path_entries)}")
    entry_va = path_entries[0]
    entry_offset = va_to_offset(sections, entry_va, 40)
    stored_size, original_size = struct.unpack_from("<II", data, entry_offset + 16)
    compressed = data[entry_offset + 24]
    data_relocs = [addend for where, addend in relocations if where == entry_va + 8]
    if len(data_relocs) != 1:
        raise ValueError(f"data pointer relocation missing for {resource_path}")
    blob_va = data_relocs[0]
    blob_offset = va_to_offset(sections, blob_va, stored_size)
    stored = data[blob_offset:blob_offset + stored_size]
    if compressed:
        try:
            extracted = zlib.decompress(stored, -zlib.MAX_WBITS)
        except zlib.error as error:
            raise ValueError(f"cannot decompress {resource_path}: {error}") from error
    else:
        extracted = stored
    if len(extracted) != original_size:
        raise ValueError(f"embedded size mismatch for {resource_path}: {len(extracted)} != {original_size}")
    return extracted


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-only", action="store_true", help="verify source asset hashes only")
    parser.add_argument("--built-installer", action="store_true", help="also inspect the versioned installer artifact in the repository root")
    args = parser.parse_args()

    source_checks(args.source_only)
    if args.built_installer:
        candidates = sorted(ROOT.glob("elnino-autoloader-installer_v*.elf"))
        if len(candidates) != 1:
            raise ValueError(f"expected exactly one built installer artifact, found {len(candidates)}")
        installer = candidates[0]
        data = installer.read_bytes()
        sections = parse_sections(data)
        for resource, spec in EXPECTED.items():
            embedded = extract_resource(data, sections, resource)
            expected = spec["file"].read_bytes()
            if embedded != expected:
                raise ValueError(f"installer embedded bytes do not exactly match source for {resource}")
            print(f"OK embedded {resource} in {installer.name}: {len(embedded)} bytes sha256={sha256(embedded)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"Payload verification FAILED: {error}", file=sys.stderr)
        raise SystemExit(1)
