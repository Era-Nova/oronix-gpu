#!/usr/bin/env python3
"""Oronix Driver Spec v1 verifier for ELF64 .so files and ZIP driver bundles.

Pure Python 3 standard library implementation (zero third-party dependencies).
Enforces:
  - ELF64 LE ET_DYN EM_AARCH64, zero PT_INTERP
  - PT_LOAD p_align >= 16384, (p_offset % p_align) == (p_vaddr % p_align), no W|X
  - PT_GNU_STACK must NOT have PF_X (glibc 2.42+ hard requirement)
  - Zero DT_TEXTREL, zero DT_RPATH
  - Host empty DT_RUNPATH; Guest canonical DT_RUNPATH & zero forbidden path strings
  - Closed DT_NEEDED allowlists for Host (Bionic) and Guest (glibc)
  - .gnu.version_r (DT_VERNEED) parsing: true Bionic minApi & glibc/libstdc++ ceilings
  - Exported .dynsym entry points (HMI / vk_icdGetInstanceProcAddr / vk_icdNegotiateLoaderICDInterfaceVersion)
  - Streaming .rodata marker checks (required & forbidden)
  - Spec v1 ZIP containment, schema, LICENSE, icd.json, and SHA-256 verification
  - Optional live ARM64 RTLD_NOW + ICD entry-point smoke test
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import re
import struct
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    ALLOWED_GUEST_DT_NEEDED,
    ALLOWED_HOST_DT_NEEDED,
    BIONIC_VERNEED_API,
    CHANNEL_ID_RE,
    DEFAULT_MAX_CXXABI,
    DEFAULT_MAX_GLIBC,
    DEFAULT_MAX_GLIBCXX,
    FAMILY_ID_RE,
    FORBIDDEN_PATH_FRAGMENTS,
    GUEST_CANONICAL_RUNPATH,
    HEX64_RE,
    MIN_PT_LOAD_ALIGN,
    PACK_ID_RE,
    SEMVER_RE,
    check_zip_containment,
    parse_version_tuple,
    sha256_bytes,
)

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_AARCH64 = 183

PT_LOAD = 1
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551

PF_X = 0x1
PF_W = 0x2

SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFE

DT_NULL = 0
DT_NEEDED = 1
DT_RPATH = 15
DT_TEXTREL = 22
DT_RUNPATH = 29
DT_FLAGS = 30
DF_TEXTREL = 0x4
DT_SONAME = 14

SHN_UNDEF = 0
STB_GLOBAL = 1
STB_WEAK = 2
STV_DEFAULT = 0
STV_PROTECTED = 3

RODATA_CHUNK_SIZE = 65536

_GLIBC_VER_RE = re.compile(r"^GLIBC_([0-9]+(?:\.[0-9]+)*)$")
_GLIBCXX_VER_RE = re.compile(r"^GLIBCXX_([0-9]+(?:\.[0-9]+)*)$")
_CXXABI_VER_RE = re.compile(r"^CXXABI_([0-9]+(?:\.[0-9]+)*)$")


@dataclass
class SectionHeader:
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


@dataclass
class VerificationReport:
    path: str
    mode: str
    artifact_type: str
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def fail(self, message: str) -> None:
        self.ok = False
        self.errors.append(message)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "mode": self.mode,
            "artifactType": self.artifact_type,
            "ok": self.ok,
            "errors": self.errors,
            "warnings": self.warnings,
            "details": self.details,
        }


def _read_exact(fp: BinaryIO, offset: int, size: int, label: str) -> bytes:
    if offset < 0 or size < 0:
        raise ValueError(f"Invalid bounds for {label}: offset={offset}, size={size}")
    fp.seek(offset)
    data = fp.read(size)
    if len(data) != size:
        raise ValueError(
            f"Truncated ELF while reading {label}: wanted {size} bytes at {offset}, got {len(data)}"
        )
    return data


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = len(blob)
    return blob[offset:end].decode("utf-8", errors="replace")


def _scan_section_markers(
    fp: BinaryIO,
    sections: list[SectionHeader],
    file_size: int,
    needles: tuple[bytes, ...],
    chunk_size: int = RODATA_CHUNK_SIZE,
) -> dict[bytes, bool]:
    found: dict[bytes, bool] = {n: False for n in needles}
    if not needles or not sections:
        return found
    max_len = max(len(n) for n in needles)
    overlap = max(0, max_len - 1)
    effective_chunk = max(chunk_size, max_len)

    for sec in sections:
        if sec.sh_offset + sec.sh_size > file_size:
            raise ValueError(
                f"Section {sec.name!r} extends past EOF "
                f"(offset={sec.sh_offset}, size={sec.sh_size}, file_size={file_size})"
            )
        remaining = sec.sh_size
        fp.seek(sec.sh_offset)
        tail = b""
        while remaining > 0:
            to_read = min(effective_chunk, remaining)
            chunk = fp.read(to_read)
            if not chunk:
                break
            remaining -= len(chunk)
            window = tail + chunk
            for needle in needles:
                if not found[needle] and needle in window:
                    found[needle] = True
            if all(found.values()):
                return found
            tail = window[-overlap:] if overlap > 0 else b""
    return found


def _parse_verneed(
    verneed_bytes: bytes,
    dynstr_bytes: bytes,
    expected_entries: int,
) -> dict[str, list[str]]:
    """Parse ELF64 SHT_GNU_VERNEED (.gnu.version_r) into {soname: [version_tag, ...]}."""
    result: dict[str, list[str]] = {}
    if not verneed_bytes:
        return result
    off = 0
    count = 0
    seen_offsets: set[int] = set()
    limit = expected_entries if expected_entries > 0 else 4096

    while off + 16 <= len(verneed_bytes) and count < limit:
        if off in seen_offsets:
            break
        seen_offsets.add(off)
        count += 1
        _vn_version, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack(
            "<HHIII", verneed_bytes[off : off + 16]
        )
        soname = _read_cstr(dynstr_bytes, vn_file)
        tags = result.setdefault(soname, [])

        aux_off = off + vn_aux
        seen_aux: set[int] = set()
        for _ in range(vn_cnt):
            if aux_off in seen_aux or aux_off + 16 > len(verneed_bytes):
                break
            seen_aux.add(aux_off)
            _vna_hash, _vna_flags, _vna_other, vna_name, vna_next = struct.unpack(
                "<IHHII", verneed_bytes[aux_off : aux_off + 16]
            )
            tag = _read_cstr(dynstr_bytes, vna_name)
            if tag:
                tags.append(tag)
            if vna_next == 0:
                break
            aux_off += vna_next

        if vn_next == 0:
            break
        off += vn_next

    return result


def derive_host_min_api(verneed: dict[str, list[str]]) -> tuple[int, list[str]]:
    """Derive minimum Android API level from libc.so DT_VERNEED tags."""
    libc_tags = verneed.get("libc.so", [])
    min_api = 28
    unknown_tags: list[str] = []
    for tag in libc_tags:
        if tag in BIONIC_VERNEED_API:
            min_api = max(min_api, BIONIC_VERNEED_API[tag])
        elif tag.startswith("LIBC_"):
            unknown_tags.append(tag)
            min_api = max(min_api, 35)
    return min_api, unknown_tags


def derive_guest_version_ceilings(verneed: dict[str, list[str]]) -> dict[str, str]:
    """Extract max GLIBC / GLIBCXX / CXXABI versions required by a Guest ELF."""
    max_glibc: tuple[int, ...] | None = None
    max_glibcxx: tuple[int, ...] | None = None
    max_cxxabi: tuple[int, ...] | None = None

    for tags in verneed.values():
        for tag in tags:
            m = _GLIBC_VER_RE.match(tag)
            if m:
                v = parse_version_tuple(m.group(1))
                if max_glibc is None or v > max_glibc:
                    max_glibc = v
                continue
            m = _GLIBCXX_VER_RE.match(tag)
            if m:
                v = parse_version_tuple(m.group(1))
                if max_glibcxx is None or v > max_glibcxx:
                    max_glibcxx = v
                continue
            m = _CXXABI_VER_RE.match(tag)
            if m:
                v = parse_version_tuple(m.group(1))
                if max_cxxabi is None or v > max_cxxabi:
                    max_cxxabi = v

    out: dict[str, str] = {}
    if max_glibc is not None:
        out["maxGlibc"] = ".".join(str(x) for x in max_glibc)
    if max_glibcxx is not None:
        out["maxGlibcxx"] = ".".join(str(x) for x in max_glibcxx)
    if max_cxxabi is not None:
        out["maxCxxabi"] = ".".join(str(x) for x in max_cxxabi)
    return out


def verify_elf_file(
    so_path: Path,
    mode: str,
    report: VerificationReport,
    *,
    strict_runpath: bool = True,
    min_pt_load_align: int = MIN_PT_LOAD_ALIGN,
    max_glibc: tuple[int, ...] = DEFAULT_MAX_GLIBC,
    max_glibcxx: tuple[int, ...] = DEFAULT_MAX_GLIBCXX,
    max_cxxabi: tuple[int, ...] = DEFAULT_MAX_CXXABI,
    host_max_min_api: int | None = None,
    required_rodata: tuple[bytes, ...] = (),
    forbidden_rodata: tuple[bytes, ...] = (),
    rodata_chunk_size: int = RODATA_CHUNK_SIZE,
) -> dict[str, Any]:
    """Validate an ELF64 shared library against Oronix Driver Spec v1 gates.

    Returns extracted ELF metadata dictionary (also attached to report.details).
    """
    elf_meta: dict[str, Any] = {}
    try:
        file_size = so_path.stat().st_size
    except OSError as exc:
        report.fail(f"Cannot stat ELF file {so_path}: {exc}")
        return elf_meta

    if file_size < 64:
        report.fail(f"File too small to be ELF64 ({file_size} bytes)")
        return elf_meta

    with so_path.open("rb") as fp:
        try:
            ehdr = _read_exact(fp, 0, 64, "ELF64 header")
        except ValueError as exc:
            report.fail(str(exc))
            return elf_meta

        if ehdr[:4] != ELF_MAGIC:
            report.fail(f"Not an ELF file (magic={ehdr[:4]!r})")
            return elf_meta

        ei_class = ehdr[4]
        ei_data = ehdr[5]
        if ei_class != ELFCLASS64:
            report.fail(f"Expected ELFCLASS64 (2), got {ei_class}")
            return elf_meta
        if ei_data != ELFDATA2LSB:
            report.fail(f"Expected little-endian ELFDATA2LSB (1), got {ei_data}")
            return elf_meta

        (
            e_type,
            e_machine,
            _e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack("<HHIQQQIHHHHHH", ehdr[16:64])

        elf_meta["header"] = {
            "e_type": e_type,
            "e_machine": e_machine,
            "e_phnum": e_phnum,
            "e_shnum": e_shnum,
        }

        if e_type != ET_DYN:
            report.fail(f"Expected ET_DYN ({ET_DYN}), got e_type={e_type}")
        if e_machine != EM_AARCH64:
            report.fail(f"Expected EM_AARCH64 ({EM_AARCH64}), got e_machine={e_machine}")

        # 1. Program headers: PT_LOAD alignment + congruence + W^X, zero PT_INTERP, !PF_X PT_GNU_STACK
        pt_load_aligns: list[int] = []
        has_interp = False
        gnu_stack_exec = False
        if e_phnum == 0 or e_phoff == 0:
            report.fail("ELF has no program headers (missing PT_LOAD segments)")
        elif e_phentsize < 56:
            report.fail(f"Invalid ELF64 program header entry size: {e_phentsize}")
        elif e_phoff + e_phnum * e_phentsize > file_size:
            report.fail("Program header table extends past EOF")
        else:
            ph_table = _read_exact(fp, e_phoff, e_phnum * e_phentsize, "program headers")
            for idx in range(e_phnum):
                base = idx * e_phentsize
                (
                    p_type,
                    p_flags,
                    p_offset,
                    p_vaddr,
                    _p_paddr,
                    _p_filesz,
                    _p_memsz,
                    p_align,
                ) = struct.unpack("<IIQQQQQQ", ph_table[base : base + 56])
                if p_type == PT_INTERP:
                    has_interp = True
                elif p_type == PT_GNU_STACK and (p_flags & PF_X):
                    gnu_stack_exec = True
                elif p_type == PT_LOAD:
                    pt_load_aligns.append(p_align)
                    if (p_flags & PF_W) and (p_flags & PF_X):
                        report.fail(f"PT_LOAD[{idx}] has forbidden PF_W|PF_X flags")
                    if p_align < min_pt_load_align or (p_align & (p_align - 1)) != 0:
                        report.fail(
                            f"PT_LOAD[{idx}] alignment 0x{p_align:x} ({p_align}) < required "
                            f"{min_pt_load_align} bytes (or not power of two)"
                        )
                    elif (p_offset % p_align) != (p_vaddr % p_align):
                        report.fail(
                            f"PT_LOAD[{idx}] misaligned: p_offset=0x{p_offset:x} % 0x{p_align:x} != "
                            f"p_vaddr=0x{p_vaddr:x} % 0x{p_align:x}"
                        )
            elf_meta["ptLoadAlignments"] = pt_load_aligns
            if not pt_load_aligns:
                report.fail("ELF contains no PT_LOAD segments")
            if has_interp:
                report.fail("Shared library must not contain PT_INTERP")
            if gnu_stack_exec:
                report.fail("PT_GNU_STACK has forbidden PF_X (executable stack; rejected by glibc 2.42+)")

        # 2. Section headers
        if e_shnum == 0 or e_shoff == 0:
            report.fail("ELF has no section headers (.dynamic/.dynsym/.gnu.version_r cannot be verified)")
            report.details[mode] = elf_meta
            return elf_meta
        if e_shentsize < 64:
            report.fail(f"Invalid ELF64 section header entry size: {e_shentsize}")
            report.details[mode] = elf_meta
            return elf_meta
        if e_shoff + e_shnum * e_shentsize > file_size:
            report.fail("Section header table extends past EOF")
            report.details[mode] = elf_meta
            return elf_meta

        sh_table = _read_exact(fp, e_shoff, e_shnum * e_shentsize, "section headers")
        raw_sections = [
            struct.unpack("<IIQQQQIIQQ", sh_table[idx * e_shentsize : idx * e_shentsize + 64])
            for idx in range(e_shnum)
        ]
        if e_shstrndx >= len(raw_sections):
            report.fail(f"Invalid e_shstrndx={e_shstrndx} (e_shnum={e_shnum})")
            report.details[mode] = elf_meta
            return elf_meta

        shstr_off = raw_sections[e_shstrndx][4]
        shstr_size = raw_sections[e_shstrndx][5]
        if shstr_off + shstr_size > file_size:
            report.fail(".shstrtab extends past EOF")
            report.details[mode] = elf_meta
            return elf_meta
        shstrtab = _read_exact(fp, shstr_off, shstr_size, ".shstrtab")

        sections = [
            SectionHeader(
                name=_read_cstr(shstrtab, e[0]),
                sh_type=e[1],
                sh_flags=e[2],
                sh_addr=e[3],
                sh_offset=e[4],
                sh_size=e[5],
                sh_link=e[6],
                sh_info=e[7],
                sh_addralign=e[8],
                sh_entsize=e[9],
            )
            for e in raw_sections
        ]
        sections_by_name = {sec.name: sec for sec in sections}

        # 3. .dynamic: DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_TEXTREL, DT_SONAME
        dyn_sec = next((s for s in sections if s.sh_type == SHT_DYNAMIC), None) or sections_by_name.get(
            ".dynamic"
        )
        dynstr_bytes = b""
        if dyn_sec is None:
            report.fail("Missing .dynamic section")
        else:
            dynstr_sec = (
                sections[dyn_sec.sh_link]
                if 0 < dyn_sec.sh_link < len(sections)
                else sections_by_name.get(".dynstr")
            )
            if dynstr_sec is None:
                report.fail("Missing .dynstr section linked from .dynamic")
            else:
                try:
                    dyn_bytes = _read_exact(fp, dyn_sec.sh_offset, dyn_sec.sh_size, ".dynamic")
                    dynstr_bytes = _read_exact(fp, dynstr_sec.sh_offset, dynstr_sec.sh_size, ".dynstr")
                except ValueError as exc:
                    report.fail(str(exc))
                else:
                    dt_needed: list[str] = []
                    dt_rpath: list[str] = []
                    dt_runpath: list[str] = []
                    soname = ""
                    has_textrel = False

                    entsize = dyn_sec.sh_entsize if dyn_sec.sh_entsize >= 16 else 16
                    for off in range(0, len(dyn_bytes) - 15, entsize):
                        d_tag, d_val = struct.unpack("<qQ", dyn_bytes[off : off + 16])
                        if d_tag == DT_NULL:
                            break
                        if d_tag == DT_NEEDED:
                            lib = _read_cstr(dynstr_bytes, d_val)
                            if lib:
                                dt_needed.append(lib)
                        elif d_tag == DT_RPATH:
                            val = _read_cstr(dynstr_bytes, d_val)
                            if val:
                                dt_rpath.append(val)
                        elif d_tag == DT_RUNPATH:
                            val = _read_cstr(dynstr_bytes, d_val)
                            if val:
                                dt_runpath.append(val)
                        elif d_tag == DT_SONAME:
                            soname = _read_cstr(dynstr_bytes, d_val)
                        elif d_tag == DT_TEXTREL or (d_tag == DT_FLAGS and (d_val & DF_TEXTREL)):
                            has_textrel = True

                    elf_meta["dtNeeded"] = dt_needed
                    elf_meta["dtRpath"] = dt_rpath
                    elf_meta["dtRunpath"] = dt_runpath
                    elf_meta["soname"] = soname

                    if has_textrel:
                        report.fail("ELF contains forbidden DT_TEXTREL (text relocations)")
                    if strict_runpath and dt_rpath:
                        report.fail(f"ELF contains forbidden DT_RPATH: {dt_rpath}")

                    # Check forbidden path leaks across RUNPATH when enforcing strict_runpath
                    if strict_runpath:
                        for rp in dt_runpath:
                            for frag in FORBIDDEN_PATH_FRAGMENTS:
                                if frag in rp:
                                    report.fail(
                                        f"DT_RUNPATH contains forbidden path fragment {frag!r}: {rp!r}"
                                    )

                    needed_set = set(dt_needed)
                    if mode == "host":
                        if "libc.so" not in needed_set:
                            report.fail(f"Host binary missing Bionic libc.so (found: {dt_needed})")
                        disallowed = sorted(needed_set - ALLOWED_HOST_DT_NEEDED)
                        if disallowed:
                            report.fail(
                                f"Host binary has disallowed DT_NEEDED outside closed allowlist: {disallowed}"
                            )
                        if strict_runpath and dt_runpath:
                            report.fail(f"Host binary must have empty DT_RUNPATH (found: {dt_runpath})")
                        elf_meta["needsLibHardware"] = "libhardware.so" in needed_set
                    elif mode == "guest":
                        if "libc.so.6" not in needed_set:
                            report.fail(f"Guest binary missing glibc libc.so.6 (found: {dt_needed})")
                        disallowed = sorted(needed_set - ALLOWED_GUEST_DT_NEEDED)
                        if disallowed:
                            report.fail(
                                f"Guest binary has disallowed DT_NEEDED outside closed allowlist: {disallowed}"
                            )
                        if strict_runpath:
                            if dt_runpath != [GUEST_CANONICAL_RUNPATH]:
                                report.fail(
                                    f"Guest binary DT_RUNPATH must equal {[GUEST_CANONICAL_RUNPATH]!r}, "
                                    f"found {dt_runpath!r}"
                                )

        # 4. .gnu.version_r (DT_VERNEED)
        verneed_sec = next((s for s in sections if s.sh_type == SHT_GNU_VERNEED), None) or sections_by_name.get(
            ".gnu.version_r"
        )
        verneed_map: dict[str, list[str]] = {}
        if verneed_sec is not None:
            vstr_sec = (
                sections[verneed_sec.sh_link]
                if 0 < verneed_sec.sh_link < len(sections)
                else sections_by_name.get(".dynstr")
            )
            try:
                vn_bytes = _read_exact(fp, verneed_sec.sh_offset, verneed_sec.sh_size, ".gnu.version_r")
                vstr_bytes = (
                    _read_exact(fp, vstr_sec.sh_offset, vstr_sec.sh_size, ".dynstr")
                    if vstr_sec is not None
                    else dynstr_bytes
                )
                verneed_map = _parse_verneed(vn_bytes, vstr_bytes, verneed_sec.sh_info)
            except ValueError as exc:
                report.fail(str(exc))
        elf_meta["verneed"] = verneed_map

        if mode == "host":
            derived_api, unknown_libc = derive_host_min_api(verneed_map)
            elf_meta["derivedMinApi"] = derived_api
            if unknown_libc:
                report.warn(f"Unknown Bionic libc.so version tag(s): {unknown_libc}")
            if host_max_min_api is not None and derived_api > host_max_min_api:
                report.fail(
                    f"Host binary requires Android API {derived_api} via libc.so DT_VERNEED "
                    f"(exceeds configured max minApi {host_max_min_api})"
                )
        elif mode == "guest":
            ceilings = derive_guest_version_ceilings(verneed_map)
            elf_meta.update(ceilings)
            if "maxGlibc" in ceilings and parse_version_tuple(ceilings["maxGlibc"]) > max_glibc:
                report.fail(
                    f"Guest binary requires GLIBC_{ceilings['maxGlibc']} "
                    f"(exceeds max allowed GLIBC_{'.'.join(str(x) for x in max_glibc)})"
                )
            if "maxGlibcxx" in ceilings and parse_version_tuple(ceilings["maxGlibcxx"]) > max_glibcxx:
                report.fail(
                    f"Guest binary requires GLIBCXX_{ceilings['maxGlibcxx']} "
                    f"(exceeds max allowed GLIBCXX_{'.'.join(str(x) for x in max_glibcxx)})"
                )
            if "maxCxxabi" in ceilings and parse_version_tuple(ceilings["maxCxxabi"]) > max_cxxabi:
                report.fail(
                    f"Guest binary requires CXXABI_{ceilings['maxCxxabi']} "
                    f"(exceeds max allowed CXXABI_{'.'.join(str(x) for x in max_cxxabi)})"
                )

        # 5. .dynsym exported entry points
        dynsym_sec = next((s for s in sections if s.sh_type == SHT_DYNSYM), None) or sections_by_name.get(
            ".dynsym"
        )
        exported_entries: set[str] = set()
        if dynsym_sec is None:
            report.fail("Missing .dynsym section")
        else:
            symstr_sec = (
                sections[dynsym_sec.sh_link]
                if 0 < dynsym_sec.sh_link < len(sections)
                else sections_by_name.get(".dynstr")
            )
            if symstr_sec is None:
                report.fail("Missing .dynstr section linked from .dynsym")
            else:
                try:
                    dynsym_bytes = _read_exact(fp, dynsym_sec.sh_offset, dynsym_sec.sh_size, ".dynsym")
                    symstr_bytes = _read_exact(fp, symstr_sec.sh_offset, symstr_sec.sh_size, ".dynstr")
                except ValueError as exc:
                    report.fail(str(exc))
                else:
                    tracked = {
                        "HMI",
                        "vk_icdGetInstanceProcAddr",
                        "vk_icdGetPhysicalDeviceProcAddr",
                        "vk_icdNegotiateLoaderICDInterfaceVersion",
                    }
                    entsize = dynsym_sec.sh_entsize if dynsym_sec.sh_entsize >= 24 else 24
                    for off in range(0, len(dynsym_bytes) - 23, entsize):
                        st_name, st_info, st_other, st_shndx, _st_val, _st_size = struct.unpack(
                            "<IBBHQQ", dynsym_bytes[off : off + 24]
                        )
                        if st_shndx == SHN_UNDEF:
                            continue
                        if (st_info >> 4) not in (STB_GLOBAL, STB_WEAK):
                            continue
                        if (st_other & 0x3) not in (STV_DEFAULT, STV_PROTECTED):
                            continue
                        sym_name = _read_cstr(symstr_bytes, st_name)
                        if sym_name in tracked:
                            exported_entries.add(sym_name)

                    elf_meta["entryPoints"] = sorted(exported_entries)
                    if mode == "host":
                        if not (exported_entries & {"HMI", "vk_icdGetInstanceProcAddr"}):
                            report.fail(
                                "Host binary must export 'HMI' and/or 'vk_icdGetInstanceProcAddr'"
                            )
                    elif mode == "guest":
                        if "vk_icdGetInstanceProcAddr" not in exported_entries:
                            report.fail("Guest binary missing exported 'vk_icdGetInstanceProcAddr'")
                        if "vk_icdNegotiateLoaderICDInterfaceVersion" not in exported_entries:
                            report.fail(
                                "Guest binary missing exported 'vk_icdNegotiateLoaderICDInterfaceVersion'"
                            )

        # 6. Optional .rodata marker verification
        if required_rodata or forbidden_rodata:
            rodata_sections = [
                s for s in sections if s.name == ".rodata" or s.name.startswith(".rodata.")
            ]
            if not rodata_sections:
                report.fail("Missing .rodata section for marker scan")
            else:
                all_markers = required_rodata + forbidden_rodata
                try:
                    found = _scan_section_markers(
                        fp, rodata_sections, file_size, all_markers, chunk_size=rodata_chunk_size
                    )
                except ValueError as exc:
                    report.fail(str(exc))
                else:
                    elf_meta["rodataMarkers"] = {
                        m.decode("utf-8", errors="replace"): found[m] for m in all_markers
                    }
                    for req in required_rodata:
                        if not found[req]:
                            report.fail(f"Missing required .rodata marker: {req.decode('utf-8', 'replace')!r}")
                    for forb in forbidden_rodata:
                        if found[forb]:
                            report.fail(f"Found forbidden .rodata marker: {forb.decode('utf-8', 'replace')!r}")

    report.details[mode] = elf_meta
    return elf_meta


def run_guest_rtld_now_smoke(so_path: Path, report: VerificationReport) -> None:
    """Live dynamic load & ICD entry-point smoke test on native aarch64-linux runners."""
    try:
        lib = ctypes.CDLL(str(so_path), mode=os.RTLD_NOW)
    except OSError as exc:
        report.fail(f"Guest RTLD_NOW dlopen failed: {exc}")
        return

    try:
        negotiate = lib.vk_icdNegotiateLoaderICDInterfaceVersion
        negotiate.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
        negotiate.restype = ctypes.c_int32
        ver = ctypes.c_uint32(7)
        rc = negotiate(ctypes.byref(ver))
        if rc != 0 or ver.value < 5:
            report.fail(f"vk_icdNegotiateLoaderICDInterfaceVersion failed: rc={rc}, version={ver.value}")
        else:
            report.details.setdefault("guest", {})["icdInterfaceVersion"] = ver.value

        gipa = lib.vk_icdGetInstanceProcAddr
        gipa.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        gipa.restype = ctypes.c_void_p
        fn = gipa(None, b"vkCreateInstance")
        if not fn:
            report.fail("vk_icdGetInstanceProcAddr(NULL, 'vkCreateInstance') returned NULL")
        else:
            report.details.setdefault("guest", {})["rtldNowOk"] = True
    except Exception as exc:  # noqa: BLE001
        report.fail(f"Guest ICD symbol invocation failed: {exc}")


def verify_spec_v1_bundle(
    zip_path: Path,
    *,
    min_pt_load_align: int = MIN_PT_LOAD_ALIGN,
    max_glibc: tuple[int, ...] = DEFAULT_MAX_GLIBC,
    host_max_min_api: int | None = None,
    required_rodata: tuple[bytes, ...] = (),
    forbidden_rodata: tuple[bytes, ...] = (),
    rtld_now: bool = False,
) -> VerificationReport:
    """Verify a canonical Oronix Driver Spec v1 ZIP bundle."""
    report = VerificationReport(path=str(zip_path), mode="bundle", artifact_type="spec-v1-zip")
    if not zip_path.is_file():
        report.fail(f"Bundle not found: {zip_path}")
        return report

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        report.fail(f"Invalid ZIP archive: {exc}")
        return report

    with zf:
        c_errs, members = check_zip_containment(zf)
        for err in c_errs:
            report.fail(err)
        if not report.ok:
            return report

        # Required top-level files
        if "oronix-driver.json" not in members:
            report.fail("Spec v1 bundle missing required 'oronix-driver.json'")
            return report
        if "LICENSE" not in members:
            report.fail("Spec v1 bundle missing required 'LICENSE'")
        else:
            lic_bytes = zf.read(members["LICENSE"]).strip()
            if len(lic_bytes) < 16:
                report.fail("Spec v1 bundle 'LICENSE' file is empty or too short")

        try:
            manifest = json.loads(zf.read(members["oronix-driver.json"]).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            report.fail(f"Invalid oronix-driver.json: {exc}")
            return report

        if not isinstance(manifest, dict):
            report.fail("oronix-driver.json root must be a JSON object")
            return report

        report.details["manifest"] = manifest
        if manifest.get("schemaVersion") != 1:
            report.fail(f"Unsupported schemaVersion: {manifest.get('schemaVersion')!r} (expected 1)")
        if not PACK_ID_RE.match(str(manifest.get("id") or "")):
            report.fail(f"Invalid manifest id: {manifest.get('id')!r}")
        if not FAMILY_ID_RE.match(str(manifest.get("family") or "")):
            report.fail(f"Invalid manifest family: {manifest.get('family')!r}")
        if not CHANNEL_ID_RE.match(str(manifest.get("channel") or "")):
            report.fail(f"Invalid manifest channel: {manifest.get('channel')!r}")
        if manifest.get("arch") != "aarch64":
            report.fail(f"Unsupported arch: {manifest.get('arch')!r} (expected 'aarch64')")
        if not SEMVER_RE.match(str(manifest.get("vulkanApiVersion") or "")):
            report.fail(f"Invalid vulkanApiVersion: {manifest.get('vulkanApiVersion')!r}")
        if not str(manifest.get("license") or "").strip():
            report.fail("Manifest missing non-empty SPDX license")

        target = manifest.get("target")
        if target not in ("host", "guest", "unified"):
            report.fail(f"Invalid target: {target!r}")
            return report
        report.mode = target

        need_host = target in ("host", "unified")
        need_guest = target in ("guest", "unified")

        with tempfile.TemporaryDirectory(prefix="oronix-verify-") as tmp:
            tmp_dir = Path(tmp)

            if need_host:
                host_sec = manifest.get("host")
                if not isinstance(host_sec, dict):
                    report.fail("Manifest missing 'host' section for host/unified target")
                else:
                    lib_rel = str(host_sec.get("libraryPath") or "")
                    if not re.match(r"^host/libvulkan_[a-z0-9_]+\.so$", lib_rel):
                        report.fail(f"Invalid host.libraryPath: {lib_rel!r}")
                    elif lib_rel not in members:
                        report.fail(f"Bundle missing host.libraryPath member: {lib_rel!r}")
                    else:
                        so_bytes = zf.read(members[lib_rel])
                        actual_sha = sha256_bytes(so_bytes)
                        expected_sha = str(host_sec.get("sha256") or "").lower()
                        if not HEX64_RE.match(expected_sha) or actual_sha != expected_sha:
                            report.fail(
                                f"host.sha256 mismatch: manifest={expected_sha!r}, actual={actual_sha!r}"
                            )
                        so_out = tmp_dir / "host.so"
                        so_out.write_bytes(so_bytes)
                        elf_meta = verify_elf_file(
                            so_out,
                            "host",
                            report,
                            strict_runpath=True,
                            min_pt_load_align=min_pt_load_align,
                            host_max_min_api=host_max_min_api,
                            required_rodata=required_rodata,
                            forbidden_rodata=forbidden_rodata,
                        )
                        decl_min_api = host_sec.get("minApi")
                        derived_api = elf_meta.get("derivedMinApi")
                        if not isinstance(decl_min_api, int):
                            report.fail(f"host.minApi must be an integer, got {decl_min_api!r}")
                        elif isinstance(derived_api, int) and decl_min_api < derived_api:
                            report.fail(
                                f"host.minApi ({decl_min_api}) is lower than ELF DT_VERNEED "
                                f"derived minApi ({derived_api})"
                            )
                        if "host/meta.json" in members:
                            try:
                                meta_doc = json.loads(zf.read(members["host/meta.json"]).decode("utf-8"))
                                meta_lib = str(meta_doc.get("libraryName") or "")
                                if meta_lib and meta_lib != Path(lib_rel).name:
                                    report.fail(
                                        f"host/meta.json libraryName ({meta_lib!r}) != "
                                        f"basename(host.libraryPath) ({Path(lib_rel).name!r})"
                                    )
                            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                                report.fail(f"Invalid host/meta.json: {exc}")

            if need_guest:
                guest_sec = manifest.get("guest")
                if not isinstance(guest_sec, dict):
                    report.fail("Manifest missing 'guest' section for guest/unified target")
                else:
                    icd_rel = str(guest_sec.get("icdJsonPath") or "")
                    lib_rel = str(guest_sec.get("libraryPath") or "")
                    if icd_rel != "guest/icd.json":
                        report.fail(f"guest.icdJsonPath must be 'guest/icd.json', got {icd_rel!r}")
                    if not re.match(r"^guest/lib/libvulkan_[a-z0-9_]+\.so$", lib_rel):
                        report.fail(f"Invalid guest.libraryPath: {lib_rel!r}")
                    if icd_rel not in members:
                        report.fail(f"Bundle missing guest ICD JSON: {icd_rel!r}")
                    else:
                        try:
                            icd_doc = json.loads(zf.read(members[icd_rel]).decode("utf-8"))
                            icd_obj = icd_doc.get("ICD") if isinstance(icd_doc, dict) else None
                            if not isinstance(icd_obj, dict):
                                report.fail("guest/icd.json missing 'ICD' object")
                            else:
                                expected_rel = f"./lib/{Path(lib_rel).name}"
                                if icd_obj.get("library_path") != expected_rel:
                                    report.fail(
                                        f"guest/icd.json ICD.library_path must be {expected_rel!r}, "
                                        f"got {icd_obj.get('library_path')!r}"
                                    )
                                if icd_obj.get("api_version") != manifest.get("vulkanApiVersion"):
                                    report.fail(
                                        f"guest/icd.json ICD.api_version ({icd_obj.get('api_version')!r}) "
                                        f"!= manifest.vulkanApiVersion ({manifest.get('vulkanApiVersion')!r})"
                                    )
                        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                            report.fail(f"Invalid guest/icd.json: {exc}")

                    if lib_rel not in members:
                        report.fail(f"Bundle missing guest.libraryPath member: {lib_rel!r}")
                    else:
                        so_bytes = zf.read(members[lib_rel])
                        actual_sha = sha256_bytes(so_bytes)
                        expected_sha = str(guest_sec.get("sha256") or "").lower()
                        if not HEX64_RE.match(expected_sha) or actual_sha != expected_sha:
                            report.fail(
                                f"guest.sha256 mismatch: manifest={expected_sha!r}, actual={actual_sha!r}"
                            )
                        so_out = tmp_dir / Path(lib_rel).name
                        so_out.write_bytes(so_bytes)
                        elf_meta = verify_elf_file(
                            so_out,
                            "guest",
                            report,
                            strict_runpath=True,
                            min_pt_load_align=min_pt_load_align,
                            max_glibc=max_glibc,
                            required_rodata=required_rodata,
                            forbidden_rodata=forbidden_rodata,
                        )
                        decl_glibc = str(guest_sec.get("minGlibc") or "")
                        actual_glibc = elf_meta.get("maxGlibc")
                        if actual_glibc and decl_glibc:
                            try:
                                if parse_version_tuple(decl_glibc) < parse_version_tuple(actual_glibc):
                                    report.fail(
                                        f"guest.minGlibc ({decl_glibc}) is lower than ELF DT_VERNEED "
                                        f"GLIBC_{actual_glibc}"
                                    )
                            except ValueError as exc:
                                report.fail(f"Invalid guest.minGlibc: {exc}")
                        if rtld_now and report.ok:
                            run_guest_rtld_now_smoke(so_out, report)

    return report


def verify_standalone_so(
    so_path: Path,
    mode: str,
    *,
    strict_runpath: bool = True,
    min_pt_load_align: int = MIN_PT_LOAD_ALIGN,
    max_glibc: tuple[int, ...] = DEFAULT_MAX_GLIBC,
    host_max_min_api: int | None = None,
    required_rodata: tuple[bytes, ...] = (),
    forbidden_rodata: tuple[bytes, ...] = (),
    rtld_now: bool = False,
) -> VerificationReport:
    report = VerificationReport(path=str(so_path), mode=mode, artifact_type="so")
    verify_elf_file(
        so_path,
        mode,
        report,
        strict_runpath=strict_runpath,
        min_pt_load_align=min_pt_load_align,
        max_glibc=max_glibc,
        host_max_min_api=host_max_min_api,
        required_rodata=required_rodata,
        forbidden_rodata=forbidden_rodata,
    )
    if rtld_now and mode == "guest" and report.ok:
        run_guest_rtld_now_smoke(so_path, report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Oronix Driver Spec v1 bundles or ELF64 .so files.")
    parser.add_argument("artifact", type=Path, help="Path to Spec v1 .zip bundle or standalone .so")
    parser.add_argument(
        "--mode",
        choices=("bundle", "host", "guest"),
        default="bundle",
        help="Verification mode: 'bundle' for Spec v1 ZIP (default), or 'host'/'guest' for standalone .so",
    )
    parser.add_argument("--no-strict-runpath", action="store_true", help="Skip strict DT_RUNPATH check (raw .so)")
    parser.add_argument("--min-align", type=int, default=MIN_PT_LOAD_ALIGN, help="Minimum PT_LOAD alignment")
    parser.add_argument("--max-glibc", default="2.38", help="Maximum allowed Guest GLIBC version")
    parser.add_argument("--host-max-min-api", type=int, default=None, help="Maximum allowed Host derived minApi")
    parser.add_argument("--require-rodata", action="append", default=[], help="Required UTF-8 .rodata marker")
    parser.add_argument("--forbid-rodata", action="append", default=[], help="Forbidden UTF-8 .rodata marker")
    parser.add_argument("--rtld-now", action="store_true", help="Run live RTLD_NOW dlopen smoke test (ARM64 Linux)")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON report")
    args = parser.parse_args(argv)

    req_ro = tuple(s.encode("utf-8") for s in args.require_rodata)
    forb_ro = tuple(s.encode("utf-8") for s in args.forbid_rodata)
    max_glibc = parse_version_tuple(args.max_glibc)

    if args.mode == "bundle":
        report = verify_spec_v1_bundle(
            args.artifact,
            min_pt_load_align=args.min_align,
            max_glibc=max_glibc,
            host_max_min_api=args.host_max_min_api,
            required_rodata=req_ro,
            forbidden_rodata=forb_ro,
            rtld_now=args.rtld_now,
        )
    else:
        report = verify_standalone_so(
            args.artifact,
            args.mode,
            strict_runpath=not args.no_strict_runpath,
            min_pt_load_align=args.min_align,
            max_glibc=max_glibc,
            host_max_min_api=args.host_max_min_api,
            required_rodata=req_ro,
            forbidden_rodata=forb_ro,
            rtld_now=args.rtld_now,
        )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.ok else "FAIL"
        print(f"[{status}] {report.artifact_type} ({report.mode}): {report.path}")
        for warn in report.warnings:
            print(f"  WARN: {warn}")
        for err in report.errors:
            print(f"  FAIL: {err}", file=sys.stderr)

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
