"""Synthetic ELF64 aarch64 shared-object builder for deterministic unit tests."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Iterable

from scripts.common import GUEST_CANONICAL_RUNPATH

ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_AARCH64 = 183

PT_LOAD = 1
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551

PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFE

DT_NULL = 0
DT_NEEDED = 1
DT_SONAME = 14
DT_RPATH = 15
DT_TEXTREL = 22
DT_RUNPATH = 29

STB_GLOBAL = 1
STT_FUNC = 2
STV_DEFAULT = 0


def _build_strtab(strings: Iterable[str]) -> tuple[bytes, dict[str, int]]:
    buf = bytearray(b"\x00")
    offsets: dict[str, int] = {"": 0}
    for s in strings:
        if s in offsets:
            continue
        offsets[s] = len(buf)
        buf.extend(s.encode("utf-8") + b"\x00")
    return bytes(buf), offsets


def build_synthetic_elf(
    *,
    e_type: int = ET_DYN,
    e_machine: int = EM_AARCH64,
    pt_load_align: int = 0x10000,
    pt_load_flags: int = PF_R | PF_X,
    pt_load_vaddr_misalign: int = 0,
    add_pt_interp: bool = False,
    gnu_stack_exec: bool = False,
    dt_needed: list[str] | None = None,
    dt_rpath: str = "",
    dt_runpath: str = "",
    dt_textrel: bool = False,
    soname: str = "libvulkan_test.so",
    verneed: dict[str, list[str]] | None = None,
    exported_symbols: list[str] | None = None,
    rodata: bytes = b"PANVK_KBASE_DRI3\x00sync_file duplication failed: %m\x00",
) -> bytes:
    """Build a valid minimal ELF64 LE shared library with realistic sections."""
    needed = list(dt_needed if dt_needed is not None else ["libc.so.6"])
    exports = list(
        exported_symbols
        if exported_symbols is not None
        else ["vk_icdGetInstanceProcAddr", "vk_icdNegotiateLoaderICDInterfaceVersion"]
    )
    verneed_map = verneed if verneed is not None else {"libc.so.6": ["GLIBC_2.38"]}

    # Collect all strings for .dynstr
    dyn_strings: list[str] = []
    dyn_strings.extend(needed)
    if soname:
        dyn_strings.append(soname)
    if dt_rpath:
        dyn_strings.append(dt_rpath)
    if dt_runpath:
        dyn_strings.append(dt_runpath)
    dyn_strings.extend(exports)
    for lib, tags in verneed_map.items():
        dyn_strings.append(lib)
        dyn_strings.extend(tags)
    dynstr_bytes, dyn_off = _build_strtab(dyn_strings)

    # Build .dynamic entries
    dyn_entries: list[tuple[int, int]] = []
    for lib in needed:
        dyn_entries.append((DT_NEEDED, dyn_off[lib]))
    if soname:
        dyn_entries.append((DT_SONAME, dyn_off[soname]))
    if dt_rpath:
        dyn_entries.append((DT_RPATH, dyn_off[dt_rpath]))
    if dt_runpath:
        dyn_entries.append((DT_RUNPATH, dyn_off[dt_runpath]))
    if dt_textrel:
        dyn_entries.append((DT_TEXTREL, 0))
    dyn_entries.append((DT_NULL, 0))
    dynamic_bytes = b"".join(struct.pack("<qQ", t, v) for t, v in dyn_entries)

    # Build .dynsym (entry 0 is STN_UNDEF)
    dynsym_buf = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exports:
        st_info = (STB_GLOBAL << 4) | STT_FUNC
        dynsym_buf.extend(struct.pack("<IBBHQQ", dyn_off[sym], st_info, STV_DEFAULT, 1, 0x1000, 16))
    dynsym_bytes = bytes(dynsym_buf)

    # Build .gnu.version_r (SHT_GNU_VERNEED)
    verneed_buf = bytearray()
    vn_items = [(lib, tags) for lib, tags in verneed_map.items() if tags]
    for idx, (lib, tags) in enumerate(vn_items):
        entry_size = 16 + 16 * len(tags)
        vn_next = entry_size if idx + 1 < len(vn_items) else 0
        verneed_buf.extend(struct.pack("<HHIII", 1, len(tags), dyn_off[lib], 16, vn_next))
        for tidx, tag in enumerate(tags):
            vna_next = 16 if tidx + 1 < len(tags) else 0
            verneed_buf.extend(struct.pack("<IHHII", 0, 0, tidx + 2, dyn_off[tag], vna_next))
    verneed_bytes = bytes(verneed_buf)

    sec_names = ["", ".rodata", ".dynstr", ".dynamic", ".dynsym", ".gnu.version_r", ".shstrtab"]
    shstrtab_bytes, shstr_off = _build_strtab(sec_names)

    # Program headers: PT_LOAD + PT_GNU_STACK (+ optional PT_INTERP)
    ph_count = 2 + (1 if add_pt_interp else 0)
    ehdr_size = 64
    ph_off = ehdr_size
    ph_size = 56 * ph_count

    cursor = ph_off + ph_size

    def _align8(n: int) -> int:
        return (n + 7) & ~7

    payload = bytearray()

    def _place(data: bytes) -> tuple[int, int]:
        nonlocal cursor
        aligned = _align8(cursor)
        payload.extend(b"\x00" * (aligned - cursor))
        off = aligned
        payload.extend(data)
        cursor = aligned + len(data)
        return off, len(data)

    rodata_off, rodata_sz = _place(rodata)
    dynstr_off, dynstr_sz = _place(dynstr_bytes)
    dynamic_off, dynamic_sz = _place(dynamic_bytes)
    dynsym_off, dynsym_sz = _place(dynsym_bytes)
    verneed_off, verneed_sz = _place(verneed_bytes)
    shstr_off_file, shstr_sz = _place(shstrtab_bytes)

    sh_off = _align8(cursor)
    payload.extend(b"\x00" * (sh_off - cursor))

    # Build section header table (7 sections)
    # 0: NULL, 1: .rodata, 2: .dynstr, 3: .dynamic, 4: .dynsym, 5: .gnu.version_r, 6: .shstrtab
    sh_entries = [
        (0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        (shstr_off[".rodata"], SHT_PROGBITS, 2, rodata_off, rodata_off, rodata_sz, 0, 0, 8, 0),
        (shstr_off[".dynstr"], SHT_STRTAB, 2, dynstr_off, dynstr_off, dynstr_sz, 0, 0, 1, 0),
        (shstr_off[".dynamic"], SHT_DYNAMIC, 3, dynamic_off, dynamic_off, dynamic_sz, 2, 0, 8, 16),
        (shstr_off[".dynsym"], SHT_DYNSYM, 2, dynsym_off, dynsym_off, dynsym_sz, 2, 1, 8, 24),
        (
            shstr_off[".gnu.version_r"],
            SHT_GNU_VERNEED,
            2,
            verneed_off,
            verneed_off,
            verneed_sz,
            2,
            len(vn_items),
            4,
            0,
        ),
        (shstr_off[".shstrtab"], SHT_STRTAB, 0, 0, shstr_off_file, shstr_sz, 0, 0, 1, 0),
    ]
    sh_table = b"".join(struct.pack("<IIQQQQIIQQ", *e) for e in sh_entries)

    total_filesz = sh_off + len(sh_table)
    pheaders = bytearray()
    pheaders.extend(
        struct.pack(
            "<IIQQQQQQ",
            PT_LOAD,
            pt_load_flags,
            0,
            pt_load_vaddr_misalign,
            pt_load_vaddr_misalign,
            total_filesz,
            total_filesz,
            pt_load_align,
        )
    )
    stack_flags = PF_R | PF_W | (PF_X if gnu_stack_exec else 0)
    pheaders.extend(struct.pack("<IIQQQQQQ", PT_GNU_STACK, stack_flags, 0, 0, 0, 0, 0, 16))
    if add_pt_interp:
        pheaders.extend(struct.pack("<IIQQQQQQ", PT_INTERP, PF_R, 0, 0, 0, 16, 16, 1))

    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = ELFCLASS64
    e_ident[5] = ELFDATA2LSB
    e_ident[6] = 1
    ehdr = bytes(e_ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,
        0,
        ph_off,
        sh_off,
        0,
        ehdr_size,
        56,
        ph_count,
        64,
        len(sh_entries),
        6,
    )
    return ehdr + bytes(pheaders) + bytes(payload) + sh_table


def write_valid_host_so(path: Path, **overrides) -> Path:
    kwargs = dict(
        pt_load_align=0x4000,
        dt_needed=["libc.so", "libm.so", "liblog.so", "libz.so", "libhardware.so"],
        dt_runpath="",
        soname="vulkan.adreno.so",
        verneed={"libc.so": ["LIBC_P"]},
        exported_symbols=["HMI"],
    )
    kwargs.update(overrides)
    path.write_bytes(build_synthetic_elf(**kwargs))
    return path


def write_valid_guest_so(path: Path, **overrides) -> Path:
    kwargs = dict(
        pt_load_align=0x10000,
        dt_needed=["libc.so.6", "libm.so.6", "libdrm.so.2", "libwayland-client.so.0", "libxcb.so.1"],
        dt_runpath=GUEST_CANONICAL_RUNPATH,
        soname="libvulkan_freedreno.so",
        verneed={"libc.so.6": ["GLIBC_2.38"]},
        exported_symbols=["vk_icdGetInstanceProcAddr", "vk_icdNegotiateLoaderICDInterfaceVersion"],
    )
    kwargs.update(overrides)
    path.write_bytes(build_synthetic_elf(**kwargs))
    return path
