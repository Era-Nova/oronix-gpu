#!/usr/bin/env python3
"""Shared constants, security allowlists, and deterministic I/O helpers.

Zero third-party dependencies — Python 3 standard library only.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

OFFICIAL_REPO = "Era-Nova/oronix-gpu"
OFFICIAL_RELEASE_PREFIX = f"https://github.com/{OFFICIAL_REPO}/releases/download/"

GUEST_CANONICAL_RUNPATH = "/run/current-system/sw/share/nix-ld/lib:$ORIGIN/lib"
FORBIDDEN_PATH_FRAGMENTS: tuple[str, ...] = (
    "/nix/store",
    "/var/tmp",
    "/home/",
    "/usr/local",
    "/data/data/com.termux",
    "android_stub",
)

MAX_BUNDLE_UNCOMPRESSED_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_BUNDLE_ENTRIES = 32
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_UPSTREAM_TAR_ENTRIES = 4096
MAX_UPSTREAM_TAR_UNCOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB

MIN_PT_LOAD_ALIGN = 16384  # 16 KiB (Android 15/16+ page alignment)
DEFAULT_MAX_GLIBC = (2, 38)
DEFAULT_MAX_GLIBCXX = (3, 4, 29)
DEFAULT_MAX_CXXABI = (1, 3, 13)

SAFE_GPU_ENV_PREFIXES: tuple[str, ...] = (
    "TU_",
    "FD_",
    "IR3_",
    "PAN_",
    "PANVK_",
    "PANFROST_",
    "RADV_",
    "MESA_VK_",
    "MESA_SHADER_",
    "ZINK_",
    "DRI_",
)
SAFE_GPU_ENV_EXACT: frozenset[str] = frozenset({"VK_LOADER_DEBUG"})
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
_ENV_VAL_RE = re.compile(r"^[A-Za-z0-9_.,:/=+-]{0,256}$")

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
FAMILY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
CHANNEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}/[a-z0-9][a-z0-9._-]{0,47}$")
RECIPE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
PACK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,95}$")
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{2,80}$")

# Strict closed DT_NEEDED allowlists (Oronix Driver Spec v1)
ALLOWED_HOST_DT_NEEDED: frozenset[str] = frozenset(
    {
        "libc.so",
        "libm.so",
        "libdl.so",
        "liblog.so",
        "libz.so",
        "libnativewindow.so",
        "libsync.so",
        "libhardware.so",
    }
)

ALLOWED_GUEST_DT_NEEDED: frozenset[str] = frozenset(
    {
        "libc.so.6",
        "libm.so.6",
        "ld-linux-aarch64.so.1",
        "libdrm.so.2",
        "libwayland-client.so.0",
        "libxcb.so.1",
        "libX11-xcb.so.1",
        "libxcb-dri3.so.0",
        "libxcb-present.so.0",
        "libxcb-xfixes.so.0",
        "libxcb-sync.so.1",
        "libxcb-randr.so.0",
        "libxcb-shm.so.0",
        "libxshmfence.so.1",
        "libz.so.1",
        "libzstd.so.1",
        "libexpat.so.1",
        "libstdc++.so.6",
        "libgcc_s.so.1",
        "libSPIRV-Tools-shared.so",
    }
)

BIONIC_VERNEED_API: dict[str, int] = {
    "LIBC": 28,
    "LIBC_N": 28,
    "LIBC_O": 28,
    "LIBC_P": 28,
    "LIBC_Q": 29,
    "LIBC_R": 30,
    "LIBC_S": 31,
    "LIBC_T": 33,
    "LIBC_U": 34,
    "LIBC_V": 35,
    "LIBC_W": 36,
}

REPO_ROOT = Path(__file__).resolve().parent.parent


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def dump_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_json(obj), encoding="utf-8")


def parse_version_tuple(raw: str) -> tuple[int, ...]:
    parts = [p for p in raw.strip().split(".") if p != ""]
    if not parts or any(not p.isdigit() for p in parts):
        raise ValueError(f"Invalid numeric version string: {raw!r}")
    return tuple(int(p) for p in parts)


def validate_safe_gpu_env(env: dict[str, Any], context: str) -> list[str]:
    """Validate an env dict against the closed safe GPU env-var allowlist."""
    errors: list[str] = []
    if not isinstance(env, dict):
        return [f"{context}: guestEnv must be an object"]
    for key, val in env.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            errors.append(f"{context}: invalid env key {key!r}")
            continue
        allowed = key in SAFE_GPU_ENV_EXACT or any(
            key.startswith(prefix) for prefix in SAFE_GPU_ENV_PREFIXES
        )
        if not allowed:
            errors.append(
                f"{context}: env key {key!r} is NOT in the closed GPU env allowlist"
            )
            continue
        if not isinstance(val, str) or not _ENV_VAL_RE.match(val):
            errors.append(f"{context}: unsafe env value for {key!r}: {val!r}")
    return errors


def validate_regex(pattern: str, context: str, max_len: int = 256) -> list[str]:
    if not isinstance(pattern, str):
        return [f"{context}: regex must be a string"]
    if len(pattern) > max_len:
        return [f"{context}: regex exceeds max length {max_len}"]
    try:
        re.compile(pattern)
    except re.error as exc:
        return [f"{context}: invalid regex {pattern!r}: {exc}"]
    return []


def check_zip_containment(
    zf: zipfile.ZipFile,
    *,
    max_entries: int = MAX_BUNDLE_ENTRIES,
    max_uncompressed: int = MAX_BUNDLE_UNCOMPRESSED_BYTES,
) -> tuple[list[str], dict[str, zipfile.ZipInfo]]:
    """Inspect a ZipFile for zip-slip, symlinks, duplicates, and decompression bombs."""
    errors: list[str] = []
    members: dict[str, zipfile.ZipInfo] = {}
    infos = zf.infolist()
    if len(infos) > max_entries:
        errors.append(f"ZIP has {len(infos)} entries (max {max_entries})")

    total_size = 0
    for info in infos:
        raw_name = info.filename
        if raw_name.endswith("/"):
            continue
        if "\\" in raw_name or raw_name.startswith("/"):
            errors.append(f"Unsafe ZIP entry path (backslash or absolute): {raw_name!r}")
            continue
        # Check Unix symlink mode bits in external_attr.
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == stat.S_IFLNK:
            errors.append(f"ZIP entry is a symlink (forbidden): {raw_name!r}")
            continue
        posix = PurePosixPath(raw_name)
        if any(part in ("..", "") for part in posix.parts):
            errors.append(f"ZIP entry contains path traversal: {raw_name!r}")
            continue
        norm = posix.as_posix()
        if norm in members:
            errors.append(f"Duplicate normalized ZIP entry: {norm!r}")
            continue
        if info.file_size < 0:
            errors.append(f"Negative ZIP entry size: {norm!r}")
            continue
        total_size += info.file_size
        members[norm] = info

    if total_size > max_uncompressed:
        errors.append(
            f"ZIP uncompressed size {total_size} exceeds limit {max_uncompressed}"
        )
    return errors, members


def check_tar_containment(
    tf: tarfile.TarFile,
    *,
    max_entries: int = MAX_UPSTREAM_TAR_ENTRIES,
    max_uncompressed: int = MAX_UPSTREAM_TAR_UNCOMPRESSED_BYTES,
) -> tuple[list[str], dict[str, tarfile.TarInfo]]:
    """Inspect a TarFile for path traversal, duplicates, and decompression bombs.

    Only regular files (``info.isreg()``) are returned in ``members``; directories,
    symlinks, hardlinks, and special nodes are never extracted or followed.
    """
    errors: list[str] = []
    members: dict[str, tarfile.TarInfo] = {}
    infos = tf.getmembers()
    if len(infos) > max_entries:
        errors.append(f"TAR has {len(infos)} entries (max {max_entries})")

    total_size = 0
    for info in infos:
        raw_name = info.name
        if not raw_name or raw_name in (".", "./"):
            continue
        if "\\" in raw_name or raw_name.startswith("/"):
            errors.append(f"Unsafe TAR entry path (backslash or absolute): {raw_name!r}")
            continue
        if any(part == ".." for part in raw_name.split("/")):
            errors.append(f"TAR entry contains path traversal: {raw_name!r}")
            continue
        if not info.isreg():
            continue
        posix = PurePosixPath(raw_name)
        if not posix.parts or any(part in ("..", "") for part in posix.parts):
            errors.append(f"TAR entry contains unsafe normalized path: {raw_name!r}")
            continue
        norm = posix.as_posix()
        if norm in members:
            errors.append(f"Duplicate normalized TAR entry: {norm!r}")
            continue
        if info.size < 0:
            errors.append(f"Negative TAR entry size: {norm!r}")
            continue
        total_size += info.size
        members[norm] = info

    if total_size > max_uncompressed:
        errors.append(
            f"TAR uncompressed size {total_size} exceeds limit {max_uncompressed}"
        )
    return errors, members


def write_deterministic_zip(out_path: Path, files: dict[str, bytes]) -> None:
    """Write a reproducible ZIP with sorted paths and fixed UTC timestamp."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel_path in sorted(files):
            zi = zipfile.ZipInfo(rel_path, (2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if rel_path.endswith(".so") else 0o644
            zi.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(zi, files[rel_path])
