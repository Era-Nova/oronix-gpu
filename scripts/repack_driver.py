#!/usr/bin/env python3
"""Repack raw upstream or freshly built Host/Guest .so/.zip/.tar.gz drivers into Oronix Driver Spec v1 ZIPs.

Guarantees:
  - Guest Linux glibc .so gets patchelf (--page-size 65536 --set-rpath '/run/current-system/sw/share/nix-ld/lib:$ORIGIN/lib')
    and replaces legacy libSPIRV-Tools.so -> libSPIRV-Tools-shared.so if present.
  - Host Android Bionic .so gets dirty DT_RUNPATH removed if present.
  - Derives true Host minApi and Guest minGlibc directly from ELF .gnu.version_r (DT_VERNEED).
  - Normalizes guest/icd.json with relative './lib/<name>.so' and consistent api_version.
  - Embeds SPDX LICENSE and Spec v1 oronix-driver.json, then runs verify_spec_v1_bundle() as a hard gate.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    DEFAULT_MAX_GLIBC,
    GUEST_CANONICAL_RUNPATH,
    MAX_BUNDLE_UNCOMPRESSED_BYTES,
    MIN_PT_LOAD_ALIGN,
    REPO_ROOT,
    SEMVER_RE,
    check_tar_containment,
    check_zip_containment,
    dump_json,
    parse_version_tuple,
    sha256_bytes,
    write_deterministic_zip,
)
from scripts.verify_driver import (
    VerificationReport,
    verify_elf_file,
    verify_spec_v1_bundle,
)

MIN_PATCHELF_VERSION = (0, 18, 0)
_PATCHELF_VER_RE = re.compile(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)")
_VK_VER_RE = re.compile(r"\b(1\.[0-9]+\.[0-9]+)\b")
_TAR_SUFFIXES = (".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")


def detect_patchelf_version(patchelf_bin: str = "patchelf") -> tuple[int, ...]:
    proc = subprocess.run([patchelf_bin, "--version"], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Cannot execute {patchelf_bin!r}: {proc.stderr.strip()}")
    m = _PATCHELF_VER_RE.search(proc.stdout.strip())
    if not m:
        raise RuntimeError(f"Cannot parse patchelf version from: {proc.stdout!r}")
    parts = parse_version_tuple(m.group(1))
    return parts + (0,) * max(0, 3 - len(parts))


def _select_archive_payload(
    src: Path,
    member_names: Iterable[str],
    read_member: Callable[[str], bytes],
    preferred_lib_name: str = "",
) -> tuple[bytes, str, dict[str, Any], dict[str, Any]]:
    names = sorted(member_names)
    meta_doc: dict[str, Any] = {}
    icd_candidates: list[dict[str, Any]] = []
    for mpath in names:
        base = Path(mpath).name.lower()
        if base == "meta.json" and not meta_doc:
            try:
                cand = json.loads(read_member(mpath).decode("utf-8"))
                if isinstance(cand, dict):
                    meta_doc = cand
            except (UnicodeDecodeError, json.JSONDecodeError):
                meta_doc = {}
        elif base.endswith(".json") and "icd" in base:
            try:
                cand = json.loads(read_member(mpath).decode("utf-8"))
                if isinstance(cand, dict) and isinstance(cand.get("ICD"), dict):
                    icd_candidates.append(cand)
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

    icd_doc: dict[str, Any] = {}
    if icd_candidates:
        if preferred_lib_name:
            for cand in icd_candidates:
                lib_path = str((cand.get("ICD") or {}).get("library_path") or "")
                if Path(lib_path).name == preferred_lib_name:
                    icd_doc = cand
                    break
        if not icd_doc:
            icd_doc = icd_candidates[0]

    so_entries = [m for m in names if m.lower().endswith(".so")]
    if not so_entries:
        raise ValueError(f"No .so shared library found inside {src}")

    chosen = ""
    meta_lib = str(meta_doc.get("libraryName") or "").strip()
    for candidate_name in (preferred_lib_name, meta_lib):
        if candidate_name:
            matches = [m for m in so_entries if Path(m).name == candidate_name]
            if matches:
                chosen = matches[0]
                break
    if not chosen:
        vk_matches = [m for m in so_entries if Path(m).name.startswith("libvulkan_")]
        if vk_matches:
            chosen = vk_matches[0]
        elif len(so_entries) == 1:
            chosen = so_entries[0]
        else:
            raise ValueError(f"Ambiguous .so entries in {src}: {so_entries}")

    lib_name = preferred_lib_name or Path(chosen).name
    return read_member(chosen), lib_name, meta_doc, icd_doc


def extract_so_and_metadata(src: Path, preferred_lib_name: str = "") -> tuple[bytes, str, dict[str, Any], dict[str, Any]]:
    """Extract primary .so bytes, filename, meta.json (if any), and icd.json (if any) from .so, .zip, or .tar.*."""
    if not src.is_file():
        raise FileNotFoundError(f"Input driver not found: {src}")

    with src.open("rb") as fp:
        raw_head = fp.read(4)
    if raw_head == b"\x7fELF":
        name = preferred_lib_name or src.name
        return src.read_bytes(), name, {}, {}

    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src, "r") as zf:
            errs, members = check_zip_containment(zf)
            if errs:
                raise ValueError(f"Unsafe input ZIP {src}: {'; '.join(errs)}")
            return _select_archive_payload(
                src,
                members.keys(),
                lambda m: zf.read(members[m]),
                preferred_lib_name,
            )

    lower_name = src.name.lower()
    if lower_name.endswith(_TAR_SUFFIXES) or raw_head[:2] == b"\x1f\x8b" or tarfile.is_tarfile(src):
        with tarfile.open(src, "r:*") as tf:
            errs, members = check_tar_containment(tf)
            if errs:
                raise ValueError(f"Unsafe input TAR {src}: {'; '.join(errs)}")

            def _read_tar_member(m: str) -> bytes:
                info = members[m]
                if info.size > MAX_BUNDLE_UNCOMPRESSED_BYTES:
                    raise ValueError(
                        f"TAR member {m!r} size {info.size} exceeds cap {MAX_BUNDLE_UNCOMPRESSED_BYTES}"
                    )
                fh = tf.extractfile(info)
                if fh is None:
                    raise ValueError(f"Cannot extract TAR member {m!r} from {src}")
                data = fh.read(MAX_BUNDLE_UNCOMPRESSED_BYTES + 1)
                if len(data) > MAX_BUNDLE_UNCOMPRESSED_BYTES:
                    raise ValueError(f"TAR member {m!r} exceeded cap {MAX_BUNDLE_UNCOMPRESSED_BYTES} while reading")
                return data

            return _select_archive_payload(src, members.keys(), _read_tar_member, preferred_lib_name)

    raise ValueError(f"Unsupported input driver archive format: {src}")


def _guess_vulkan_api_version(
    explicit_version: str,
    meta_doc: dict[str, Any],
    icd_doc: dict[str, Any],
    fallback: str = "1.4.370",
) -> str:
    if explicit_version and SEMVER_RE.match(explicit_version):
        return explicit_version
    driver_ver = str(meta_doc.get("driverVersion") or "")
    m = _VK_VER_RE.search(driver_ver)
    if m:
        return m.group(1)
    icd_ver = str((icd_doc.get("ICD") or {}).get("api_version") or "")
    if SEMVER_RE.match(icd_ver) and not icd_ver.startswith("1.1."):
        return icd_ver
    return fallback


def _run_patchelf(
    patchelf_bin: str,
    args: list[str],
    *,
    allow_older_patchelf: bool = False,
) -> None:
    ver = detect_patchelf_version(patchelf_bin)
    if ver < MIN_PATCHELF_VERSION and not allow_older_patchelf:
        raise RuntimeError(
            f"patchelf >= {'.'.join(str(x) for x in MIN_PATCHELF_VERSION)} is required to preserve "
            f"16 KiB/64 KiB PT_LOAD alignment cleanly (found {'.'.join(str(x) for x in ver)}). "
            f"Pass --allow-older-patchelf only for local testing."
        )
    proc = subprocess.run([patchelf_bin, *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"patchelf failed ({args}): {proc.stderr.strip()}")


def repack_to_spec_v1(
    *,
    out_zip: Path,
    pack_id: str,
    family: str,
    channel: str,
    version: str,
    upstream_repo: str,
    upstream_tag: str,
    license_spdx: str = "MIT",
    license_text: bytes | None = None,
    host_input: Path | None = None,
    guest_input: Path | None = None,
    host_lib_name: str = "",
    guest_lib_name: str = "",
    vulkan_api_version: str = "",
    patchelf_bin: str = "patchelf",
    allow_older_patchelf: bool = False,
    min_pt_load_align: int = MIN_PT_LOAD_ALIGN,
    max_glibc: tuple[int, ...] = DEFAULT_MAX_GLIBC,
    host_max_min_api: int | None = None,
    required_rodata: tuple[bytes, ...] = (),
    forbidden_rodata: tuple[bytes, ...] = (),
    rtld_now: bool = False,
) -> tuple[dict[str, Any], VerificationReport]:
    if host_input is None and guest_input is None:
        raise ValueError("At least one of host_input or guest_input is required")

    target = "unified" if (host_input and guest_input) else ("host" if host_input else "guest")
    lic_bytes = license_text if license_text is not None else (REPO_ROOT / "LICENSE").read_bytes()

    bundle_files: dict[str, bytes] = {"LICENSE": lic_bytes}
    manifest: dict[str, Any] = {
        "schemaVersion": 1,
        "id": pack_id,
        "family": family,
        "channel": channel,
        "target": target,
        "arch": "aarch64",
        "version": version,
        "vulkanApiVersion": "",
        "license": license_spdx,
        "upstream": {
            "repo": upstream_repo,
            "tag": upstream_tag,
            "sourceUrl": f"https://github.com/{upstream_repo}/releases/tag/{upstream_tag}",
        },
    }

    guessed_vk_api = vulkan_api_version

    with tempfile.TemporaryDirectory(prefix="oronix-repack-") as tmp:
        tmp_dir = Path(tmp)

        if host_input is not None:
            raw_so, lib_name, meta_doc, _ = extract_so_and_metadata(host_input, host_lib_name)
            if not lib_name.startswith("libvulkan_"):
                raise ValueError(f"Unexpected host library name: {lib_name!r}")
            guessed_vk_api = _guess_vulkan_api_version(guessed_vk_api, meta_doc, {})
            staged = tmp_dir / f"host-{lib_name}"
            staged.write_bytes(raw_so)

            # Pre-inspect raw Host ELF to check whether RUNPATH stripping is needed
            pre_rep = VerificationReport(path=str(staged), mode="host", artifact_type="so")
            pre_meta = verify_elf_file(
                staged,
                "host",
                pre_rep,
                strict_runpath=False,
                min_pt_load_align=min_pt_load_align,
                host_max_min_api=host_max_min_api,
                required_rodata=required_rodata,
                forbidden_rodata=forbidden_rodata,
            )
            if not pre_rep.ok:
                raise ValueError(f"Host ELF failed pre-repack gates: {'; '.join(pre_rep.errors)}")

            if pre_meta.get("dtRunpath") or pre_meta.get("dtRpath"):
                _run_patchelf(
                    patchelf_bin,
                    ["--page-size", "65536", "--remove-rpath", str(staged)],
                    allow_older_patchelf=allow_older_patchelf,
                )
                post_h_rep = VerificationReport(path=str(staged), mode="host", artifact_type="so")
                pre_meta = verify_elf_file(
                    staged,
                    "host",
                    post_h_rep,
                    strict_runpath=True,
                    min_pt_load_align=min_pt_load_align,
                    host_max_min_api=host_max_min_api,
                    required_rodata=required_rodata,
                    forbidden_rodata=forbidden_rodata,
                )
                if not post_h_rep.ok:
                    raise ValueError(f"Host ELF failed post-patchelf gates: {'; '.join(post_h_rep.errors)}")

            final_host_bytes = staged.read_bytes()
            host_rel = f"host/{lib_name}"
            bundle_files[host_rel] = final_host_bytes

            derived_min_api = int(pre_meta.get("derivedMinApi", 29))
            host_meta_out = {
                "schemaVersion": 1,
                "name": str(meta_doc.get("name") or f"{family}-{version}"),
                "description": str(meta_doc.get("description") or f"Oronix {channel} {version}"),
                "author": str(meta_doc.get("author") or "Era-Nova/oronix-gpu"),
                "packageVersion": version,
                "vendor": str(meta_doc.get("vendor") or "Mesa"),
                "driverVersion": str(meta_doc.get("driverVersion") or f"Vulkan {guessed_vk_api}"),
                "minApi": derived_min_api,
                "libraryName": lib_name,
            }
            bundle_files["host/meta.json"] = dump_json(host_meta_out).encode("utf-8")

            manifest["host"] = {
                "libraryPath": host_rel,
                "soname": pre_meta.get("soname") or lib_name,
                "sha256": sha256_bytes(final_host_bytes),
                "minApi": derived_min_api,
                "entryPoints": pre_meta.get("entryPoints") or [],
                "needsLibHardware": bool(pre_meta.get("needsLibHardware", False)),
            }

        if guest_input is not None:
            raw_so, lib_name, meta_doc, icd_doc = extract_so_and_metadata(guest_input, guest_lib_name)
            if not lib_name.startswith("libvulkan_"):
                raise ValueError(f"Unexpected guest library name: {lib_name!r}")
            guessed_vk_api = _guess_vulkan_api_version(guessed_vk_api, meta_doc, icd_doc)
            staged = tmp_dir / f"guest-{lib_name}"
            staged.write_bytes(raw_so)

            # Inspect raw Guest ELF first to check DT_NEEDED / RUNPATH
            pre_rep = VerificationReport(path=str(staged), mode="guest", artifact_type="so")
            pre_meta = verify_elf_file(
                staged,
                "guest",
                pre_rep,
                strict_runpath=False,
                min_pt_load_align=min_pt_load_align,
                max_glibc=max_glibc,
                required_rodata=required_rodata,
                forbidden_rodata=forbidden_rodata,
            )
            needed = set(pre_meta.get("dtNeeded") or [])
            needs_spirv_rename = "libSPIRV-Tools.so" in needed
            needs_rpath_fix = (
                pre_meta.get("dtRunpath") != [GUEST_CANONICAL_RUNPATH]
                or bool(pre_meta.get("dtRpath"))
            )

            if needs_spirv_rename or needs_rpath_fix:
                patch_args = ["--page-size", "65536"]
                if needs_spirv_rename:
                    patch_args.extend(["--replace-needed", "libSPIRV-Tools.so", "libSPIRV-Tools-shared.so"])
                patch_args.extend(["--set-rpath", GUEST_CANONICAL_RUNPATH, str(staged)])
                _run_patchelf(
                    patchelf_bin,
                    patch_args,
                    allow_older_patchelf=allow_older_patchelf,
                )

            post_rep = VerificationReport(path=str(staged), mode="guest", artifact_type="so")
            post_meta = verify_elf_file(
                staged,
                "guest",
                post_rep,
                strict_runpath=True,
                min_pt_load_align=min_pt_load_align,
                max_glibc=max_glibc,
                required_rodata=required_rodata,
                forbidden_rodata=forbidden_rodata,
            )
            if not post_rep.ok:
                raise ValueError(f"Guest ELF failed post-patchelf gates: {'; '.join(post_rep.errors)}")

            final_guest_bytes = staged.read_bytes()
            guest_rel = f"guest/lib/{lib_name}"
            bundle_files[guest_rel] = final_guest_bytes

            icd_out = {
                "file_format_version": "1.0.0",
                "ICD": {
                    "library_path": f"./lib/{lib_name}",
                    "api_version": guessed_vk_api or "1.4.370",
                },
            }
            bundle_files["guest/icd.json"] = dump_json(icd_out).encode("utf-8")

            manifest["guest"] = {
                "icdJsonPath": "guest/icd.json",
                "libraryPath": guest_rel,
                "soname": post_meta.get("soname") or lib_name,
                "sha256": sha256_bytes(final_guest_bytes),
                "minGlibc": str(post_meta.get("maxGlibc") or "2.38"),
                "runpath": GUEST_CANONICAL_RUNPATH,
                "entryPoints": post_meta.get("entryPoints") or [],
            }

    manifest["vulkanApiVersion"] = guessed_vk_api or "1.4.370"
    bundle_files["oronix-driver.json"] = dump_json(manifest).encode("utf-8")

    # Write bundle atomically and run full Spec v1 verifier gate
    tmp_out = out_zip.with_suffix(out_zip.suffix + ".tmp")
    write_deterministic_zip(tmp_out, bundle_files)
    report = verify_spec_v1_bundle(
        tmp_out,
        min_pt_load_align=min_pt_load_align,
        max_glibc=max_glibc,
        host_max_min_api=host_max_min_api,
        required_rodata=required_rodata,
        forbidden_rodata=forbidden_rodata,
        rtld_now=rtld_now,
    )
    if not report.ok:
        tmp_out.unlink(missing_ok=True)
        raise ValueError(f"Repacked Spec v1 bundle failed verification: {'; '.join(report.errors)}")

    shutil.move(str(tmp_out), str(out_zip))
    return manifest, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Repack raw driver .so/.zip/.tar.gz into Oronix Driver Spec v1 ZIP.")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--id", required=True)
    parser.add_argument("--family", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--upstream-repo", required=True)
    parser.add_argument("--upstream-tag", required=True)
    parser.add_argument("--license", default="MIT")
    parser.add_argument("--host-input", type=Path, default=None)
    parser.add_argument("--guest-input", type=Path, default=None)
    parser.add_argument("--host-lib-name", default="")
    parser.add_argument("--guest-lib-name", default="")
    parser.add_argument("--vulkan-api-version", default="")
    parser.add_argument("--patchelf", default="patchelf")
    parser.add_argument("--allow-older-patchelf", action="store_true")
    parser.add_argument("--host-max-min-api", type=int, default=None)
    parser.add_argument("--require-rodata", action="append", default=[])
    parser.add_argument("--forbid-rodata", action="append", default=[])
    parser.add_argument("--rtld-now", action="store_true")
    args = parser.parse_args(argv)

    manifest, _report = repack_to_spec_v1(
        out_zip=args.out,
        pack_id=args.id,
        family=args.family,
        channel=args.channel,
        version=args.version,
        upstream_repo=args.upstream_repo,
        upstream_tag=args.upstream_tag,
        license_spdx=args.license,
        host_input=args.host_input,
        guest_input=args.guest_input,
        host_lib_name=args.host_lib_name,
        guest_lib_name=args.guest_lib_name,
        vulkan_api_version=args.vulkan_api_version,
        patchelf_bin=args.patchelf,
        allow_older_patchelf=args.allow_older_patchelf,
        host_max_min_api=args.host_max_min_api,
        required_rodata=tuple(s.encode("utf-8") for s in args.require_rodata),
        forbidden_rodata=tuple(s.encode("utf-8") for s in args.forbid_rodata),
        rtld_now=args.rtld_now,
    )
    print(
        f"OK: repacked {args.out} ({args.out.stat().st_size} bytes, "
        f"target={manifest['target']}, sha256={sha256_bytes(args.out.read_bytes())})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
