#!/usr/bin/env python3
"""Unit tests for Oronix Driver Spec v1 verifier (scripts/verify_driver.py)."""

from __future__ import annotations

import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from scripts.common import GUEST_CANONICAL_RUNPATH, dump_json, sha256_bytes, write_deterministic_zip
from scripts.verify_driver import verify_spec_v1_bundle, verify_standalone_so
from tests.elf_builder import PF_R, PF_W, PF_X, build_synthetic_elf, write_valid_guest_so, write_valid_host_so


class VerifyDriverTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oronix-test-verify-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_valid_host_and_guest_standalone_so(self) -> None:
        host_so = write_valid_host_so(self.tmp / "libvulkan_freedreno.so")
        h_rep = verify_standalone_so(host_so, "host")
        self.assertTrue(h_rep.ok, h_rep.errors)
        self.assertEqual(h_rep.details["host"]["derivedMinApi"], 28)
        self.assertTrue(h_rep.details["host"]["needsLibHardware"])

        guest_so = write_valid_guest_so(self.tmp / "libvulkan_freedreno.so")
        g_rep = verify_standalone_so(guest_so, "guest")
        self.assertTrue(g_rep.ok, g_rep.errors)
        self.assertEqual(g_rep.details["guest"]["maxGlibc"], "2.38")

    def test_host_derives_libc_r_api30_and_enforces_cap(self) -> None:
        host_so = write_valid_host_so(
            self.tmp / "libvulkan_freedreno.so",
            verneed={"libc.so": ["LIBC_P", "LIBC_R"]},
        )
        rep = verify_standalone_so(host_so, "host", host_max_min_api=29)
        self.assertFalse(rep.ok)
        self.assertEqual(rep.details["host"]["derivedMinApi"], 30)
        self.assertTrue(any("API 30" in e for e in rep.errors), rep.errors)

    def test_guest_rejects_glibc_above_ceiling(self) -> None:
        guest_so = write_valid_guest_so(
            self.tmp / "libvulkan_panfrost.so",
            verneed={"libc.so.6": ["GLIBC_2.39"]},
        )
        rep = verify_standalone_so(guest_so, "guest")
        self.assertFalse(rep.ok)
        self.assertTrue(any("GLIBC_2.39" in e for e in rep.errors), rep.errors)

    def test_rejects_4k_pt_load_and_misaligned_vaddr(self) -> None:
        so_4k = write_valid_host_so(self.tmp / "h4k.so", pt_load_align=0x1000)
        rep = verify_standalone_so(so_4k, "host")
        self.assertFalse(rep.ok)
        self.assertTrue(any("alignment" in e for e in rep.errors), rep.errors)

        so_mis = write_valid_guest_so(self.tmp / "gmis.so", pt_load_vaddr_misalign=0x1000)
        rep2 = verify_standalone_so(so_mis, "guest")
        self.assertFalse(rep2.ok)
        self.assertTrue(any("misaligned" in e for e in rep2.errors), rep2.errors)

    def test_rejects_wx_load_exec_stack_interp_textrel_rpath(self) -> None:
        bad = self.tmp / "bad.so"
        bad.write_bytes(
            build_synthetic_elf(
                pt_load_flags=PF_R | PF_W | PF_X,
                gnu_stack_exec=True,
                add_pt_interp=True,
                dt_textrel=True,
                dt_rpath="/tmp/bad",
                dt_runpath="/var/tmp/panvk",
                dt_needed=["libc.so.6", "libLLVM-18.so", "libSPIRV-Tools.so"],
                exported_symbols=[],
            )
        )
        rep = verify_standalone_so(bad, "guest")
        self.assertFalse(rep.ok)
        joined = "\n".join(rep.errors)
        for token in (
            "PF_W|PF_X",
            "PT_INTERP",
            "PT_GNU_STACK",
            "DT_TEXTREL",
            "DT_RPATH",
            "/var/tmp",
            "libLLVM-18.so",
            "libSPIRV-Tools.so",
            "vk_icdGetInstanceProcAddr",
            "vk_icdNegotiateLoaderICDInterfaceVersion",
        ):
            self.assertIn(token, joined)

    def test_host_rejects_x11_and_glibc_and_nonempty_runpath(self) -> None:
        bad_host = write_valid_host_so(
            self.tmp / "bad_host.so",
            dt_needed=["libc.so", "libc.so.6", "libX11.so.6"],
            dt_runpath="$ORIGIN/../../android_stub",
        )
        rep = verify_standalone_so(bad_host, "host")
        self.assertFalse(rep.ok)
        joined = "\n".join(rep.errors)
        self.assertIn("libc.so.6", joined)
        self.assertIn("libX11.so.6", joined)
        self.assertIn("android_stub", joined)

    def test_rodata_markers_required_and_forbidden(self) -> None:
        so = write_valid_guest_so(
            self.tmp / "panvk.so",
            rodata=b"A" * 100 + b"PANVK_KBASE_DRI3\x00dup() failed: %m\x00",
        )
        rep = verify_standalone_so(
            so,
            "guest",
            required_rodata=(b"PANVK_KBASE_DRI3", b"sync_file duplication failed: %m"),
            forbidden_rodata=(b"dup() failed: %m",),
        )
        self.assertFalse(rep.ok)
        joined = "\n".join(rep.errors)
        self.assertIn("sync_file duplication failed: %m", joined)
        self.assertIn("dup() failed: %m", joined)

    def test_spec_v1_unified_bundle_pass_and_tamper_failures(self) -> None:
        host_so = write_valid_host_so(self.tmp / "h.so", verneed={"libc.so": ["LIBC_R"]})
        guest_so = write_valid_guest_so(self.tmp / "g.so")
        h_bytes = host_so.read_bytes()
        g_bytes = guest_so.read_bytes()

        manifest = {
            "schemaVersion": 1,
            "id": "turnip-standard-v27.0.0",
            "family": "turnip",
            "channel": "turnip/standard",
            "target": "unified",
            "arch": "aarch64",
            "version": "v27.0.0",
            "vulkanApiVersion": "1.4.370",
            "license": "MIT",
            "upstream": {"repo": "The412Banner/Banners-Turnip", "tag": "v27.0.0"},
            "host": {
                "libraryPath": "host/libvulkan_freedreno.so",
                "soname": "vulkan.adreno.so",
                "sha256": sha256_bytes(h_bytes),
                "minApi": 30,
                "entryPoints": ["HMI"],
                "needsLibHardware": True,
            },
            "guest": {
                "icdJsonPath": "guest/icd.json",
                "libraryPath": "guest/lib/libvulkan_freedreno.so",
                "soname": "libvulkan_freedreno.so",
                "sha256": sha256_bytes(g_bytes),
                "minGlibc": "2.38",
                "runpath": GUEST_CANONICAL_RUNPATH,
                "entryPoints": [
                    "vk_icdGetInstanceProcAddr",
                    "vk_icdNegotiateLoaderICDInterfaceVersion",
                ],
            },
        }
        icd_json = {
            "file_format_version": "1.0.0",
            "ICD": {
                "library_path": "./lib/libvulkan_freedreno.so",
                "api_version": "1.4.370",
            },
        }
        good_zip = self.tmp / "good.zip"
        write_deterministic_zip(
            good_zip,
            {
                "oronix-driver.json": dump_json(manifest).encode("utf-8"),
                "LICENSE": b"MIT License Copyright (c) 2026 Era-Nova\n",
                "host/libvulkan_freedreno.so": h_bytes,
                "guest/icd.json": dump_json(icd_json).encode("utf-8"),
                "guest/lib/libvulkan_freedreno.so": g_bytes,
            },
        )
        rep = verify_spec_v1_bundle(good_zip)
        self.assertTrue(rep.ok, rep.errors)

        # Lying minApi (28 < derived 30) must fail
        manifest_lie = dict(manifest)
        manifest_lie["host"] = dict(manifest["host"], minApi=28)
        lie_zip = self.tmp / "lie.zip"
        write_deterministic_zip(
            lie_zip,
            {
                "oronix-driver.json": dump_json(manifest_lie).encode("utf-8"),
                "LICENSE": b"MIT License Copyright (c) 2026 Era-Nova\n",
                "host/libvulkan_freedreno.so": h_bytes,
                "guest/icd.json": dump_json(icd_json).encode("utf-8"),
                "guest/lib/libvulkan_freedreno.so": g_bytes,
            },
        )
        rep_lie = verify_spec_v1_bundle(lie_zip)
        self.assertFalse(rep_lie.ok)
        self.assertTrue(any("derived minApi (30)" in e for e in rep_lie.errors), rep_lie.errors)

    def test_zip_slip_and_symlink_rejected(self) -> None:
        bad_zip = self.tmp / "slip.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../escape.txt", b"boom")
            zi = zipfile.ZipInfo("link")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, b"/etc/passwd")
        rep = verify_spec_v1_bundle(bad_zip)
        self.assertFalse(rep.ok)
        joined = "\n".join(rep.errors)
        self.assertIn("path traversal", joined)
        self.assertIn("symlink", joined)


if __name__ == "__main__":
    unittest.main()
