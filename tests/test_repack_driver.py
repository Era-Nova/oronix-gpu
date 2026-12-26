#!/usr/bin/env python3
"""Unit tests for Spec v1 repacking (scripts/repack_driver.py)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from scripts.common import dump_json, write_deterministic_zip
from scripts.repack_driver import repack_to_spec_v1
from tests.elf_builder import write_valid_guest_so, write_valid_host_so


class RepackDriverTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="oronix-test-repack-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_repack_raw_adrenotools_host_derives_true_min_api(self) -> None:
        # Upstream meta.json falsely claims minApi=28 while ELF DT_VERNEED uses LIBC_R (API 30)
        host_so = write_valid_host_so(
            self.tmp / "libvulkan_freedreno.so",
            verneed={"libc.so": ["LIBC_P", "LIBC_R"]},
        )
        raw_zip = self.tmp / "Turnip-v27.0.0.zip"
        write_deterministic_zip(
            raw_zip,
            {
                "libvulkan_freedreno.so": host_so.read_bytes(),
                "meta.json": dump_json(
                    {
                        "schemaVersion": 1,
                        "name": "Turnip v27.0.0",
                        "driverVersion": "Vulkan 1.4.370",
                        "minApi": 28,
                        "libraryName": "libvulkan_freedreno.so",
                    }
                ).encode("utf-8"),
            },
        )

        out_zip = self.tmp / "out-host.zip"
        manifest, report = repack_to_spec_v1(
            out_zip=out_zip,
            pack_id="turnip-standard-v27.0.0-host",
            family="turnip",
            channel="turnip/standard",
            version="v27.0.0",
            upstream_repo="The412Banner/Banners-Turnip",
            upstream_tag="v27.0.0",
            host_input=raw_zip,
            host_lib_name="libvulkan_freedreno.so",
        )
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(manifest["target"], "host")
        self.assertEqual(manifest["vulkanApiVersion"], "1.4.370")
        self.assertEqual(manifest["host"]["minApi"], 30)

        with zipfile.ZipFile(out_zip, "r") as zf:
            meta = json.loads(zf.read("host/meta.json").decode("utf-8"))
            self.assertEqual(meta["minApi"], 30)

    def test_repack_unified_host_and_guest_already_canonical(self) -> None:
        host_so = write_valid_host_so(self.tmp / "h.so")
        guest_so = write_valid_guest_so(self.tmp / "g.so")

        raw_guest_zip = self.tmp / "Turnip-v27.0.0-Linux.zip"
        write_deterministic_zip(
            raw_guest_zip,
            {
                "libvulkan_freedreno.so": guest_so.read_bytes(),
                "freedreno_icd.aarch64.json": dump_json(
                    {
                        "file_format_version": "1.0.0",
                        "ICD": {
                            "library_path": "/usr/local/lib64/libvulkan_freedreno.so",
                            "api_version": "1.1.274",
                        },
                    }
                ).encode("utf-8"),
                "meta.json": dump_json({"driverVersion": "Vulkan 1.4.370"}).encode("utf-8"),
            },
        )

        out_zip = self.tmp / "out-unified.zip"
        manifest, report = repack_to_spec_v1(
            out_zip=out_zip,
            pack_id="turnip-standard-v27.0.0",
            family="turnip",
            channel="turnip/standard",
            version="v27.0.0",
            upstream_repo="The412Banner/Banners-Turnip",
            upstream_tag="v27.0.0",
            host_input=host_so,
            guest_input=raw_guest_zip,
            host_lib_name="libvulkan_freedreno.so",
            guest_lib_name="libvulkan_freedreno.so",
        )
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(manifest["target"], "unified")
        self.assertEqual(manifest["vulkanApiVersion"], "1.4.370")
        with zipfile.ZipFile(out_zip, "r") as zf:
            icd = json.loads(zf.read("guest/icd.json").decode("utf-8"))
            self.assertEqual(icd["ICD"]["library_path"], "./lib/libvulkan_freedreno.so")
            self.assertEqual(icd["ICD"]["api_version"], "1.4.370")

    def test_patchelf_version_guard_blocks_old_patchelf(self) -> None:
        # Guest with empty RUNPATH triggers patchelf; mocked old version 0.14.3 must be rejected.
        guest_so = write_valid_guest_so(self.tmp / "raw_guest.so", dt_runpath="")
        with mock.patch("scripts.repack_driver.detect_patchelf_version", return_value=(0, 14, 3)):
            with self.assertRaises(RuntimeError) as ctx:
                repack_to_spec_v1(
                    out_zip=self.tmp / "fail.zip",
                    pack_id="turnip-standard-v27.0.0-guest",
                    family="turnip",
                    channel="turnip/standard",
                    version="v27.0.0",
                    upstream_repo="The412Banner/Banners-Turnip",
                    upstream_tag="v27.0.0",
                    guest_input=guest_so,
                    guest_lib_name="libvulkan_freedreno.so",
                )
            self.assertIn("0.18.0", str(ctx.exception))

    def test_host_dirty_runpath_triggers_patchelf_strip(self) -> None:
        # Host .so with leftover '$ORIGIN/../../android_stub' must pass pre-check and invoke patchelf --remove-rpath.
        dirty_host = write_valid_host_so(
            self.tmp / "dirty_host.so",
            dt_runpath="$ORIGIN/../../android_stub",
        )
        clean_bytes = write_valid_host_so(self.tmp / "clean_host.so", dt_runpath="").read_bytes()

        def fake_patchelf(_bin: str, args: list[str], **_kwargs) -> None:
            self.assertIn("--remove-rpath", args)
            Path(args[-1]).write_bytes(clean_bytes)

        with mock.patch("scripts.repack_driver._run_patchelf", side_effect=fake_patchelf) as mocked:
            manifest, report = repack_to_spec_v1(
                out_zip=self.tmp / "clean-host-v1.zip",
                pack_id="panvk-universal-v27.0.0-host",
                family="panvk",
                channel="panvk/universal",
                version="v27.0.0",
                upstream_repo="zenithblue-oss/panvk-kbase-android",
                upstream_tag="v27.0.0",
                host_input=dirty_host,
                host_lib_name="libvulkan_panfrost.so",
            )
            self.assertTrue(report.ok, report.errors)
            self.assertEqual(mocked.call_count, 1)
            self.assertEqual(manifest["host"]["minApi"], 28)


if __name__ == "__main__":
    unittest.main()
