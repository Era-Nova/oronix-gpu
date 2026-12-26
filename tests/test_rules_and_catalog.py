#!/usr/bin/env python3
"""Tests for rules/, recipes/, closed GPU env allowlist, golden device fixtures, and catalog/v2."""

from __future__ import annotations

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.build_catalog import build_catalog_documents, load_repo_inputs, validate_all
from scripts.common import OFFICIAL_RELEASE_PREFIX, REPO_ROOT, validate_safe_gpu_env
from scripts.gen_compat_docs import generate_docs, render_compatibility_md
from scripts.match_device import run_fixtures
from scripts.register_release import register_built_release
from scripts.repack_driver import repack_to_spec_v1
from tests.elf_builder import write_valid_guest_so, write_valid_host_so


class RulesAndCatalogTests(unittest.TestCase):
    def test_repo_rules_recipes_and_state_validate_cleanly(self) -> None:
        inputs = load_repo_inputs(REPO_ROOT)
        errors = validate_all(REPO_ROOT, inputs)
        self.assertEqual(errors, [], f"Validation errors: {errors}")

    def test_all_golden_device_fixtures_pass(self) -> None:
        total, failures = run_fixtures(
            REPO_ROOT / "rules/devices.json",
            REPO_ROOT / "tests/device_fixtures.json",
        )
        self.assertGreaterEqual(total, 20)
        self.assertEqual(failures, [], f"Fixture failures: {failures}")

    def test_closed_gpu_env_allowlist_rejects_dangerous_vars(self) -> None:
        self.assertEqual(validate_safe_gpu_env({"PANVK_KBASE_DRI3": "1", "TU_DEBUG": "sysmem"}, "ok"), [])
        for bad_key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PATH", "VK_DRIVER_FILES", "ORONIX_TOKEN", "HOME"):
            errs = validate_safe_gpu_env({bad_key: "x"}, "bad")
            self.assertTrue(errs, f"Expected {bad_key} to be rejected")
        self.assertTrue(validate_safe_gpu_env({"TU_DEBUG": "a\nLD_PRELOAD=/x"}, "nl"))
        self.assertTrue(validate_safe_gpu_env({"TU_DEBUG": "$(id)"}, "cmd"))

    def test_unsupported_after_recommend_rule_is_rejected(self) -> None:
        inputs = copy.deepcopy(load_repo_inputs(REPO_ROOT))
        inputs["devices_doc"]["deviceRules"].append(
            {
                "id": "late-unsupported",
                "action": "unsupported",
                "when": {"rendererRegex": "bogus"},
                "reason": {"en": "No", "zh-CN": "不支持"},
            }
        )
        errors = validate_all(REPO_ROOT, inputs)
        self.assertTrue(any("BEFORE all recommend rules" in e for e in errors), errors)

    def test_non_official_release_url_is_rejected(self) -> None:
        inputs = copy.deepcopy(load_repo_inputs(REPO_ROOT))
        inputs["releases_doc"]["releases"]["turnip/standard@v1"] = {
            "channel": "turnip/standard",
            "tag": "v1",
            "date": "2026-12-26",
            "host": {
                "name": "evil.zip",
                "url": "https://github.com/random-user/evil/releases/download/v1/evil.zip",
                "sha256": "a" * 64,
                "size": 1000,
            },
        }
        errors = validate_all(REPO_ROOT, inputs)
        self.assertTrue(any(OFFICIAL_RELEASE_PREFIX in e for e in errors), errors)

    def test_catalog_generation_and_register_release_immutability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-cat-test-") as tmp:
            root = Path(tmp) / "repo"
            for sub in ("rules", "recipes", "patches"):
                shutil.copytree(REPO_ROOT / sub, root / sub)
            (root / "state").mkdir(parents=True)
            (root / "state/releases.json").write_text(
                '{"schemaVersion": 2, "catalogSeq": 0, "releases": {}}\n',
                encoding="utf-8",
            )
            (root / "state/quarantine.json").write_text(
                '{"schemaVersion": 2, "entries": {}}\n',
                encoding="utf-8",
            )
            (root / "LICENSE").write_bytes((REPO_ROOT / "LICENSE").read_bytes())

            h_so = write_valid_host_so(Path(tmp) / "h.so")
            g_so = write_valid_guest_so(Path(tmp) / "g.so")
            h_zip = Path(tmp) / "panvk-kirin990-v1-host.zip"
            g_zip = Path(tmp) / "panvk-kirin990-v1-guest.zip"

            repack_to_spec_v1(
                out_zip=h_zip,
                pack_id="panvk-kirin990-v1-host",
                family="panvk",
                channel="panvk/kirin990",
                version="v1.0.004-oronix.1",
                upstream_repo="soulexit/panvk-kirin990",
                upstream_tag="v1.0.004-oronix.1",
                host_input=h_so,
                host_lib_name="libvulkan_panfrost.so",
            )
            repack_to_spec_v1(
                out_zip=g_zip,
                pack_id="panvk-kirin990-v1-guest",
                family="panvk",
                channel="panvk/kirin990",
                version="v1.0.004-oronix.1",
                upstream_repo="soulexit/panvk-kirin990",
                upstream_tag="v1.0.004-oronix.1",
                guest_input=g_so,
                guest_lib_name="libvulkan_panfrost.so",
            )

            prev_seq = int(load_repo_inputs(root)["releases_doc"].get("catalogSeq") or 0)
            register_built_release(
                root,
                recipe_id="panvk-kirin990",
                channel="panvk/kirin990",
                release_tag="panvk-kirin990-v1.0.004-oronix.1",
                host_zip=h_zip,
                guest_zip=g_zip,
            )

            inputs = load_repo_inputs(root)
            self.assertEqual(validate_all(root, inputs), [])
            idx, seed = build_catalog_documents(inputs)
            self.assertEqual(idx["catalogSeq"], prev_seq + 1)
            self.assertEqual(
                idx["channels"]["panvk/kirin990"]["latestReleaseId"],
                "panvk/kirin990@panvk-kirin990-v1.0.004-oronix.1",
            )
            self.assertNotIn("releases", seed)

            # Mutating the same release tag with a different bundle must fail immutability check
            h_so2 = write_valid_host_so(Path(tmp) / "h2.so", rodata=b"DIFFERENT_PAYLOAD\x00")
            h_zip2 = Path(tmp) / "panvk-kirin990-v1-host-mut.zip"
            repack_to_spec_v1(
                out_zip=h_zip2,
                pack_id="panvk-kirin990-v1-host",
                family="panvk",
                channel="panvk/kirin990",
                version="v1.0.004-oronix.1",
                upstream_repo="soulexit/panvk-kirin990",
                upstream_tag="v1.0.004-oronix.1",
                host_input=h_so2,
                host_lib_name="libvulkan_panfrost.so",
            )
            with self.assertRaises(ValueError) as ctx:
                register_built_release(
                    root,
                    recipe_id="panvk-kirin990",
                    channel="panvk/kirin990",
                    release_tag="panvk-kirin990-v1.0.004-oronix.1",
                    host_zip=h_zip2,
                    guest_zip=g_zip,
                )
            self.assertIn("Immutable release collision", str(ctx.exception))

    def test_fault_rules_validation_and_seed_emission(self) -> None:
        inputs = load_repo_inputs(REPO_ROOT)
        idx, seed = build_catalog_documents(inputs)
        self.assertIn("faultRules", idx)
        self.assertNotIn("faultRules", seed)
        fault_ids = [r["id"] for r in idx["faultRules"]]
        self.assertIn("mali-csf-0x88", fault_ids)
        self.assertIn("mali-csf-0xc1", fault_ids)
        self.assertIn("panvk-sync-file-fd-leak", fault_ids)
        self.assertIn("hostNote", idx["channels"]["panvk/universal"])
        self.assertNotIn("hostNote", seed["channels"]["panvk/universal"])
        self.assertIn("chips", idx["deviceRules"][0])
        self.assertNotIn("chips", seed["deviceRules"][0])

        # Reject empty lineContainsAll
        bad = copy.deepcopy(inputs)
        bad["faults_doc"]["faultRules"][0]["match"]["lineContainsAll"] = []
        errs = validate_all(REPO_ROOT, bad)
        self.assertTrue(any("lineContainsAll" in e for e in errs), errs)

        # Reject control characters in pattern
        bad2 = copy.deepcopy(inputs)
        bad2["faults_doc"]["faultRules"][0]["match"]["lineContainsAll"] = ["bad\npattern"]
        errs2 = validate_all(REPO_ROOT, bad2)
        self.assertTrue(any("control characters" in e for e in errs2), errs2)

        # Reject unknown channel
        bad3 = copy.deepcopy(inputs)
        bad3["faults_doc"]["faultRules"][0]["channels"] = ["panvk/does-not-exist"]
        errs3 = validate_all(REPO_ROOT, bad3)
        self.assertTrue(any("unknown channel" in e for e in errs3), errs3)

    def test_compat_docs_generation_and_drift_check(self) -> None:
        inputs = load_repo_inputs(REPO_ROOT)
        en_md = render_compatibility_md(inputs, lang="en")
        zh_md = render_compatibility_md(inputs, lang="zh-CN")
        self.assertIn("panvk/universal", en_md)
        self.assertIn("mali-csf-0x88", en_md)
        self.assertIn("mali-v15-unsupported", en_md)
        self.assertIn("panvk-kbase-v27.0.0-oronix.2", zh_md)
        self.assertIn("玄戒 O1", zh_md)

        with tempfile.TemporaryDirectory(prefix="oronix-docs-test-") as tmp:
            root = Path(tmp) / "repo"
            for sub in ("rules", "recipes", "patches", "state"):
                shutil.copytree(REPO_ROOT / sub, root / sub)
            ok_before, drift_before = generate_docs(root, check=True)
            self.assertFalse(ok_before)
            self.assertEqual(len(drift_before), 2)

            ok_write, written = generate_docs(root, check=False)
            self.assertTrue(ok_write)
            self.assertEqual(written, ["docs/COMPATIBILITY.md", "docs/COMPATIBILITY_zh.md"])

            ok_after, drift_after = generate_docs(root, check=True)
            self.assertTrue(ok_after)
            self.assertEqual(drift_after, [])


if __name__ == "__main__":
    unittest.main()
