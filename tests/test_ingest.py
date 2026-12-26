#!/usr/bin/env python3
"""Unit tests for upstream asset classification, quarantine, and immutability (scripts/ingest.py)."""

from __future__ import annotations

import unittest

from scripts.ingest import (
    check_immutable_release_collision,
    classify_asset,
    make_github_release_tag,
    make_pack_id,
    record_quarantine,
)


class IngestTests(unittest.TestCase):
    def test_classify_turnip_banner(self) -> None:
        tag = "v27.0.0-20261225-r2"
        self.assertEqual(
            classify_asset("turnip-banner", f"Turnip-{tag}.zip", tag),
            ("host", "Standard"),
        )
        self.assertEqual(
            classify_asset("turnip-banner", f"Turnip-{tag}-Linux.zip", tag),
            ("guest", "Standard"),
        )
        self.assertEqual(
            classify_asset("turnip-banner", f"Turnip-{tag}-A8xx-Linux.zip", tag),
            ("guest", "A8xx"),
        )
        self.assertEqual(
            classify_asset("turnip-banner", f"Turnip-{tag}-8G2-OneUI.zip", tag),
            ("host", "8G2-OneUI"),
        )
        # Termux Bionic -Wayland.zip must be ignored
        self.assertIsNone(classify_asset("turnip-banner", f"Turnip-{tag}-Wayland.zip", tag))

    def test_classify_panvk_zenithblue(self) -> None:
        self.assertEqual(
            classify_asset("panvk-zenithblue", "Mesa-PanVK-Android-v27.0.0-adrenotools.zip", "v27.0.0"),
            ("host", "PanVK-Universal"),
        )
        self.assertEqual(
            classify_asset("panvk-zenithblue", "Mesa-PanVK-v27.0.0-EMULATOR.zip", "v27.0.0"),
            ("guest", "PanVK-Universal"),
        )
        self.assertIsNone(
            classify_asset("panvk-zenithblue", "Mesa-PanVK-Winlator-cmod-adrenotools.zip", "v27.0.0")
        )

    def test_quarantine_deduplicates_same_failure(self) -> None:
        qdoc: dict = {"schemaVersion": 2, "entries": {}}
        self.assertTrue(
            record_quarantine(qdoc, recipe_id="turnip-banner", upstream_tag="v1", reason="4K align")
        )
        self.assertFalse(
            record_quarantine(qdoc, recipe_id="turnip-banner", upstream_tag="v1", reason="4K align")
        )
        self.assertTrue(
            record_quarantine(qdoc, recipe_id="turnip-banner", upstream_tag="v1", reason="new reason")
        )

    def test_immutable_release_collision_check(self) -> None:
        rdoc = {
            "releases": {
                "turnip/standard@v1": {
                    "host": {"sha256": "a" * 64},
                }
            }
        }
        self.assertIsNone(
            check_immutable_release_collision(
                rdoc, release_key="turnip/standard@v1", new_side_sha256={"host": "a" * 64}
            )
        )
        err = check_immutable_release_collision(
            rdoc, release_key="turnip/standard@v1", new_side_sha256={"host": "b" * 64}
        )
        self.assertIsNotNone(err)
        self.assertIn("collision", err or "")

    def test_id_and_tag_helpers(self) -> None:
        self.assertEqual(make_pack_id("panvk/kirin990", "v1.0.004-oronix.1"), "panvk-kirin990-v1.0.004-oronix.1")
        self.assertEqual(make_github_release_tag("turnip-banner", "v27.0.0-r2"), "turnip-banner-v27.0.0-r2")


if __name__ == "__main__":
    unittest.main()
