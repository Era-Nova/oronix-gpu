#!/usr/bin/env python3
"""Offline unit tests for scripts/watch_build_recipes.py."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from scripts.common import REPO_ROOT
from scripts.watch_build_recipes import evaluate_build_recipe, main as watch_main, watch_all_build_recipes


def _make_fetcher(routes: dict[str, Any]):
    def _fetch(url: str) -> Any:
        if url not in routes:
            raise AssertionError(f"Unexpected GitHub API URL: {url}")
        return routes[url]

    return _fetch


class WatchBuildRecipesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.channels = {
            "panvk/universal": {
                "activeRecipe": "panvk-kbase-hotfix",
                "fallbackRecipes": ["panvk-zenithblue"],
            },
            "panvk/kirin990": {
                "activeRecipe": "panvk-kirin990",
                "fallbackRecipes": [],
            },
        }
        self.panvk_hotfix = {
            "id": "panvk-kbase-hotfix",
            "kind": "build",
            "family": "panvk",
            "lifecycle": "active",
            "channel": "panvk/universal",
            "targets": ["host", "guest"],
            "build": {
                "profile": "panvk-mesa27-zenithblue",
                "upstreamRepo": "zenithblue-oss/panvk-kbase-android",
                "upstreamRef": "d0de63ca18d462d42944ab7d0cccc6fb4c5551ac",
                "upstreamPatchDir": "patches/mesa-27",
                "localPatches": [
                    "patches/panvk-kbase-hotfix/0176-kbase-close-imported-sync-files-mesa27.patch",
                    "patches/panvk-kbase-hotfix/0177-kbase-import-coherent-local-non-coherent-mesa27.patch",
                ],
                "trackingPr": 66,
            },
        }
        self.panvk_zenithblue = {
            "id": "panvk-zenithblue",
            "kind": "ingest",
            "family": "panvk",
            "lifecycle": "manual",
            "classifier": "panvk-zenithblue",
            "upstream": {
                "repo": "zenithblue-oss/panvk-kbase-android",
                "excludePrerelease": True,
                "tagIncludeRegex": r"^panvk-kbase-v[0-9]+\.[0-9]+",
                "tagExcludeRegex": r"(?i)(lowmem|alpha|beta|rc|wip|test|dev)",
            },
        }
        self.panvk_kirin990 = {
            "id": "panvk-kirin990",
            "kind": "build",
            "family": "panvk",
            "lifecycle": "active",
            "channel": "panvk/kirin990",
            "targets": ["host", "guest"],
            "build": {
                "profile": "panvk-kirin990",
                "upstreamRepo": "soulexit/panvk-kirin990",
                "upstreamRef": "c754a04b12dbe1ba50f825192ed6a70746cd888f",
                "localPatches": [],
            },
        }
        self.all_recipes = {
            "panvk-kbase-hotfix": self.panvk_hotfix,
            "panvk-zenithblue": self.panvk_zenithblue,
            "panvk-kirin990": self.panvk_kirin990,
        }

    def test_up_to_date_release_and_open_pr_needs_no_attention(self) -> None:
        base = "https://api.github.com/repos/zenithblue-oss/panvk-kbase-android"
        sha = "d0de63ca18d462d42944ab7d0cccc6fb4c5551ac"
        fetcher = _make_fetcher(
            {
                f"{base}/releases?per_page=20": [
                    {
                        "tag_name": "panvk-kbase-v27.0.0-rc1",
                        "draft": False,
                        "prerelease": True,
                        "assets": [],
                    },
                    {
                        "tag_name": "panvk-kbase-v27.0.0",
                        "draft": False,
                        "prerelease": False,
                        "html_url": "https://github.com/zenithblue-oss/panvk-kbase-android/releases/tag/panvk-kbase-v27.0.0",
                        "assets": [
                            {"name": "Mesa-PanVK-Android-v27.0.0-adrenotools.zip"},
                            {"name": "Mesa-PanVK-Android-v27.0.0-gamehub.zip"},
                        ],
                    },
                ],
                f"{base}/commits/panvk-kbase-v27.0.0": {"sha": sha},
                f"{base}/pulls/66": {
                    "state": "open",
                    "merged": False,
                    "merge_commit_sha": None,
                    "html_url": "https://github.com/zenithblue-oss/panvk-kbase-android/pull/66",
                    "title": "panvk/kbase: close imported sync files on payload retirement",
                },
            }
        )
        res = evaluate_build_recipe(
            self.panvk_hotfix,
            channels=self.channels,
            all_recipes=self.all_recipes,
            json_fetcher=fetcher,
        )
        self.assertFalse(res["needs_attention"])
        self.assertFalse(res["upstream_behind"])
        self.assertEqual(res["reasons"], [])
        self.assertEqual(res["release_assets"]["host"], ["Mesa-PanVK-Android-v27.0.0-adrenotools.zip"])
        self.assertEqual(res["release_assets"]["guest"], [])
        self.assertEqual(res["issue_title"], "")

    def test_newer_release_ahead_flags_rebase_and_lists_patch_diff(self) -> None:
        base = "https://api.github.com/repos/zenithblue-oss/panvk-kbase-android"
        old_sha = "d0de63ca18d462d42944ab7d0cccc6fb4c5551ac"
        new_sha = "1111111111111111111111111111111111111111"
        fetcher = _make_fetcher(
            {
                f"{base}/releases?per_page=20": [
                    {
                        "tag_name": "panvk-kbase-v27.0.1",
                        "draft": False,
                        "prerelease": False,
                        "html_url": "https://github.com/zenithblue-oss/panvk-kbase-android/releases/tag/panvk-kbase-v27.0.1",
                        "assets": [{"name": "Mesa-PanVK-Android-v27.0.1-adrenotools.zip"}],
                    }
                ],
                f"{base}/commits/panvk-kbase-v27.0.1": {"sha": new_sha},
                f"{base}/compare/{old_sha}...{new_sha}": {
                    "status": "ahead",
                    "ahead_by": 12,
                    "behind_by": 0,
                    "files": [
                        {"filename": "patches/mesa-27/0072-panvk-csf-fix.patch"},
                        {"filename": "README.md"},
                    ],
                },
                f"{base}/pulls/66": {
                    "state": "open",
                    "merged": False,
                    "html_url": "https://github.com/zenithblue-oss/panvk-kbase-android/pull/66",
                    "title": "PR 66",
                },
            }
        )
        res = evaluate_build_recipe(
            self.panvk_hotfix,
            channels=self.channels,
            all_recipes=self.all_recipes,
            json_fetcher=fetcher,
        )
        self.assertTrue(res["needs_attention"])
        self.assertEqual(res["reasons"], ["upstream_behind"])
        self.assertEqual(res["changed_patch_files"], ["patches/mesa-27/0072-panvk-csf-fix.patch"])
        self.assertIn("panvk-kbase-v27.0.1", res["issue_title"])
        self.assertIn("<!-- oronix-gpu-watch:panvk-kbase-hotfix:panvk-kbase-v27.0.1:pr66-open -->", res["issue_body"])
        self.assertIn("still lacks a Linux glibc Guest archive", res["issue_body"])

    def test_tracking_pr_merged_triggers_attention_with_ancestry(self) -> None:
        base = "https://api.github.com/repos/zenithblue-oss/panvk-kbase-android"
        old_sha = "d0de63ca18d462d42944ab7d0cccc6fb4c5551ac"
        new_sha = "2222222222222222222222222222222222222222"
        pr_sha = "3333333333333333333333333333333333333333"
        fetcher = _make_fetcher(
            {
                f"{base}/releases?per_page=20": [
                    {
                        "tag_name": "panvk-kbase-v27.0.1",
                        "draft": False,
                        "prerelease": False,
                        "assets": [
                            {"name": "Mesa-PanVK-Android-v27.0.1-adrenotools.zip"},
                            {"name": "Mesa-PanVK-v27.0.1-EMULATOR.zip"},
                        ],
                    }
                ],
                f"{base}/commits/panvk-kbase-v27.0.1": {"sha": new_sha},
                f"{base}/compare/{old_sha}...{new_sha}": {
                    "status": "ahead",
                    "ahead_by": 5,
                    "behind_by": 0,
                    "files": [{"filename": "patches/mesa-27/0072-kbase-close-imported-sync-files.patch"}],
                },
                f"{base}/pulls/66": {
                    "state": "closed",
                    "merged": True,
                    "merge_commit_sha": pr_sha,
                    "html_url": "https://github.com/zenithblue-oss/panvk-kbase-android/pull/66",
                    "title": "PR 66",
                },
                f"{base}/compare/{pr_sha}...{new_sha}": {"status": "ahead", "ahead_by": 2, "behind_by": 0},
            }
        )
        res = evaluate_build_recipe(
            self.panvk_hotfix,
            channels=self.channels,
            all_recipes=self.all_recipes,
            json_fetcher=fetcher,
        )
        self.assertTrue(res["needs_attention"])
        self.assertEqual(res["reasons"], ["upstream_behind", "tracking_pr_merged"])
        self.assertTrue(res["tracking_pr"]["in_latest_ref"])
        self.assertEqual(res["event_key"], "panvk-kbase-v27.0.1:pr66-merged-in-rel")
        self.assertIn("PR #66 merged", res["issue_title"])
        self.assertIn("included in latest ref", res["issue_body"])
        self.assertNotIn("still lacks a Linux glibc Guest archive", res["issue_body"])

    def test_prerelease_only_repo_falls_back_to_default_branch(self) -> None:
        base = "https://api.github.com/repos/soulexit/panvk-kirin990"
        pinned = "c754a04b12dbe1ba50f825192ed6a70746cd888f"
        fetcher = _make_fetcher(
            {
                f"{base}/releases?per_page=20": [
                    {"tag_name": "v1.3.0", "draft": False, "prerelease": True, "assets": []}
                ],
                base: {"default_branch": "main"},
                f"{base}/commits/main": {"sha": pinned},
            }
        )
        res = evaluate_build_recipe(
            self.panvk_kirin990,
            channels=self.channels,
            all_recipes=self.all_recipes,
            json_fetcher=fetcher,
        )
        self.assertFalse(res["needs_attention"])
        self.assertEqual(res["source_kind"], "default_branch")
        self.assertEqual(res["target_ref"], "main")

    def test_watch_all_uses_live_repo_active_build_recipes_only(self) -> None:
        zb_base = "https://api.github.com/repos/zenithblue-oss/panvk-kbase-android"
        k9_base = "https://api.github.com/repos/soulexit/panvk-kirin990"
        panvk_sha = json.loads((REPO_ROOT / "recipes/panvk-kbase-hotfix.json").read_text())["build"]["upstreamRef"]
        k9_sha = json.loads((REPO_ROOT / "recipes/panvk-kirin990.json").read_text())["build"]["upstreamRef"]
        fetcher = _make_fetcher(
            {
                f"{zb_base}/releases?per_page=20": [
                    {
                        "tag_name": "panvk-kbase-v27.0.0",
                        "draft": False,
                        "prerelease": False,
                        "assets": [{"name": "Mesa-PanVK-Android-v27.0.0-adrenotools.zip"}],
                    }
                ],
                f"{zb_base}/commits/panvk-kbase-v27.0.0": {"sha": panvk_sha},
                f"{zb_base}/pulls/66": {"state": "open", "merged": False, "html_url": "", "title": ""},
                f"{k9_base}/releases?per_page=20": [],
                k9_base: {"default_branch": "main"},
                f"{k9_base}/commits/main": {"sha": k9_sha},
            }
        )
        reports = watch_all_build_recipes(REPO_ROOT, json_fetcher=fetcher)
        ids = [r["recipe_id"] for r in reports]
        self.assertEqual(ids, ["panvk-kbase-hotfix", "panvk-kirin990"])
        self.assertTrue(all(not r["needs_attention"] for r in reports))

    def test_cli_writes_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "watch.json"
            # Run with empty filter matching no recipe to verify CLI framing offline.
            rc = watch_main(["--root", str(REPO_ROOT), "--recipe", "nonexistent-recipe", "--output-json", str(out_path)])
            self.assertEqual(rc, 0)
            doc = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(doc["schemaVersion"], 1)
            self.assertEqual(doc["checkedCount"], 0)
            self.assertEqual(doc["attentionCount"], 0)


if __name__ == "__main__":
    unittest.main()
