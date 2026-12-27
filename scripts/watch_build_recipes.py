#!/usr/bin/env python3
"""Read-only upstream release & PR watcher for active `kind: "build"` recipes.

Pure Python 3 standard library implementation (zero third-party dependencies).
Supports offline unit testing via an injectable ``json_fetcher`` callable.

For each active ``build`` recipe declaring ``build.upstreamRepo``, this script:
1. Checks the latest matching upstream stable GitHub Release (using paired
   fallback ingest recipe filters from ``rules/channels.json`` when present,
   or falling back to the upstream repo's default branch HEAD if no stable
   release exists) and compares its commit against ``build.upstreamRef``.
2. Checks ``build.trackingPr`` (when set) for merge status and release ancestry.
3. Checks upstream release Host/Guest asset availability (using the paired
   classifier from ``scripts/ingest.py`` when available) and reports remaining
   ``localPatches``.
4. Emits deterministic, idempotent issue payloads (with hidden HTML markers)
   only when a recipe needs maintainer attention (new upstream ref ahead of
   ``build.upstreamRef`` or ``trackingPr`` merged).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import REPO_ROOT, load_json
from scripts.ingest import classify_asset

USER_AGENT = "oronix-gpu-build-watcher/1.0"
JsonFetcher = Callable[[str], Any]


def make_github_json_fetcher(token: str | None = None) -> JsonFetcher:
    """Create a stdlib urllib GitHub API JSON fetcher with 5xx/network retries."""

    def _fetch(url: str) -> Any:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token and url.startswith("https://api.github.com/"):
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code in (500, 502, 503, 504) and attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise
            except (urllib.error.URLError, TimeoutError) as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    return _fetch


def _find_paired_ingest_recipe(
    recipe: dict[str, Any],
    channels: dict[str, Any],
    all_recipes: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Return a paired ingest recipe sharing channel fallbackRecipes and upstreamRepo."""
    upstream_repo = str((recipe.get("build") or {}).get("upstreamRepo") or "")
    if not upstream_repo:
        return None
    channel_id = str(recipe.get("channel") or "")
    ch = channels.get(channel_id) if isinstance(channels, dict) else None
    candidates: list[str] = []
    if isinstance(ch, dict):
        for fb in ch.get("fallbackRecipes") or []:
            if isinstance(fb, str):
                candidates.append(fb)
    for rid in candidates:
        rec = all_recipes.get(rid)
        if (
            isinstance(rec, dict)
            and rec.get("kind") == "ingest"
            and str((rec.get("upstream") or {}).get("repo") or "") == upstream_repo
        ):
            return rec
    return None


def _select_latest_release(
    releases: list[dict[str, Any]],
    *,
    exclude_prerelease: bool = True,
    tag_include_re: str | None = None,
    tag_exclude_re: str | None = None,
) -> dict[str, Any] | None:
    inc = re.compile(tag_include_re) if tag_include_re else None
    exc = re.compile(tag_exclude_re) if tag_exclude_re else None
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft"):
            continue
        if exclude_prerelease and rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if not tag:
            continue
        if inc is not None and not inc.search(tag):
            continue
        if exc is not None and exc.search(tag):
            continue
        return rel
    return None


def _inspect_release_assets(
    release: dict[str, Any],
    classifier: str | None,
) -> dict[str, list[str]]:
    host_assets: list[str] = []
    guest_assets: list[str] = []
    tag = str(release.get("tag_name") or "")
    for asset in release.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "")
        if not name:
            continue
        if classifier:
            classified = classify_asset(classifier, name, tag)
            if classified is not None:
                side, _ = classified
                if side == "host":
                    host_assets.append(name)
                elif side == "guest":
                    guest_assets.append(name)
        else:
            lower = name.lower()
            if lower.endswith("-adrenotools.zip") or ("android" in lower and lower.endswith(".zip")):
                host_assets.append(name)
            elif lower.endswith(("-emulator.zip", "-linux.zip")):
                guest_assets.append(name)
    return {"host": host_assets, "guest": guest_assets}


def _render_issue_payload(report: dict[str, Any]) -> tuple[str, str]:
    recipe_id = report["recipe_id"]
    upstream_repo = report["upstream_repo"]
    pinned_ref = report["pinned_ref"]
    target_ref = report["target_ref"]
    target_sha = report["target_sha"]
    source_kind = report["source_kind"]
    upstream_behind = report["upstream_behind"]
    pr_info = report.get("tracking_pr")
    pr_merged = bool(pr_info and pr_info.get("merged"))

    parts: list[str] = []
    if upstream_behind:
        parts.append(f"upstream updated to {target_ref}")
    if pr_merged:
        parts.append(f"PR #{pr_info['number']} merged")
    summary = " & ".join(parts) if parts else f"status update ({target_ref})"
    title = f"[Upstream Watch] {recipe_id}: {summary}"

    recipe_marker = f"<!-- oronix-gpu-watch-recipe:{recipe_id} -->"
    event_marker = report["event_marker"]

    lines: list[str] = [
        f"Automated upstream check for active build recipe **`{recipe_id}`** (`recipes/{recipe_id}.json`, channel `{report['channel']}`).",
        "",
        "### Upstream Status",
        "",
        f"- **Upstream repo**: `{upstream_repo}`",
        f"- **Pinned `build.upstreamRef`**: `{pinned_ref}`",
    ]
    if source_kind == "release":
        rel_url = report.get("release_url") or f"https://github.com/{upstream_repo}/releases/tag/{target_ref}"
        lines.append(f"- **Latest stable release**: [{target_ref}]({rel_url}) (`{target_sha[:12]}`)")
    else:
        lines.append(f"- **Default branch HEAD**: `{target_ref}` (`{target_sha[:12]}`)")

    lines.append(
        f"- **Commit diff**: `{report['compare_status']}` "
        f"(ahead_by={report['ahead_by']}, behind_by={report['behind_by']})"
    )

    patch_dir = report.get("upstream_patch_dir")
    if patch_dir:
        changed = report.get("changed_patch_files") or []
        lines.append(f"- **Changed patches under `{patch_dir}`**: {len(changed)} file(s)")
        for fname in changed[:15]:
            lines.append(f"  - `{fname}`")
        if len(changed) > 15:
            lines.append(f"  - *(+{len(changed) - 15} more)*")

    if pr_info is not None:
        pr_url = pr_info.get("html_url") or f"https://github.com/{upstream_repo}/pull/{pr_info['number']}"
        pr_state = "MERGED" if pr_info["merged"] else str(pr_info.get("state") or "open").upper()
        extra = ""
        if pr_info["merged"]:
            in_rel = pr_info.get("in_latest_ref")
            extra = " (included in latest ref)" if in_rel else " (merged on branch, NOT yet in latest release)"
        lines.append(f"- **Tracking PR**: [#{pr_info['number']}]({pr_url}) — `{pr_state}`{extra}")

    assets = report.get("release_assets")
    if assets is not None:
        host_str = ", ".join(f"`{a}`" for a in assets["host"]) if assets["host"] else "missing"
        guest_str = ", ".join(f"`{a}`" for a in assets["guest"]) if assets["guest"] else "missing"
        lines.append(f"- **Upstream release assets**: host={host_str}; guest={guest_str}")

    local_patches = report.get("local_patches") or []
    lines.append(f"- **Current local patches ({len(local_patches)})**:")
    if local_patches:
        for lp in local_patches:
            lines.append(f"  - `{lp}`")
    else:
        lines.append("  - *(none)*")

    lines.extend(["", "### Recommended Next Steps", ""])
    step = 1
    if upstream_behind:
        lines.append(
            f"{step}. Review upstream changes between `{pinned_ref[:12]}` and `{target_sha[:12]}` "
            f"(verify Mesa base commit and patch applicability)."
        )
        step += 1
    if pr_merged:
        lines.append(
            f"{step}. Tracking PR #{pr_info['number']} is merged — check whether the corresponding "
            f"local patch in `recipes/{recipe_id}.json` can be retired."
        )
        step += 1
    if assets is not None and not assets["guest"] and "guest" in report.get("targets", []):
        lines.append(
            f"{step}. Upstream release still lacks a Linux glibc Guest archive; keep `{recipe_id}` "
            f"as a `build` recipe (even if `localPatches` becomes empty) until upstream ships verified dual Host+Guest bundles."
        )
        step += 1
    lines.append(
        f"{step}. Update `build.upstreamRef` (to `{target_sha}`) and bump `build.defaultReleaseTag` "
        f"in `recipes/{recipe_id}.json`, then trigger `build-mesa-driver.yml` (`recipe={recipe_id}`)."
    )
    lines.extend(["", recipe_marker, event_marker, ""])
    return title, "\n".join(lines)


def evaluate_build_recipe(
    recipe: dict[str, Any],
    *,
    channels: dict[str, Any],
    all_recipes: dict[str, dict[str, Any]],
    json_fetcher: JsonFetcher,
) -> dict[str, Any]:
    """Evaluate a single active `build` recipe against its upstream GitHub repository."""
    recipe_id = str(recipe["id"])
    build = recipe.get("build") or {}
    upstream_repo = str(build.get("upstreamRepo") or "").strip()
    pinned_ref = str(build.get("upstreamRef") or "").strip()
    patch_dir = str(build.get("upstreamPatchDir") or "").strip().strip("/")
    tracking_pr_num = build.get("trackingPr")
    local_patches = list(build.get("localPatches") or [])

    paired = _find_paired_ingest_recipe(recipe, channels, all_recipes)
    paired_up = (paired.get("upstream") or {}) if paired else {}
    classifier = str(paired.get("classifier") or "") if paired else None

    releases_raw = json_fetcher(f"https://api.github.com/repos/{upstream_repo}/releases?per_page=20")
    latest_release = _select_latest_release(
        releases_raw if isinstance(releases_raw, list) else [],
        exclude_prerelease=bool(paired_up.get("excludePrerelease", True)),
        tag_include_re=paired_up.get("tagIncludeRegex"),
        tag_exclude_re=paired_up.get("tagExcludeRegex"),
    )

    release_assets: dict[str, list[str]] | None = None
    release_url: str | None = None
    if latest_release is not None:
        source_kind = "release"
        target_ref = str(latest_release["tag_name"]).strip()
        release_url = str(latest_release.get("html_url") or "")
        commit_obj = json_fetcher(
            f"https://api.github.com/repos/{upstream_repo}/commits/{urllib.parse.quote(target_ref, safe='')}"
        )
        target_sha = str(commit_obj["sha"]).strip()
        release_assets = _inspect_release_assets(latest_release, classifier)
    else:
        source_kind = "default_branch"
        repo_meta = json_fetcher(f"https://api.github.com/repos/{upstream_repo}")
        default_branch = str(repo_meta.get("default_branch") or "main").strip()
        target_ref = default_branch
        commit_obj = json_fetcher(
            f"https://api.github.com/repos/{upstream_repo}/commits/{urllib.parse.quote(default_branch, safe='')}"
        )
        target_sha = str(commit_obj["sha"]).strip()

    compare_status = "identical"
    ahead_by = 0
    behind_by = 0
    changed_patch_files: list[str] = []
    if pinned_ref and target_sha and target_sha != pinned_ref:
        cmp_obj = json_fetcher(
            f"https://api.github.com/repos/{upstream_repo}/compare/"
            f"{urllib.parse.quote(pinned_ref, safe='')}...{urllib.parse.quote(target_sha, safe='')}"
        )
        compare_status = str(cmp_obj.get("status") or "unknown")
        ahead_by = int(cmp_obj.get("ahead_by") or 0)
        behind_by = int(cmp_obj.get("behind_by") or 0)
        if patch_dir:
            prefix = f"{patch_dir}/"
            for fobj in cmp_obj.get("files") or []:
                fname = str(fobj.get("filename") or "")
                if fname.startswith(prefix) and fname.endswith(".patch"):
                    changed_patch_files.append(fname)

    upstream_behind = compare_status in ("ahead", "diverged") and ahead_by > 0

    pr_info: dict[str, Any] | None = None
    if isinstance(tracking_pr_num, int) and tracking_pr_num > 0:
        pr_raw = json_fetcher(f"https://api.github.com/repos/{upstream_repo}/pulls/{tracking_pr_num}")
        merged = bool(pr_raw.get("merged"))
        merge_sha = str(pr_raw.get("merge_commit_sha") or "").strip() if merged else ""
        in_latest_ref = False
        if merged and merge_sha and target_sha:
            if merge_sha == target_sha:
                in_latest_ref = True
            else:
                try:
                    pr_cmp = json_fetcher(
                        f"https://api.github.com/repos/{upstream_repo}/compare/"
                        f"{urllib.parse.quote(merge_sha, safe='')}...{urllib.parse.quote(target_sha, safe='')}"
                    )
                    in_latest_ref = str(pr_cmp.get("status") or "") in ("ahead", "identical")
                except Exception:  # noqa: BLE001
                    in_latest_ref = False
        pr_info = {
            "number": tracking_pr_num,
            "state": str(pr_raw.get("state") or "open"),
            "merged": merged,
            "merge_commit_sha": merge_sha,
            "in_latest_ref": in_latest_ref,
            "html_url": str(pr_raw.get("html_url") or ""),
            "title": str(pr_raw.get("title") or ""),
        }

    reasons: list[str] = []
    if upstream_behind:
        reasons.append("upstream_behind")
    if pr_info is not None and pr_info["merged"]:
        reasons.append("tracking_pr_merged")

    needs_attention = bool(reasons)
    ref_token = target_ref if source_kind == "release" else target_sha[:12]
    if pr_info is not None:
        pr_token = f"pr{pr_info['number']}-{'merged' if pr_info['merged'] else 'open'}"
        if pr_info["merged"] and pr_info["in_latest_ref"]:
            pr_token += "-in-rel"
        event_key = f"{ref_token}:{pr_token}"
    else:
        event_key = ref_token

    report: dict[str, Any] = {
        "recipe_id": recipe_id,
        "channel": str(recipe.get("channel") or ""),
        "targets": list(recipe.get("targets") or []),
        "upstream_repo": upstream_repo,
        "pinned_ref": pinned_ref,
        "source_kind": source_kind,
        "target_ref": target_ref,
        "target_sha": target_sha,
        "release_url": release_url,
        "compare_status": compare_status,
        "ahead_by": ahead_by,
        "behind_by": behind_by,
        "upstream_patch_dir": patch_dir or None,
        "changed_patch_files": sorted(changed_patch_files),
        "tracking_pr": pr_info,
        "release_assets": release_assets,
        "local_patches": local_patches,
        "upstream_behind": upstream_behind,
        "reasons": reasons,
        "needs_attention": needs_attention,
        "event_key": event_key,
        "recipe_marker": f"<!-- oronix-gpu-watch-recipe:{recipe_id} -->",
        "event_marker": f"<!-- oronix-gpu-watch:{recipe_id}:{event_key} -->",
    }

    if needs_attention:
        title, body = _render_issue_payload(report)
        report["issue_title"] = title
        report["issue_body"] = body
    else:
        report["issue_title"] = ""
        report["issue_body"] = ""

    return report


def watch_all_build_recipes(
    root: Path,
    *,
    recipe_filter: set[str] | None = None,
    json_fetcher: JsonFetcher,
) -> list[dict[str, Any]]:
    channels = load_json(root / "rules/channels.json").get("channels", {})
    all_recipes: dict[str, dict[str, Any]] = {}
    for rpath in sorted((root / "recipes").glob("*.json")):
        rec = load_json(rpath)
        all_recipes[str(rec["id"])] = rec

    reports: list[dict[str, Any]] = []
    for rid, rec in sorted(all_recipes.items()):
        if rec.get("kind") != "build":
            continue
        if recipe_filter:
            if rid not in recipe_filter:
                continue
        elif rec.get("lifecycle") != "active":
            continue
        build = rec.get("build") or {}
        if not str(build.get("upstreamRepo") or "").strip():
            continue
        reports.append(
            evaluate_build_recipe(
                rec,
                channels=channels,
                all_recipes=all_recipes,
                json_fetcher=json_fetcher,
            )
        )
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check upstream releases & tracking PRs for active Oronix GPU build recipes."
    )
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--recipe", action="append", default=[], help="Restrict to specific build recipe id(s)")
    parser.add_argument("--output-json", type=Path, default=None, help="Write machine-readable JSON report")
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
    fetcher = make_github_json_fetcher(token)
    reports = watch_all_build_recipes(
        args.root,
        recipe_filter=set(args.recipe) if args.recipe else None,
        json_fetcher=fetcher,
    )

    payload = {
        "schemaVersion": 1,
        "checkedCount": len(reports),
        "attentionCount": sum(1 for r in reports if r["needs_attention"]),
        "recipes": reports,
    }
    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    for r in reports:
        status = "ATTENTION" if r["needs_attention"] else "UP_TO_DATE"
        reasons = ",".join(r["reasons"]) if r["reasons"] else "none"
        print(
            f"[{status}] {r['recipe_id']}: pinned={r['pinned_ref'][:12]} "
            f"upstream={r['target_ref']} ({r['target_sha'][:12]}) reasons={reasons}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
