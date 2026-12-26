#!/usr/bin/env python3
"""Register verified Spec v1 build artifacts into state/releases.json.

Used by `.github/workflows/build-mesa-driver.yml` after verifying built Host/Guest
Spec v1 bundles so workflow YAML stays concise and testable.
"""

from __future__ import annotations

import argparse
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    OFFICIAL_RELEASE_PREFIX,
    REPO_ROOT,
    load_json,
    sha256_file,
    utc_now_iso,
    utc_today,
    write_json,
)
from scripts.ingest import check_immutable_release_collision, make_release_key


def _read_pack_manifest(zip_path: Path) -> dict[str, Any]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        return json.loads(zf.read("oronix-driver.json").decode("utf-8"))


def register_built_release(
    root: Path,
    *,
    recipe_id: str,
    channel: str,
    release_tag: str,
    host_zip: Path | None,
    guest_zip: Path | None,
    upstream_repo: str = "",
    upstream_ref: str = "",
    mesa_commit: str = "",
    allow_overwrite: bool = False,
) -> dict[str, Any]:
    if host_zip is None and guest_zip is None:
        raise ValueError("At least one of host_zip or guest_zip is required")

    releases_path = root / "state/releases.json"
    releases_doc = load_json(releases_path)
    rel_key = make_release_key(channel, release_tag)

    new_side_shas: dict[str, str] = {}
    entry: dict[str, Any] = {
        "channel": channel,
        "tag": release_tag,
        "date": utc_today(),
        "status": "available",
        "minHostVersionCode": 27,
        "vulkanApiVersion": "",
        "provenance": {
            "recipeId": recipe_id,
            "kind": "build",
            "upstreamRepo": upstream_repo,
            "upstreamRef": upstream_ref,
            "mesaCommit": mesa_commit,
            "releaseTag": release_tag,
        },
    }

    if host_zip is not None:
        man = _read_pack_manifest(host_zip)
        h_sha = sha256_file(host_zip)
        new_side_shas["host"] = h_sha
        entry["vulkanApiVersion"] = man["vulkanApiVersion"]
        entry["host"] = {
            "name": host_zip.name,
            "url": f"{OFFICIAL_RELEASE_PREFIX}{release_tag}/{host_zip.name}",
            "sha256": h_sha,
            "size": host_zip.stat().st_size,
            "minApi": man["host"]["minApi"],
            "needsLibHardware": man["host"]["needsLibHardware"],
        }

    if guest_zip is not None:
        man = _read_pack_manifest(guest_zip)
        g_sha = sha256_file(guest_zip)
        new_side_shas["guest"] = g_sha
        if not entry["vulkanApiVersion"]:
            entry["vulkanApiVersion"] = man["vulkanApiVersion"]
        entry["guest"] = {
            "name": guest_zip.name,
            "url": f"{OFFICIAL_RELEASE_PREFIX}{release_tag}/{guest_zip.name}",
            "sha256": g_sha,
            "size": guest_zip.stat().st_size,
            "minGlibc": man["guest"]["minGlibc"],
        }

    if not allow_overwrite:
        collision = check_immutable_release_collision(
            releases_doc, release_key=rel_key, new_side_sha256=new_side_shas
        )
        if collision:
            raise ValueError(collision)

    releases_doc.setdefault("releases", {})[rel_key] = entry
    releases_doc["catalogSeq"] = int(releases_doc.get("catalogSeq") or 0) + 1
    releases_doc["lastUpdatedAt"] = utc_now_iso()
    write_json(releases_path, releases_doc)
    return entry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Register built Spec v1 bundles in state/releases.json.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--recipe", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--host-zip", type=Path, default=None)
    parser.add_argument("--guest-zip", type=Path, default=None)
    parser.add_argument("--upstream-repo", default="")
    parser.add_argument("--upstream-ref", default="")
    parser.add_argument("--mesa-commit", default="")
    parser.add_argument("--allow-overwrite", action="store_true")
    args = parser.parse_args(argv)

    entry = register_built_release(
        args.root,
        recipe_id=args.recipe,
        channel=args.channel,
        release_tag=args.tag,
        host_zip=args.host_zip,
        guest_zip=args.guest_zip,
        upstream_repo=args.upstream_repo,
        upstream_ref=args.upstream_ref,
        mesa_commit=args.mesa_commit,
        allow_overwrite=args.allow_overwrite,
    )
    print(f"Registered {entry['channel']}@{entry['tag']} in state/releases.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
