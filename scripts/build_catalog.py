#!/usr/bin/env python3
"""Validate rules/, recipes/, patches/, and state/, and build catalog/v2/ outputs.

Outputs:
  - catalog/v2/index.json       Full v2 catalog (signed separately via sign_catalog.py)
  - catalog/v2/rules-seed.json  Compact rules-only offline seed for Oronix APK assets

Pure Python 3 standard library.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    CHANNEL_ID_RE,
    FAMILY_ID_RE,
    HEX64_RE,
    OFFICIAL_RELEASE_PREFIX,
    RECIPE_ID_RE,
    REPO_ROOT,
    SEMVER_RE,
    TAG_RE,
    dump_json,
    load_json,
    utc_now_iso,
    validate_regex,
    validate_safe_gpu_env,
    write_json,
)

MIN_HOST_VERSION_CODE = 27
MAX_RELEASES_PER_CHANNEL = 6
MAX_FAULT_RULES = 32
MAX_FAULT_PATTERNS = 8
MAX_FAULT_PATTERN_LEN = 128

FAULT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
VALID_CHANNEL_STATUSES = frozenset({"recommended", "available", "yanked"})
VALID_FAULT_STATUSES = frozenset({"open", "fixed", "mitigated"})
VALID_RECIPE_KINDS = frozenset({"ingest", "build"})
VALID_RECIPE_LIFECYCLES = frozenset({"active", "manual", "frozen", "deprecated"})
VALID_CLASSIFIERS = frozenset(
    {
        "turnip-banner",
        "panvk-zenithblue",
        "adrenotools-host-only",
        "mesa-android-container-guest",
        "turnip-peanuts",
        "turnip-stevenmxz",
    }
)
VALID_BUILD_PROFILES = frozenset({"panvk-mesa27-zenithblue", "panvk-kirin990", "turnip-kgsl"})


def _validate_localized_text(val: Any, context: str, *, required: bool = True) -> list[str]:
    if val is None:
        return [f"{context}: missing required localized text object"] if required else []
    if not isinstance(val, dict):
        return [f"{context}: must be an object with 'en' and 'zh-CN'"]
    errs: list[str] = []
    for lang in ("en", "zh-CN"):
        text = val.get(lang)
        if not isinstance(text, str) or not text.strip():
            errs.append(f"{context}: missing or empty {lang!r} text")
        elif "\x00" in text:
            errs.append(f"{context}.{lang}: NUL byte forbidden")
    return errs


def _validate_pattern_list(
    val: Any, context: str, *, required_non_empty: bool = False
) -> list[str]:
    if val is None:
        return [f"{context}: must be a non-empty list"] if required_non_empty else []
    if not isinstance(val, list):
        return [f"{context}: must be a list of strings"]
    if required_non_empty and not val:
        return [f"{context}: must contain at least 1 pattern"]
    if len(val) > MAX_FAULT_PATTERNS:
        return [f"{context}: exceeds max {MAX_FAULT_PATTERNS} patterns"]
    errs: list[str] = []
    for i, item in enumerate(val):
        if not isinstance(item, str) or not item.strip():
            errs.append(f"{context}[{i}]: must be a non-empty string")
            continue
        if len(item) > MAX_FAULT_PATTERN_LEN:
            errs.append(f"{context}[{i}]: exceeds max length {MAX_FAULT_PATTERN_LEN}")
        if any(c in item for c in ("\r", "\n", "\x00")):
            errs.append(f"{context}[{i}]: control characters forbidden")
    return errs


def load_repo_inputs(root: Path) -> dict[str, Any]:
    families_doc = load_json(root / "rules/families.json")
    channels_doc = load_json(root / "rules/channels.json")
    quirks_doc = load_json(root / "rules/quirks.json")
    devices_doc = load_json(root / "rules/devices.json")
    faults_path = root / "rules/faults.json"
    faults_doc = (
        load_json(faults_path)
        if faults_path.is_file()
        else {"schemaVersion": 2, "faultRules": []}
    )
    releases_doc = load_json(root / "state/releases.json")
    quarantine_doc = load_json(root / "state/quarantine.json")

    recipes: dict[str, dict[str, Any]] = {}
    recipes_dir = root / "recipes"
    if recipes_dir.is_dir():
        for path in sorted(recipes_dir.glob("*.json")):
            data = load_json(path)
            recipes[path.stem] = {"_path": path, "data": data}

    return {
        "families_doc": families_doc,
        "channels_doc": channels_doc,
        "quirks_doc": quirks_doc,
        "devices_doc": devices_doc,
        "faults_doc": faults_doc,
        "releases_doc": releases_doc,
        "quarantine_doc": quarantine_doc,
        "recipes": recipes,
    }


def validate_all(root: Path, inputs: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    families = inputs["families_doc"].get("families")
    channels = inputs["channels_doc"].get("channels")
    quirks = inputs["quirks_doc"].get("quirks")
    devices_doc = inputs["devices_doc"]
    faults_doc = inputs.get("faults_doc") or {"schemaVersion": 2, "faultRules": []}
    releases_doc = inputs["releases_doc"]
    recipes_map = inputs["recipes"]

    if not isinstance(families, dict) or not families:
        errors.append("rules/families.json: 'families' must be a non-empty object")
        return errors
    if not isinstance(channels, dict) or not channels:
        errors.append("rules/channels.json: 'channels' must be a non-empty object")
        return errors
    if not isinstance(quirks, dict):
        errors.append("rules/quirks.json: 'quirks' must be an object")
        return errors

    # 1. Validate families
    for fid, fam in families.items():
        ctx = f"families.{fid}"
        if not FAMILY_ID_RE.match(fid):
            errors.append(f"{ctx}: invalid family id")
        if not isinstance(fam, dict):
            errors.append(f"{ctx}: must be an object")
            continue
        for req in ("displayName", "hostBackend", "hostPolicy", "hostLibPrefix", "guestLibName", "icdFileName"):
            if req not in fam:
                errors.append(f"{ctx}: missing required field {req!r}")
        errors.extend(validate_safe_gpu_env(fam.get("defaultGuestEnv", {}), ctx))

    # 2. Validate quirks
    for qid, q in quirks.items():
        ctx = f"quirks.{qid}"
        if not isinstance(q, dict):
            errors.append(f"{ctx}: must be an object")
            continue
        errors.extend(validate_safe_gpu_env(q.get("guestEnv", {}), ctx))

    # 3. Validate recipes
    recipe_ids: set[str] = set()
    for stem, entry in recipes_map.items():
        rec = entry["data"]
        ctx = f"recipes/{stem}.json"
        if not isinstance(rec, dict):
            errors.append(f"{ctx}: root must be an object")
            continue
        rid = str(rec.get("id") or "")
        if rid != stem:
            errors.append(f"{ctx}: recipe id {rid!r} must match filename stem {stem!r}")
        if not RECIPE_ID_RE.match(rid):
            errors.append(f"{ctx}: invalid recipe id {rid!r}")
        recipe_ids.add(rid)

        kind = rec.get("kind")
        if kind not in VALID_RECIPE_KINDS:
            errors.append(f"{ctx}: invalid kind {kind!r}")
        if rec.get("family") not in families:
            errors.append(f"{ctx}: unknown family {rec.get('family')!r}")
        if rec.get("lifecycle") not in VALID_RECIPE_LIFECYCLES:
            errors.append(f"{ctx}: invalid lifecycle {rec.get('lifecycle')!r}")
        targets = rec.get("targets")
        if not isinstance(targets, list) or not targets or not set(targets).issubset({"host", "guest"}):
            errors.append(f"{ctx}: targets must be a non-empty subset of ['host', 'guest']")

        if kind == "ingest":
            upstream = rec.get("upstream")
            if not isinstance(upstream, dict) or "/" not in str(upstream.get("repo") or ""):
                errors.append(f"{ctx}: ingest recipe requires upstream.repo ('owner/repo')")
            else:
                for rx_key in ("tagIncludeRegex", "tagExcludeRegex"):
                    if upstream.get(rx_key):
                        errors.extend(validate_regex(upstream[rx_key], f"{ctx}.upstream.{rx_key}"))
            if rec.get("classifier") not in VALID_CLASSIFIERS:
                errors.append(f"{ctx}: unknown classifier {rec.get('classifier')!r}")
            cmap = rec.get("channelMap")
            if not isinstance(cmap, dict) or not cmap:
                errors.append(f"{ctx}: ingest recipe requires non-empty channelMap")
            else:
                for ch_id in cmap.values():
                    if ch_id not in channels:
                        errors.append(f"{ctx}: channelMap references unknown channel {ch_id!r}")
        elif kind == "build":
            ch_id = rec.get("channel")
            if ch_id not in channels:
                errors.append(f"{ctx}: build recipe references unknown channel {ch_id!r}")
            bld = rec.get("build")
            if not isinstance(bld, dict):
                errors.append(f"{ctx}: build recipe missing 'build' object")
            else:
                if bld.get("profile") not in VALID_BUILD_PROFILES:
                    errors.append(f"{ctx}: unknown build.profile {bld.get('profile')!r}")
                mesa_sha = str(bld.get("mesaCommit") or "")
                if not (len(mesa_sha) == 40 and all(c in "0123456789abcdef" for c in mesa_sha)):
                    errors.append(f"{ctx}: build.mesaCommit must be a 40-char lowercase hex SHA")
                if not TAG_RE.match(str(bld.get("defaultReleaseTag") or "")):
                    errors.append(f"{ctx}: invalid build.defaultReleaseTag")
                for rel_patch in bld.get("localPatches") or []:
                    patch_path = (root / rel_patch).resolve()
                    if not str(patch_path).startswith(str(root.resolve())):
                        errors.append(f"{ctx}: localPatch escapes repo root: {rel_patch!r}")
                    elif not patch_path.is_file():
                        errors.append(f"{ctx}: missing localPatch file: {rel_patch!r}")

    # 4. Validate channels
    for cid, ch in channels.items():
        ctx = f"channels.{cid}"
        if not CHANNEL_ID_RE.match(cid):
            errors.append(f"{ctx}: invalid channel id")
        if not isinstance(ch, dict):
            errors.append(f"{ctx}: must be an object")
            continue
        fam_id = ch.get("family")
        if fam_id not in families:
            errors.append(f"{ctx}: unknown family {fam_id!r}")
        if not cid.startswith(f"{fam_id}/"):
            errors.append(f"{ctx}: channel id must start with '{fam_id}/'")
        if ch.get("status") not in VALID_CHANNEL_STATUSES:
            errors.append(f"{ctx}: invalid status {ch.get('status')!r}")
        if ch.get("status") == "yanked" and not str(ch.get("yankReason") or "").strip():
            errors.append(f"{ctx}: yanked channel must specify yankReason")
        if "hostNote" in ch:
            errors.extend(_validate_localized_text(ch.get("hostNote"), f"{ctx}.hostNote"))
        active_rec = ch.get("activeRecipe")
        if active_rec not in recipe_ids:
            errors.append(f"{ctx}: activeRecipe {active_rec!r} does not exist in recipes/")
        for fb_rec in ch.get("fallbackRecipes") or []:
            if fb_rec not in recipe_ids:
                errors.append(f"{ctx}: fallbackRecipe {fb_rec!r} does not exist in recipes/")
        for fb_ch in ch.get("fallbackChannels") or []:
            if fb_ch not in channels:
                errors.append(f"{ctx}: fallbackChannel {fb_ch!r} does not exist in rules/channels.json")
        for qid in ch.get("quirks") or []:
            if qid not in quirks:
                errors.append(f"{ctx}: unknown quirk {qid!r}")
        errors.extend(validate_safe_gpu_env(ch.get("guestEnv", {}), ctx))

    # 5. Validate deviceRules
    errors.extend(validate_regex(str(devices_doc.get("adrenoRegex") or ""), "devices.adrenoRegex"))
    rules = devices_doc.get("deviceRules")
    if not isinstance(rules, list) or not rules:
        errors.append("rules/devices.json: deviceRules must be a non-empty array")
    else:
        seen_rule_ids: set[str] = set()
        seen_recommend = False
        for idx, rule in enumerate(rules):
            ctx = f"devices.deviceRules[{idx}]"
            rid = str(rule.get("id") or "")
            if not rid or rid in seen_rule_ids:
                errors.append(f"{ctx}: missing or duplicate rule id {rid!r}")
            seen_rule_ids.add(rid)
            if "chips" in rule:
                errors.extend(_validate_localized_text(rule.get("chips"), f"{ctx}.chips"))
            action = rule.get("action")
            if action == "unsupported":
                if seen_recommend:
                    errors.append(
                        f"{ctx} ({rid}): unsupported rule must appear BEFORE all recommend rules"
                    )
                errors.extend(_validate_localized_text(rule.get("reason"), f"{ctx} ({rid}).reason"))
            elif action == "recommend":
                seen_recommend = True
                if rule.get("channel") not in channels:
                    errors.append(f"{ctx} ({rid}): unknown recommended channel {rule.get('channel')!r}")
                for qid in rule.get("quirks") or []:
                    if qid not in quirks:
                        errors.append(f"{ctx} ({rid}): unknown quirk {qid!r}")
            else:
                errors.append(f"{ctx} ({rid}): invalid action {action!r}")

            when = rule.get("when") or {}
            if when.get("rendererRegex"):
                errors.extend(validate_regex(when["rendererRegex"], f"{ctx}.when.rendererRegex"))

    # 6. Validate faultRules (data-driven substring matchers; zero regex)
    fault_rules = faults_doc.get("faultRules")
    if not isinstance(fault_rules, list):
        errors.append("rules/faults.json: 'faultRules' must be an array")
    elif len(fault_rules) > MAX_FAULT_RULES:
        errors.append(f"rules/faults.json: exceeds max {MAX_FAULT_RULES} fault rules")
    else:
        seen_fault_ids: set[str] = set()
        for idx, fr in enumerate(fault_rules):
            ctx = f"faults.faultRules[{idx}]"
            if not isinstance(fr, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            fid = str(fr.get("id") or "")
            if not FAULT_ID_RE.match(fid) or fid in seen_fault_ids:
                errors.append(f"{ctx}: invalid or duplicate fault rule id {fid!r}")
            seen_fault_ids.add(fid)

            fam = str(fr.get("family") or "")
            if fam and fam not in families:
                errors.append(f"{ctx} ({fid}): unknown family {fam!r}")
            ch_list = fr.get("channels")
            if ch_list is not None:
                if not isinstance(ch_list, list):
                    errors.append(f"{ctx} ({fid}): channels must be a list")
                else:
                    for ch_id in ch_list:
                        if ch_id not in channels:
                            errors.append(f"{ctx} ({fid}): unknown channel {ch_id!r}")
            status = fr.get("status")
            if status not in VALID_FAULT_STATUSES:
                errors.append(f"{ctx} ({fid}): invalid status {status!r}")
            fixed_tag = str(fr.get("fixedInTag") or "")
            if fixed_tag and not TAG_RE.match(fixed_tag):
                errors.append(f"{ctx} ({fid}): invalid fixedInTag {fixed_tag!r}")

            match = fr.get("match")
            if not isinstance(match, dict):
                errors.append(f"{ctx} ({fid}): missing 'match' object")
            else:
                errors.extend(
                    _validate_pattern_list(
                        match.get("lineContainsAll"),
                        f"{ctx} ({fid}).match.lineContainsAll",
                        required_non_empty=True,
                    )
                )
                errors.extend(
                    _validate_pattern_list(
                        match.get("lineContainsAny"), f"{ctx} ({fid}).match.lineContainsAny"
                    )
                )
                errors.extend(
                    _validate_pattern_list(
                        match.get("contextContainsAny"), f"{ctx} ({fid}).match.contextContainsAny"
                    )
                )
                errors.extend(
                    _validate_pattern_list(
                        match.get("signalHints"), f"{ctx} ({fid}).match.signalHints"
                    )
                )

            errors.extend(_validate_localized_text(fr.get("title"), f"{ctx} ({fid}).title"))
            errors.extend(_validate_localized_text(fr.get("cause"), f"{ctx} ({fid}).cause"))
            errors.extend(_validate_localized_text(fr.get("fix"), f"{ctx} ({fid}).fix"))
            if "workaround" in fr and fr.get("workaround") is not None:
                errors.extend(
                    _validate_localized_text(fr.get("workaround"), f"{ctx} ({fid}).workaround")
                )

    # 7. Validate state/releases.json
    releases = releases_doc.get("releases")
    if not isinstance(releases, dict):
        errors.append("state/releases.json: 'releases' must be an object")
    else:
        for rel_id, rel in releases.items():
            ctx = f"state.releases[{rel_id!r}]"
            if not isinstance(rel, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            ch_id = rel.get("channel")
            if ch_id not in channels:
                errors.append(f"{ctx}: unknown channel {ch_id!r}")
            if not TAG_RE.match(str(rel.get("tag") or "")):
                errors.append(f"{ctx}: invalid tag {rel.get('tag')!r}")
            if rel.get("vulkanApiVersion") and not SEMVER_RE.match(str(rel["vulkanApiVersion"])):
                errors.append(f"{ctx}: invalid vulkanApiVersion {rel.get('vulkanApiVersion')!r}")
            has_any_side = False
            for side in ("host", "guest", "unified"):
                asset = rel.get(side)
                if asset is None:
                    continue
                has_any_side = True
                url = str(asset.get("url") or "")
                if not url.startswith(OFFICIAL_RELEASE_PREFIX):
                    errors.append(
                        f"{ctx}.{side}.url must start with {OFFICIAL_RELEASE_PREFIX!r}, got {url!r}"
                    )
                if not HEX64_RE.match(str(asset.get("sha256") or "")):
                    errors.append(f"{ctx}.{side}.sha256 must be 64 lowercase hex chars")
                size = asset.get("size")
                if not isinstance(size, int) or size <= 0:
                    errors.append(f"{ctx}.{side}.size must be a positive integer")
            if not has_any_side:
                errors.append(f"{ctx}: release must have at least one of host/guest/unified assets")

    return errors


def build_catalog_documents(
    inputs: dict[str, Any],
    *,
    generated_at: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    families = inputs["families_doc"]["families"]
    raw_channels = inputs["channels_doc"]["channels"]
    quirks = inputs["quirks_doc"]["quirks"]
    devices_doc = inputs["devices_doc"]
    fault_rules = list((inputs.get("faults_doc") or {}).get("faultRules") or [])
    releases_doc = inputs["releases_doc"]
    raw_releases: dict[str, dict[str, Any]] = releases_doc.get("releases") or {}

    # Group non-yanked releases by channel, newest first (by date, then tag)
    by_channel: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for rel_id, rel in raw_releases.items():
        ch_id = rel["channel"]
        by_channel.setdefault(ch_id, []).append((rel_id, rel))

    selected_releases: dict[str, dict[str, Any]] = {}
    out_channels: dict[str, dict[str, Any]] = {}
    seed_channels: dict[str, dict[str, Any]] = {}

    for cid, ch in raw_channels.items():
        entries = sorted(
            by_channel.get(cid, []),
            key=lambda kv: (str(kv[1].get("date") or ""), str(kv[1].get("tag") or ""), kv[0]),
            reverse=True,
        )
        kept = entries[:MAX_RELEASES_PER_CHANNEL]
        non_yanked = [rel_id for rel_id, rel in kept if rel.get("status") != "yanked"]
        latest_id = non_yanked[0] if non_yanked else ""

        for rel_id, rel in kept:
            selected_releases[rel_id] = rel

        ch_public: dict[str, Any] = {
            "family": ch["family"],
            "slug": ch["slug"],
            "displayName": ch["displayName"],
            "description": ch["description"],
        }
        if ch.get("hostNote"):
            ch_public["hostNote"] = ch["hostNote"]
        ch_public.update(
            {
                "status": ch["status"],
                "experimental": bool(ch.get("experimental", False)),
                "targets": list(ch["targets"]),
                "fallbackChannels": list(ch.get("fallbackChannels") or []),
                "guestEnv": dict(ch.get("guestEnv") or {}),
                "quirks": list(ch.get("quirks") or []),
                "latestReleaseId": latest_id,
                "releaseIds": [rel_id for rel_id, _ in kept],
            }
        )
        if ch.get("yankReason"):
            ch_public["yankReason"] = ch["yankReason"]
        out_channels[cid] = ch_public

        seed_ch = dict(ch_public)
        seed_ch.pop("hostNote", None)
        seed_ch.pop("latestReleaseId", None)
        seed_ch.pop("releaseIds", None)
        seed_channels[cid] = seed_ch

    seed_device_rules = [
        {k: v for k, v in rule.items() if k != "chips"}
        for rule in devices_doc["deviceRules"]
    ]

    # Deterministic generatedAt if not explicitly provided
    ts = generated_at
    if ts is None:
        ts = str(releases_doc.get("lastUpdatedAt") or "2026-12-26T00:00:00Z")

    index_doc: dict[str, Any] = {
        "schemaVersion": 2,
        "catalogSeq": int(releases_doc.get("catalogSeq") or 0),
        "generatedAt": ts,
        "minHostVersionCode": MIN_HOST_VERSION_CODE,
        "officialReleasePrefix": OFFICIAL_RELEASE_PREFIX,
        "families": families,
        "channels": out_channels,
        "quirks": quirks,
        "adrenoRegex": devices_doc["adrenoRegex"],
        "deviceRules": devices_doc["deviceRules"],
        "faultRules": fault_rules,
        "releases": dict(sorted(selected_releases.items())),
    }

    rules_seed_doc: dict[str, Any] = {
        "schemaVersion": 2,
        "minHostVersionCode": MIN_HOST_VERSION_CODE,
        "officialReleasePrefix": OFFICIAL_RELEASE_PREFIX,
        "families": families,
        "channels": seed_channels,
        "quirks": quirks,
        "adrenoRegex": devices_doc["adrenoRegex"],
        "deviceRules": seed_device_rules,
    }

    return index_doc, rules_seed_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Oronix GPU rules/recipes and build catalog/v2.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--validate-only", action="store_true", help="Validate inputs without writing outputs")
    parser.add_argument("--seed-only", action="store_true", help="Write only catalog/v2/rules-seed.json (leaves signed index.json untouched)")
    parser.add_argument("--check", action="store_true", help="Fail if committed catalog/v2/index.json or rules-seed.json drift")
    parser.add_argument("--check-seed", action="store_true", help="Fail only if committed catalog/v2/rules-seed.json drifts")
    parser.add_argument("--now", action="store_true", help="Stamp generatedAt with current UTC time")
    args = parser.parse_args(argv)

    inputs = load_repo_inputs(args.root)
    errors = validate_all(args.root, inputs)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.validate_only:
        print(
            f"OK: validated {len(inputs['families_doc']['families'])} families, "
            f"{len(inputs['channels_doc']['channels'])} channels, "
            f"{len(inputs['recipes'])} recipes, "
            f"{len(inputs['devices_doc']['deviceRules'])} device rules, "
            f"{len((inputs.get('faults_doc') or {}).get('faultRules') or [])} fault rules, "
            f"{len(inputs['releases_doc'].get('releases') or {})} releases."
        )
        return 0

    index_doc, seed_doc = build_catalog_documents(
        inputs, generated_at=utc_now_iso() if args.now else None
    )
    index_path = args.root / "catalog/v2/index.json"
    seed_path = args.root / "catalog/v2/rules-seed.json"

    if args.check or args.check_seed:
        targets = [(seed_path, seed_doc)] if args.check_seed else [(index_path, index_doc), (seed_path, seed_doc)]
        drift: list[str] = []
        for path, doc in targets:
            expected = dump_json(doc)
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                drift.append(str(path.relative_to(args.root)))
        if drift:
            hint = "python3 scripts/build_catalog.py --seed-only" if args.check_seed else "python3 scripts/build_catalog.py"
            print(
                f"ERROR: catalog/v2 drift detected in {drift}. Run `{hint}`.",
                file=sys.stderr,
            )
            return 1
        print(
            "OK: catalog/v2/rules-seed.json is up to date."
            if args.check_seed
            else "OK: catalog/v2/index.json and catalog/v2/rules-seed.json are up to date."
        )
        return 0

    if args.seed_only:
        write_json(seed_path, seed_doc)
        print(f"Wrote {seed_path} ({seed_path.stat().st_size} bytes)")
        return 0

    write_json(index_path, index_doc)
    write_json(seed_path, seed_doc)
    print(f"Wrote {index_path} ({index_path.stat().st_size} bytes) and {seed_path} ({seed_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
