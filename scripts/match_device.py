#!/usr/bin/env python3
"""Reference pure-Python evaluator for rules/devices.json and golden device fixture runner.

Mirrors the exact matching semantics defined in spec/catalog-v2.md so CI catches
rule regressions across Adreno, Mali/Immortalis, Kirin 990, Maleoon, Xclipse,
PowerVR, and software renderers before publishing catalog/v2/index.json.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import REPO_ROOT, load_json


def extract_adreno_number(renderer: str, adreno_regex: str) -> int | None:
    if not renderer or not adreno_regex:
        return None
    m = re.search(adreno_regex, renderer, re.IGNORECASE)
    if not m or not m.groups():
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def _soc_matches_prefix(soc_upper: str, prefixes: list[str]) -> bool:
    if not soc_upper or not prefixes:
        return False
    for raw in prefixes:
        pref = raw.strip().upper()
        if not pref:
            continue
        if soc_upper == pref or soc_upper.startswith(pref):
            return True
    return False


def rule_matches(
    rule: dict[str, Any],
    *,
    renderer: str,
    soc: str,
    manufacturer: str,
    is_one_ui: bool,
    kernel_devices: list[str] | None,
    adreno_num: int | None,
) -> bool:
    when = rule.get("when") or {}
    if not isinstance(when, dict):
        return False

    # 1. Hard constraints (always ANDed when specified)
    manufacturers = when.get("manufacturers")
    if manufacturers:
        if manufacturer.strip().lower() not in {m.strip().lower() for m in manufacturers}:
            return False

    if "requireOneUi" in when:
        if bool(is_one_ui) != bool(when["requireOneUi"]):
            return False

    req_kdevs = when.get("kernelDevicesPresent")
    if req_kdevs and kernel_devices is not None:
        present = set(kernel_devices)
        if any(dev not in present for dev in req_kdevs):
            return False

    # 2. Hardware predicates (OR by default; AND when allOf: true)
    preds: list[bool] = []
    renderer_re = when.get("rendererRegex")
    if renderer_re:
        preds.append(bool(renderer and re.search(renderer_re, renderer, re.IGNORECASE)))

    adreno_exact = when.get("adrenoExact")
    if adreno_exact:
        preds.append(adreno_num is not None and adreno_num in adreno_exact)

    adreno_range = when.get("adrenoRange")
    if adreno_range and len(adreno_range) == 2:
        lo, hi = int(adreno_range[0]), int(adreno_range[1])
        preds.append(adreno_num is not None and lo <= adreno_num <= hi)

    soc_prefixes = when.get("socPrefixes")
    if soc_prefixes:
        preds.append(_soc_matches_prefix(soc.strip().upper(), soc_prefixes))

    if not preds:
        return False
    return all(preds) if when.get("allOf") else any(preds)


def evaluate_device(
    devices_doc: dict[str, Any],
    *,
    renderer: str = "",
    soc: str = "",
    manufacturer: str = "",
    is_one_ui: bool = False,
    kernel_devices: list[str] | None = None,
) -> dict[str, Any]:
    adreno_regex = str(devices_doc.get("adrenoRegex") or "")
    adreno_num = extract_adreno_number(renderer, adreno_regex)

    for rule in devices_doc.get("deviceRules") or []:
        if rule_matches(
            rule,
            renderer=renderer,
            soc=soc,
            manufacturer=manufacturer,
            is_one_ui=is_one_ui,
            kernel_devices=kernel_devices,
            adreno_num=adreno_num,
        ):
            action = rule.get("action")
            if action == "unsupported":
                return {
                    "action": "unsupported",
                    "ruleId": rule.get("id", ""),
                    "channel": None,
                    "quirks": [],
                    "reason": rule.get("reason") or {},
                }
            return {
                "action": "recommend",
                "ruleId": rule.get("id", ""),
                "channel": rule.get("channel"),
                "quirks": list(rule.get("quirks") or []),
                "reason": {},
            }

    return {
        "action": "unknown",
        "ruleId": None,
        "channel": None,
        "quirks": [],
        "reason": {},
    }


def run_fixtures(devices_path: Path, fixtures_path: Path) -> tuple[int, list[str]]:
    devices_doc = load_json(devices_path)
    fixtures_doc = load_json(fixtures_path)
    cases = fixtures_doc.get("cases") or []
    failures: list[str] = []

    for case in cases:
        name = case.get("name", "<unnamed>")
        inp = case.get("input") or {}
        exp = case.get("expect") or {}
        actual = evaluate_device(
            devices_doc,
            renderer=str(inp.get("renderer") or ""),
            soc=str(inp.get("soc") or ""),
            manufacturer=str(inp.get("manufacturer") or ""),
            is_one_ui=bool(inp.get("isOneUi", False)),
            kernel_devices=inp.get("kernelDevices"),
        )
        for key in ("action", "ruleId", "channel", "quirks"):
            if key in exp and actual.get(key) != exp[key]:
                failures.append(
                    f"[{name}] {key}: expected {exp[key]!r}, got {actual.get(key)!r}"
                )

    return len(cases), failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Oronix GPU device matching rules.")
    parser.add_argument("--devices", type=Path, default=REPO_ROOT / "rules/devices.json")
    parser.add_argument("--fixtures", type=Path, help="Run golden fixture JSON suite")
    parser.add_argument("--renderer", default="")
    parser.add_argument("--soc", default="")
    parser.add_argument("--manufacturer", default="")
    parser.add_argument("--one-ui", action="store_true")
    parser.add_argument("--kdev", action="append", default=None)
    args = parser.parse_args(argv)

    if args.fixtures:
        total, failures = run_fixtures(args.devices, args.fixtures)
        if failures:
            for msg in failures:
                print(f"FAIL: {msg}", file=sys.stderr)
            print(f"Device fixtures failed: {len(failures)} error(s) across {total} cases", file=sys.stderr)
            return 1
        print(f"OK: {total}/{total} golden device fixtures passed ({args.fixtures})")
        return 0

    devices_doc = load_json(args.devices)
    res = evaluate_device(
        devices_doc,
        renderer=args.renderer,
        soc=args.soc,
        manufacturer=args.manufacturer,
        is_one_ui=args.one_ui,
        kernel_devices=args.kdev,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
