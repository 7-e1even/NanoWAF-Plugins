#!/usr/bin/env python3
"""Validate NanoWAF-Plugins packs/*.yaml and check/regenerate root index.json."""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.stderr.write("Missing dependency: PyYAML (pip install pyyaml)\n")
    sys.exit(2)

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
VALID_TARGETS = {
    "uri",
    "path",
    "query",
    "headers",
    "header",
    "cookie",
    "body",
    "fields",
    "method",
    "filename",
}
VALID_MATCH_TYPES = {"contains", "exact", "prefix", "regex"}
VALID_ACTIONS = {"block", "deceive", "monitor", "allow"}
VALID_LURE_PLACES = {"header", "html_comment", "html_script", "robots"}
VALID_TRAP_ACTIONS = {"sinkhole", "quarantine", "tarpit", "log_only"}


def validate_pack(path: Path, data: dict) -> list[str]:
    errs: list[str] = []
    if not isinstance(data, dict):
        return [f"{path.name}: top-level YAML must be a mapping"]

    pid = str(data.get("id", "")).strip()
    name = str(data.get("name", "")).strip()
    if not SAFE_ID_RE.match(pid):
        errs.append(f"{path.name}: invalid id '{pid}'")
    elif path.name != f"{pid}.yaml":
        errs.append(f"{path.name}: filename must match '{pid}.yaml'")
    if not name:
        errs.append(f"{path.name}: missing name")

    rules = data.get("rules") or []
    ua_sigs = data.get("ua_signatures") or []
    lures = data.get("lures") or []
    traps = data.get("traps") or []
    if not (rules or ua_sigs or lures or traps):
        errs.append(f"{path.name}: pack must contain at least one rule, ua_signature, lure, or trap")

    for r in rules:
        rid = str(r.get("id", "")).strip()
        if not rid or not str(r.get("name", "")).strip():
            errs.append(f"{path.name}: rule missing id or name")
        act = str(r.get("action", "block")).lower()
        if act not in VALID_ACTIONS:
            errs.append(f"{path.name}: rule '{rid}' invalid action '{act}'")
        conds = r.get("conditions") or []
        if not conds:
            errs.append(f"{path.name}: rule '{rid}' has no conditions")
        for c in conds:
            tgt = str(c.get("target", "")).lower()
            mt = str(c.get("match_type", "")).lower()
            pat = str(c.get("pattern", ""))
            if tgt not in VALID_TARGETS:
                errs.append(f"{path.name}: rule '{rid}' invalid target '{tgt}'")
            if mt not in VALID_MATCH_TYPES:
                errs.append(f"{path.name}: rule '{rid}' invalid match_type '{mt}'")
            if not pat:
                errs.append(f"{path.name}: rule '{rid}' empty pattern")
            if tgt == "header" and not str(c.get("header_name", "")).strip():
                errs.append(f"{path.name}: rule '{rid}' target=header requires header_name")
            if mt == "regex":
                try:
                    re.compile(pat)
                except re.error as exc:
                    errs.append(f"{path.name}: rule '{rid}' invalid regex '{pat}': {exc}")

    for s in ua_sigs:
        if not str(s.get("pattern", "")).strip():
            errs.append(f"{path.name}: ua_signature missing pattern")

    for l in lures:
        lid = str(l.get("id", "")).strip()
        place = str(l.get("place", "")).lower()
        if not lid:
            errs.append(f"{path.name}: lure missing id")
        if place not in VALID_LURE_PLACES:
            errs.append(f"{path.name}: lure '{lid}' invalid place '{place}'")
        if place == "header" and not str(l.get("header_name", "")).strip():
            errs.append(f"{path.name}: lure '{lid}' place=header requires header_name")
        if not str(l.get("content", "")).strip():
            errs.append(f"{path.name}: lure '{lid}' empty content")

    for t in traps:
        tid = str(t.get("id", "")).strip()
        if not tid:
            errs.append(f"{path.name}: trap missing id")
        act = str(t.get("action", "sinkhole")).lower()
        if act not in VALID_TRAP_ACTIONS:
            errs.append(f"{path.name}: trap '{tid}' invalid action '{act}'")
        has_matcher = any(
            str(t.get(k) or "").strip()
            for k in ("path", "path_prefix", "path_regex", "query_regex", "body_regex", "header_regex")
        )
        if not has_matcher:
            errs.append(f"{path.name}: trap '{tid}' needs at least one matcher")
        for field in ("path_regex", "query_regex", "body_regex", "header_regex"):
            val = t.get(field)
            if val:
                try:
                    re.compile(str(val))
                except re.error as exc:
                    errs.append(f"{path.name}: trap '{tid}' invalid {field}: {exc}")

    # Check same-pack block-rule vs trap exact/prefix path conflict
    for t in traps:
        if t.get("enabled", True) is False or not t.get("path"):
            continue
        tpath = str(t["path"]).lower()
        for r in rules:
            if r.get("enabled", True) is False or str(r.get("action", "block")).lower() != "block":
                continue
            for c in r.get("conditions") or []:
                if c.get("negate"):
                    continue
                tgt = str(c.get("target", "")).lower()
                mt = str(c.get("match_type", "")).lower()
                pat = str(c.get("pattern", "")).lower()
                if tgt in ("path", "uri") and (
                    (mt == "exact" and tpath == pat) or (mt == "prefix" and tpath.startswith(pat))
                ):
                    errs.append(
                        f"{path.name}: rule '{r.get('id')}' conflicts with trap '{t.get('id')}' on path '{t['path']}'"
                    )

    return errs


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--write", action="store_true", help="Write index.json")
    parser.add_argument("--check", action="store_true", help="Fail if index.json is out of sync")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    packs_dir = root / "packs"
    if not packs_dir.is_dir():
        sys.stderr.write(f"packs/ directory not found in {root}\n")
        return 1

    yaml_files = sorted(
        p for p in packs_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
    )
    if not yaml_files:
        sys.stderr.write("No YAML packs found in packs/\n")
        return 1

    all_errors: list[str] = []
    seen_ids: set[str] = set()
    seen_rule_ids: set[str] = set()
    seen_lure_ids: set[str] = set()
    seen_trap_ids: set[str] = set()
    entries: list[dict] = []

    for p in yaml_files:
        try:
            data = yaml.safe_load(p.read_text(encoding="utf-8"))
        except Exception as exc:
            all_errors.append(f"{p.name}: YAML parse error: {exc}")
            continue
        all_errors.extend(validate_pack(p, data))
        pid = str(data.get("id", "")).strip()
        if pid in seen_ids:
            all_errors.append(f"{p.name}: duplicate plugin id '{pid}'")
        seen_ids.add(pid)
        for r in data.get("rules") or []:
            rid = str(r.get("id", "")).strip()
            if rid in seen_rule_ids:
                all_errors.append(f"{p.name}: duplicate rule id '{rid}'")
            seen_rule_ids.add(rid)
        for l in data.get("lures") or []:
            lid = str(l.get("id", "")).strip()
            if lid in seen_lure_ids:
                all_errors.append(f"{p.name}: duplicate lure id '{lid}'")
            seen_lure_ids.add(lid)
        for t in data.get("traps") or []:
            tid = str(t.get("id", "")).strip()
            if tid in seen_trap_ids:
                all_errors.append(f"{p.name}: duplicate trap id '{tid}'")
            seen_trap_ids.add(tid)

        entries.append(
            {
                "id": pid,
                "name": str(data.get("name", "")).strip(),
                "version": str(data.get("version", "1.0.0")),
                "recommended": bool(data.get("recommended", False)),
                "author": str(data.get("author", "Community")),
                "vendor": str(data.get("vendor", "")),
                "category": str(data.get("category", "custom_patch")),
                "tags": list(data.get("tags") or []),
                "cves": list(data.get("cves") or []),
                "description": str(data.get("description", "")).strip(),
                "file": f"packs/{p.name}",
                "rules_count": len(data.get("rules") or []),
                "traps_count": len(data.get("traps") or []),
                "lures_count": len(data.get("lures") or []),
                "ua_sigs_count": len(data.get("ua_signatures") or []),
            }
        )

    if all_errors:
        for e in all_errors:
            sys.stderr.write(f"ERROR: {e}\n")
        return 1

    index_path = root / "index.json"
    if args.write:
        doc = {
            "registry_name": "NanoWAF 官方插件市场 (GitHub)",
            "schema_version": 1,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "plugins": entries,
        }
        index_path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"OK: validated {len(entries)} packs and wrote {index_path}")
    elif args.check:
        if not index_path.exists():
            sys.stderr.write("ERROR: index.json missing. Run: python3 scripts/build_index.py --write\n")
            return 1
        existing = json.loads(index_path.read_text(encoding="utf-8"))
        if existing.get("plugins") != entries:
            sys.stderr.write("ERROR: index.json is out of sync with packs/*.yaml. Run: python3 scripts/build_index.py --write\n")
            return 1
        print(f"OK: {len(entries)} packs valid and index.json in sync")
    else:
        print(f"OK: validated {len(entries)} packs")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
