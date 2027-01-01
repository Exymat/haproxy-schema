"""Compare the effective syntax and lifecycle of two generated profiles."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .io_util import write_text_lf
from .lifecycle_catalog import inventory, read_profile
from .versions import ALL_VERSIONS, CORE_HAPEE_BASES, EXTRA_HAPEE_BASES, version_tuple


def _keyword_syntax(keyword: dict) -> dict:
    # Compact variants inherit omitted fields. Compare the effective syntax,
    # including section-specific forms, without counting manual prose changes.
    fields = ("sections", "signatures", "argument_model")
    variants = [
        {field: variant.get(field, keyword.get(field)) for field in fields}
        for variant in keyword.get("variants", [])
    ]
    return {
        "sections": sorted(keyword["sections"]),
        "signatures": sorted(keyword["signatures"]),
        "arguments": keyword.get("argument_model"),
        "variants": variants,
    }


def _snapshot(root: Path, version: str) -> tuple[dict, dict]:
    schema = read_profile(root, version)
    language = read_profile(root, version, "language")
    rules = schema["validation_rules"]
    result = {}
    for group, names in inventory(schema).items():
        docs = {item["name"]: item for item in language["groups"].get(group, [])}
        for name in sorted(names):
            info = rules.get("lifecycle", {}).get(group, {}).get(name, {})
            removed = info.get("removed_since")
            if removed and version_tuple(version) >= version_tuple(removed):
                continue
            if group == "keywords":
                details = _keyword_syntax(schema["keywords"][name])
            elif group in ("sample_fetches", "sample_converters"):
                sample = schema[group].get(name, {})
                details = {key: sample.get(key) for key in ("signature", "args", "in_type", "out_type", "min_args", "max_args")}
            else:
                details = {"signature": docs.get(name, {}).get("signature")}
                if group.endswith("_actions"):
                    details["arguments"] = rules.get("action_arguments", {}).get(name)
            details["lifecycle"] = info
            result[(group, name)] = details
    return result, rules.get("lifecycle", {})


def compare_profiles(root: Path, before: str, after: str) -> list[dict]:
    left, _ = _snapshot(root, before)
    right, lifecycle = _snapshot(root, after)
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        if old == new:
            continue
        change = {"group": key[0], "name": key[1]}
        if old is None:
            change["change"] = "added"
            if new["lifecycle"]:
                change["lifecycle"] = new["lifecycle"]
        elif new is None:
            info = lifecycle.get(key[0], {}).get(key[1], {})
            removed = info.get("removed_since")
            if removed and version_tuple(after) >= version_tuple(removed):
                change.update(change="removed", lifecycle=info)
            else:
                change["change"] = "absent"
        else:
            change["change"] = "changed"
            change["fields"] = {k: {"from": old[k], "to": new[k]} for k in old if old[k] != new[k]}
        changes.append(change)
    return changes


def _run(args: argparse.Namespace) -> int:
    try:
        changes = compare_profiles(args.root, args.before, args.after)
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
    if args.json:
        text = json.dumps({"from": args.before, "to": args.after, "changes": changes}, indent=2)
    else:
        lines = [f"HAProxy {args.before} -> {args.after} ({len(changes)} differences)"]
        for item in changes:
            fields = ", ".join(item.get("fields", {}))
            suffix = f" ({fields})" if fields else ""
            info = item.get("lifecycle", {})
            if item["change"] == "removed":
                suffix = f" (since {info['removed_since']})"
                if info.get("message"):
                    suffix += " " + info["message"]
                elif info.get("replacement"):
                    suffix += " Use " + info["replacement"]["keyword"] + " instead."
            lines.append(f"{item['change']:7} {item['group']}  {item['name']}{suffix}")
        text = "\n".join(lines)
    if args.out:
        write_text_lf(args.out, text + "\n")
    else:
        print(text)
    return 0


def add_diff_command(sub: argparse._SubParsersAction) -> None:
    diff = sub.add_parser("diff", help="Compare generated profiles, including Enterprise releases")
    choices = ALL_VERSIONS + tuple(v + "r1" for v in CORE_HAPEE_BASES + EXTRA_HAPEE_BASES)
    diff.add_argument("--from", dest="before", required=True, choices=choices)
    diff.add_argument("--to", dest="after", required=True, choices=choices)
    diff.add_argument("--root", type=Path, default=Path.cwd().parent, help="Parent of the extension checkouts")
    diff.add_argument("--json", action="store_true", help="Include before and after values for changed fields")
    diff.add_argument("--out", type=Path)
    diff.set_defaults(func=_run)
