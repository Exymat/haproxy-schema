"""Rebuild cross-release evidence after generating all profiles.

Only record first observations that persist through the remaining snapshots.
A registration is not proof of an introduction, and disappearance is not proof
of removal. Confirm removals from the upstream parser's own table instead.
"""
import argparse
import json
from pathlib import Path
import re

from .io_util import write_text_lf
from .lifecycle import CATALOG
from .versions import ALL_VERSIONS, CORE_HAPEE_BASES, EXTRA_HAPEE_BASES, extension_for, version_tuple


def read_profile(root: Path, version: str, kind: str = "schema") -> dict:
    path = root / extension_for(version) / "schemas" / f"haproxy-{version}.{kind}.json"
    data = json.loads(path.read_bytes())
    if data["version"] != version:
        raise ValueError(f"{path} contains {data['version']}")
    return data


def inventory(schema: dict) -> dict[str, set[str]]:
    groups = {name: set(items) for name, items in schema["keyword_groups"].items()
              if name.endswith("_actions") or name in {
                  "options", "bind_options", "server_options", "sample_fetches", "sample_converters", "filters",
              }}
    groups["keywords"] = {name for name, item in schema["keywords"].items() if item["sections"]}
    groups["sections"] = set(schema["sections"])
    return groups


def first_observations(profiles: dict[str, dict[str, set[str]]]) -> dict:
    seen: dict[str, dict[str, str]] = {}
    versions = sorted(profiles, key=version_tuple)
    for version in versions:
        for group, names in profiles[version].items():
            for name in names:
                seen.setdefault(group, {}).setdefault(name, version)
    result = {}
    for group, entries in seen.items():
        for name, start in entries.items():
            if start != versions[0] and all(name in profiles[v].get(group, set())
                                             for v in versions[versions.index(start):]):
                result.setdefault(group, {})[name] = start
    return result


def removal_table(source: str) -> dict:
    body = source.partition("removed_kw_list[] = {")[2].partition("};")[0]
    entries = re.findall(r'\{\s*"([^"]+)",\s*"(\d+\.\d+)",\s*(NULL|"[^"]*")\s*\}', body)
    if not entries or len(entries) != len(re.findall(r'\{\s*"', body)):
        raise ValueError("Unrecognized HAProxy removed_kw_list")
    return {name: {"removed_since": version, **({"message": json.loads(hint)} if hint != "NULL" else {})}
            for name, version, hint in entries}


def build_catalog(root: Path) -> dict:
    community = {v: inventory(read_profile(root, v)) for v in ALL_VERSIONS}
    enterprise = {}
    for v in CORE_HAPEE_BASES + EXTRA_HAPEE_BASES:
        enterprise_schema = read_profile(root, v + "r1")
        for group, names in inventory(enterprise_schema).items():
            for name in names - community[v].get(group, set()):
                if group == "keywords" and "hapee" not in enterprise_schema["keywords"][name]["sources"]:
                    continue
                enterprise.setdefault(group, {}).setdefault(name, []).append(v)
    # Use the stable consolidated removal table, including historical removals.
    source = root / "haproxy_git/haproxy-3.5/src/cfgparse-listen.c"
    return {"first_seen": first_observations(community), "enterprise": enterprise,
            "removed": removal_table(source.read_text(encoding="utf-8"))}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd().parent)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = json.dumps(build_catalog(args.root), sort_keys=True, indent=2) + "\n"
    if args.check:
        if CATALOG.read_text(encoding="utf-8") != text:
            parser.error("Stale lifecycle catalog. Regenerate the catalog and rebuild the profiles.")
    else:
        write_text_lf(CATALOG, text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
