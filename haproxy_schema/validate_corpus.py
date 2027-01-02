"""Check upstream configuration keywords against the profiles shipped by both extensions."""

from __future__ import annotations

import argparse
from pathlib import Path

from .config_validator import validate_config_file
from .schema import HaproxySchema
from .versions import ALL_VERSIONS, CORE_VERSIONS, extension_for


def expected_unknowns(version: str, relative_path: str) -> set[str]:
    # The optional WURFL module is absent from the reference builds.
    if relative_path == "examples/wurfl-example.cfg":
        return {"wurfl-information-list", "wurfl-information-list-separator", "wurfl-data-file"}
    # This obsolete example remained upstream through 2.5.
    if version in ("2.4", "2.5") and relative_path == "examples/acl-content-sw.cfg":
        return {
            "block", "clitimeout", "contimeout", "redispatch", "reqirep",
            "rspadd", "rspidel", "rspirep", "srvtimeout",
        }
    return set()


def check_version(parent: Path, version: str) -> tuple[int, list[str]]:
    profile = parent / extension_for(version) / "schemas" / f"haproxy-{version}.schema.json"
    upstream = parent / "haproxy_git" / f"haproxy-{version}"
    if not profile.is_file():
        return 0, [f"missing schema {profile}"]
    schema = HaproxySchema.from_json(profile.read_text(encoding="utf-8"))
    failures = []
    count = 0
    for subdir in ("tests/conf", "examples"):
        files = sorted((upstream / subdir).rglob("*.cfg"))
        if not files:
            failures.append(f"no configuration files under {upstream / subdir}")
        for path in files:
            count += 1
            relative = path.relative_to(upstream).as_posix()
            known = expected_unknowns(version, relative)
            for issue in validate_config_file(path, schema).unknown_keyword_issues:
                if issue.keyword.partition(" ")[0] not in known:
                    failures.append(f"{relative}:{issue.line + 1} {issue.message}")
    return count, failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--version", action="append", choices=ALL_VERSIONS,
        help="Check a specific release (repeatable, defaults to all core releases)",
    )
    selection.add_argument("--all", action="store_true", help="Include Extra Versions")
    args = parser.parse_args()
    parent = Path(__file__).resolve().parents[2]
    failed = False
    for version in args.version or (ALL_VERSIONS if args.all else CORE_VERSIONS):
        count, failures = check_version(parent, version)
        print(f"HAProxy {version}  {count} files, {len(failures)} failures")
        for failure in failures:
            print(f"  {failure}")
        failed |= bool(failures)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
