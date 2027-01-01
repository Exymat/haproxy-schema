"""Report installed bytes and an estimate of compressed VSIX payload bytes."""
import argparse
from pathlib import Path
import zlib

from .versions import (
    CORE_EXTENSION, CORE_HAPEE_BASES, CORE_VERSIONS,
    EXTRA_EXTENSION, EXTRA_HAPEE_BASES, EXTRA_VERSIONS,
)

# About 5% headroom over the first compact release. Review when adding profiles.
BUDGETS = {
    CORE_EXTENSION: (27_600_000, 4_710_000),
    EXTRA_EXTENSION: (36_800_000, 6_270_000),
}
PROFILES = {
    CORE_EXTENSION: CORE_VERSIONS + tuple(base + "r1" for base in CORE_HAPEE_BASES),
    EXTRA_EXTENSION: EXTRA_VERSIONS + tuple(base + "r1" for base in EXTRA_HAPEE_BASES),
}


def measure(root: Path, profiles: tuple[str, ...]) -> tuple[int, int]:
    raw = compressed = 0
    for profile in profiles:
        for directory, kind in (("schemas", "schema"), ("schemas", "language"), ("syntaxes", "tmLanguage")):
            data = (root / directory / f"haproxy-{profile}.{kind}.json").read_bytes()
            raw += len(data)
            # VSIX uses ZIP, with a separate DEFLATE stream per file.
            compressed += len(zlib.compress(data, level=6, wbits=-15))
    return raw, compressed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if a repository exceeds its budget")
    parser.add_argument("--root", type=Path, default=Path.cwd().parent, help="Parent of the two extension checkouts")
    args = parser.parse_args()
    failed = False
    for repo, profiles in PROFILES.items():
        raw, compressed = measure(args.root / repo, profiles)
        limit, zip_limit = BUDGETS[repo]
        print(f"{repo} ({len(profiles)} profiles)  installed {raw:,}/{limit:,}  deflate {compressed:,}/{zip_limit:,}")
        if args.check and (raw > limit or compressed > zip_limit):
            print(f"{repo} exceeded its artifact budget")
            failed = True
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
