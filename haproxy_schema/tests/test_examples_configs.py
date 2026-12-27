"""Upstream HAProxy example configs must not produce unknown-keyword diagnostics."""

from __future__ import annotations

from pathlib import Path

import pytest

from haproxy_schema.config_validator import validate_config_file
from haproxy_schema.schema import HaproxySchema

from ._paths import SUPPORTED_VERSIONS, built_schema, haproxy_configuration_txt

# Examples for compile-time optional features (e.g. WURFL) are not in the schema.
_SKIP_EXAMPLE_CFGS = frozenset({"wurfl-example.cfg"})


# HAProxy itself rejects this file: "block" was removed in 2.1 and the example was only
# deleted from the tree in 2.6.
_STALE_EXAMPLES = {"2.4": {"acl-content-sw.cfg"}, "2.5": {"acl-content-sw.cfg"}}


def _examples_dir(version: str) -> Path:
    return haproxy_configuration_txt(version).parents[1] / "examples"


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_example_cfg_has_no_unknown_keywords(version: str) -> None:
    schema_path = built_schema(version)
    if not schema_path.is_file():
        pytest.skip(f"schema not built: {schema_path}")

    examples_dir = _examples_dir(version)
    if not examples_dir.is_dir():
        pytest.skip(f"examples directory not available: {examples_dir}")
    skipped = _SKIP_EXAMPLE_CFGS | _STALE_EXAMPLES.get(version, set())
    cfg_files = sorted(p for p in examples_dir.glob("*.cfg") if p.name not in skipped)
    if not cfg_files:
        pytest.skip(f"no example cfg files for {version}")

    schema = HaproxySchema.from_json(schema_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for cfg_path in cfg_files:
        unknown = validate_config_file(cfg_path, schema).unknown_keyword_issues
        if not unknown:
            continue
        sample = "\n".join(f"    L{i.line + 1}: {i.message}" for i in unknown[:3])
        failures.append(f"- {cfg_path.name}: {len(unknown)} unknown-keyword issue(s)\n{sample}")
    if failures:
        pytest.fail(f"{version}: {len(failures)} example config(s) with unknown-keyword\n" + "\n".join(failures[:15]))
