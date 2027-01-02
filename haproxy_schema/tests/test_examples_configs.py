"""Upstream HAProxy example configs must not produce unknown-keyword diagnostics."""

from __future__ import annotations

from pathlib import Path

import pytest

from haproxy_schema.config_validator import validate_config_file
from haproxy_schema.schema import HaproxySchema
from haproxy_schema.validate_corpus import expected_unknowns

from ._paths import SUPPORTED_VERSIONS, built_schema, haproxy_configuration_txt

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
    cfg_files = sorted(examples_dir.rglob("*.cfg"))
    if not cfg_files:
        pytest.skip(f"no example cfg files for {version}")

    schema = HaproxySchema.from_json(schema_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    for cfg_path in cfg_files:
        relative = cfg_path.relative_to(examples_dir.parent).as_posix()
        known = expected_unknowns(version, relative)
        unknown = [
            issue for issue in validate_config_file(cfg_path, schema).unknown_keyword_issues
            if issue.keyword.partition(" ")[0] not in known
        ]
        if not unknown:
            continue
        sample = "\n".join(f"    L{i.line + 1}: {i.message}" for i in unknown[:3])
        failures.append(f"- {cfg_path.name}: {len(unknown)} unknown-keyword issue(s)\n{sample}")
    if failures:
        pytest.fail(f"{version}: {len(failures)} example config(s) with unknown-keyword\n" + "\n".join(failures[:15]))
