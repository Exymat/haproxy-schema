"""Guard the parser checks against drift in every pinned release."""

from pathlib import Path

import pytest

from haproxy_schema.schema import HaproxySchema
from haproxy_schema.source_metadata_extractors import (
    extract_check_dependencies,
    extract_option_constraints,
)
from haproxy_schema.versions import version_tuple

from ._paths import (
    HAPEE_VERSIONS,
    SUPPORTED_VERSIONS,
    built_schema,
    haproxy_configuration_txt,
)


@pytest.mark.parametrize("release", SUPPORTED_VERSIONS + HAPEE_VERSIONS)
def test_option_constraints(release: str) -> None:
    base = release.removesuffix("r1")
    root = haproxy_configuration_txt(base).parents[1]
    if not root.is_dir() or not built_schema(release).is_file():
        pytest.skip("requires release sources and generated profiles")

    rules = extract_option_constraints(root)
    schema = HaproxySchema.from_json(built_schema(release).read_text(encoding="utf-8"))
    assert schema.validation_rules["option_constraints"] == rules
    assert set(rules) == {"cookie", "server", "server-template"}
    cookie = rules["cookie"]
    assert [(r["kind"], r["options"]) for r in cookie["rules"]] == [
        ("conflicts_with", ["rewrite", "indirect"]),
        ("mutually_exclusive", ["rewrite", "insert", "prefix"]),
        ("requires_any", ["preserve", "insert", "indirect"]),
    ]
    assert set(cookie["value_options"]) <= set(
        schema.validation_rules["special_argument_rules"]["cookie"]["modes"]
    )
    target = schema.keywords["track"].argument_model
    assert target and target.min_args == target.max_args == len(target.slots) == 1
    assert target.slots[0]["value_kind"] == "symbol-reference"
    server = rules["server"]
    assert server == rules["server-template"]
    assert server["inherits_from"] == "default-server"
    checks = extract_check_dependencies(root)
    assert checks and schema.validation_rules["check_dependencies"] == checks
    assert checks["requires"] == {"http-check": "httpchk", "tcp-check": "tcp-check"}
    assert {"httpchk", "tcp-check", "redis-check", "smtpchk"} <= set(
        checks["selectors"]
    )
    assert checks["clear_pending"] == (
        "matching" if version_tuple(base) >= (3, 4) else "all"
    )
    assert checks["excluded"] == ["http-check disable-on-404", "http-check send-state"]
    assert checks["forbidden_modifiers"] == ["no", "default"]
    assert server["resets"] == {"no-check": "check", "no-agent-check": "agent-check"}
    assert [(r["kind"], r["options"]) for r in server["effective_rules"]] == [
        ("requires_any", ["agent-check", "agent-port", "port"]),
    ]
    expected = [["check", "track"]]
    if version_tuple(base) >= (3, 2):
        expected.append(["init-state", "track"])
        assert server["inactive_values"] == {"init-state": "none"}
    else:
        assert "inactive_values" not in server
    assert [r["options"] for r in server["rules"]] == expected
    for rule in server["rules"] + server["effective_rules"]:
        assert set(rule["options"]) <= set(schema.keyword_groups["server_options"])


def test_unrecognized_checks_do_not_fabricate_constraints(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    for name in ("server.c", "cfgparse-listen.c"):
        (tmp_path / "src" / name).write_text("", encoding="utf-8")
    assert extract_option_constraints(tmp_path) == {}
    assert extract_check_dependencies(tmp_path) is None
