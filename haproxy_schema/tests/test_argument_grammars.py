"""Structured argument grammars for branching http-check syntax."""

from pathlib import Path

import pytest

from haproxy_schema.argument_grammars import (
    GrammarError,
    build_argument_grammars,
    expect_grammar,
    lower_argument_grammar,
    send_grammar,
    validate_argument_grammar,
)
from haproxy_schema.schema import HaproxySchema, Keyword

from ._paths import HAPEE_VERSIONS, SUPPORTED_VERSIONS, built_schema, haproxy_configuration_txt


def test_production_grammars_validate_and_lower() -> None:
    send = send_grammar()
    expect = expect_grammar()
    validate_argument_grammar(send, "http-check send")
    validate_argument_grammar(expect, "http-check expect")
    lowered_send = lower_argument_grammar(send)
    lowered_expect = lower_argument_grammar(expect)
    assert lowered_send["op"] == "repeat"
    assert lowered_send["item"]["op"] == "choice"
    assert lowered_expect["op"] == "unordered"
    assert any(item["op"] == "sequence" for item in lowered_expect["items"])


def test_optional_and_condition_lowering() -> None:
    grammar = {
        "type": "sequence",
        "items": [
            {"type": "optional", "item": {"type": "literal", "text": "hdr"}},
            {"type": "value", "name": "name", "value_kind": "header-name"},
            {"type": "condition"},
        ],
    }
    validate_argument_grammar(grammar, "fixture")
    lowered = lower_argument_grammar(grammar)
    assert lowered["items"][0]["op"] == "optional"
    assert lowered["items"][2]["op"] == "condition"


@pytest.mark.parametrize(
    ("node", "match"),
    [
        ({"type": "mystery"}, "unknown node type"),
        ({"type": "choice", "branches": []}, "non-empty branches"),
        (
            {
                "type": "choice",
                "branches": [
                    {"type": "literal", "text": "hdr"},
                    {"type": "literal", "text": "hdr"},
                ],
            },
            "duplicate unambiguous",
        ),
        ({"type": "repeat", "item": {"type": "optional", "item": {"type": "literal", "text": "x"}}, "min": 0}, "possibly empty"),
        ({"type": "repeat", "item": {"type": "literal", "text": "x"}, "min": 2, "max": 1}, "max must be"),
        ({"type": "value", "name": "x", "value_kind": "http-method"}, "unknown value_kind"),
        (
            {
                "type": "sequence",
                "items": [
                    {"type": "condition"},
                    {"type": "literal", "text": "hdr"},
                ],
            },
            "terminal boundary",
        ),
        ({"type": "unordered", "items": [{"type": "condition"}]}, "not valid in this position"),
        ({"type": "literal", "text": "hdr", "name": "nope"}, "unexpected fields"),
    ],
)
def test_invalid_grammars_are_rejected(node: dict, match: str) -> None:
    with pytest.raises(GrammarError, match=match):
        validate_argument_grammar(node, "fixture")


def test_missing_source_omits_grammars(tmp_path: Path) -> None:
    schema = HaproxySchema(version="3.4")
    schema.keywords["http-check send"] = Keyword(name="http-check send")
    schema.keywords["http-check expect"] = Keyword(name="http-check expect")
    assert build_argument_grammars(schema, "3.4", tmp_path) is None
    assert build_argument_grammars(schema, "3.4", None) is None


@pytest.mark.parametrize("release", SUPPORTED_VERSIONS + HAPEE_VERSIONS)
def test_generated_profiles_keep_send_and_expect_grammars(release: str) -> None:
    path = built_schema(release)
    if not path.is_file():
        pytest.skip(f"schema not built: {path}")
    schema = HaproxySchema.from_json(path.read_text(encoding="utf-8"))
    grammars = schema.validation_rules.get("argument_grammars")
    assert grammars, f"{release} lost argument_grammars"
    assert set(grammars) == {"http-check send", "http-check expect"}
    for key, grammar in grammars.items():
        validate_argument_grammar(grammar, f"{release}:{key}")
    assert "option_constraints" in schema.validation_rules
    assert "check_dependencies" in schema.validation_rules
    send = grammars["http-check send"]
    assert send["type"] == "repeat"
    texts = {
        branch["items"][0]["text"]
        for branch in send["item"]["branches"]
    }
    assert texts == {"meth", "uri", "uri-lf", "ver", "hdr", "body", "body-lf", "comment"}


def test_builder_requires_parser_evidence() -> None:
    root = haproxy_configuration_txt("3.4").parents[1]
    schema = HaproxySchema(version="3.4")
    schema.keywords["http-check send"] = Keyword(name="http-check send")
    schema.keywords["http-check expect"] = Keyword(name="http-check expect")
    grammars = build_argument_grammars(schema, "3.4", root)
    assert grammars is not None
    assert grammars["http-check send"] == send_grammar()
    schema.keywords.pop("http-check send")
    remaining = build_argument_grammars(schema, "3.4", root)
    assert remaining is not None
    assert "http-check send" not in remaining
    assert "http-check expect" in remaining
