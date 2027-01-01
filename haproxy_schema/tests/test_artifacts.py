"""Regression checks for the compact editor output and standalone schema."""
import json
import sys

import pytest

from haproxy_schema import artifact_sizes
from haproxy_schema.artifacts import compact_pair, write_artifacts
from haproxy_schema.language_data import GroupItem, HaproxyLanguageData, LanguageKeyword, LanguageKeywordVariant
from haproxy_schema.schema import ArgumentModel, HaproxySchema, Keyword, KeywordVariant, SampleFunction


def test_compact_pair_keeps_overrides_and_standalone_data(tmp_path):
    model = ArgumentModel(min_args=1, max_args=1)
    keyword = Keyword("foo", contexts=["frontend"], argument_model=model, variants=[
        KeywordVariant(contexts=["frontend"], argument_model=model),
        KeywordVariant(contexts=[], argument_model=None),
    ])
    schema = HaproxySchema("3.2", keywords={"foo": keyword}, sample_fetches={
        name: SampleFunction(name, description="café") for name in ("same", "other", "missing")
    })
    language = HaproxyLanguageData("3.2", "", keywords={
        "foo": LanguageKeyword("foo", [], [], "base", "", variants=[
            LanguageKeywordVariant("4.2", [], [], "override", ""),
        ]),
    }, groups={"sample_fetches": [GroupItem("same", "café"), GroupItem("other", "different")]})
    schema_path = tmp_path / "schema.json"
    language_path = tmp_path / "language.json"
    write_artifacts(schema, schema_path, language, language_path, compact=True)
    for path in (schema_path, language_path):
        raw = path.read_bytes()
        assert raw.endswith(b"\n") and raw.count(b"\n") == 1 and b"\r" not in raw
        assert "café".encode() in raw
    packed = json.loads(schema_path.read_bytes())
    assert packed["artifact_format"] == 3
    variants = packed["keywords"]["foo"]["variants"]
    assert "argument_model" not in variants[0] and "contexts" not in variants[0]
    assert variants[1]["argument_model"] is None and variants[1]["contexts"] == []
    assert HaproxySchema.from_json_dict(packed).keywords["foo"] == keyword
    samples = packed["sample_fetches"]
    assert "description" not in samples["same"]
    assert samples["other"]["description"] == samples["missing"]["description"] == "café"
    variant = json.loads(language_path.read_bytes())["keywords"]["foo"]["variants"][0]
    assert set(variant) == {"chapter", "description", "contexts"}
    assert variant["description"] == "override"
    for compact in (True, False):
        write_artifacts(schema, schema_path, None, None, compact=compact)
        assert json.loads(schema_path.read_bytes()) == schema.to_json_dict()
        assert json.loads(schema_path.read_bytes())["sample_fetches"]["same"]["description"] == "café"


def test_rejects_mixed_versions():
    with pytest.raises(ValueError, match="Unsupported artifact format"):
        HaproxySchema.from_json_dict({"artifact_format": 99})
    with pytest.raises(ValueError, match="versions differ"):
        compact_pair({"version": "3.2"}, {"version": "3.2r1"})


def test_artifact_budgets(tmp_path, monkeypatch):
    monkeypatch.setattr(artifact_sizes, "PROFILES", {"demo": ("3.2",)})
    monkeypatch.setattr(sys, "argv", ["sizes", "--root", str(tmp_path), "--check"])
    for directory, kind in (("schemas", "language"), ("schemas", "schema"), ("syntaxes", "tmLanguage")):
        path = tmp_path / "demo" / directory / f"haproxy-3.2.{kind}.json"
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(b"{}\n")
    for limits, result in [((9, 100), 0), ((8, 100), 1), ((9, 1), 1)]:
        monkeypatch.setattr(artifact_sizes, "BUDGETS", {"demo": limits})
        assert artifact_sizes.main() == result
    sys.argv.pop()
    assert artifact_sizes.main() == 0
    path.unlink()
    with pytest.raises(FileNotFoundError):
        artifact_sizes.main()
