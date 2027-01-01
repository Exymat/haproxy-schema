"""Integration tests that must pass for every supported HAProxy version."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from haproxy_schema.coverage import build_coverage_report
from haproxy_schema.doc_layout import detect_doc_layout
from haproxy_schema.doc_parser import parse_configuration
from haproxy_schema.dkall_parser import parse_dkall
from haproxy_schema.language_data import build_language_data
from haproxy_schema.line_layout import prefix_subcommands
from haproxy_schema.merge import merge_schema
from haproxy_schema.schema import HaproxySchema
from haproxy_schema.versions import version_tuple

from ._paths import (
    LEGACY_DOC_VERSIONS,
    MODERN_DOC_VERSIONS,
    SUPPORTED_VERSIONS,
    built_schema,
    dkall_dump,
    haproxy_configuration_txt,
    schema_repo_root,
)


def _require_sources(version: str) -> tuple[Path, Path]:
    doc_path = haproxy_configuration_txt(version)
    dkall_path = dkall_dump(version)
    if not doc_path.is_file():
        pytest.skip(f"missing HAProxy doc source: {doc_path}")
    if not dkall_path.is_file():
        pytest.skip(f"missing dkall source: {dkall_path}")
    return doc_path, dkall_path


def _load_built_schema(version: str) -> dict:
    schema_path = built_schema(version)
    if not schema_path.is_file():
        pytest.skip(f"schema not built: {schema_path}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_parse_configuration(version: str) -> None:
    doc_path, _ = _require_sources(version)
    result = parse_configuration(doc_path)
    assert result.keyword_docs
    assert result.signatures
    assert result.matrix_keywords
    assert result.proxy_keywords


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_doc_layout_matches_release(version: str) -> None:
    doc_path, _ = _require_sources(version)
    lines = doc_path.read_text(encoding="utf-8", errors="replace").splitlines()
    layout = detect_doc_layout(lines)
    if version in LEGACY_DOC_VERSIONS:
        assert layout.actions == "legacy"
        assert layout.standalone == "chapter3"
    elif version in MODERN_DOC_VERSIONS:
        assert layout.actions == "modern"
        if version_tuple(version) >= (3, 2):
            assert layout.standalone == "chapter12"
        else:
            assert layout.standalone == "chapter3"


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_merge_schema(version: str) -> None:
    doc_path, dkall_path = _require_sources(version)
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    schema = merge_schema(version, doc, dkall, dkall_package_dir=dkall_path.parent)
    assert schema.version == version
    assert schema.keywords
    assert schema.sections
    assert schema.statement_rules
    assert schema.keyword_groups.get("http_request_actions")
    assert schema.keyword_groups.get("bind_options") is not None
    assert schema.line_layout.get("prefix_families")
    if version_tuple(version) >= (2, 6):
        assert "httpclient.ssl.verify" in schema.sections["global"].keywords
        assert schema.keywords["httpclient.ssl.verify"].sections == ["global"]
    else:
        assert "httpclient.ssl.verify" not in schema.keywords
    assert "51degrees-cache-size" in doc.global_keywords
    assert "51degrees-cache-size" not in schema.keywords
    assert "module-load" not in schema.keywords
    assert "module-path" not in schema.keywords
    assert "module-load" not in schema.sections["global"].keywords
    assert "module-path" not in schema.sections["global"].keywords


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_build_language_data(version: str) -> None:
    doc_path, dkall_path = _require_sources(version)
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    actions = doc.action_reference or {}
    language = build_language_data(version, doc, dkall, actions)
    assert language.version == version
    assert language.keywords
    assert language.groups.get("http_request_actions")
    assert language.groups.get("options") is not None


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_coverage_report(version: str) -> None:
    doc_path, dkall_path = _require_sources(version)
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    schema = merge_schema(version, doc, dkall, dkall_package_dir=dkall_path.parent)
    report = build_coverage_report(version, doc, dkall, schema)
    payload = report.to_dict()
    assert payload["version"] == version
    assert isinstance(payload["doc_only_keywords"], list)
    assert isinstance(payload["dkall_only_keywords"], list)


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_built_schema_has_core_invariants(version: str) -> None:
    doc_path, dkall_path = _require_sources(version)
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    schema = merge_schema(version, doc, dkall, dkall_package_dir=dkall_path.parent)

    kinds = {rule.kind for rule in schema.statement_rules}
    assert "option" in kinds
    assert "bind" in kinds
    assert "http-request" in kinds

    by_keyword = {rule.keyword: rule for rule in schema.statement_rules}
    assert by_keyword["use_backend"].reference_kind == "proxy-section"
    assert by_keyword["use_backend"].match_tokens == ["use_backend"]
    assert by_keyword["use_backend"].minimum_token_index == 1
    assert by_keyword["server"].definition_kind == "server"
    assert by_keyword["server"].match_tokens == ["server"]
    assert by_keyword["server"].minimum_token_index == 3
    assert len(schema.sample_fetches) > 20
    assert len(schema.sample_converters) > 10
    models = schema.validation_rules["action_arguments"]
    header = models["set-header"]
    assert header["min_args"] == header["max_args"] == 2
    assert [s["value_kind"] for s in header["slots"]] == ["header-name", "log-format"]
    assert models["set-var"]["parenthesized"]["value_kind"] == "variable-name"
    assert models["set-var"]["slots"][0]["value_kind"] == "sample-expression"
    for action, model in models.items():
        assert model["signature"].startswith(action)
        assert model["min_args"] == sum(not s.get("optional") for s in model["slots"])
        assert model["max_args"] == len(model["slots"])
    assert schema.keywords["timeout client"].argument_model.slots[0]["value_kind"] == "duration"
    # 3.1 switched from atol to parse_size_err and started documenting <size>.
    expected = "size" if version_tuple(version) >= (3, 1) else "integer"
    assert schema.keywords["tune.bufsize"].argument_model.slots[0]["value_kind"] == expected
    poll = schema.keywords["tune.maxpollevents"].argument_model.slots[0]
    release = version_tuple(version)
    assert poll.get("maximum") == (1000000 if release == (2, 8) or release >= (3, 0) else None)
    if release >= (2, 8):
        counters = schema.keywords["tune.stick-counters"].argument_model.slots[0]
        assert counters["minimum"] == 0
        assert counters.get("maximum") == (100 if release >= (3, 3) else None)
    fetches, converters = schema.sample_fetches, schema.sample_converters
    columns = schema.semantic_groups["sample_checkpoints"]
    assert len(columns) == len(dkall.sample_checkpoint_labels)
    assert all(len(fetch.contexts) == len(columns) for fetch in fetches.values())
    for phase in ("FE_HRQ_HDR", "BE_HRQ_HDR"):
        assert fetches["path"].contexts[columns.index(phase)]
        assert not fetches["status"].contexts[columns.index(phase)]
    for phase in ("FE_HRS_HDR", "BE_HRS_HDR"):
        assert fetches["status"].contexts[columns.index(phase)]
        assert not fetches["path"].contexts[columns.index(phase)]
    refs = schema.symbols["sample_fetch_references"]
    conv_refs = schema.symbols["sample_converter_references"]
    assert refs["nbsrv"]["proxy_capability"] == "backend"
    assert refs["fe_conn"]["proxy_capability"] == "frontend"
    assert refs["srv_is_up"]["qualification"] == "backend/server"
    assert refs["sc_http_req_rate"]["argument_index"] == 1
    assert conv_refs["table_http_req_rate"]["qualification"] == "peers/table"
    assert "nbsrv" not in conv_refs
    if "sc_get_gpc" in fetches:
        assert refs["sc_get_gpc"]["argument_index"] == 2
        assert conv_refs["table_gpc"]["argument_index"] == 1
    assert (converters["length"].in_type, converters["length"].out_type) == ("str", "sint")
    assert (converters["hex"].in_type, converters["hex"].out_type) == ("bin", "str")
    rate = converters["table_http_req_rate"]
    assert (rate.in_type, rate.out_type) == ("any", "sint")
    for name in ("nbsrv", "fe_conn", "src_http_req_rate", "str", "req.hdr"):
        assert fetches[name].min_args == 0, name
    for name in ("json", "url_enc", "concat", "table_http_req_rate"):
        assert converters[name].min_args == 0, name
    for name in ("http_auth", "srv_is_up", "sc_http_req_rate"):
        assert fetches[name].min_args == 1, name
    assert fetches["req.payload"].min_args == fetches["payload_lv"].min_args == 2
    assert converters["ipmask"].min_args == converters["map_str"].min_args == 1
    assert converters["regsub"].min_args == 2
    assert converters["regsub"].max_args == 3
    if "table_gpc" in converters:
        assert converters["table_gpc"].min_args == 2
        assert fetches["sc_get_gpc"].min_args == 2
    for samples, key in ((fetches, "fetch_min_args"), (converters, "converter_min_args")):
        for name, sample in samples.items():
            assert 0 <= sample.min_args <= sample.max_args == len(sample.args), name
        assert schema.validation_rules[key] == {
            name: sample.min_args for name, sample in samples.items() if sample.min_args
        }
    assert any(pattern.reference_kind == "resolvers" for pattern in schema.reference_patterns)

    layout = schema.line_layout
    keywords = list(schema.keywords.keys())
    assert layout["stats_socket_levels"] == ["admin", "operator", "user"]
    assert layout["tcp_request_phases"] == prefix_subcommands(keywords, "tcp-request")
    assert layout["tcp_response_phases"] == prefix_subcommands(keywords, "tcp-response")


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_checked_in_schema_artifact_invariants(version: str) -> None:
    schema_dict = _load_built_schema(version)
    layout = schema_dict.get("line_layout")
    assert layout and layout.get("prefix_families")
    options = schema_dict["keyword_groups"].get("options", [])
    with_value = schema_dict["keyword_groups"].get("options_with_value", [])
    assert set(with_value).issubset(set(options))
    assert schema_dict.get("reference_patterns")


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_audit_snapshot_artifacts_exist(version: str) -> None:
    root = schema_repo_root() / "haproxy_schema"
    for name in (f"doc-parse-audit-{version}.json", f"schema-fidelity-audit-{version}.json"):
        path = root / name
        assert path.is_file(), f"missing audit snapshot: {path}"
        json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_legacy_action_reference_when_expected(version: str) -> None:
    doc_path, _ = _require_sources(version)
    doc = parse_configuration(doc_path)
    if version in LEGACY_DOC_VERSIONS:
        assert doc.action_reference
        assert doc.action_matrix.get("http_request_actions")
        assert len(doc.action_matrix["http_request_actions"]) >= 20
    else:
        assert doc.action_reference
        assert "accept" in doc.action_reference or "deny" in doc.action_reference


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_schema_roundtrip(version: str) -> None:
    doc_path, dkall_path = _require_sources(version)
    doc = parse_configuration(doc_path)
    dkall = parse_dkall(dkall_path)
    schema = merge_schema(version, doc, dkall, dkall_package_dir=dkall_path.parent)
    restored = HaproxySchema.from_json_dict(json.loads(schema.to_json()))
    assert restored.version == version
    assert restored.keywords.keys() == schema.keywords.keys()
    assert restored.sample_fetches == schema.sample_fetches
    assert restored.sample_converters == schema.sample_converters
