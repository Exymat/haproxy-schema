"""Parsing introduced for releases that changed the manual or the config parser."""

from __future__ import annotations

from pathlib import Path

import pytest

from haproxy_schema.dkall_parser import DkallParseResult, parse_dkall
from haproxy_schema.doc_parser import DocParseResult, parse_configuration
from haproxy_schema.http_hardening_docs import parse_http_hardening_checks
from haproxy_schema.logformat_doc_parser import parse_logformat_reference
from haproxy_schema.merge import merge_schema
from haproxy_schema.removed_keywords import extract_removed_keywords
from haproxy_schema.schema import HaproxySchema
from haproxy_schema.source_metadata_extractors import (
    extract_cookie_modes,
    extract_http_send_name_header_rule,
)
from haproxy_schema.undocumented_options import supplement_undocumented_options

from ._paths import dkall_dump, haproxy_configuration_txt

HARDENING_VERSIONS = ("3.5", "3.6-dev")

HARDENING_DOC = """12.10. HTTP hardening
---------------------
Introduction.

  Supported http-hardening checks and descriptions:

  - all
        Covers every check.

  - reject-lowercase-method (inbound request)
        Rejects lowercase methods.
        Second line.

  Trailing prose is not part of the last check.
""".splitlines()


def _schema(version: str) -> HaproxySchema:
    doc_path, dkall_path = haproxy_configuration_txt(version), dkall_dump(version)
    if not doc_path.is_file() or not dkall_path.is_file():
        pytest.skip(f"missing HAProxy {version} sources")
    return merge_schema(
        version, parse_configuration(doc_path), parse_dkall(dkall_path), dkall_package_dir=dkall_path.parent
    )


def test_http_hardening_checks_are_read_from_the_bullet_list() -> None:
    checks = parse_http_hardening_checks(HARDENING_DOC, 0, len(HARDENING_DOC), "12.10")
    assert list(checks) == ["all", "reject-lowercase-method"]
    variant = checks["reject-lowercase-method"].variants[0]
    assert variant.chapter == "12.10"
    assert variant.signatures == ["reject-lowercase-method { on | off }"]
    assert variant.description == (
        "Applies to: inbound request.\n\nRejects lowercase methods.\nSecond line."
    )
    assert [value.name for value in variant.arguments[0].values] == ["on", "off"]


def test_http_hardening_chapter_without_checks_is_an_error() -> None:
    with pytest.raises(ValueError, match="no http-hardening check list"):
        parse_http_hardening_checks(["12.10. HTTP hardening"], 0, 1, "12.10")


@pytest.mark.parametrize("version", HARDENING_VERSIONS)
def test_every_registered_hardening_check_is_documented(version: str) -> None:
    schema = _schema(version)
    checks = schema.sections["http-hardening"].keywords
    assert set(parse_dkall(dkall_dump(version)).section_keywords["http-hardening"]) <= set(checks)
    for check in checks:
        assert "doc" in schema.keywords[check].sources, check
    assert schema.symbols["section_definition_kinds"]["http-hardening"] == "http-hardening"


def test_http_hardening_metadata_is_absent_before_3_5() -> None:
    symbols = _schema("3.4").symbols
    assert "http-hardening" not in symbols["named_sections"]
    assert "http-hardening" not in symbols["symbol_kind_labels"]


def test_removed_keywords_are_read_from_parser_registrations(tmp_path: Path) -> None:
    assert extract_removed_keywords(None) == frozenset()
    assert extract_removed_keywords(tmp_path) == frozenset()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "cfgparse-listen.c").write_text(
        '{ CFG_LISTEN, "reqadd", proxy_parse_removed_kw },\n{ CFG_LISTEN, "acl", proxy_parse_acl },\n',
        encoding="utf-8",
    )
    assert extract_removed_keywords(tmp_path) == {"reqadd"}


@pytest.mark.parametrize("version", HARDENING_VERSIONS)
def test_removed_and_subcommand_only_keywords_are_not_accepted(version: str) -> None:
    schema = _schema(version)
    for keyword in ("reqadd", "appsession", "dispatch", "capture", "monitor", "master-worker"):
        assert keyword not in schema.keywords, keyword
    # "usesrc" stays valid after "source" on a server line only.
    assert not schema.keywords["usesrc"].sections
    assert "usesrc" in schema.keyword_groups["server_options_with_value"]
    # "transparent" stays valid on a bind line only.
    assert not schema.keywords["transparent"].sections
    assert "transparent" in schema.keyword_groups["bind_options"]
    assert "transparent" not in schema.keyword_groups["options"]
    for keyword in ("capture cookie", "monitor fail", "stick-table type", "master-worker no-exit-on-failure"):
        assert keyword in schema.keywords, keyword


def test_documented_keyword_survives_the_rejected_list() -> None:
    doc = DocParseResult(global_keywords={"master-worker"}, signatures={"master-worker": ["master-worker"]})
    dkall = DkallParseResult(section_keywords={"global": {"master-worker"}})
    assert "master-worker" in merge_schema("3.4", doc, dkall).sections["global"].keywords


def test_metadata_is_read_from_per_keyword_parsers(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "cfgparse-listen.c").write_text(
        """
static int proxy_parse_be_opts(char **args) {
  if (strcasecmp(args[1], "host") == 0) { return -1; }
}
static int proxy_parse_redirect(char **args) {
  if (strcasecmp(args[1], "or") == 0) { return -1; }
}
static int proxy_parse_cookie(char **args) {
  if (strcmp(args[cur_arg], "insert") == 0) { }
}
""",
        encoding="utf-8",
    )
    assert extract_cookie_modes(tmp_path)[0] == ["insert"]
    assert extract_http_send_name_header_rule(tmp_path, "3.5")[0] == {
        "forbidden_first_arg_by_min_version": {"3.5": ["host"]}
    }


@pytest.mark.parametrize(
    ("version", "chapter"),
    [("2.4", "8.2.4"), *[(f"2.{minor}", "8.2.6") for minor in range(5, 9)]],
)
def test_compact_logformat_table_yields_every_alias(version: str, chapter: str) -> None:
    path = haproxy_configuration_txt(version)
    if not path.is_file():
        pytest.skip(f"missing HAProxy {version} manual")
    reference = parse_logformat_reference(path)
    assert reference.chapter == chapter
    assert len(reference.aliases) == 64
    assert {"%ci", "%cp", "%ST", "%tsc", "%r"} <= set(reference.aliases)
    assert reference.aliases["%ci"].field_name.startswith("client_ip")
    assert reference.aliases["%ST"].field_name == "status_code"
    assert reference.aliases["%tsc"].field_name == "termination_state with cookie status"
    assert reference.aliases["%HM"].restrictions == "H"
    assert {"Q", "E"} <= set(reference.flags)


def test_logformat_chapter_missing(tmp_path: Path) -> None:
    path = tmp_path / "configuration.txt"
    path.write_text("8.2.4. HTTPS log format\n-----------------------\n", encoding="utf-8")
    assert parse_logformat_reference(path).aliases == {}


@pytest.mark.parametrize("version", ["2.4", "2.4r1"])
def test_options_that_2_4_accepts_without_documenting_them_are_deprecated(version: str) -> None:
    doc = DocParseResult()
    supplement_undocumented_options(version, doc)
    for keyword in ("option forceclose", "option http-tunnel"):
        assert doc.signatures[keyword] == [f"{keyword} (deprecated)"]
        assert all(keyword in doc.matrix_keywords[name] for name in ("defaults", "frontend", "listen", "backend"))
        assert keyword in doc.no_prefix_keywords


def test_later_releases_do_not_get_the_options_they_reject() -> None:
    doc = DocParseResult()
    supplement_undocumented_options("2.5", doc)
    assert not doc.signatures
