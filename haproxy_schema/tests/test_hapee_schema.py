from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from haproxy_schema.hapee_versions import HAPEE_OSS_BASES, HAPEE_RELEASES

from ._paths import HAPEE_VERSIONS, built_schema, hapee_language, hapee_schema, schema_repo_root


import pytest


def _load_json_artifact(path: Path, kind: str) -> dict[str, Any]:
    if not path.is_file():
        pytest.skip(f"missing {kind}: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("oss_base", HAPEE_OSS_BASES)
def test_checked_in_hapee_schema_includes_module_keywords(oss_base: str) -> None:
    release = HAPEE_RELEASES[f"{oss_base}r1"]
    schema_path = hapee_schema(release.version)
    schema = _load_json_artifact(schema_path, "HAPEE schema artifact")
    assert schema["version"] == release.version
    assert "module-load" in schema["keywords"]
    assert "module-path" in schema["keywords"]
    assert "module-load" in schema["sections"]["global"]["keywords"]
    assert "module-path" in schema["sections"]["global"]["keywords"]
    oss_path = built_schema(oss_base)
    oss = _load_json_artifact(oss_path, "OSS schema")
    assert "module-load" not in oss["keywords"]
    assert "module-path" not in oss["keywords"]
    for name in ("wurfl-data-file", "51degrees-data-file", "saml-sso-load"):
        if name in schema["keywords"]:
            assert name not in oss["keywords"]
    assert set(oss["keywords"]) <= set(schema["keywords"])
    for section, item in oss["sections"].items():
        assert set(item["keywords"]) <= set(schema["sections"][section]["keywords"]), section
    for group, names in oss["keyword_groups"].items():
        assert set(names) <= set(schema["keyword_groups"].get(group, [])), group
    for group in ("sample_fetches", "sample_converters"):
        assert set(oss[group]) <= set(schema[group])
        assert all(name == name.strip() and not any(char.isspace() for char in name) for name in schema[group])
        for name, sample in oss[group].items():
            for key in ("in_type", "out_type", "min_args", "max_args"):
                assert schema[group][name][key] == sample[key], (name, key)
    assert schema["sample_fetches"]["51d.all"]["min_args"] == 1
    assert schema["validation_rules"]["converter_min_args"]["51d.single"] == 1
    # 2.4 still registers set-cookie in the dump. Later versions get the
    # placeholder from the manual, sometimes followed by "(deprecated)".
    cookie = schema["sample_fetches"]["set-cookie"]
    assert cookie["min_args"] == 0
    assert cookie["args"] == (["string"] if "set-cookie" in oss["sample_fetches"] else ["<name>"])


def test_hapee_3_2r1_preserves_oss_has_ctl_converter() -> None:
    schema_path = hapee_schema("3.2r1")
    schema = _load_json_artifact(schema_path, "HAPEE schema artifact")
    converters = schema.get("sample_converters") or {}
    groups = (schema.get("keyword_groups") or {}).get("sample_converters") or []
    assert "has_ctl" in converters
    assert "has_ctl" in groups
    oss_path = built_schema("3.2")
    oss = _load_json_artifact(oss_path, "OSS schema")
    # The latest OSS 3.2 releases include this former Enterprise-only converter.
    assert "has_ctl" in oss["sample_converters"]
    assert "has_ctl" in oss["keyword_groups"]["sample_converters"]


def test_hapee_3_2r1_includes_optional_module_overlays() -> None:
    schema = _load_json_artifact(hapee_schema("3.2r1"), "HAPEE schema artifact")
    assert "udp-lb" in schema["sections"]
    assert "dgram-bind" in schema["sections"]["udp-lb"]["keywords"]
    assert "oidc-sso" in schema["sections"]
    assert "client-id" in schema["sections"]["oidc-sso"]["keywords"]
    assert "oidc-sso" in schema["keyword_groups"]["http_request_actions"]
    assert "oidc-sso" in schema["keyword_groups"]["http_response_actions"]
    assert "saml-sso" in schema["keyword_groups"]["http_after_response_actions"]
    assert "saml-sso-load" in schema["sections"]["global"]["keywords"]
    assert "captcha" in schema["sections"]
    assert "on-error" in schema["sections"]["captcha"]["keywords"]
    assert "botmgmt-profile" in schema["sections"]
    assert "botmgmt-evaluate" in schema["keyword_groups"]["http_request_actions"]
    assert "waf-profile" in schema["sections"]
    assert "waf-evaluate" in schema["keyword_groups"]["http_request_actions"]
    assert "rhi-bgp" in schema["sections"]
    assert "rhi-announce" in schema["sections"]["rhi-bgp"]["keywords"]
    assert {"htmldom", "botmgmt", "waf"} <= set(schema["keyword_groups"]["filters"])


def test_hapee_artifacts_preserve_optional_module_release_boundaries() -> None:
    old = _load_json_artifact(hapee_schema("2.8r1"), "HAPEE schema artifact")
    assert "saml-sso-load" not in old["sections"]["global"]["keywords"]
    assert "captcha" not in old["sections"]
    assert "botmgmt-profile" not in old["sections"]

    schema = _load_json_artifact(hapee_schema("3.0r1"), "HAPEE schema artifact")
    assert "saml-sso-load" in schema["sections"]["global"]["keywords"]
    assert "saml-sso" in schema["keyword_groups"]["http_request_actions"]
    assert "captcha" in schema["sections"]
    assert "site-key" in schema["sections"]["captcha"]["keywords"]
    assert "botmgmt-profile" in schema["sections"]
    assert "botmgmt" in schema["keyword_groups"]["filters"]
    assert "waf-profile" not in schema["sections"]
    assert "rhi-bgp" not in schema["sections"]


@pytest.mark.parametrize(
    ("release", "present", "absent"),
    [
        ("2.4r1", set(), {"udp-lb", "captcha", "botmgmt-profile", "waf-profile", "oidc-sso", "rhi-bgp"}),
        ("2.5r1", set(), {"udp-lb", "captcha", "botmgmt-profile", "waf-profile", "oidc-sso", "rhi-bgp"}),
        ("2.7r1", set(), {"udp-lb", "captcha", "botmgmt-profile", "waf-profile", "oidc-sso", "rhi-bgp"}),
        ("2.9r1", {"udp-lb"}, {"captcha", "botmgmt-profile", "waf-profile", "oidc-sso", "rhi-bgp"}),
        ("3.1r1", {"udp-lb", "captcha", "botmgmt-profile"}, {"waf-profile", "oidc-sso", "rhi-bgp"}),
        (
            "3.3r1",
            {"udp-lb", "captcha", "botmgmt-profile", "waf-profile", "oidc-sso", "rhi-bgp"},
            set(),
        ),
    ],
)
def test_extra_hapee_releases_follow_the_module_boundaries(
    release: str, present: set[str], absent: set[str]
) -> None:
    sections = set(_load_json_artifact(hapee_schema(release), "HAPEE schema artifact")["sections"])
    assert present <= sections
    assert not absent & sections


def test_hapee_3_4r1_includes_module_keywords_omitted_from_the_core_manual() -> None:
    schema = _load_json_artifact(hapee_schema("3.4r1"), "HAPEE schema artifact")
    language = _load_json_artifact(hapee_language("3.4r1"), "HAPEE language artifact")
    fixture = json.loads(
        (schema_repo_root() / "haproxy_schema" / "hapee-module-keywords-3.4r1.json").read_text(
            encoding="utf-8"
        )
    )
    assert fixture["version"] == "3.4r1"
    for action in fixture["http_request_actions"]:
        assert action in schema["keyword_groups"]["http_request_actions"]
    for action in fixture["http_response_actions"]:
        assert action in schema["keyword_groups"]["http_response_actions"]
    for name in fixture["filters"]:
        assert name in schema["keyword_groups"]["filters"]
    for section in ("global", "udp-lb", "waf-profile", "waf-global", "captcha", "crt-store"):
        assert set(fixture[section]) <= set(schema["sections"][section]["keywords"])
    for fetch in fixture["sample_fetches"]:
        assert fetch in schema["sample_fetches"]
    htmldom = next(item for item in language["groups"]["filters"] if item["name"] == "htmldom")
    assert "mode relaxed|strict" in htmldom["signature"]
    assert htmldom["description"]


@pytest.mark.parametrize("release", HAPEE_VERSIONS)
def test_checked_in_hapee_coverage_reports_exist(release: str) -> None:
    path = schema_repo_root() / "haproxy_schema" / f"coverage-{release}.json"
    report = _load_json_artifact(path, "HAPEE coverage report")
    assert report["version"] == release
    assert report["hapee_doc_only_keywords"]
    assert report["keywords_without_argument_model"] is not None


def test_hapee_3_4r1_language_uses_enterprise_docs_url() -> None:
    language_path = hapee_language("3.4r1")
    language = _load_json_artifact(language_path, "HAPEE language artifact")
    assert language["version"] == "3.4r1"
    assert language["docsBaseUrl"].startswith(
        "https://www.haproxy.com/documentation/haproxy-configuration-manual/3-4r1"
    )
    module_load = language["keywords"]["module-load"]
    assert "3.5-module-load" in module_load["docsUrl"]


def test_hapee_language_uses_enterprise_docs_url() -> None:
    language_path = hapee_language("3.2r1")
    language = _load_json_artifact(language_path, "HAPEE language artifact")
    assert language["version"] == "3.2r1"
    assert language["docsBaseUrl"].startswith(
        "https://www.haproxy.com/documentation/haproxy-configuration-manual/3-2r1"
    )
    module_load = language["keywords"]["module-load"]
    assert "3.5-module-load" in module_load["docsUrl"]
    converters = {item["name"] for item in language["groups"]["sample_converters"]}
    assert "has_ctl" in converters
    stick_values = {
        value["name"]
        for param in language["keywords"]["stick-table type"]["arguments"]
        for value in param["values"]
    }
    assert {"ip", "ipv4", "ipv6"} <= stick_values
