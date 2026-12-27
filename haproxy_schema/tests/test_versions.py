from __future__ import annotations

import json

import pytest

from haproxy_schema.hapee_versions import HAPEE_RELEASES
from haproxy_schema.language_data import docs_url
from haproxy_schema.tm_language_schema import grammar_scope_name
from haproxy_schema.versions import (
    ALL_VERSIONS,
    CORE_EXTENSION,
    CORE_VERSIONS,
    EXTRA_EXTENSION,
    EXTRA_VERSIONS,
    extension_for,
    version_tuple,
)

from ._paths import extension_root, schema_repo_root


def test_catalog_splits_core_and_extra_versions() -> None:
    assert not set(CORE_VERSIONS) & set(EXTRA_VERSIONS)
    assert extension_for("3.4r1") == CORE_EXTENSION
    assert extension_for("3.3r1") == EXTRA_EXTENSION
    assert extension_for("3.6-dev") == EXTRA_EXTENSION
    with pytest.raises(ValueError, match="Unknown HAProxy version"):
        extension_for("1.8")


def test_every_version_has_a_pinned_upstream_tag() -> None:
    tags = json.loads((schema_repo_root() / "haproxy-releases.json").read_text(encoding="utf-8"))
    assert set(tags) == set(ALL_VERSIONS)
    for version, tag in tags.items():
        assert tag.startswith(f"v{version}")


def test_version_tuple_reads_every_id_form() -> None:
    assert version_tuple("3.5") == (3, 5)
    assert version_tuple("3.3r1") == (3, 3)
    assert version_tuple("3.6-dev") == (3, 6)


def test_development_docs_use_the_rolling_manual() -> None:
    assert docs_url("3.6-dev", "bind", "4.2") == "https://docs.haproxy.org/dev/configuration.html#4.2-bind"
    assert docs_url("3.5", "bind", "4.2") == "https://docs.haproxy.org/3.5/configuration.html#4.2-bind"


def test_development_grammar_has_its_own_scope() -> None:
    assert grammar_scope_name("3.6-dev") == "source.haproxy.3.6-dev"


def test_pack_manifest_lists_every_extra_artifact() -> None:
    path = extension_root("3.5") / "package.json"
    if not path.is_file():
        pytest.skip("Extra Versions checkout unavailable")
    declared = json.loads(path.read_text(encoding="utf-8"))["haproxyVersionPack"]["versions"]
    hapee = {version for version in HAPEE_RELEASES if extension_for(version) == EXTRA_EXTENSION}
    assert set(declared) == {*EXTRA_VERSIONS, *hapee}
