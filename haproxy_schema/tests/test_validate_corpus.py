from pathlib import Path

import pytest

from haproxy_schema import validate_corpus

from haproxy_schema.validate_corpus import check_version, expected_unknowns
from haproxy_schema.versions import ALL_VERSIONS, CORE_VERSIONS, extension_for

from ._paths import built_schema


def test_missing_profile_is_a_failure(tmp_path: Path) -> None:
    count, errors = check_version(tmp_path, "2.6")
    assert count == 0
    assert errors[0].startswith("missing schema")


def test_optional_keywords_are_limited_to_their_example() -> None:
    assert not expected_unknowns("3.4", "tests/conf/wurfl-example.cfg")
    assert not expected_unknowns("2.6", "examples/acl-content-sw.cfg")
    assert "block" in expected_unknowns("2.5", "examples/acl-content-sw.cfg")


def test_extra_profile_checks_unrelated_errors_even_in_optional_examples(tmp_path: Path) -> None:
    version = "3.3"
    profile = tmp_path / extension_for(version) / "schemas" / built_schema(version).name
    profile.parent.mkdir(parents=True)
    profile.write_text("{}", encoding="utf-8")
    examples = tmp_path / "haproxy_git" / "haproxy-3.3" / "examples"
    examples.mkdir(parents=True)
    (examples / "wurfl-example.cfg").write_text(
        "global\n  wurfl-data-file /tmp/file\n  typo-keyword\n", encoding="utf-8"
    )
    count, errors = check_version(tmp_path, version)
    assert count == 1
    assert len(errors) == 2
    assert errors[0].startswith("no configuration files")
    assert "wurfl-example.cfg:3" in errors[1]
    assert "typo-keyword" in errors[1]


@pytest.mark.parametrize(
    ("args", "expected"),
    [([], CORE_VERSIONS), (["--all"], ALL_VERSIONS), (["--version", "3.2"], ("3.2",))],
)
def test_release_selection_and_failure_status(monkeypatch, capsys, args, expected) -> None:
    seen = []

    def check(parent: Path, version: str) -> tuple[int, list[str]]:
        seen.append(version)
        return 2, ["invalid entry"] if version == "3.3" else []

    monkeypatch.setattr("sys.argv", ["validate_corpus", *args])
    monkeypatch.setattr(validate_corpus, "check_version", check)
    assert validate_corpus.main() == int("3.3" in expected)
    assert tuple(seen) == expected
    assert ("invalid entry" in capsys.readouterr().out) == ("3.3" in expected)
