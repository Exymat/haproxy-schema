import json

import pytest

from haproxy_schema.__main__ import main
from haproxy_schema.lifecycle_catalog import first_observations, removal_table
from haproxy_schema.release_diff import compare_profiles
from haproxy_schema.versions import version_tuple
from ._paths import built_schema, SUPPORTED_VERSIONS, HAPEE_VERSIONS


def test_observations_exclude_gaps_and_initial_snapshot():
    versions = {
        "3.2": {"keywords": {"always", "new", "gap"}},
        "3.0": {"keywords": {"always"}},
        "3.1": {"keywords": {"always", "new", "gap"}},
        "3.3": {"keywords": {"always", "new"}},
    }
    assert first_observations(versions) == {"keywords": {"new": "3.1"}}


def test_removal_table_fails_closed():
    with pytest.raises(ValueError):
        removal_table("not the parser")
    assert removal_table('removed_kw_list[] = {{"foo", "2.5", "Use bar."}, {"baz","3.1",NULL}};') == {
        "foo": {"removed_since": "2.5", "message": "Use bar."}, "baz": {"removed_since": "3.1"},
    }


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS + HAPEE_VERSIONS)
def test_generated_lifecycle(version):
    path = built_schema(version)
    if not path.is_file():
        pytest.skip("missing generated profile")
    data = json.loads(path.read_bytes())
    groups = data["validation_rules"]["lifecycle"]
    keywords = groups["keywords"]
    assert keywords["bind-process"]["removed_since"] == "2.7"
    assert keywords["reqrep"]["removed_since"] == "2.1"
    assert "replacement" not in keywords["reqrep"]
    assert keywords["clitimeout"]["replacement"] == {"keyword": "timeout client", "preserve_arguments": True}
    assert groups["http_request_actions"]["normalize-uri"]["required_flags"] == ["expose-experimental-directives"]
    assert keywords["tune.stick-counters"]["introduced_since"] == "2.8"
    if version_tuple(version) == (3, 3):
        assert keywords["shm-stats-file"]["required_flags"]
    if version_tuple(version) >= (3, 4):
        assert "required_flags" not in keywords["shm-stats-file"]
    if version_tuple(version) <= (3, 4):
        assert keywords["module-load"]["enterprise_only"]
    for items in groups.values():
        for info in items.values():
            if "first_seen" in info:
                assert version_tuple(info["first_seen"]) > version_tuple(version)
                assert "removed_since" not in info


def test_diff_cli_and_cross_edition(tmp_path, capsys):
    if not all(built_schema(v).exists() for v in ("3.2", "3.4", "3.4r1")):
        pytest.skip("missing profiles")
    root = built_schema("3.4").parents[2]
    args = ["diff", "--root", str(root), "--from", "3.2", "--to", "3.4"]
    assert main(args) == 0
    assert "bind_options  ktls" in capsys.readouterr().out
    out = tmp_path / "diff.json"
    assert main([*args, "--json", "--out", str(out)]) == 0
    changes = json.loads(out.read_bytes())["changes"]
    assert any("signatures" in item.get("fields", {}) for item in changes)
    assert compare_profiles(root, "3.4", "3.4") == []
    assert any(item["name"] == "module-load" for item in compare_profiles(root, "3.4", "3.4r1"))
    with pytest.raises(SystemExit):
        main(["diff", "--from", "3.2", "--to", "3.4", "--root", str(tmp_path)])


def test_diff_distinguishes_confirmed_removals_from_absent_entries(capsys):
    if not all(built_schema(v).exists() for v in ("2.6", "2.8")):
        pytest.skip("missing profiles")
    root = built_schema("2.8").parents[2]
    assert main(["diff", "--root", str(root), "--from", "2.6", "--to", "2.8"]) == 0
    report = capsys.readouterr().out
    assert "removed keywords  bind-process (since 2.7)" in report
    assert "removed bind_options  process (since 2.7) Use thread instead." in report
    assert "absent  keywords  stats bind-process" in report
    assert "added   keywords  tune.stick-counters" in report
