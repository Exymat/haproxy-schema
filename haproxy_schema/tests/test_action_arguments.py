import pytest

from haproxy_schema.action_arguments import action_arguments


def test_legacy_and_current_arguments_agree():
    modern = "set-map(<map-name>) <key fmt> <value fmt>"
    legacy = f"http-request {modern} [ {{ if | unless }} <condition> ]"
    model = action_arguments("set-map", legacy)
    assert model == action_arguments("set-map", modern)
    assert model["parenthesized"]["value_kind"] == "path"
    assert [slot["value_kind"] for slot in model["slots"]] == ["log-format", "log-format"]
    assert model["supports_condition"]


def test_experimental_marker_is_not_an_option():
    model = action_arguments("attach-srv", "attach-srv <srv> [name <expr>] [ EXPERIMENTAL ]")
    assert model["max_args"] == 3
    assert "EXPERIMENTAL" not in model["signature"]


def test_nested_word_and_optional_argument_pairs():
    model = action_arguments("set-status", "set-status <status> [reason <str>]")
    assert (model["min_args"], model["max_args"]) == (1, 3)
    assert model["slots"][1]["requires_value"]
    assert model["slots"][0]["minimum"] == 100
    assert model["slots"][0]["maximum"] == 999
    model = action_arguments("set-timeout", "set-timeout { client | server } { <timeout> | <expr> }")
    assert model["slots"][0]["enum"] == ["client", "server"]
    assert model["slots"][1]["value_kind"] == "generic"


@pytest.mark.parametrize("signature", ["", "other <value>", "demo [a <b>", "demo <value>...", "demo [a | b]", "demo { a <b> | c }"])
def test_unsupported_grammar_does_not_invent_limits(signature):
    assert action_arguments("demo", signature) is None
