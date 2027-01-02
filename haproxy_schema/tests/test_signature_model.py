from haproxy_schema.signature_model import (
    _patch_argument_model,
    build_argument_model,
    parse_signature_model,
)


def test_filter_parameters_and_order_expressions_are_variadic() -> None:
    for name, signature, minimum in [
        ("filter-config", "filter-config <class> [id <id>] [enabled] [<parameters>]", 1),
        ("filter-sequence", "filter-sequence {global|request|response} <instance>:before(<entity>) [<instance>:after(<entity>) ...]", 2),
    ]:
        model = build_argument_model(name, [signature])
        assert model is not None
        _patch_argument_model(name, model)
        assert model.min_args == minimum
        assert model.max_args is None
        assert model.slots[-1].variadic
        if name == "filter-sequence":
            assert len(model.slots) == 2
            assert set(model.slots[0].enum) == {"global", "request", "response"}


def test_mode_single_enum_argument() -> None:
    model = build_argument_model("mode", ["mode { tcp|http|log }"])
    assert model is not None
    assert model.min_args == 1
    assert model.max_args == 1
    assert set(model.slots[0].enum) == {"http", "log", "tcp"}


def test_daemon_zero_arguments() -> None:
    model = parse_signature_model("daemon", "daemon")
    assert model is not None
    assert model.min_args == 0
    assert model.max_args == 0
    assert model.slots == []


def test_maxconn_one_placeholder() -> None:
    model = build_argument_model("maxconn", ["maxconn <number>", "maxconn <conns>"])
    assert model is not None
    assert model.min_args == 1
    assert model.max_args == 1


def test_bind_is_variadic() -> None:
    model = build_argument_model("bind", ["bind <addr> [param*]"])
    assert model is not None
    assert model.max_args is None
    assert any(slot.variadic for slot in model.slots)


def test_optional_enum_slot() -> None:
    model = parse_signature_model("http-reuse { never | safe | aggressive | always }", "http-reuse")
    assert model is not None
    assert model.max_args == 1
    assert "never" in model.slots[0].enum


def test_trailing_ellipsis_makes_variadic() -> None:
    model = build_argument_model(
        "ssl-default-bind-options",
        ["ssl-default-bind-options [<option>]..."],
    )
    assert model is not None
    assert model.max_args is None
    assert model.slots[-1].variadic


def test_compression_algo_variadic() -> None:
    model = build_argument_model("compression algo", ["compression algo <algorithm> ..."])
    assert model is not None
    assert model.max_args is None


def test_trace_args_ellipsis() -> None:
    model = build_argument_model("trace", ["trace <source> <args...>"])
    assert model is not None
    assert model.max_args is None


def test_optional_bracket_args_ellipsis_is_variadic() -> None:
    model = build_argument_model(
        "stick-table type",
        ["stick-table type <type> size <size> [expire <expire>] [args...]"],
    )
    assert model is not None
    assert model.max_args is None
    assert model.slots[-1].variadic is True
    assert model.slots[-1].enum == []


def test_optional_pipe_enum_in_brackets_splits_alternatives() -> None:
    model = build_argument_model("ssl-server-verify", ["ssl-server-verify [none|required]"])
    assert model is not None
    assert model.max_args == 1
    assert set(model.slots[0].enum) == {"none", "required"}


def test_userlist_user_password_alternatives_split_with_value_slot() -> None:
    model = build_argument_model(
        "user",
        ["user <username> [password|insecure-password <password>] [groups <group>,<group>,(...)]"],
    )
    assert model is not None
    assert set(model.slots[1].enum) == {"password", "insecure-password"}
    assert model.slots[2].optional is True
    assert model.slots[2].enum == []


def test_optional_literal_in_brackets_becomes_enum() -> None:
    model = build_argument_model(
        "balance url_param",
        ["balance url_param <param> [check_post]"],
    )
    assert model is not None
    _patch_argument_model("balance url_param", model)
    assert model.min_args == 1
    assert model.max_args is None
    assert model.slots[1].optional is True
    assert model.slots[1].enum == ["check_post"]
    assert model.slots[2].optional is True
    assert model.slots[2].variadic is True


def test_log_signature_includes_facility_tail() -> None:
    signature = (
        "log <target> [len <length>] [format <format>] [sample <ranges>:<sample_size>] "
        "[profile <prof>] <facility> [<level> [<minlevel>]]"
    )
    model = build_argument_model("log", [signature])
    assert model is not None
    assert model.min_args == 2
    assert any(slot.value_kind == "generic" and not slot.enum for slot in model.slots)


def test_doc_enum_enrichment_does_not_pollute_trailing_literal_enum() -> None:
    model = parse_signature_model("balance url_param <param> [check_post]", "balance url_param")
    assert model is not None
    # Simulate attach_argument_models enrichment behavior.
    from haproxy_schema.signature_model import _enrich_slots_from_doc_enums

    _enrich_slots_from_doc_enums(model, ["roundrobin", "leastconn"])
    assert model.slots[0].enum == []
    assert model.slots[1].enum == ["check_post"]


def test_doc_enum_force_fills_empty_type_slot_before_trailing_literals() -> None:
    model = parse_signature_model(
        "stick-table type <type> size <size> [expire <expire>] [args...]",
        "stick-table type",
    )
    assert model is not None
    from haproxy_schema.signature_model import _enrich_slots_from_doc_enums

    _enrich_slots_from_doc_enums(model, ["ip", "ipv4"], force=True)
    assert set(model.slots[0].enum) == {"ip", "ipv4"}
    assert model.slots[0].value_kind == "enum"


def test_stick_table_doc_enums_do_not_close_args_ellipsis() -> None:
    from haproxy_schema.dconv_bridge import ArgumentParamDoc, ArgumentValueDoc
    from haproxy_schema.signature_model import attach_argument_models

    target = type(
        "Kw",
        (),
        {
            "signatures": ["stick-table type <type> size <size> [expire <expire>] [args...]"],
            "arguments": [
                ArgumentParamDoc(
                    parameter="<type>",
                    values=[ArgumentValueDoc(name="ip"), ArgumentValueDoc(name="ipv4")],
                ),
                ArgumentParamDoc(parameter="size <size>", values=[ArgumentValueDoc(name="size")]),
                ArgumentParamDoc(
                    parameter="expire <delay>",
                    values=[ArgumentValueDoc(name="expire")],
                ),
                ArgumentParamDoc(parameter="nopurge", values=[ArgumentValueDoc(name="nopurge")]),
                ArgumentParamDoc(
                    parameter="recv-only",
                    values=[ArgumentValueDoc(name="recv-only")],
                ),
                ArgumentParamDoc(
                    parameter="store <data_type>",
                    values=[
                        ArgumentValueDoc(name="store"),
                        ArgumentValueDoc(name="gpc0"),
                    ],
                ),
            ],
            "argument_model": None,
        },
    )()
    attach_argument_models({"stick-table type": target})
    slots = target.argument_model.slots
    assert set(slots[0]["enum"]) == {"ip", "ipv4"}
    assert slots[-1]["variadic"] is True
    assert slots[-1]["enum"] == []
    all_enums = {name for slot in slots for name in slot["enum"]}
    assert "nopurge" not in all_enums
    assert "recv-only" not in all_enums
    assert "gpc0" not in all_enums
    assert "store" not in all_enums


def test_server_signature_keeps_name_and_address_slots() -> None:
    model = build_argument_model(
        "server",
        [
            "server <name> <address>[:[port]] [param*]",
            "server <name> <address> [param*]",
        ],
    )
    assert model is not None
    assert model.min_args >= 2
    assert model.slots[0].value_kind == "name"
    assert model.slots[1].value_kind == "address"


def test_bind_optional_address_is_still_address_kind() -> None:
    model = build_argument_model("bind", ["bind [<address>]:<port_range> [, ...] [param*]"])
    assert model is not None
    assert model.slots[0].value_kind == "address"


def test_optional_group_with_literal_and_placeholder_does_not_leak_signature_syntax() -> None:
    model = build_argument_model(
        "option forwardfor",
        ["option forwardfor [ except <network> ] [ header <name> ] [ if-none ]"],
    )
    assert model is not None
    all_enums = [value for slot in model.slots for value in slot.enum]
    assert all("<" not in value and "[" not in value and "]" not in value for value in all_enums)


def test_log_argument_model_adds_syslog_facility_and_levels() -> None:
    signature = (
        "log <target> [len <length>] [format <format>] [sample <ranges>:<sample_size>] "
        "[profile <prof>] <facility> [<level> [<minlevel>]]"
    )
    model = build_argument_model("log", [signature])
    assert model is not None
    _patch_argument_model("log", model)
    assert "local0" in model.slots[-3].enum
    assert "debug" in model.slots[-2].enum
    assert "info" in model.slots[-1].enum


def test_redirect_argument_model_allows_variadic_options() -> None:
    model = build_argument_model(
        "redirect prefix",
        ["redirect prefix   <pfx> [code <code>] <option> [{if | unless} <condition>]"],
    )
    assert model is not None
    _patch_argument_model("redirect prefix", model)
    assert model.min_args == 1
    assert model.max_args is None
    assert model.slots[-1].variadic is True


def test_mixed_placeholder_and_literal_union_is_not_a_closed_enum() -> None:
    model = build_argument_model("chroot", ["chroot { <jail dir> | auto }"])
    assert model is not None
    assert model.min_args == 1
    assert model.slots[0].value_kind != "enum"
    assert "auto" in model.slots[0].enum


def test_union_alternative_with_extra_argument_keeps_trailing_slot_optional() -> None:
    model = build_argument_model(
        "default-path",
        ["default-path { current | config | parent | origin <path> }"],
    )
    assert model is not None
    assert model.min_args == 1
    assert model.max_args == 2
    assert set(model.slots[0].enum) == {"config", "current", "origin", "parent"}
    assert model.slots[1].optional is True
    assert model.slots[1].value_kind == "path"


def test_keyword_suffix_parenthesized_argument_is_parsed() -> None:
    model = build_argument_model("persist rdp-cookie", ["persist rdp-cookie(<name>)"])
    assert model is not None
    assert model.min_args == 1
    assert model.slots[0].value_kind == "name"


def test_source_argument_model_collapses_usesrc_value_slots() -> None:
    model = build_argument_model(
        "source",
        [
            "source <addr>[:<port>] [interface <name>]",
            "source <addr>[:<port>] [usesrc { <addr2>[:<port2>] | client | clientip } ]",
            "source <addr>[:<port>] [usesrc { <addr2>[:<port2>] | hdr_ip(<hdr>[,<occ>]) } ]",
        ],
    )
    assert model is not None
    _patch_argument_model("source", model)
    assert model.max_args == 4
    assert model.slots[2].enum == ["interface", "usesrc"]
    assert set(model.slots[3].enum) == {"client", "clientip", "hdr_ip"}
    assert model.slots[3].value_kind == "address"


def test_comma_list_signatures_are_single_slots() -> None:
    cases = [
        (
            "init-addr",
            "init-addr {last | libc | none | <ip>},[...]*",
            1,
            1,
            False,
            ["last", "libc", "none"],
            "generic",
        ),
        ("resolve-opts", "resolve-opts <option>,<option>,...", 1, 1, False, [], "generic"),
        ("ca-ignore-err", "ca-ignore-err [all|<errorID>,...]", 0, 1, True, ["all"], "generic"),
        (
            "tune.lua.openlibs",
            "tune.lua.openlibs [all | none | <lib>[,<lib>...]]",
            0,
            1,
            True,
            ["all", "none"],
            "generic",
        ),
        ("dns-accept-family", "dns-accept-family <family>[,...]", 1, 1, False, [], "generic"),
        ("setcap", "setcap <name>[,<name>...]", 1, 1, False, [], "name"),
        ("resolve-net", "resolve-net <network>[,<network[,...]]", 1, 1, False, [], "network"),
    ]
    for keyword, signature, min_args, max_args, optional, enum, kind in cases:
        model = parse_signature_model(signature, keyword)
        assert model is not None, signature
        assert model.min_args == min_args, signature
        assert model.max_args == max_args, signature
        assert len(model.slots) == 1, signature
        slot = model.slots[0]
        assert slot.comma_list is True, signature
        assert slot.optional is optional, signature
        assert slot.enum == enum, signature
        assert slot.value_kind == kind, signature


def test_bind_comma_separator_is_not_a_comma_list_slot() -> None:
    model = parse_signature_model("bind [<address>]:<port_range> [, ...] [param*]", "bind")
    assert model is not None
    assert all(not slot.comma_list for slot in model.slots)
    assert model.slots[0].value_kind == "address"


def test_keyword_value_groups_with_commas_are_not_collapsed() -> None:
    model = parse_signature_model("acl <name> [users <user>,<user>,(...)]", "acl")
    assert model is not None
    assert all(not slot.comma_list for slot in model.slots)


def test_mixed_integer_enum_slot_keeps_open_kind() -> None:
    model = parse_signature_model("shards { <number> | by-thread | by-group }", "shards")
    assert model is not None
    assert model.slots[0].value_kind == "integer"
    assert set(model.slots[0].enum) == {"by-group", "by-thread"}
    assert model.slots[0].comma_list is False


def test_comma_list_merge_and_open_enum_enrichment() -> None:
    from haproxy_schema.signature_model import ArgSlot, ArgumentModel, merge_argument_models
    from haproxy_schema.signature_model import _enrich_slots_from_doc_enums

    merged = merge_argument_models(
        [
            parse_signature_model("resolve-opts <option>,<option>,...", "resolve-opts")
            or ArgumentModel(),
            parse_signature_model("resolve-opts <option>", "resolve-opts") or ArgumentModel(),
        ]
    )
    assert merged is not None
    assert merged.slots[0].comma_list is True

    model = ArgumentModel(
        min_args=1,
        max_args=1,
        slots=[ArgSlot(value_kind="generic", comma_list=True)],
    )
    _enrich_slots_from_doc_enums(model, ["allow-dup-ip", "ignore-weight"])
    assert model.slots[0].enum == ["allow-dup-ip", "ignore-weight"]
    assert model.slots[0].value_kind == "generic"


def test_comma_list_parser_edge_cases() -> None:
    from haproxy_schema.signature_model import (
        _comma_list_core,
        _comma_list_optional,
        _is_comma_list_part,
        _parse_sequence,
    )

    assert _is_comma_list_part("") is False
    assert _is_comma_list_part(",") is False
    assert _is_comma_list_part("[, ...]") is False
    assert _is_comma_list_part("hdr_ip(<hdr>[,<occ>])") is False
    assert _comma_list_optional("<family>[,...]") is False
    assert _comma_list_core("{last | libc | none | <ip>},[...]*") == "last | libc | none | <ip>"
    assert _comma_list_core("[+-]<range>[,...]") == "[+-]<range>[,...]"
    slots = _parse_sequence("[+-]<range>[,...] [...]")
    assert slots[0].comma_list is True
    assert slots[0].optional is False
