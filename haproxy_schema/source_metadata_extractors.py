from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .metadata_contract import CheckDependencies, OptionConstraint, OptionConstraints

ADDRESS_POLICY_SITES: dict[str, tuple[str, tuple[str, ...]]] = {
    "bind": ("src/cfgparse.c", "int str2listener("),
    "log": ("src/log.c", ("parse the target address", "LOG_TARGET_DGRAM")),
    "source": ("src/cfgparse-listen.c", '"source", "usesrc", "interface"'),
    "server": ("src/server.c", "several ways to check the port component"),
    "serverSource": ("src/server.c", 'Parse the "source" server keyword'),
    "serverUsesrc": ("src/server.c", 'strcmp(args[*cur_arg + 1], "clientip")'),
    "serverSocks4": ("src/server.c", 'Parse the "socks4" server keyword'),
    "tcpCheckAddr": ("src/tcpcheck.c", 'strcmp(args[cur_arg], "addr") == 0'),
}
ADDRESS_POLICY_SITES = {
    key: (relative, anchors if isinstance(anchors, tuple) else (anchors,))
    for key, (relative, anchors) in ADDRESS_POLICY_SITES.items()
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _initializer_after(text: str, marker: str) -> str:
    start = text.find(marker)
    if start < 0:
        return ""
    brace = text.find("{", start)
    if brace < 0:
        return ""
    depth = 0
    for idx in range(brace, len(text)):
        char = text[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[brace + 1 : idx]
    return ""


def extract_sample_checkpoints(haproxy_root: Path, dump_labels: list[str]) -> list[str]:
    """Verify the dump legend against both the bit order and the C label table."""
    header = haproxy_root / "include/haproxy/sample-t.h"
    if not dump_labels or not header.is_file():
        return []
    enum = _read(header).partition("SMP_CKP_ENTRIES")[0]
    order = re.findall(r"^\s*SMP_CKP_(\w+)\s*,", enum, re.MULTILINE)
    table = _initializer_after(
        _read(haproxy_root / "src/sample.c"), "fetch_ckp_names[SMP_CKP_ENTRIES]"
    )
    labels = dict(re.findall(r'\[SMP_CKP_(\w+)\]\s*=\s*"([^"]+)"', table))
    if (
        len(set(order)) != len(order)
        or [labels.get(key) for key in order] != dump_labels
    ):
        raise ValueError("sample checkpoint legend does not match HAProxy source")
    return order


def extract_sample_types(haproxy_root: Path) -> tuple[list[str], dict[str, Any]]:
    sample_c = haproxy_root / "src" / "sample.c"
    text = _read(sample_c)
    block = _initializer_after(text, "smp_to_type[SMP_TYPES]")
    values = re.findall(r"\[SMP_T_[A-Z0-9_]+\]\s*=\s*\"([^\"]+)\"", block)
    return values, {
        "origin": "extracted",
        "source": str(sample_c),
        "symbol": "smp_to_type",
    }


def extract_sample_casts(haproxy_root: Path) -> tuple[list[list[bool]], dict[str, Any]]:
    sample_c = haproxy_root / "src" / "sample.c"
    text = _read(sample_c)
    block = _initializer_after(text, "sample_casts[SMP_TYPES][SMP_TYPES]")
    rows: list[list[bool]] = []
    for match in re.finditer(
        r"/\*\s*(?:from:\s*)?[A-Z0-9_]+\s*\*/\s*\{([^{}]+)\}", block
    ):
        cells = [cell.strip() for cell in match.group(1).split(",") if cell.strip()]
        rows.append([cell != "NULL" for cell in cells])
    return rows, {
        "origin": "extracted",
        "source": str(sample_c),
        "symbol": "sample_casts",
        "rule": "non-NULL matrix cells are legal casts; c_none is a no-op legal cast",
    }


def _str2sa_call_after(text: str, anchor: str) -> str:
    start = text.find(anchor)
    if start < 0:
        return ""
    call_start = text.find("str2sa_range(", start)
    if call_start < 0:
        return ""
    end = text.find(");", call_start)
    return text[call_start:end] if end >= 0 else ""


def _policy_from_flags(flags: str) -> dict[str, bool]:
    peer_port_mandatory_only = (
        "SRV_PARSE_IN_PEER_SECTION" in flags and "PA_O_PORT_OFS" in flags
    )
    return {
        "portOk": "PA_O_PORT_OK" in flags,
        "portMandatory": "PA_O_PORT_MAND" in flags and not peer_port_mandatory_only,
        "portRange": "PA_O_PORT_RANGE" in flags,
        "portOffset": "PA_O_PORT_OFS" in flags,
    }


def extract_address_policies(
    haproxy_root: Path,
) -> tuple[dict[str, dict[str, bool]], dict[str, Any]]:
    policies: dict[str, dict[str, bool]] = {}
    provenance: dict[str, Any] = {}
    for policy, (relative, anchors) in ADDRESS_POLICY_SITES.items():
        source = haproxy_root / relative
        text = _read(source)
        anchor = ""
        call = ""
        for candidate in anchors:
            call = _str2sa_call_after(text, candidate)
            if call:
                anchor = candidate
                break
        if not call:
            continue
        policies[policy] = _policy_from_flags(call)
        provenance[policy] = {
            "origin": "extracted",
            "source": str(source),
            "anchor": anchor,
            "symbol": "str2sa_range",
        }
    return policies, provenance


def _block_after(text: str, anchor: str, end_anchor: str | None = None) -> str:
    start = text.find(anchor)
    if start < 0:
        return ""
    if end_anchor is None:
        return text[start:]
    end = text.find(end_anchor, start + len(anchor))
    return text[start:end] if end >= 0 else text[start:]


def _function_body(text: str, name: str) -> str:
    start = text.find(name)
    if start < 0:
        return ""
    brace = text.find("{", start)
    if brace < 0:
        return ""
    depth = 0
    for idx in range(brace, len(text)):
        char = text[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[brace + 1 : idx]
    return ""


def extract_check_dependencies(haproxy_root: Path) -> CheckDependencies | None:
    """Identify health-check selectors and how they clear pending rule warnings."""
    src = haproxy_root / "src"
    if not (src / "tcpcheck.c").is_file() or not (src / "cfgparse-listen.c").is_file():
        return None
    parser = _read(src / "cfgparse-listen.c")
    checks = _read(src / "tcpcheck.c")
    warnings = "\n".join(
        _read(p) for p in (src / "proxy.c", src / "cfgparse.c") if p.is_file()
    )
    # These selectors are handled after the no/default modifier rejection.
    parser = _block_after(parser, "negation/default is not supported for option")
    selectors = re.findall(
        r'strcmp\(args\[1\], "([\w-]+)"\) == 0\)\s*(?:\{\s*err_code \|=|ret =) proxy_parse_\w+_opt\(',
        parser,
    )
    requires = dict(
        re.findall(
            r"uses (http-check|tcp-check) rules without 'option ([\w-]+)'",
            warnings,
        )
    )
    if len(requires) != 2 or not set(requires.values()) <= set(selectors):
        return None
    if "TCPCHK_FL_UNUSED_HTTP_RS" in checks and "TCPCHK_FL_UNUSED_TCP_RS" in checks:
        clear = "matching"
    elif "TCPCHK_RULES_PROTO_CHK|TCPCHK_RULES_UNUSED_RS" in checks:
        clear = "all"
    else:
        return None
    return {
        "selectors": sorted(set(selectors)),
        "forbidden_modifiers": ["no", "default"],
        "requires": requires,
        # These flags bypass the rule-list path in the http-check parser.
        "excluded": ["http-check disable-on-404", "http-check send-state"],
        "clear_pending": clear,
    }


def extract_option_constraints(haproxy_root: Path) -> dict[str, OptionConstraints]:
    """Recognize parser checks in the release tree, including backports."""
    proxy = _read(haproxy_root / "src" / "cfgparse-listen.c")
    server = _read(haproxy_root / "src" / "server.c")
    cookie_rules: list[OptionConstraint] = []
    server_rules: list[OptionConstraint] = []
    checks = re.sub(r"\s+", "", proxy)
    if "ck_opts&(PR_CK_RW|PR_CK_IND)" in checks:
        cookie_rules.append(
            {
                "kind": "conflicts_with",
                "options": ["rewrite", "indirect"],
                "severity": "error",
                "message": "Cookie modes 'rewrite' and 'indirect' are incompatible.",
            }
        )
    if "ck_opts&(PR_CK_RW|PR_CK_INS|PR_CK_PFX)" in checks:
        cookie_rules.append(
            {
                "kind": "mutually_exclusive",
                "options": ["rewrite", "insert", "prefix"],
                "severity": "error",
                "message": "Use at most one of 'rewrite', 'insert' and 'prefix'.",
            }
        )
    if "ck_opts&(PR_CK_PSV|PR_CK_INS|PR_CK_IND))==PR_CK_PSV" in checks:
        cookie_rules.append(
            {
                "kind": "requires_any",
                "options": ["preserve", "insert", "indirect"],
                "severity": "error",
                "message": "Cookie modifier 'preserve' requires 'insert' or 'indirect'.",
            }
        )
    result: dict[str, OptionConstraints] = {}
    if cookie_rules:
        result["cookie"] = {
            "rules": cookie_rules,
            "value_options": ["attr", "domain", "maxidle", "maxlife"],
        }
    checks = re.sub(r"\s+", "", server)
    if "srv->do_check&&srv->trackit" in checks:
        server_rules.append(
            {
                "kind": "conflicts_with",
                "options": ["check", "track"],
                "severity": "error",
                "message": "A server cannot enable health checks with 'check' and track another server.",
            }
        )
    if "srv->init_state!=SRV_INIT_STATE_NONE&&srv->trackit" in checks:
        server_rules.append(
            {
                "kind": "conflicts_with",
                "options": ["init-state", "track"],
                "severity": "error",
                "message": "With 'track', omit 'init-state' or set it to 'none'.",
            }
        )
    if server_rules:
        # _srv_parse_finalize runs on concrete servers, never default-server.
        policy: OptionConstraints = {
            "rules": server_rules,
            "resets": {"no-check": "check"},
            "inherits_from": "default-server",
        }
        if any("init-state" in rule["options"] for rule in server_rules):
            policy["inactive_values"] = {"init-state": "none"}
        # Check only after inheritance: a port on default-server may satisfy the
        # requirement even when neither port keyword appears on the server line.
        check_path = haproxy_root / "src" / "check.c"
        agent = _read(check_path) if check_path.is_file() else ""
        if (
            "srv->do_agent&&!srv->agent.port" in checks
            and "srv->agent.port=srv->check.port" in re.sub(r"\s+", "", agent)
            and '"no-agent-check"' in agent
        ):
            policy["effective_rules"] = [
                {
                    "kind": "requires_any",
                    "options": ["agent-check", "agent-port", "port"],
                    "severity": "error",
                    "message": "'agent-check' requires a nonzero 'agent-port' or 'port'.",
                }
            ]
            policy["resets"]["no-agent-check"] = "agent-check"
        result["server"] = result["server-template"] = policy
    return result


def extract_cookie_modes(haproxy_root: Path) -> tuple[list[str], dict[str, Any]]:
    source = haproxy_root / "src" / "cfgparse-listen.c"
    text = _read(source)
    # 3.5 moved each proxy keyword to its own parser function.
    block = _function_body(text, "static int proxy_parse_cookie(") or _block_after(
        text, 'strcmp(args[0], "cookie") == 0', "}/* end else if"
    )
    modes = sorted(set(re.findall(r"strcmp\(args\[cur_arg\], \"([^\"]+)\"\)", block)))
    return modes, {"origin": "extracted", "source": str(source), "parser": "cookie"}


def extract_mysql_check_rule(
    haproxy_root: Path,
) -> tuple[dict[str, list[str]], dict[str, Any]]:
    source = haproxy_root / "src" / "tcpcheck.c"
    block = _block_after(
        _read(source), "proxy_parse_mysql_check_opt", '/* Parses the "option httpchk"'
    )
    values = sorted(
        set(re.findall(r"strcmp\(args\[cur_arg(?:\+\d+)?\], \"([^\"]+)\"\)", block))
    )
    modes = sorted(value for value in values if value != "user")
    return {"values": values, "modes": modes}, {
        "origin": "extracted",
        "source": str(source),
        "parser": "proxy_parse_mysql_check_opt",
    }


def extract_http_send_name_header_rule(
    haproxy_root: Path, version: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    source = haproxy_root / "src" / "cfgparse-listen.c"
    text = _read(source)
    block = _function_body(text, "static int proxy_parse_be_opts(") or _block_after(
        text,
        'strcmp(args[0], "http-send-name-header") == 0',
        'else if (strcmp(args[0], "block")',
    )
    forbidden = sorted(set(re.findall(r"strcasecmp\(args\[1\], \"([^\"]+)\"\)", block)))
    return {
        "forbidden_first_arg_by_min_version": {version: forbidden} if forbidden else {}
    }, {
        "origin": "extracted",
        "source": str(source),
        "parser": "http-send-name-header",
    }


def extract_log_address_skip(haproxy_root: Path) -> tuple[list[str], dict[str, Any]]:
    source = haproxy_root / "src" / "log.c"
    text = _read(source)
    parser = "parse_logger"
    block = _function_body(text, "parse_logger(")
    if not block:
        parser = "parse_logsrv"
        block = _function_body(text, "parse_logsrv(")
    values: list[str] = []
    for value in re.findall(r"strcmp\(args\[1\], \"([^\"]+)\"\)", block):
        if value not in values:
            values.append(value)
    return values, {
        "origin": "extracted",
        "source": str(source),
        "parser": parser,
        "rule": "string literals compared against args[1] are log target aliases",
    }


def extract_sample_fetch_references(
    haproxy_root: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    references: dict[str, dict[str, Any]] = {}
    provenance: dict[str, Any] = {}
    for source in sorted((haproxy_root / "src").glob("*.c")):
        text = _read(source)
        for match in re.finditer(
            r'\{\s*"([^"]+)"\s*,[^\n{]*?\bARG\d+\(([^)]*)\)', text
        ):
            name = match.group(1)
            parts = [part.strip() for part in match.group(2).split(",")]
            arg_types = parts[1:]
            try:
                argument_index = arg_types.index("USR")
            except ValueError:
                continue
            references[name] = {
                "reference_kind": "userlist",
                "argument_index": argument_index,
                "scope": "global",
            }
            provenance[name] = {
                "origin": "extracted",
                "source": str(source),
                "symbol": name,
                "argument_type": "USR",
            }
    return dict(sorted(references.items())), provenance


def extract_integer_bounds(root: Path | None) -> dict[str, dict[str, int]]:
    """Read the actual comparisons, including backports absent in later branches."""
    bounds: dict[str, dict[str, int]] = {}
    if root is None:
        return bounds
    global_cfg = root / "src/cfgparse-global.c"
    if global_cfg.is_file():
        source = _read(global_cfg)
        block = _initializer_after(source, 'strcmp(args[0], "tune.maxpollevents")')
        if match := re.search(r"if\s*\(\s*max\s*>\s*(\d+)\s*\)", block):
            bounds["tune.maxpollevents"] = {"maximum": int(match[1])}
    stick = root / "src/stick_table.c"
    if stick.is_file():
        block = _initializer_after(_read(stick), "int stk_parse_stick_counters(")
        if match := re.search(
            r"counters\s*<\s*(\d+)(?:\s*\|\|\s*counters\s*>\s*(\d+))?", block
        ):
            limits = {"minimum": int(match[1])}
            if match[2]:
                limits["maximum"] = int(match[2])
            bounds["tune.stick-counters"] = limits
    return bounds
