from pathlib import Path

from haproxy_schema.dkall_parser import parse_dkall


def test_structured_sample_fetch_and_converter(tmp_path: Path) -> None:
    content = """# List of registered sample converter functions:
lower: str => str
length: sint => str
hex: str => bin
regsub(regex,string[,string]): str => str
table_http_req_rate(table): sint => any
# List of registered sample fetch functions:
[ Y Y . . ] hdr([string]): str
[ Y Y . . ] req.payload(integer,integer): bin
[ Y Y . . ] sc_get_gpc(integer,integer[,table]): sint
[ Y Y . . ] url: str
"""
    path = tmp_path / "dkall.txt"
    path.write_text(content, encoding="utf-8")
    result = parse_dkall(path)

    assert "hdr" in result.sample_fetches_structured
    hdr = result.sample_fetches_structured["hdr"]
    assert hdr.args == ["string"]
    assert hdr.min_args == 0
    assert hdr.out_type == "str"
    assert hdr.contexts[:2] == [True, True]

    assert "lower" in result.sample_converters_structured
    lower = result.sample_converters_structured["lower"]
    assert lower.in_type == "str"
    assert lower.out_type == "str"
    assert lower.min_args == 0
    converters = result.sample_converters_structured
    assert (converters["length"].in_type, converters["length"].out_type) == ("str", "sint")
    assert (converters["hex"].in_type, converters["hex"].out_type) == ("bin", "str")
    assert converters["regsub"].args == ["regex", "string", "string"]
    assert converters["regsub"].min_args == 2
    assert converters["table_http_req_rate"].min_args == 1  # raw argument mask
    assert result.sample_fetches_structured["req.payload"].min_args == 2
    assert result.sample_fetches_structured["sc_get_gpc"].min_args == 2
