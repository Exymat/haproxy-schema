import json

import pytest

from haproxy_schema.signature_model import parse_signature_model
from haproxy_schema.versions import version_tuple
from ._paths import built_schema, HAPEE_VERSIONS, SUPPORTED_VERSIONS


@pytest.mark.parametrize("signature, kind", [
    ("stats timeout <timeout, in milliseconds>", "duration"),
    ("spread-checks <0..50, in percent>", "percentage"),
    ("tune.quic.fe.cc.reorder-ratio <0..100, in percent>", "percentage"),
])
def test_explanatory_commas_are_not_lists(signature, kind):
    model = parse_signature_model(signature, signature.split(" <")[0])
    assert model and len(model.slots) == 1
    assert not model.slots[0].comma_list
    assert model.slots[0].value_kind == kind


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS + HAPEE_VERSIONS)
def test_list_constraints_in_profile(version):
    path = built_schema(version)
    if not path.is_file():
        pytest.skip("missing generated profile")
    keywords = json.loads(path.read_bytes())["keywords"]
    release = version_tuple(version)

    def slot(name):
        model = keywords[name]["argument_model"]
        assert model["min_args"] == model["max_args"] == 1
        return model["slots"][0]

    assert slot("init-addr")["max_ip_literals"] == 1
    assert slot("init-addr")["element_kind"] == "ip"
    assert slot("resolve-opts")["enum"] == ["allow-dup-ip", "ignore-weight", "prevent-dup-ip"]
    assert "comma_list" not in slot("spread-checks")
    for name in ("ca-ignore-err", "crt-ignore-err"):
        ssl = slot(name)
        assert ssl["exclusive_values"] == ["all"]
        assert ssl["maximum"] == 94
        assert ("X509_V_ERR_CERT_HAS_EXPIRED" in ssl["enum"]) == (release >= (2, 7))
        assert ssl["ignore_empty"] == (release >= (2, 7))
    if "tune.lua.openlibs" in keywords:
        assert slot("tune.lua.openlibs")["exclusive_values"] == ["none"]
    if "shards" in keywords:
        keyword = keywords["shards"]
        variant = next(v for v in keyword["variants"] if v["chapter"] == "5.1")
        bind = variant.get("argument_model", keyword["argument_model"])["slots"][0]
        assert bind["minimum"] == 1
        assert ("by-group" in bind["enum"]) == (release >= (2, 8))
