"""Parser constraints not expressible by the manual's argument notation."""
from pathlib import Path
import re

from .metadata_contract import ArgumentSlot
from .schema import ArgumentModel, HaproxySchema
from .versions import version_tuple


def _error_constants(root: Path | None) -> list[str]:
    # cfgparse-ssl.c resolves symbolic error IDs through this exact table.
    if root is None:
        return []
    source = root / "src/ssl_utils.c"
    if not source.is_file():
        return []
    table = source.read_text(encoding="utf-8").partition("x509_v_codes[] = {")[2].partition("};")[0]
    return sorted(set(re.findall(r"V\((X509_V_[A-Z_0-9]+)\)", table)))


def _required_list(values: list[str], **constraints) -> ArgumentModel:
    slot: ArgumentSlot = {
        "optional": False, "variadic": False, "comma_list": True,
        "value_kind": "generic", "enum": values, "element_kind": "enum",
    }
    slot.update(constraints)
    return ArgumentModel(min_args=1, max_args=1, slots=[slot])


def apply_list_constraints(schema: HaproxySchema, root: Path | None) -> None:
    # server.c splits resolve-opts up to the last nonempty suffix. init-addr
    # also accepts empty addresses via str2ip2 and packs ten 3-bit methods.
    errors = _error_constants(root)
    models = {
        "init-addr": _required_list(
            ["last", "libc", "none"], element_kind="ip", max_ip_literals=1,
            max_items=10, ignore_empty=True,
        ),
        "resolve-opts": _required_list(
            ["allow-dup-ip", "ignore-weight", "prevent-dup-ip"], allow_trailing_comma=True,
        ),
        "proxy-v2-options": _required_list([
            "authority", "cert-cn", "cert-key", "cert-sig", "crc32c", "ssl", "ssl-cipher", "unique-id",
        ]),
        # hlua.c: hlua_openlibs_tbl and hlua_cfg_parse_openlibs.
        "tune.lua.openlibs": _required_list(
            ["all", "none", "table", "io", "os", "string", "math", "utf8", "package", "debug"],
            exclusive_values=["none"], ignore_empty=True,
        ),
    }
    for name in ("ca-ignore-err", "crt-ignore-err"):
        models[name] = _required_list(
            ["all", *errors], element_kind="integer", minimum=1, maximum=94,
            exclusive_values=["all"], ignore_empty=bool(errors),
        )
    for name, model in models.items():
        keyword = schema.keywords.get(name)
        if keyword:
            keyword.argument_model = model
            for variant in keyword.variants:
                variant.argument_model = model

    # listener.c bind_parse_shards, separate from the peers 'shards' directive.
    # Limit follows the default 64-bit threaded builds in defaults.h.
    shards = schema.keywords.get("shards")
    if shards:
        release = version_tuple(schema.version)
        maximum = 64 if release < (2, 7) else 256 if release < (3, 2) else 1024
        for variant in shards.variants:
            if variant.chapter != "5.1":
                continue
            aliases = ["by-thread"]
            if release >= (2, 8):
                aliases.append("by-group")
            model = ArgumentModel(min_args=1, max_args=1, slots=[{
                "value_kind": "integer", "minimum": 1, "maximum": maximum,
                "enum": aliases, "optional": False, "variadic": False,
            }])
            if shards.argument_model is variant.argument_model:
                shards.argument_model = model
            variant.argument_model = model

    for keyword in schema.keywords.values():
        for item in (keyword, *keyword.variants):
            model = item.argument_model
            if model and len(model.slots) == 1 and model.slots[0]["value_kind"] == "percentage":
                for signature in item.signatures:
                    match = re.search(r"<0\.\.(\d+), in percent>", signature)
                    if match:
                        model.slots[0].update(minimum=0, maximum=int(match[1]))
