"""Write paired editor artifacts using the versioned compact JSON format."""
from pathlib import Path
from typing import Any

from .io_util import write_compact_json
from .language_data import HaproxyLanguageData
from .metadata_contract import ARTIFACT_FORMAT, LANGUAGE_VARIANT_FIELDS, SCHEMA_VARIANT_FIELDS
from .schema import HaproxySchema


def _inherit_variants(data: dict[str, Any], fields: tuple[str, ...]) -> None:
    data["artifact_format"] = ARTIFACT_FORMAT
    for keyword in data["keywords"].values():
        for variant in keyword["variants"]:
            for key in fields:
                if key in variant and variant[key] == keyword[key]:
                    del variant[key]


def compact_pair(schema: dict[str, Any], language: dict[str, Any]) -> None:
    """Reduce fresh serialization dictionaries, never the source models."""
    if schema["version"] != language["version"]:
        raise ValueError("Schema and language versions differ")
    _inherit_variants(schema, SCHEMA_VARIANT_FIELDS)
    _inherit_variants(language, LANGUAGE_VARIANT_FIELDS)
    for group in ("sample_fetches", "sample_converters"):
        descriptions = {item["name"]: item["description"] for item in language["groups"].get(group, [])}
        for name, sample in schema[group].items():
            if sample.get("description") and sample["description"] == descriptions.get(name):
                del sample["description"]


def write_artifacts(
    schema: HaproxySchema,
    schema_path: Path,
    language: HaproxyLanguageData | None,
    language_path: Path | None,
    *,
    compact: bool,
) -> None:
    if not compact:
        schema.write(schema_path)
        if language is not None and language_path is not None:
            language.write(language_path)
        return
    data = schema.to_json_dict()
    if language is not None and language_path is not None:
        docs = language.to_json_dict()
        compact_pair(data, docs)
        write_compact_json(language_path, docs)
    write_compact_json(schema_path, data)
