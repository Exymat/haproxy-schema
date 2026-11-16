from __future__ import annotations

from typing import Any

TM_LANGUAGE_SCHEMA_FILENAME = "tmlanguage.schema.json"
TM_LANGUAGE_SCHEMA_REF = f"./{TM_LANGUAGE_SCHEMA_FILENAME}"


def grammar_scope_name(version: str) -> str:
    """TextMate scope for one shipped grammar file.

    VS Code keeps a single grammar per scope name, so each version file needs
    its own scope. ``3.2`` becomes ``source.haproxy.3.2``. ``3.2r1`` becomes
    ``source.haproxy.3.2.r1``.
    """
    artifact = version.strip()
    if not artifact:
        raise ValueError("grammar version is empty")
    if len(artifact) > 2 and artifact.endswith("r1") and artifact[-3].isdigit():
        artifact = f"{artifact[:-2]}.r1"
    return f"source.haproxy.{artifact}"


def build_tm_language_schema() -> dict[str, Any]:
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "TextMate Grammar",
        "type": "object",
        "required": ["name", "scopeName", "patterns", "repository"],
        "properties": {
            "$schema": {"type": "string"},
            "name": {"type": "string"},
            "scopeName": {"type": "string"},
            "fileTypes": {"type": "array", "items": {"type": "string"}},
            "firstLineMatch": {"type": "string"},
            "foldingStartMarker": {"type": "string"},
            "foldingStopMarker": {"type": "string"},
            "patterns": {"$ref": "#/$defs/patternList"},
            "repository": {
                "type": "object",
                "additionalProperties": {"$ref": "#/$defs/ruleContainer"},
            },
            "injections": {
                "type": "object",
                "additionalProperties": {"$ref": "#/$defs/ruleContainer"},
            },
        },
        "additionalProperties": True,
        "$defs": {
            "patternList": {
                "type": "array",
                "items": {"$ref": "#/$defs/pattern"},
            },
            "captures": {
                "type": "object",
                "patternProperties": {
                    "^[0-9]+$": {"$ref": "#/$defs/capture"},
                },
                "additionalProperties": False,
            },
            "capture": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "patterns": {"$ref": "#/$defs/patternList"},
                },
                "additionalProperties": True,
            },
            "ruleContainer": {
                "type": "object",
                "properties": {
                    "patterns": {"$ref": "#/$defs/patternList"},
                },
                "additionalProperties": True,
            },
            "pattern": {
                "type": "object",
                "properties": {
                    "include": {"type": "string"},
                    "name": {"type": "string"},
                    "contentName": {"type": "string"},
                    "match": {"type": "string"},
                    "begin": {"type": "string"},
                    "end": {"type": "string"},
                    "captures": {"$ref": "#/$defs/captures"},
                    "beginCaptures": {"$ref": "#/$defs/captures"},
                    "endCaptures": {"$ref": "#/$defs/captures"},
                    "patterns": {"$ref": "#/$defs/patternList"},
                    "applyEndPatternLast": {"type": "integer"},
                },
                "additionalProperties": True,
            },
        },
    }
