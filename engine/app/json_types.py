"""Recursive JSON-compatible types shared by scanners, stores, and the ledger."""

from pydantic import TypeAdapter

type JsonValue = str | int | float | bool | None | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]

_JSON_VALUE_ADAPTER = TypeAdapter(JsonValue)
_JSON_OBJECT_ADAPTER = TypeAdapter(JsonObject)


def validate_json_value(value: object) -> JsonValue:
    """Validate an untyped value against the recursive JSON contract."""
    return _JSON_VALUE_ADAPTER.validate_python(value)


def validate_json_object(value: object) -> JsonObject:
    """Validate an untyped value against the JSON-object contract."""
    return _JSON_OBJECT_ADAPTER.validate_python(value)
