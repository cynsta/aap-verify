"""RFC 8785 (JCS) canonical JSON serialization."""

from __future__ import annotations

import math
from typing import Any

GENESIS_PREV_HASH = "0" * 96


def canonicalize_json(value: Any) -> str:
    """Return RFC 8785 (JCS) canonical JSON string."""
    return _serialize(value)


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, float):
        return _serialize_float(value)
    if isinstance(value, str):
        return _escape_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        items: list[str] = []
        for key in sorted(value.keys()):
            if not isinstance(key, str):
                raise TypeError("JSON object keys must be strings")
            items.append(f"{_escape_string(key)}:{_serialize(value[key])}")
        return "{" + ",".join(items) + "}"
    raise TypeError(f"Unsupported type for canonicalization: {type(value).__name__}")


def _escape_string(value: str) -> str:
    parts: list[str] = ['"']
    for char in value:
        code = ord(char)
        if char == '"':
            parts.append('\\"')
        elif char == "\\":
            parts.append("\\\\")
        elif char == "\b":
            parts.append("\\b")
        elif char == "\f":
            parts.append("\\f")
        elif char == "\n":
            parts.append("\\n")
        elif char == "\r":
            parts.append("\\r")
        elif char == "\t":
            parts.append("\\t")
        elif code < 0x20:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(char)
    parts.append('"')
    return "".join(parts)


def _serialize_float(value: float) -> str:
    if not math.isfinite(value):
        raise ValueError("NaN and Infinity are not permitted in canonical JSON")
    if value == 0.0:
        return "0"

    raw = repr(value).lower()
    if "e" not in raw:
        return _strip_trailing_zeros(raw)

    mantissa, exp_str = raw.split("e", 1)
    exponent = int(exp_str)
    if -6 <= exponent <= 20:
        return _exp_to_fixed(mantissa, exponent)

    mantissa = _strip_trailing_zeros(mantissa)
    sign = "+" if exponent >= 0 else "-"
    return f"{mantissa}e{sign}{abs(exponent)}"


def _strip_trailing_zeros(value: str) -> str:
    if "." not in value:
        return value
    stripped = value.rstrip("0").rstrip(".")
    return stripped or "0"


def _exp_to_fixed(mantissa: str, exponent: int) -> str:
    sign = ""
    if mantissa.startswith("-"):
        sign = "-"
        mantissa = mantissa[1:]
    if "." in mantissa:
        left, right = mantissa.split(".", 1)
        digits = left + right
        decimal_index = len(left)
    else:
        digits = mantissa
        decimal_index = len(digits)

    new_index = decimal_index + exponent
    if new_index <= 0:
        value = "0." + ("0" * (-new_index)) + digits
    elif new_index >= len(digits):
        value = digits + ("0" * (new_index - len(digits)))
    else:
        value = digits[:new_index] + "." + digits[new_index:]

    if "." in value:
        value = value.rstrip("0").rstrip(".")
    return sign + value
