"""
Deterministic Canonicalizer (System A Trust Core)
Ensures identical byte representation of event payloads prior to SHA-256 digest computation:
- Keys sorted lexicographically in ASCII ascending order.
- Floating-point and Decimal numbers formatted with 4 decimal places (e.g. 10.5 -> 10.5000).
- Null values standardized as '__NULL__'.
- Literal string '__NULL__' escaped as '\\__NULL__' to prevent null sentinel collision.
- Strings trimmed of leading/trailing whitespace and UTF-8 encoded.
- Delimiter escaping (\\, |, =, ,, {, }, [, ]) prevents structural injection collisions.
- Dates and datetimes formatted according to ISO-8601.
- Nested mappings and sequences recursively canonicalized.
- Key-value pairs joined with pipe ('|') delimiters.
"""

from typing import Any, Dict
from decimal import Decimal

class Canonicalizer:
    @staticmethod
    def _escape_str(s: str) -> str:
        """
        Escapes backslashes and structural delimiters to prevent collision attacks
        where values or keys contain '|', '=', ',', '{', '}', '[', or ']'.
        """
        s = s.replace("\\", "\\\\")
        s = s.replace("|", "\\|")
        s = s.replace("=", "\\=")
        s = s.replace(",", "\\,")
        s = s.replace("{", "\\{")
        s = s.replace("}", "\\}")
        s = s.replace("[", "\\[")
        s = s.replace("]", "\\]")
        return s

    @staticmethod
    def _format_value(value: Any) -> str:
        if value is None:
            return "__NULL__"
        elif isinstance(value, (float, Decimal)):
            return f"{float(value):.4f}"
        elif isinstance(value, str):
            trimmed = value.strip()
            if trimmed == "__NULL__":
                return r"\__NULL__"
            return Canonicalizer._escape_str(trimmed)
        elif hasattr(value, "isoformat") and callable(getattr(value, "isoformat")):
            return value.isoformat()
        elif isinstance(value, dict):
            # Nested dictionary canonicalization
            return f"{{{Canonicalizer.canonicalize(value)}}}"
        elif isinstance(value, (list, tuple)):
            # List canonicalization
            inner = ",".join(Canonicalizer._format_value(v) for v in value)
            return f"[{inner}]"
        else:
            trimmed = str(value).strip()
            if trimmed == "__NULL__":
                return r"\__NULL__"
            return Canonicalizer._escape_str(trimmed)

    @staticmethod
    def canonicalize(payload: Any) -> str:
        """
        Produces a deterministic, pipe-delimited canonical string from a dictionary payload.
        Keys are sorted lexicographically in ASCII ascending order.
        Handles nested structures, null sentinels, and malformed inputs safely.
        """
        if not payload:
            return ""

        if not isinstance(payload, dict):
            return Canonicalizer._format_value(payload)

        sorted_keys = sorted(str(k) for k in payload.keys())
        parts = []
        for key in sorted_keys:
            escaped_key = Canonicalizer._escape_str(str(key).strip())
            val_str = Canonicalizer._format_value(payload[key])
            parts.append(f"{escaped_key}={val_str}")

        return "|".join(parts)
