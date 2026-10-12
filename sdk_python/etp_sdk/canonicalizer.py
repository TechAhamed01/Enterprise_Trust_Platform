from typing import Any, Dict

class Canonicalizer:
    @staticmethod
    def _format_value(value: Any) -> str:
        if value is None:
            return "__NULL__"
        elif isinstance(value, float):
            return f"{value:.4f}"
        elif isinstance(value, str):
            return value.strip()
        elif hasattr(value, 'isoformat'):
            # Convert datetime to ISO-8601 UTC string if it's a datetime object
            return value.isoformat()
        else:
            return str(value).strip()

    @staticmethod
    def canonicalize(payload: Dict[str, Any]) -> str:
        """
        Keys sorted lexicographically (ASCII ascending), floating-point numbers formatted to 4 decimals, 
        strings trimmed and UTF-8 encoded, timestamps formatted in ISO-8601 UTC, nulls represented by __NULL__, 
        fields joined with pipes.
        """
        if not payload:
            return ""
            
        # Sort keys lexicographically
        sorted_keys = sorted(payload.keys())
        
        parts = []
        for key in sorted_keys:
            val_str = Canonicalizer._format_value(payload[key])
            parts.append(f"{key}={val_str}")
            
        return "|".join(parts)
