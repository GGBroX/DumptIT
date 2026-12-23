"""EOL-normalized source identity checks for embedded decoder payloads."""
from __future__ import annotations


def canonical_lf(data: bytes) -> bytes:
    """Normalize checkout EOL only; embedded payload bytes remain unchanged."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
