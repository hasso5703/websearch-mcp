# SPDX-License-Identifier: AGPL-3.0-only
"""Environment configuration with the v0.4 rename's double read.

Every setting is read as ``WEBSEARCH_MCP_<suffix>`` first, falling back to
the pre-rename ``UNSLOTH_MCP_<suffix>`` so existing client configurations
keep working. Numeric readers clamp to a sane range and reject non-finite
values (``inf``/``nan``) so a bad override can never crash the server or
disable a bound.
"""

from __future__ import annotations

import math
import os

_PREFIXES = ("WEBSEARCH_MCP_", "UNSLOTH_MCP_")


def env_raw(*suffixes: str) -> str | None:
    """First set value among ``WEBSEARCH_MCP_<suffix>`` / ``UNSLOTH_MCP_<suffix>``.

    Several suffixes may be given for settings that gained a shorter alias;
    the new prefix wins over the old one, and earlier suffixes win over
    later ones within a prefix.
    """
    for prefix in _PREFIXES:
        for suffix in suffixes:
            value = os.environ.get(prefix + suffix)
            if value is not None:
                return value
    return None


def env_str(default: str, *suffixes: str) -> str:
    value = env_raw(*suffixes)
    return default if value is None else value


def env_bool(default: bool, *suffixes: str) -> bool:
    value = env_raw(*suffixes)
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off", ""):
        return False
    return default


def env_float(
    default: float, *suffixes: str, lo: float = 0.0, hi: float = math.inf
) -> float:
    value = env_raw(*suffixes)
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return min(hi, max(lo, number))


def env_int(default: int, *suffixes: str, lo: int = 0, hi: int = 10**9) -> int:
    value = env_raw(*suffixes)
    if value is None:
        return default
    try:
        number = int(value.strip(), 10)
    except (TypeError, ValueError):
        # Accept "4.0" style values rather than silently using the default.
        try:
            as_float = float(value)
        except (TypeError, ValueError):
            return default
        if not math.isfinite(as_float):
            return default
        number = int(as_float)
    return min(hi, max(lo, number))
