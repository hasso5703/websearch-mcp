# SPDX-License-Identifier: AGPL-3.0-only
"""Environment configuration with the v0.4 rename's double read.

Every setting is read as ``WEBSEARCH_MCP_<suffix>`` first, falling back to
the pre-rename ``UNSLOTH_MCP_<suffix>`` so existing client configurations
keep working. Numeric readers clamp to a sane range and reject non-finite
values (``inf``/``nan``) so a bad override can never crash the server or
disable a bound.
"""

from __future__ import annotations

import logging
import math
import os

logger = logging.getLogger(__name__)
_warned_invalid_bool: set[str] = set()

_PREFIXES = ("WEBSEARCH_MCP_", "UNSLOTH_MCP_")


def env_raw(*suffixes: str) -> str | None:
    """First set value among ``WEBSEARCH_MCP_<suffix>`` / ``UNSLOTH_MCP_<suffix>``.

    Several suffixes may be given for settings that gained a shorter alias;
    the new prefix wins over the old one, and earlier suffixes win over
    later ones within a prefix. An empty new variable does not mask a
    set old one (a blanked-out line in a client config must not silently
    drop the working legacy setting); empty only wins when nothing
    non-empty is set anywhere.
    """
    first_empty: str | None = None
    for prefix in _PREFIXES:
        for suffix in suffixes:
            value = os.environ.get(prefix + suffix)
            if value is None:
                continue
            if value.strip():
                return value
            if first_empty is None:
                first_empty = value
    return first_empty


def env_str(default: str, *suffixes: str) -> str:
    value = env_raw(*suffixes)
    return default if value is None else value


def env_bool(
    default: bool, *suffixes: str, on_invalid: bool | None = None
) -> bool:
    """Boolean setting. Garbage keeps ``default`` unless ``on_invalid``
    is given, in which case it wins (fail-closed for settings whose
    default is the permissive value) and a warning is logged once."""
    value = env_raw(*suffixes)
    if value is None:
        return default
    lowered = value.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off", ""):
        return False
    if on_invalid is not None:
        key = "/".join(suffixes)
        if key not in _warned_invalid_bool:
            _warned_invalid_bool.add(key)
            logger.warning(
                "invalid boolean for %s; using %s (fail-closed)",
                "WEBSEARCH_MCP_" + suffixes[0],
                on_invalid,
            )
        return on_invalid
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
