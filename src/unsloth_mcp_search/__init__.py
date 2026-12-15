# SPDX-License-Identifier: AGPL-3.0-only
"""Backward-compatible shim: the package was renamed to ``websearch_mcp``
in v0.4.0. Submodules are aliased in ``sys.modules`` so there is exactly
one copy of each module (and of the governor singleton) whichever name a
caller imports.
"""

from __future__ import annotations

import importlib
import sys

from websearch_mcp import __all__, __version__, fetch_page_text, web_search

for _name in (
    "_env",
    "_html_to_md",
    "_redaction",
    "_search",
    "_youtube_transcript",
    "governor",
    "web",
):
    try:
        sys.modules[f"{__name__}.{_name}"] = importlib.import_module(
            f"websearch_mcp.{_name}"
        )
    except ImportError:  # optional submodule not present in this build
        pass

__all__ = ["fetch_page_text", "web_search", "__version__"]
