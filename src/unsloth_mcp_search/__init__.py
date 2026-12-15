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

_package = sys.modules[__name__]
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
        _module = importlib.import_module(f"websearch_mcp.{_name}")
    except ImportError:  # optional submodule not present in this build
        continue
    sys.modules[f"{__name__}.{_name}"] = _module
    # Set the attribute on the package too, so
    # ``unsloth_mcp_search.web`` etc. resolve after a plain
    # ``import unsloth_mcp_search``.
    setattr(_package, _name, _module)

# ``server`` is a physical shim module (see server.py: ``python -m``
# needs a real file), so it is not sys.modules-aliased above. It is
# exposed as a package attribute lazily, so importing this package does
# not drag in FastMCP; importing ``unsloth_mcp_search.server`` loads
# the shim, which swaps itself for the real module object.
def __getattr__(name: str):
    if name == "server":
        module = importlib.import_module("websearch_mcp.server")
        setattr(_package, "server", module)
        return module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), "server"})

__all__ = ["fetch_page_text", "web_search", "__version__"]
