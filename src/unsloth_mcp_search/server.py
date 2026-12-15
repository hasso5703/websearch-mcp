# SPDX-License-Identifier: AGPL-3.0-only
"""Backward-compatible ``unsloth_mcp_search.server`` entry point.

The package was renamed to ``websearch_mcp`` in v0.4.0. This physical
shim exists because ``python -m unsloth_mcp_search.server`` needs a real
module file for runpy to execute (a ``sys.modules`` alias alone makes
runpy fail with a loader mismatch). Importing it swaps in the real
``websearch_mcp.server`` module, so there is exactly one server object
whichever name a caller uses.
"""

from __future__ import annotations

import sys as _sys

from websearch_mcp import server as _server
from websearch_mcp.server import main, mcp, web_search

__all__ = ["main", "mcp", "web_search"]

if __name__ == "__main__":
    main()
else:
    _sys.modules[__name__] = _server
