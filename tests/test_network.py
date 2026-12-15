# SPDX-License-Identifier: AGPL-3.0-only
"""Real-network tests. Skipped unless RUN_NETWORK_TESTS=1.

These hit live search engines and sites, so they are for manual runs and
release checks, never CI: engine rate limits make them flaky by nature.
"""

from __future__ import annotations

import os
import unittest

from websearch_mcp import web

RUN = os.environ.get("RUN_NETWORK_TESTS") == "1"


@unittest.skipUnless(RUN, "set RUN_NETWORK_TESTS=1 for live network tests")
class NetworkTest(unittest.TestCase):
    def test_real_search(self):
        out = web.web_search(query="python documentation")
        self.assertIn("<untrusted_web_content>", out)
        self.assertIn("URL:", out)

    def test_real_fetch(self):
        out = web.web_search(url="https://example.com/")
        self.assertIn("Example Domain", out)

    def test_browser_profile_fetch(self):
        # A site that commonly refuses non-browser clients.
        out = web.web_search(url="https://en.wikipedia.org/wiki/Python_(programming_language)")
        self.assertIn("Python", out)


if __name__ == "__main__":
    unittest.main()
