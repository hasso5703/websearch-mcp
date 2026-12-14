# SPDX-License-Identifier: AGPL-3.0-only
"""Offline smoke tests for the upstream sync (no network access).

Run: PYTHONPATH=src python3 -m unittest discover -s tests -v
"""

import unittest

from unsloth_mcp_search._html_to_md import html_to_markdown


class HtmlToMdSyncTest(unittest.TestCase):
    def test_main_content_headings_code_and_superscript(self):
        html = (
            "<html><body><nav>menu</nav><main><h1>Title</h1>"
            "<p>E=mc<sup>2</sup></p>"
            "<pre><code>x = 1\ny = 2</code></pre>"
            "</main></body></html>"
        )
        out = html_to_markdown(html, main_content=True)
        self.assertIn("# Title", out)
        self.assertIn("E=mc^2", out)
        self.assertIn("x = 1\ny = 2", out)
        self.assertNotIn("menu", out)

    def test_merged_table_cells(self):
        html = "<table><tr><td colspan='2'>merged</td></tr></table>"
        out = html_to_markdown(html)
        self.assertIn("merged", out)

    def test_api_backward_compatible(self):
        # Positional source + main_content keyword, as web.py calls it.
        self.assertIn("hello", html_to_markdown("<p>hello</p>", main_content=True))
        self.assertIn("hello", html_to_markdown("<p>hello</p>"))


if __name__ == "__main__":
    unittest.main()
