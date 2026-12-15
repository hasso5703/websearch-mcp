# SPDX-License-Identifier: AGPL-3.0-only
"""HTML→Markdown: links, images, schemes, tables, anti-quadratic perf."""

from __future__ import annotations

import time
import unittest

from websearch_mcp import web
from websearch_mcp._html_to_md import html_to_markdown

BASE = "https://example.com/dir/page.html"


class LinksTest(unittest.TestCase):
    def test_relative_links_resolved(self):
        out = html_to_markdown(
            '<p><a href="/abs">a</a> <a href="sib.html">b</a> '
            '<a href="../up">c</a> <a href="//cdn.example.com/x">d</a> '
            '<a href="#frag">e</a> <a href="?q=1">f</a></p>',
            base_url=BASE,
        )
        self.assertIn("[a](https://example.com/abs)", out)
        self.assertIn("[b](https://example.com/dir/sib.html)", out)
        self.assertIn("[c](https://example.com/up)", out)
        self.assertIn("[d](https://cdn.example.com/x)", out)
        self.assertIn("[e](https://example.com/dir/page.html#frag)", out)
        self.assertIn("[f](https://example.com/dir/page.html?q=1)", out)

    def test_base_tag_wins_over_page_url(self):
        out = html_to_markdown(
            '<html><head><base href="https://cdn.example.org/sub/"></head>'
            '<body><a href="a.html">A</a></body></html>',
            base_url=BASE,
        )
        self.assertIn("[A](https://cdn.example.org/sub/a.html)", out)

    def test_relative_base_tag(self):
        out = html_to_markdown(
            '<html><head><base href="/sub/"></head>'
            '<body><a href="a">A</a></body></html>',
            base_url=BASE,
        )
        self.assertIn("[A](https://example.com/sub/a)", out)

    def test_dangerous_schemes_neutralized(self):
        out = html_to_markdown(
            '<p><a href="javascript:alert(1)">js</a> '
            '<a href="data:text/html,evil">data</a> '
            '<a href="file:///etc/passwd">file</a> '
            '<a href="tel:+3312345">tel</a> '
            '<a href="mailto:a@example.com">mail</a></p>',
            base_url=BASE,
        )
        self.assertNotIn("javascript:", out)
        self.assertNotIn("data:text", out)
        self.assertNotIn("file://", out)
        self.assertIn("js", out)  # link text survives, destination dropped
        self.assertIn("[mail](mailto:a@example.com)", out)

    def test_destination_escaping(self):
        out = html_to_markdown(
            '<p><a href="https://example.com/a b">spaced</a></p>', base_url=BASE
        )
        self.assertIn("(https://example.com/a%20b)", out)


    def test_link_text_brackets_always_escaped(self):
        out = html_to_markdown(
            '<p><a href="https://example.com/real">'
            "click ](https://evil.example) now</a></p>",
            base_url=BASE,
        )
        self.assertIn(
            r"[click \](https://evil.example) now](https://example.com/real)",
            out,
        )

    def test_generated_image_markup_not_escaped_but_text_is(self):
        out = html_to_markdown(
            '<p><a href="/p">![thumb](https://example.com/t.png) '
            '<img src="/t.png" alt="thumb"></a></p>',
            base_url="https://example.com/",
        )
        # Page-supplied image syntax is escaped; the generated one is not.
        self.assertIn(r"!\[thumb\]", out)
        self.assertIn(
            "![thumb](https://example.com/t.png)](https://example.com/p)", out
        )


class ImagesTest(unittest.TestCase):
    def test_images_rendered_and_resolved(self):
        out = html_to_markdown(
            '<p><img src="/i.png" alt="pic"> <img src="j.png"></p>', base_url=BASE
        )
        self.assertIn("![pic](https://example.com/i.png)", out)
        self.assertIn("![](https://example.com/dir/j.png)", out)

    def test_linked_image_kept(self):
        out = html_to_markdown(
            '<p><a href="/p"><img src="/t.png" alt="thumb"></a></p>', base_url=BASE
        )
        self.assertIn("[![thumb](https://example.com/t.png)](https://example.com/p)", out)

    def test_unusable_image_falls_back_to_alt(self):
        out = html_to_markdown(
            '<p><img alt="only alt"> '
            '<img src="data:image/png;base64,AAAA" alt="inline"></p>',
            base_url=BASE,
        )
        self.assertIn("[image: only alt]", out)
        self.assertIn("[image: inline]", out)
        self.assertNotIn("base64", out)


class TablesTest(unittest.TestCase):
    def test_irregular_table_padded_caption_separate(self):
        out = html_to_markdown(
            "<table><caption>Cap</caption>"
            "<tr><th>A</th><th>B</th><th>C</th></tr>"
            "<tr><td>1</td></tr>"
            "<tr><td>1</td><td>2</td><td>3</td><td>4</td></tr></table>"
        )
        lines = [line for line in out.splitlines() if line.strip()]
        self.assertEqual(lines[0], "Cap")
        rows = [line for line in lines if line.startswith("|")]
        self.assertEqual(len(rows), 4)  # header, separator, two body rows
        widths = {row.count("|") for row in rows}
        self.assertEqual(len(widths), 1, rows)  # every row padded to one width
        self.assertIn("| 1 |  |  |  |", rows)


class PerfTest(unittest.TestCase):
    """The old converter was quadratic (480 KB ≈ 51 s). Bound it hard."""

    def test_many_paragraphs_linear(self):
        doc = "".join(
            f'<div><p>para {i} <a href="/{i}">link</a> text text text</p></div>'
            for i in range(8000)
        )
        self.assertGreater(len(doc), 300_000)
        started = time.monotonic()
        out = html_to_markdown(doc, base_url="https://example.com/")
        elapsed = time.monotonic() - started
        self.assertIn("para 7999", out)
        self.assertLess(elapsed, 3.0, f"conversion took {elapsed:.2f}s")

    def test_deep_nesting_and_unclosed_tags(self):
        for doc in (
            "<div>" * 20000 + "deep" + "</div>" * 20000,
            "<span>" * 20000 + "deep",
        ):
            started = time.monotonic()
            out = html_to_markdown(doc)
            self.assertLess(time.monotonic() - started, 3.0)
            self.assertIn("deep", out)


class FallbackPerfTest(unittest.TestCase):
    """_fallback_text was quadratic on unclosed script/style tags."""

    def test_unclosed_skip_tags_linear(self):
        for doc in (
            "<script>" + "x" * 500_000,
            "<script>" * 60_000,
            "<style>" * 60_000 + "body{}",
            "<noscript>" + "y" * 500_000,
            "<div " * 100_000,
            "<p>text</p>" * 40_000,
        ):
            started = time.monotonic()
            out = web._fallback_text(doc)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 1.0, f"{len(doc)} chars took {elapsed:.2f}s")
            self.assertNotIn("x" * 100, out)

    def test_fallback_strips_skip_contents_keeps_text(self):
        out = web._fallback_text(
            "<p>hi &amp; bye</p><script>evil()</script>"
            "<style>.x{}</style><noscript>no</noscript><p>end</p>"
        )
        self.assertIn("hi & bye", out)
        self.assertIn("end", out)
        self.assertNotIn("evil", out)
        self.assertNotIn(".x{}", out)
        self.assertNotIn("no", out.splitlines())

    def test_truncate_huge_head_unclosed_title_bounded(self):
        doc = (
            "<html><head><base href='https://cdn.example.com/'>"
            "<title>Real Title</title>" + "<script>" + "x" * 400_000
            + "</script></head><body>CONTENT</body></html>"
        )
        started = time.monotonic()
        out = web._truncate_huge_head(doc)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertIn("cdn.example.com", out)
        self.assertIn("Real Title", out)
        self.assertIn("CONTENT", out)
        self.assertLess(len(out), 10_000)
        unclosed = (
            "<html><head>" + "<title " + "x" * 400_000
            + "</head><body>CONTENT</body></html>"
        )
        started = time.monotonic()
        out = web._truncate_huge_head(unclosed)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertIn("CONTENT", out)


class ConversionBoundTest(unittest.TestCase):
    def setUp(self):
        self._saved = web._convert_semaphore

    def tearDown(self):
        web._convert_semaphore = self._saved

    def test_semaphore_caps_abandoned_conversion_threads(self):
        import threading

        web._convert_semaphore = threading.BoundedSemaphore(1)
        release = threading.Event()
        ok, _ = web._run_bounded(
            lambda: release.wait(5), time.monotonic() + 0.2
        )
        self.assertFalse(ok)  # abandoned at deadline
        # Slot still held by the abandoned worker: next conversion is
        # refused within its budget instead of spawning another thread.
        called = []
        started = time.monotonic()
        ok, _ = web._run_bounded(
            lambda: called.append(1), time.monotonic() + 0.2
        )
        self.assertFalse(ok)
        self.assertEqual(called, [])
        self.assertLess(time.monotonic() - started, 1.0)
        release.set()
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            ok, value = web._run_bounded(lambda: "done", time.monotonic() + 1)
            if ok:
                break
            time.sleep(0.05)
        self.assertEqual((ok, value), (True, "done"))


if __name__ == "__main__":
    unittest.main()
