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



class FetchFixesTest(unittest.TestCase):
    def test_github_blob_to_raw(self):
        from unsloth_mcp_search.web import _github_blob_raw_url

        self.assertEqual(
            _github_blob_raw_url("https://github.com/o/r/blob/main/src/x.py"),
            "https://raw.githubusercontent.com/o/r/main/src/x.py",
        )
        self.assertIsNone(_github_blob_raw_url("https://github.com/o/r"))
        self.assertIsNone(_github_blob_raw_url("https://example.com/o/r/blob/main/x"))

    def test_meta_charset_sniffing(self):
        from unsloth_mcp_search.web import _sniff_meta_charset

        self.assertEqual(
            _sniff_meta_charset(b"<meta charset='windows-1252'>", "text/html"), "cp1252"
        )
        self.assertEqual(
            _sniff_meta_charset(
                b'<?xml version="1.0" encoding="iso-8859-1"?>', "application/xml"
            ),
            "cp1252",
        )
        self.assertIsNone(_sniff_meta_charset(b"<p>hi</p>", "text/html"))

    def test_bot_check_detection(self):
        from unsloth_mcp_search.web import _is_bot_check

        class Headers(dict):
            def get(self, key, default=None):
                return super().get(key.lower(), default)

        self.assertTrue(_is_bot_check(403, Headers({"server": "cloudflare"})))
        self.assertFalse(
            _is_bot_check(403, Headers({"server": "cloudflare", "cf-cache-status": "HIT"}))
        )
        self.assertTrue(_is_bot_check(429, Headers({"cf-mitigated": "challenge"})))
        self.assertFalse(_is_bot_check(404, Headers({"server": "nginx"})))


class PaginationTest(unittest.TestCase):
    def test_truncate_windows(self):
        from unsloth_mcp_search.web import _truncate_page_text

        text = "x" * 40000
        first = _truncate_page_text(text, 16000)
        self.assertIn('"start": 16000', first)
        self.assertIn("40000 chars total", first)
        second = _truncate_page_text(text, 16000, start=16000)
        self.assertIn('"start": 32000', second)
        last = _truncate_page_text(text, 16000, start=32000)
        self.assertEqual(last, "x" * 8000)
        self.assertIn("past the end", _truncate_page_text(text, 16000, start=99999))
        self.assertEqual(_truncate_page_text("short", 16000), "short")


class MultiAddressTest(unittest.TestCase):
    def test_pinned_walk_skips_dead_address(self):
        import socket

        from unsloth_mcp_search.web import _pinned_create_connection

        server = socket.socket()
        server.bind(("127.0.0.2", 0))
        server.listen(1)
        port = server.getsockname()[1]
        try:
            create = _pinned_create_connection(("127.0.0.1", "127.0.0.2"))
            sock = create(("127.0.0.1", port), timeout=5)
            self.assertEqual(sock.getpeername()[0], "127.0.0.2")
            sock.close()
        finally:
            server.close()

    def test_validate_rejects_non_public(self):
        from unsloth_mcp_search.web import _validate_and_resolve_host

        ok, reason, ips = _validate_and_resolve_host("127.0.0.1", 80)
        self.assertFalse(ok)
        self.assertEqual(ips, [])
        self.assertIn("non-public", reason)


class MetaRefreshGzipTest(unittest.TestCase):
    def test_meta_refresh_target(self):
        from unsloth_mcp_search.web import _meta_refresh_target

        body = b'<html><head><meta http-equiv="refresh" content="0; url=/next"></head>'
        self.assertEqual(
            _meta_refresh_target(body, "https://example.com/old"),
            "https://example.com/next",
        )
        slow = b'<meta http-equiv="refresh" content="30; url=/next">'
        self.assertIsNone(_meta_refresh_target(slow, "https://example.com/old"))
        inert = b"<script><meta http-equiv='refresh' content='0;url=/x'></script>"
        self.assertIsNone(_meta_refresh_target(inert, "https://example.com/old"))

    def test_content_decoder_gzip_and_deflate(self):
        import gzip
        import io
        import zlib

        from unsloth_mcp_search.web import _ContentDecoder, _read_capped_body

        for coding, payload in (
            ("gzip", gzip.compress(b"hello gzip")),
            ("deflate", zlib.compress(b"hello deflate")),
        ):
            resp = io.BytesIO(payload)
            resp.read1 = resp.read
            err, body = _read_capped_body(
                resp, 1024, 5, None, decoder=_ContentDecoder(coding)
            )
            self.assertIsNone(err)
            self.assertTrue(body.startswith(b"hello"))


class RedactionTest(unittest.TestCase):
    def test_credential_query_refused_before_engines(self):
        from unsloth_mcp_search.web import web_search

        out = web_search(query="api_key=sk-proj-1234567890abcdef1234567890 python")
        self.assertIn("never sent to search engines", out)
        self.assertNotIn("sk-proj", out)

    def test_overlong_query_refused(self):
        from unsloth_mcp_search.web import web_search

        self.assertIn("over 2000 characters", web_search(query="x" * 2001))

    def test_plain_query_unchanged(self):
        from unsloth_mcp_search._redaction import _sanitize_public_query

        self.assertEqual(
            _sanitize_public_query("best python framework", credentials_only=True),
            "best python framework",
        )


class FakeIpTest(unittest.TestCase):
    def test_public_name_guards(self):
        from unsloth_mcp_search.web import _is_public_name

        self.assertTrue(_is_public_name("example.com"))
        self.assertFalse(_is_public_name("localhost"))
        self.assertFalse(_is_public_name("printer.local"))
        self.assertFalse(_is_public_name("198.18.0.1"))
        self.assertFalse(_is_public_name("intranet"))

    def test_fake_ip_literal_still_refused(self):
        from unsloth_mcp_search.web import _validate_and_resolve_host

        ok, _reason, ips = _validate_and_resolve_host("198.18.0.1", 443)
        self.assertFalse(ok)
        self.assertEqual(ips, [])


class HtmlWindowTest(unittest.TestCase):
    def test_body_window_past_huge_head(self):
        import io

        from unsloth_mcp_search.web import _read_capped_body

        head = b"<html><head><script>" + b"x" * 2_000_000 + b"</script></head>"
        body = head + b"<body><main>real content</main>" + b"y" * 2_000_000 + b"</body></html>"
        resp = io.BytesIO(body)
        resp.read1 = resp.read
        err, data = _read_capped_body(
            resp, 8 * 1024 * 1024, 5, None, body_window=512 * 1024, charset="utf-8"
        )
        self.assertIsNone(err)
        self.assertIn(b"real content", data)
        self.assertLess(len(data), len(body))


class YoutubeTest(unittest.TestCase):
    def test_extract_video_id(self):
        from unsloth_mcp_search._youtube_transcript import extract_video_id

        self.assertEqual(
            extract_video_id("https://www.youtube.com/watch?v=dQw4w9WgXcQ"),
            "dQw4w9WgXcQ",
        )
        self.assertEqual(extract_video_id("https://youtu.be/dQw4w9WgXcQ"), "dQw4w9WgXcQ")
        self.assertIsNone(extract_video_id("https://example.com/watch?v=dQw4w9WgXcQ"))
        self.assertIsNone(extract_video_id("https://www.youtube.com/watch?v=short"))

    def test_page_summary_fallback(self):
        from unsloth_mcp_search.web import _youtube_page_summary

        html = (
            "<html><head><title>Some Talk - YouTube</title>"
            "<meta name='description' content='A talk about things.'></head></html>"
        )
        out = _youtube_page_summary("https://www.youtube.com/watch?v=dQw4w9WgXcQ", html)
        self.assertIn("Title: Some Talk", out)
        self.assertIn("A talk about things.", out)


if __name__ == "__main__":
    unittest.main()


class ReviewFixesTest(unittest.TestCase):
    def test_pdf_extraction_past_first_window(self):
        import io

        from pypdf import PdfWriter
        from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

        from unsloth_mcp_search.web import _extract_pdf_text

        writer = PdfWriter()
        for i in range(30):
            page = writer.add_blank_page(612, 792)
            stream = DecodedStreamObject()
            text = f"Page {i} " + "lorem ipsum dolor sit amet " * 40
            stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode())
            page[NameObject("/Contents")] = writer._add_object(stream)
            font = DictionaryObject()
            font.update(
                {
                    NameObject("/Type"): NameObject("/Font"),
                    NameObject("/Subtype"): NameObject("/Type1"),
                    NameObject("/BaseFont"): NameObject("/Helvetica"),
                }
            )
            page[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})}
            )
        buf = io.BytesIO()
        writer.write(buf)
        out = _extract_pdf_text(buf.getvalue(), 512 * 1024)
        self.assertGreater(len(out), 16000)
        self.assertIn("Page 29", out)

    def test_fake_ip_only_behind_proxy_refused_without_optout(self):
        from unittest import mock

        from unsloth_mcp_search import web

        with (
            mock.patch.object(web, "_explicit_proxy_applies", return_value=True),
            mock.patch.object(
                web,
                "_resolve_with_budget",
                return_value=(True, "", ["198.18.0.5"]),
            ),
            mock.patch.dict("os.environ", {}, clear=True),
        ):
            err, _body, _ct = web._fetch_url_raw("https://example.com/")
        self.assertIn("fake-IP", err)
        self.assertIn("WEBSEARCH_MCP_DISABLE_DNS_PINNING", err)
