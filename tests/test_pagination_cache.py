# SPDX-License-Identifier: AGPL-3.0-only
"""Pagination windows served from the document cache, fetch admission."""

from __future__ import annotations

import itertools
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _support import clean_env, fake_transport  # noqa: E402

from websearch_mcp import web  # noqa: E402
from websearch_mcp.governor import governor  # noqa: E402

_counter = itertools.count()
TEXT = {"Content-Type": "text/plain; charset=utf-8"}


def unique_url():
    return f"https://example.com/doc-{next(_counter)}"


class PaginationCacheTest(unittest.TestCase):
    def test_windows_served_without_refetch(self):
        body = "abcdefghij" * 4000  # 40k chars, cacheable
        url = unique_url()
        with clean_env(), fake_transport([(200, TEXT, body)]) as opener:
            first = web.fetch_page_text(url)
            self.assertIn('"start": 16000', first)
            self.assertIn("40000 chars total", first)
            second = web.fetch_page_text(url, start=16000)
            self.assertIn('"start": 32000', second)
            last = web.fetch_page_text(url, start=32000)
            self.assertEqual(last, body[32000:])
            past = web.fetch_page_text(url, start=99999)
            self.assertIn("past the end", past)
        self.assertEqual(len(opener.requests), 1)  # one fetch, four windows

    def test_short_page_not_cached(self):
        url = unique_url()
        with clean_env(), fake_transport([(200, TEXT, "tiny")] * 2) as opener:
            self.assertEqual(web.fetch_page_text(url), "tiny")
            self.assertEqual(web.fetch_page_text(url), "tiny")
        self.assertEqual(len(opener.requests), 2)

    def test_blocked_url_refused_before_cache(self):
        url = unique_url() + "?token=FAKESECRETVALUE123"
        with clean_env(), fake_transport([]) as opener:
            out = web.fetch_page_text(url)
        self.assertIn("Blocked", out)
        self.assertNotIn("FAKESECRETVALUE123", out)
        self.assertEqual(opener.requests, [])

    def test_document_cache_key_hashed(self):
        url = unique_url()
        body = "x" * 1000
        with clean_env(), fake_transport([(200, TEXT, body)]):
            web.fetch_page_text(url)
        for stored in governor._cache:
            self.assertNotIn("example.com", stored)

    def test_negative_start_clamped(self):
        url = unique_url()
        with clean_env(), fake_transport([(200, TEXT, "y" * 1000)]):
            out = web.fetch_page_text(url, start=-50)
        self.assertTrue(out.startswith("yyyy"))

    def test_truncation_notice_inside_untrusted_block(self):
        url = unique_url()
        body = "z" * 40000
        with clean_env(), fake_transport([(200, TEXT, body)]):
            out = web.web_search(url=url)
        self.assertIn("<untrusted_web_content>", out)
        self.assertLess(out.index('"start": 16000'), out.index("</untrusted_web_content>"))


class DocumentCachePolicyTest(unittest.TestCase):
    def cache_expiries(self):
        return [exp for exp, _text, _size in governor._cache.values()]

    def test_encode_document_no_duplication_when_identical(self):
        full = "x" * 1000
        for stripped in (None, full):
            encoded = web._encode_document(full, stripped)
            self.assertLess(len(encoded), len(full) + 20)
            self.assertEqual(web._decode_document(encoded), (full, full))
        encoded = web._encode_document(full, "y" * 10)
        self.assertEqual(web._decode_document(encoded), (full, "y" * 10))

    def test_incomplete_document_cached_degraded_ttl_only(self):
        url = unique_url()
        body = "z" * 1000
        before = time.monotonic()
        keys_before = set(governor._cache)
        with clean_env(), fake_transport(
            [(200, {**TEXT, "Content-Length": "99999"}, body)]
        ):
            out = web.fetch_page_text(url)
        self.assertIn("may be incomplete", out)
        expiries = [
            exp
            for key, (exp, _t, _s) in governor._cache.items()
            if key not in keys_before
        ]
        self.assertTrue(expiries)
        # Degraded TTL (120s default), nowhere near the full 600s.
        self.assertLess(max(expiries) - before, governor.degraded_ttl_s + 30)

    def test_fallback_conversion_cached_degraded_ttl_only(self):
        url = unique_url()
        keys_before = set(governor._cache)
        before = time.monotonic()
        fallback_text = "fallback text " * 100
        with (
            clean_env(),
            fake_transport([(200, {"Content-Type": "text/html"}, "<html>x</html>")]),
            mock.patch.object(
                web,
                "_convert_html",
                return_value=(fallback_text, None, True),
            ),
        ):
            out = web.fetch_page_text(url)
        self.assertIn("fallback text", out)
        expiries = [
            exp
            for key, (exp, _t, _s) in governor._cache.items()
            if key not in keys_before
        ]
        self.assertTrue(expiries)
        self.assertLess(max(expiries) - before, governor.degraded_ttl_s + 30)

    def test_long_error_not_cached(self):
        url = unique_url()
        long_error = "Failed to fetch URL: HTTP 500. " + "detail " * 200
        self.assertFalse(web._is_fetch_cacheable(long_error))
        self.assertIsNone(web._document_cache_ttl(long_error))
        bot = "Please verify. The site's bot protection blocked this. " + "x" * 600
        self.assertFalse(web._is_fetch_cacheable(bot))
        with clean_env(), fake_transport(
            [(500, TEXT, "boom " * 300)] * 2
        ) as opener:
            web.fetch_page_text(url)
            web.fetch_page_text(url)
        self.assertEqual(len(opener.requests), 2)  # refetched, not cached

    def test_cache_key_includes_browser_profile(self):
        url = unique_url()
        body = "p" * 1000
        with fake_transport([(200, TEXT, body)] * 2) as opener:
            with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE="on"):
                web.fetch_page_text(url)
            with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE="off"):
                web.fetch_page_text(url)
            with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE="off"):
                web.fetch_page_text(url)  # same variant: cached
        self.assertEqual(len(opener.requests), 2)


class FetchAdmissionTest(unittest.TestCase):
    def test_identical_concurrent_fetches_coalesce(self):
        url = unique_url()
        body = "c" * 1000

        def slow(req):
            time.sleep(0.3)
            return 200, TEXT, body

        results = []
        with clean_env(), fake_transport([slow]) as opener:
            threads = [
                threading.Thread(
                    target=lambda: results.append(web.fetch_page_text(url)),
                    daemon=True,
                )
                for _ in range(3)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(5)
        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(results, [body] * 3)

    def test_fetch_semaphore_busy(self):
        url = unique_url()
        semaphore = threading.BoundedSemaphore(1)
        semaphore.acquire()
        started = time.monotonic()
        with (
            clean_env(),
            fake_transport([(200, TEXT, "never")]) as opener,
            mock.patch.object(web, "_get_fetch_semaphore", return_value=semaphore),
        ):
            out = web.fetch_page_text(url, timeout=1)
        self.assertIn("Fetch is busy", out)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(opener.requests, [])


if __name__ == "__main__":
    unittest.main()
