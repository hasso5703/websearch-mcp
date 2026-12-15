# SPDX-License-Identifier: AGPL-3.0-only
"""Browser profile on/off: header coherence and headers actually emitted."""

from __future__ import annotations

import os
import re
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _support import LocalServer, clean_env, local_fetch  # noqa: E402

from websearch_mcp import web  # noqa: E402

PAGE = (200, {"Content-Type": "text/html; charset=utf-8"}, "<html><body>hi</body></html>")


class HeaderCoherenceTest(unittest.TestCase):
    def setUp(self):
        web._reset_sticky_browser_profile()
        self.addCleanup(web._reset_sticky_browser_profile)

    def profile(self, family):
        return next(p for p in web._BROWSER_PROFILES if p["family"] == family)

    def test_chrome_client_hints_match_ua(self):
        with clean_env():
            headers = web._fetch_headers("example.com", self.profile("chrome"))
        major = re.search(r"Chrome/(\d+)", headers["User-Agent"]).group(1)
        self.assertIn(f'"Google Chrome";v="{major}"', headers["sec-ch-ua"])
        self.assertIn(f'"Chromium";v="{major}"', headers["sec-ch-ua"])
        self.assertEqual(headers["sec-ch-ua-mobile"], "?0")
        self.assertIn(headers["sec-ch-ua-platform"], ('"Windows"', '"macOS"', '"Linux"'))
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Sec-Fetch-Dest"], "document")
        self.assertEqual(headers["Sec-Fetch-User"], "?1")
        self.assertEqual(headers["Upgrade-Insecure-Requests"], "1")

    def test_firefox_and_safari_have_no_client_hints(self):
        with clean_env():
            for family in ("firefox", "safari"):
                headers = web._fetch_headers("example.com", self.profile(family))
                self.assertFalse(
                    any(k.lower().startswith("sec-ch-") for k in headers), family
                )
                self.assertEqual(headers["Sec-Fetch-Dest"], "document")
        firefox = web._fetch_headers("example.com", self.profile("firefox"))
        rv = re.search(r"rv:([\d.]+)", firefox["User-Agent"]).group(1)
        self.assertIn(f"Firefox/{rv}", firefox["User-Agent"])

    def test_versions_are_recent(self):
        # Checked 2026-12: Chrome 159 / Firefox 162 / Safari 27.2 stable.
        # Floors, not exact pins, so a refresh does not break the suite;
        # a profile years stale is itself a bot signal.
        uas = " ".join(p["ua"] for p in web._BROWSER_PROFILES)
        self.assertGreaterEqual(int(re.search(r"Chrome/(\d+)", uas).group(1)), 155)
        self.assertGreaterEqual(int(re.search(r"Firefox/(\d+)", uas).group(1)), 158)
        self.assertGreaterEqual(
            float(re.search(r"Version/([\d.]+) Safari", uas).group(1)), 27.0
        )

    def test_accept_language_default_override_and_sanitized(self):
        with clean_env():
            headers = web._fetch_headers("example.com", self.profile("chrome"))
        self.assertEqual(headers["Accept-Language"], "fr-FR,fr;q=0.9,en;q=0.8")
        with clean_env(WEBSEARCH_MCP_ACCEPT_LANGUAGE="de-DE,de;q=0.9"):
            headers = web._fetch_headers("example.com", self.profile("chrome"))
        self.assertEqual(headers["Accept-Language"], "de-DE,de;q=0.9")
        with clean_env(WEBSEARCH_MCP_ACCEPT_LANGUAGE="en\r\nX-Injected: 1"):
            headers = web._fetch_headers("example.com", self.profile("chrome"))
        self.assertNotIn("\r", headers["Accept-Language"])
        self.assertNotIn("\n", headers["Accept-Language"])

    def test_honest_profile_minimal(self):
        headers = web._fetch_headers("example.com", None)
        self.assertEqual(headers["User-Agent"], web._HONEST_UA)
        self.assertIn("websearch-mcp/", headers["User-Agent"])
        self.assertFalse(any(k.startswith("Sec-") for k in headers))
        self.assertNotIn("Accept-Language", headers)

    def test_never_advertises_undecodable_encodings(self):
        with clean_env():
            for profile in [*web._BROWSER_PROFILES, None]:
                headers = web._fetch_headers("example.com", profile)
                self.assertNotIn("br", headers["Accept-Encoding"])
                self.assertNotIn("zstd", headers["Accept-Encoding"])


    def test_accept_differs_per_family(self):
        with clean_env():
            accepts = {
                family: web._fetch_headers("example.com", self.profile(family))[
                    "Accept"
                ]
                for family in ("chrome", "firefox", "safari")
            }
        self.assertEqual(len(set(accepts.values())), 3)
        self.assertIn("image/apng", accepts["chrome"])
        self.assertIn("image/svg+xml", accepts["firefox"])
        self.assertNotIn("image/", accepts["safari"])

    def test_sec_fetch_user_only_initial_navigation(self):
        with clean_env():
            for family in ("chrome", "firefox"):
                initial = web._fetch_headers(
                    "example.com", self.profile(family)
                )
                hop = web._fetch_headers(
                    "example.com",
                    self.profile(family),
                    fetch_site="same-origin",
                    initial_navigation=False,
                )
                self.assertEqual(initial["Sec-Fetch-User"], "?1", family)
                self.assertNotIn("Sec-Fetch-User", hop, family)

    def test_fetch_site_values(self):
        cases = (
            ("https://example.com/a", "https://example.com/b", "same-origin"),
            ("https://example.com/a", "https://sub.example.com/b", "same-site"),
            ("https://sub.example.com/a", "https://example.com/b", "same-site"),
            ("http://example.com/a", "https://example.com/b", "same-site"),
            ("https://example.com/a", "https://other.com/b", "cross-site"),
            ("https://example.co.uk/a", "https://other.co.uk/b", "cross-site"),
            ("https://example.co.uk/a", "https://sub.example.co.uk/b", "same-site"),
        )
        for prev, new, expected in cases:
            self.assertEqual(web._fetch_site_value(prev, new), expected, (prev, new))

    def test_invalid_browser_profile_value_fails_closed(self):
        from websearch_mcp import _env

        _env._warned_invalid_bool.clear()
        with clean_env(WEBSEARCH_MCP_BROWSER_PROFILE="maybe"):
            with self.assertLogs("websearch_mcp._env", level="WARNING"):
                self.assertFalse(web._browser_profile_enabled())


class EmittedHeadersTest(unittest.TestCase):
    """Headers as received by a real local HTTP server."""

    def setUp(self):
        web._reset_sticky_browser_profile()
        self.addCleanup(web._reset_sticky_browser_profile)

    def fetch(self, routes, path="/", env=None, profile=None):
        with LocalServer(routes) as server:
            with local_fetch(server) as base:
                # local_fetch sets its own env; layer profile env inside it.
                with mock.patch.dict(os.environ, env or {}):
                    if profile is not None:
                        with mock.patch.object(
                            web, "_process_browser_profile", return_value=profile
                        ):
                            err, body, _ = web._fetch_url_raw(base + path)
                    else:
                        err, body, _ = web._fetch_url_raw(base + path)
            return err, body, server.requests, server.port

    def test_profile_on_emits_browser_headers(self):
        chrome = next(p for p in web._BROWSER_PROFILES if p["family"] == "chrome")
        err, body, requests, port = self.fetch(
            {"/": PAGE}, env={"WEBSEARCH_MCP_BROWSER_PROFILE": "on"}, profile=chrome
        )
        self.assertIsNone(err)
        _, headers = requests[0]
        self.assertEqual(headers["user-agent"], chrome["ua"])
        self.assertEqual(headers["host"], f"example.com:{port}")
        self.assertIn("sec-ch-ua", headers)
        self.assertEqual(headers["sec-fetch-dest"], "document")
        self.assertEqual(headers["accept-language"], "fr-FR,fr;q=0.9,en;q=0.8")
        self.assertIn("text/html", headers["accept"])

    def test_profile_off_emits_honest_ua(self):
        err, body, requests, _ = self.fetch(
            {"/": PAGE}, env={"WEBSEARCH_MCP_BROWSER_PROFILE": "off"}
        )
        self.assertIsNone(err)
        _, headers = requests[0]
        self.assertEqual(headers["user-agent"], web._HONEST_UA)
        self.assertNotIn("sec-fetch-dest", headers)
        self.assertNotIn("sec-ch-ua", headers)
        self.assertNotIn("accept-language", headers)

    def test_profile_default_on_and_old_prefix_off(self):
        err, _, requests, _ = self.fetch({"/": PAGE})
        self.assertIsNone(err)
        self.assertIn("Mozilla/5.0", requests[0][1]["user-agent"])
        err, _, requests, _ = self.fetch(
            {"/": PAGE}, env={"UNSLOTH_MCP_BROWSER_PROFILE": "off"}
        )
        self.assertEqual(requests[0][1]["user-agent"], web._HONEST_UA)

    def test_profile_stable_across_redirect_hops(self):
        routes = {
            "/": (302, {"Location": "/next"}, b""),
            "/next": PAGE,
        }
        err, _, requests, _ = self.fetch(
            routes, env={"WEBSEARCH_MCP_BROWSER_PROFILE": "on"}
        )
        self.assertIsNone(err)
        self.assertEqual(len(requests), 2)
        self.assertEqual(
            requests[0][1]["user-agent"], requests[1][1]["user-agent"]
        )
        self.assertEqual(requests[1][1]["sec-fetch-site"], "same-origin")
        # Sec-Fetch-User only on the initial navigation.
        if "sec-fetch-user" in requests[0][1]:
            self.assertNotIn("sec-fetch-user", requests[1][1])

    def test_profile_sticky_per_process_not_per_fetch(self):
        chrome = next(p for p in web._BROWSER_PROFILES if p["family"] == "chrome")
        firefox = next(
            p for p in web._BROWSER_PROFILES if p["family"] == "firefox"
        )
        with LocalServer({"/": PAGE}) as server:
            with local_fetch(server) as base:
                with mock.patch.object(
                    web.random, "choice", side_effect=[chrome, firefox]
                ) as choice:
                    web._fetch_url_raw(base + "/")
                    web._fetch_url_raw(base + "/")
        self.assertEqual(choice.call_count, 1)  # chosen once per process
        uas = [headers["user-agent"] for _path, headers in server.requests]
        self.assertEqual(uas, [chrome["ua"], chrome["ua"]])

    def test_subdomain_redirect_is_same_site(self):
        with LocalServer({"/": PAGE}) as server:
            with local_fetch(server) as base:
                # Redirect example.com -> sub.example.com (same site,
                # different origin); DNS stub resolves both locally.
                server._server.routes["/"] = (
                    302,
                    {"Location": f"http://sub.example.com:{server.port}/next"},
                    b"",
                )
                server._server.routes["/next"] = PAGE
                err, body, _ = web._fetch_url_raw(base + "/")
            requests = server.requests
        self.assertIsNone(err)
        self.assertEqual(requests[1][1]["sec-fetch-site"], "same-site")

    def test_explicit_api_ua_gets_no_browser_hints(self):
        with LocalServer({"/": PAGE}) as server:
            with local_fetch(server) as base:
                err, _, _ = web._fetch_url_raw(
                    base + "/",
                    extra_headers={"User-Agent": web._HONEST_UA},
                )
            headers = server.requests[0][1]
        self.assertIsNone(err)
        self.assertEqual(headers["user-agent"], web._HONEST_UA)
        self.assertNotIn("sec-ch-ua", headers)


if __name__ == "__main__":
    unittest.main()
