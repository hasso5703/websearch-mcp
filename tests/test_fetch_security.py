# SPDX-License-Identifier: AGPL-3.0-only
"""SSRF gate, pinning, redirects, ports, credential parameters, charsets."""

from __future__ import annotations

import io
import os
import socket
import time
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _support import PUBLIC_IP, clean_env, fake_transport  # noqa: E402

from websearch_mcp import web  # noqa: E402

FAKE = "FAKESECRETVALUE123"
HTML = {"Content-Type": "text/html; charset=utf-8"}


def addrinfo(*ips):
    out = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, 443, 0, 0) if ":" in ip else (ip, 443)
        out.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
    return out


class UrlGateTest(unittest.TestCase):
    def gate(self, url, **kw):
        with clean_env():
            return web._check_url_access(url, **kw)

    def test_only_http_https(self):
        for url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ftp://example.com/x",
            "gopher://example.com/x",
        ):
            allowed, reason, _ = self.gate(url)
            self.assertFalse(allowed, url)
            self.assertIn("only http/https", reason)

    def test_userinfo_refused_without_echo(self):
        allowed, reason, _ = self.gate(f"https://user:{FAKE}@example.com/")
        self.assertFalse(allowed)
        self.assertIn("embedded credentials", reason)
        self.assertNotIn(FAKE, reason)

    def test_secret_params_refused_initial(self):
        for url in (
            f"https://example.com/x?api_key={FAKE}",
            f"https://example.com/x?X-Amz-Signature={FAKE}",
            f"https://example.com/x?access_token={FAKE}",
            f"https://example.com/x#token={FAKE}",
            f"https://example.com/x?api%5Fkey={FAKE}",
            f"https://example.com/x?session_id={FAKE}&page=2",
        ):
            allowed, reason, _ = self.gate(url)
            self.assertFalse(allowed, url)
            self.assertIn("credential-like parameter", reason)
            self.assertNotIn(FAKE, reason)

    def test_benign_params_allowed(self):
        allowed, _, host = self.gate("https://example.com/x?page=2&q=token+bucket")
        self.assertTrue(allowed)
        self.assertEqual(host, "example.com")

    def test_secret_param_suffix_spellings_refused(self):
        for url in (
            f"https://example.com/x?id_token={FAKE}",
            f"https://example.com/x?x-api-key={FAKE}",
            f"https://example.com/x?session_key={FAKE}",
            f"https://example.com/x?personal_access_token={FAKE}",
            f"https://example.com/x?aws_secret_access_key={FAKE}",
            f"https://example.com/x?X-Amz-Security-Token={FAKE}",
            f"https://example.com/x?idToken={FAKE}",
            f"https://example.com/x?a=1;token={FAKE}",
            f"https://example.com/x#/cb?token={FAKE}",
            f"https://example.com/x;jsessionid={FAKE}",
        ):
            allowed, reason, _ = self.gate(url)
            self.assertFalse(allowed, url)
            self.assertNotIn(FAKE, reason)

    def test_suffix_lookalikes_allowed(self):
        for url in (
            "https://example.com/x?monkey=1&keyboard=2&author=3",
            "https://example.com/x?tokenizer=bert&auth_type=oauth&key_id=42",
            "https://example.com/x?secretary=1&authority=2",
        ):
            self.assertTrue(self.gate(url)[0], url)

    def test_search_href_credentials_scrubbed_not_reemitted(self):
        results = web._usable_search_results(
            [
                {
                    "href": f"https://example.com/x?page=2&token={FAKE}&lang=fr",
                    "title": "t",
                    "body": "b",
                },
                {
                    "href": f"https://example.com/y#/cb?id_token={FAKE}&next=/home",
                    "title": "t",
                    "body": "b",
                },
            ]
        )
        self.assertEqual(len(results), 2)  # results kept, tokens removed
        for result in results:
            self.assertNotIn(FAKE, result["href"])
        self.assertIn("page=2", results[0]["href"])
        self.assertIn("next=/home", results[1]["href"])

    def test_signed_redirect_target_allowed_but_userinfo_not(self):
        # Redirect hops may legitimately be signed CDN URLs...
        allowed, _, _ = self.gate(
            f"https://cdn.example.com/x?sig={FAKE}", initial=False
        )
        self.assertTrue(allowed)
        # ...but userinfo and nonstandard ports stay refused at every hop.
        self.assertFalse(
            self.gate(f"https://user:{FAKE}@cdn.example.com/x", initial=False)[0]
        )
        self.assertFalse(self.gate("https://cdn.example.com:8443/x", initial=False)[0])

    def test_nonstandard_ports(self):
        self.assertFalse(self.gate("https://example.com:8443/")[0])
        self.assertFalse(self.gate("http://example.com:8080/")[0])
        self.assertTrue(self.gate("https://example.com:443/")[0])
        self.assertTrue(self.gate("http://example.com:80/")[0])
        with clean_env(WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS="1"):
            self.assertTrue(web._check_url_access("https://example.com:8443/")[0])
        # Pre-rename prefix still honoured.
        with clean_env(UNSLOTH_MCP_ALLOW_NONSTANDARD_PORTS="1"):
            self.assertTrue(web._check_url_access("https://example.com:8443/")[0])

    def test_malformed_and_overlong(self):
        self.assertFalse(self.gate("https://example.com:99999/")[0])
        self.assertFalse(self.gate("https:///no-host")[0])
        allowed, reason, _ = self.gate("https://example.com/" + "a" * 9000)
        self.assertFalse(allowed)
        self.assertIn("over 8192", reason)

    def test_display_url_strips_query_and_userinfo(self):
        shown = web._display_url(f"https://user:{FAKE}@example.com/path?x={FAKE}")
        self.assertEqual(shown, "https://example.com/path")
        self.assertNotIn(FAKE, shown)


class ResolveGateTest(unittest.TestCase):
    def resolve(self, host, ips, fake_ip=False):
        with (
            clean_env(),
            mock.patch.object(socket, "getaddrinfo", return_value=addrinfo(*ips)),
            mock.patch.object(web, "_resolver_is_fake_ip", return_value=fake_ip),
        ):
            return web._validate_and_resolve_host(host, 443)

    def test_public_ok_and_deduped(self):
        ok, reason, ips = self.resolve("example.com", [PUBLIC_IP, PUBLIC_IP, "1.1.1.1"])
        self.assertTrue(ok, reason)
        self.assertEqual(ips, [PUBLIC_IP, "1.1.1.1"])

    def test_non_public_rejected(self):
        for ip in (
            "127.0.0.1",  # loopback
            "10.0.0.5",  # RFC1918
            "172.16.0.9",
            "192.168.1.1",
            "169.254.169.254",  # cloud metadata link-local
            "100.64.0.1",  # CGNAT shared space
            "0.0.0.0",
            "224.0.0.1",  # multicast
            "::1",
            "fe80::1",
            "fd00::1",
        ):
            ok, reason, ips = self.resolve("example.com", [ip])
            self.assertFalse(ok, ip)
            self.assertEqual(ips, [])
            self.assertNotIn(ip, reason)  # no oracle echo

    def test_mixed_answers_rejected_wholesale(self):
        ok, _, ips = self.resolve("example.com", [PUBLIC_IP, "127.0.0.1"])
        self.assertFalse(ok)
        self.assertEqual(ips, [])

    def test_dns_failure_is_generic(self):
        with mock.patch.object(
            socket, "getaddrinfo", side_effect=socket.gaierror("internal detail")
        ):
            ok, reason, ips = web._validate_and_resolve_host("example.com", 443)
        self.assertFalse(ok)
        self.assertEqual(ips, [])
        self.assertNotIn("internal detail", reason)

    def test_fake_ip_name_needs_probe(self):
        ok, _, ips = self.resolve("example.com", ["198.18.0.5"], fake_ip=True)
        self.assertTrue(ok)
        self.assertEqual(ips, ["198.18.0.5"])
        ok, _, _ = self.resolve("example.com", ["198.18.0.5"], fake_ip=False)
        self.assertFalse(ok)

    def test_local_names(self):
        for host in ("localhost", "printer.local", "nas.lan", "db.internal", "intranet"):
            self.assertIsNotNone(web._host_problem(host), host)
            self.assertFalse(web._is_public_name(host), host)
        self.assertIsNone(web._host_problem("example.com"))
        self.assertTrue(web._is_public_name("example.com"))


class RedirectTest(unittest.TestCase):
    def fetch(self, script, url="https://example.com/start", resolve=None):
        with clean_env(), fake_transport(script, resolve=resolve) as opener:
            result = web._fetch_url_raw(url)
        return result, opener

    def test_relative_redirect_followed_and_pinned(self):
        (err, body, _), opener = self.fetch(
            [
                (302, {"Location": "/next"}, b""),
                (200, HTML, "<html><body>landed</body></html>"),
            ]
        )
        self.assertIsNone(err)
        self.assertIn("landed", body)
        # Both hops dial the pinned IP; Host keeps the real name.
        for url, headers in opener.requests:
            self.assertIn(PUBLIC_IP, url)
            self.assertEqual(headers["host"], "example.com")
        self.assertEqual(opener.resolve_calls, [("example.com", 443)] * 2)

    def test_cross_host_redirect_reresolves(self):
        (err, body, _), opener = self.fetch(
            [
                (301, {"Location": "https://other.example.org/page"}, b""),
                (200, HTML, "crossed"),
            ]
        )
        self.assertIsNone(err)
        self.assertIn("crossed", body)
        self.assertEqual(
            opener.resolve_calls, [("example.com", 443), ("other.example.org", 443)]
        )

    def test_redirect_to_private_blocked(self):
        def resolve(host, port, deadline=None):
            if host == "internal.example.com":
                return False, "Blocked: refusing to fetch a non-public address.", []
            return True, "", [PUBLIC_IP]

        (err, _, _), opener = self.fetch(
            [(302, {"Location": "https://internal.example.com/admin"}, b"")],
            resolve=resolve,
        )
        self.assertIn("non-public", err)
        self.assertEqual(len(opener.requests), 1)  # second hop never dialed

    def test_redirect_to_userinfo_and_port_blocked(self):
        for location in (
            f"https://user:{FAKE}@example.com/x",
            "https://example.com:8443/x",
            "file:///etc/passwd",
        ):
            (err, _, _), opener = self.fetch([(302, {"Location": location}, b"")])
            self.assertIn("Blocked", err, location)
            self.assertNotIn(FAKE, err)
            self.assertEqual(len(opener.requests), 1)

    def test_https_downgrade_refused_upgrade_allowed(self):
        (err, _, _), _ = self.fetch([(302, {"Location": "http://example.com/x"}, b"")])
        self.assertIn("https to plain http", err)
        (err, body, _), _ = self.fetch(
            [
                (302, {"Location": "https://example.com/x"}, b""),
                (200, HTML, "upgraded"),
            ],
            url="http://example.com/start",
        )
        self.assertIsNone(err)
        self.assertIn("upgraded", body)

    def test_signed_redirect_followed_secret_never_echoed(self):
        (err, body, _), opener = self.fetch(
            [
                (302, {"Location": f"https://cdn.example.com/f?sig={FAKE}"}, b""),
                (403, {"Content-Type": "text/plain"}, f"denied sig={FAKE}"),
            ]
        )
        self.assertIn("HTTP 403", err)
        self.assertNotIn(FAKE, err)
        self.assertNotIn(FAKE, body)

    def test_too_many_redirects_and_missing_location(self):
        script = [(302, {"Location": "/loop"}, b"")] * 12
        (err, _, _), opener = self.fetch(script)
        self.assertIn("too many redirects", err)
        self.assertEqual(len(opener.requests), 9)  # 8 hops allowed, 9th refused
        (err, _, _), _ = self.fetch([(302, {}, b"")])
        self.assertIn("missing Location", err)

    def test_meta_refresh_hops_and_downgrade(self):
        page = (
            '<html><head><meta http-equiv="refresh" content="0; url=/there">'
            "</head><body>wait</body></html>"
        )
        (err, body, _), _ = self.fetch([(200, HTML, page), (200, HTML, "arrived")])
        self.assertIsNone(err)
        self.assertIn("arrived", body)
        downgrade = page.replace("/there", "http://example.com/there")
        (err, _, _), _ = self.fetch([(200, HTML, downgrade)])
        self.assertIn("https to plain http", err)

    def test_meta_refresh_budget_separate(self):
        # Distinct target per hop: a refresh to the same URL is inert.
        counter = iter(range(10))

        def page(req):
            n = next(counter)
            body = (
                '<html><head><meta http-equiv="refresh" '
                f'content="0; url=/again{n}"></head></html>'
            )
            return 200, HTML, body

        (err, _, _), opener = self.fetch([page] * 6)
        self.assertIn("too many meta-refresh", err)
        self.assertEqual(len(opener.requests), 4)


class FetchRobustnessTest(unittest.TestCase):
    def fetch(self, script, url="https://example.com/", meta_out=None):
        with clean_env(), fake_transport(script) as opener:
            result = web._fetch_url_raw(url, meta_out=meta_out)
        return result, opener

    def test_unknown_encoding_retries_identity_once(self):
        (err, body, _), opener = self.fetch(
            [
                (200, {**HTML, "Content-Encoding": "br"}, b"\x1b\x00garbage"),
                (200, HTML, "plain now"),
            ]
        )
        self.assertIsNone(err)
        self.assertIn("plain now", body)
        self.assertEqual(opener.requests[1][1]["accept-encoding"], "identity")

    def test_stacked_encoding_gives_up_after_retry(self):
        script = [(200, {**HTML, "Content-Encoding": "gzip, br"}, b"x")] * 2
        (err, _, _), opener = self.fetch(script)
        self.assertIn("unsupported Content-Encoding", err)
        self.assertEqual(len(opener.requests), 2)

    def test_http_error_detail_and_retry_after_scrubbed(self):
        meta = {}
        (err, _, _), _ = self.fetch(
            [
                (
                    429,
                    {
                        "Content-Type": "text/html",
                        "Retry-After": "120",
                        "cf-mitigated": "challenge",
                    },
                    f"<html><body>slow down token={FAKE}</body></html>",
                )
            ],
            meta_out=meta,
        )
        self.assertIn("HTTP 429", err)
        self.assertIn("Retry-After: 120", err)
        self.assertIn("slow down", err)
        self.assertNotIn(FAKE, err)
        self.assertTrue(meta["bot_check"])

    def test_incomplete_body_flagged(self):
        meta = {}
        (err, body, _), _ = self.fetch(
            [(200, {**HTML, "Content-Length": "9999"}, "short")], meta_out=meta
        )
        self.assertIsNone(err)
        self.assertTrue(meta.get("incomplete"))

    def test_binary_rejected(self):
        (err, _, _), _ = self.fetch(
            [(200, {"Content-Type": "application/zip"}, b"PK\x03\x04" + b"\x00" * 64)]
        )
        self.assertIn("non-text content", err)


class ExplicitProxyTest(unittest.TestCase):
    def test_explicit_proxy_routed_via_proxy_handler(self):
        captured = {}
        with clean_env(), fake_transport(
            [(200, HTML, "<html><body>via proxy</body></html>")]
        ) as opener:
            real_build = web.urllib.request.build_opener

            def capturing_build(*handlers):
                captured["handlers"] = handlers
                return opener

            with mock.patch.object(
                web.urllib.request, "build_opener", capturing_build
            ):
                err, body, _ = web._fetch_url_raw(
                    "https://example.com/",
                    proxy="http://proxy.local:3128",
                )
        self.assertIsNone(err)
        self.assertIn("via proxy", body)
        proxy_handlers = [
            h
            for h in captured["handlers"]
            if isinstance(h, web.urllib.request.ProxyHandler)
        ]
        self.assertEqual(len(proxy_handlers), 1)
        self.assertEqual(
            proxy_handlers[0].proxies,
            {"http": "http://proxy.local:3128", "https": "http://proxy.local:3128"},
        )


class HttpErrorDeadlineTest(unittest.TestCase):
    def test_error_detail_read_bounded_by_deadline(self):
        from email.message import Message
        from urllib.error import HTTPError

        body = io.BytesIO(b"<html><body>detail token=FAKESECRETVALUE123</body></html>")
        error = HTTPError(
            "https://example.com/", 500, "Server Error", Message(), body
        )
        # Deadline already passed: the detail body is not even read.
        message = web._http_error_message(error, deadline=time.monotonic() - 1)
        self.assertIn("HTTP 500", message)
        self.assertNotIn("detail", message)
        self.assertEqual(body.tell(), 0)
        error.close()


class CharsetTest(unittest.TestCase):
    def fetch_body(self, body, content_type):
        with clean_env(), fake_transport(
            [(200, {"Content-Type": content_type}, body)]
        ):
            err, text, _ = web._fetch_url_raw("https://example.com/")
        self.assertIsNone(err)
        return text

    def test_utf16_bom_beats_header(self):
        body = "café fermé".encode("utf-16")  # carries a BOM
        text = self.fetch_body(body, "text/html; charset=utf-8")
        self.assertIn("café fermé", text)

    def test_utf8_bom_stripped(self):
        text = self.fetch_body(b"\xef\xbb\xbfhello", "text/plain")
        self.assertEqual(text, "hello")

    def test_header_iso8859_1_means_cp1252(self):
        body = "“smart quotes”".encode("cp1252")
        text = self.fetch_body(body, "text/html; charset=iso-8859-1")
        self.assertIn("“smart quotes”", text)

    def test_meta_charset_sniffed(self):
        body = b"<html><head><meta charset='windows-1252'></head><body>" + (
            "café".encode("cp1252") + b"</body></html>"
        )
        text = self.fetch_body(body, "text/html")
        self.assertIn("café", text)

    def test_meta_inside_script_ignored(self):
        body = (
            b"<html><head><script><meta charset='windows-1252'></script></head>"
            b"<body>" + "café".encode("utf-8") + b"</body></html>"
        )
        text = self.fetch_body(body, "text/html")
        self.assertIn("café", text)  # decoded as UTF-8, not cp1252 mojibake

    def test_unknown_charset_label_falls_back(self):
        text = self.fetch_body("héllo".encode("utf-8"), "text/html; charset=x-bogus-9")
        self.assertIn("héllo", text)

    def test_xml_prolog_charset(self):
        body = b'<?xml version="1.0" encoding="iso-8859-1"?><r>' + (
            "café".encode("cp1252") + b"</r>"
        )
        text = self.fetch_body(body, "application/xml")
        self.assertIn("café", text)


if __name__ == "__main__":
    unittest.main()
