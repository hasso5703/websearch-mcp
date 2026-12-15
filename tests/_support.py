# SPDX-License-Identifier: AGPL-3.0-only
"""Offline test support: fake transport, local HTTP server, clean env.

No test in this suite needs the network. Fetch tests either script the
urllib opener (``fake_transport``) or talk to a real HTTP server bound to
127.0.0.1 (``LocalServer``) with DNS resolution stubbed to that address,
so the SSRF gate, IP pinning and header emission run for real while no
packet leaves the machine.
"""

from __future__ import annotations

import contextlib
import io
import os
import threading
from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.error import HTTPError

from websearch_mcp import web

# A public address for pinning assertions (example.com's well-known IP).
PUBLIC_IP = "93.184.216.34"


@contextlib.contextmanager
def clean_env(**overrides):
    """Environment with no WEBSEARCH_/UNSLOTH_ settings and no proxies."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("WEBSEARCH_MCP_", "UNSLOTH_MCP_"))
        and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    }
    env.update(overrides)
    with mock.patch.dict(os.environ, env, clear=True):
        yield


def make_headers(pairs):
    msg = Message()
    for name, value in (pairs or {}).items():
        msg[name] = value
    return msg


class FakeResponse:
    """Minimal urllib response: headers, read1, close."""

    def __init__(self, body=b"", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self._fp = io.BytesIO(body)
        self.headers = make_headers(headers)
        self.closed = False

    def read1(self, size=-1):
        return self._fp.read(size)

    def read(self, size=-1):
        return self._fp.read(size)

    def close(self):
        self.closed = True


class FakeOpener:
    """Scripted opener: each entry is (status, headers, body) or a callable.

    Non-2xx statuses raise HTTPError exactly like urllib with the
    no-redirect handler installed, which is how the fetcher sees them.
    Requests are recorded as (url, {lowercased header: value}).
    """

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def open(self, req, timeout=None):
        headers = {k.lower(): v for k, v in req.header_items()}
        self.requests.append((req.full_url, headers))
        if not self.script:
            raise AssertionError(f"unexpected fetch: {req.full_url}")
        entry = self.script.pop(0)
        if callable(entry):
            entry = entry(req)
        status, resp_headers, body = entry
        if isinstance(body, str):
            body = body.encode("utf-8")
        if status >= 300:
            raise HTTPError(
                req.full_url,
                status,
                f"status {status}",
                make_headers(resp_headers),
                io.BytesIO(body),
            )
        return FakeResponse(body, resp_headers)


@contextlib.contextmanager
def fake_transport(script, resolve=None):
    """Run fetches against a scripted opener with stubbed DNS.

    ``resolve(hostname, port)`` returns the ``_resolve_with_budget`` triple;
    by default every host resolves to one public IP.
    """
    opener = FakeOpener(script)
    if resolve is None:
        resolve = lambda host, port, deadline=None: (True, "", [PUBLIC_IP])  # noqa: E731
    resolve_calls = []

    def recording_resolve(host, port, deadline=None):
        resolve_calls.append((host, port))
        return resolve(host, port, deadline)

    opener.resolve_calls = resolve_calls
    with (
        mock.patch.object(web, "_resolve_with_budget", recording_resolve),
        mock.patch.object(web, "_explicit_proxy_applies", return_value=False),
        mock.patch.object(
            web.urllib.request, "build_opener", lambda *handlers: opener
        ),
    ):
        yield opener


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep test output clean
        pass

    def do_GET(self):
        server = self.server
        server.requests.append(
            (self.path, {k.lower(): v for k, v in self.headers.items()})
        )
        route = server.routes.get(self.path)
        if route is None:
            status, headers, body = 404, {"Content-Type": "text/plain"}, b"nope"
        elif callable(route):
            status, headers, body = route(self)
        else:
            status, headers, body = route
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class LocalServer:
    """Real HTTP server on 127.0.0.1 with an ephemeral port."""

    def __init__(self, routes):
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.routes = routes
        self._server.requests = []
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def requests(self):
        return self._server.requests

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        return False


@contextlib.contextmanager
def local_fetch(server):
    """Fetch ``http://example.com:<port>/...`` from the local server.

    DNS is stubbed to 127.0.0.1 (the pinning walk and Host header run for
    real); the nonstandard port is opted in explicitly.
    """
    with (
        clean_env(WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS="1"),
        mock.patch.object(
            web,
            "_resolve_with_budget",
            lambda host, port, deadline=None: (True, "", ["127.0.0.1"]),
        ),
        mock.patch.object(web, "_explicit_proxy_applies", return_value=False),
    ):
        yield f"http://example.com:{server.port}"
