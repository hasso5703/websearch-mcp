# SPDX-License-Identifier: AGPL-3.0-only
# Adapted from Unsloth Studio (Copyright 2026-present the Unsloth AI Inc. team).
# Original: https://github.com/unslothai/unsloth/blob/main/studio/backend/core/inference/tools.py

"""Multi-engine web search (via `ddgs`) + URL fetch with HTML→Markdown.

Adapted from Unsloth Studio's `web_search` tool:
- `query` → hedged search across Brave/DuckDuckGo/Mojeek/Startpage/Yahoo
            (see `_search.py`), returns up to 5 snippet results
- `url`   → fetches that URL with SSRF protection, IP pinning, redirect handling,
            binary/PDF detection, and converts HTML to clean Markdown.

Stripped of the Studio-specific session/sandbox/code-execution machinery, and of
the `website_policy` (allow/block domain lists) and `cancel_event` plumbing that
only make sense inside a Studio chat run. The overall fetch deadline is kept.
websearch-mcp divergences (governor, browser profile, credential/port gates,
untrusted-content wrapping, document cache) are marked in place.
"""

from __future__ import annotations

import asyncio
import codecs
import functools
from functools import partial
import json
import http.client
import ipaddress
import logging
import os
import queue
import random
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
import zlib

from html.parser import HTMLParser

from ._env import env_bool, env_float, env_int, env_raw, env_str
from .governor import DEGRADED, EMPTY, ERROR, OK, THROTTLED, governor, normalize_query_key

logger = logging.getLogger(__name__)

_MAX_PAGE_CHARS = 16000  # cap fetched page text (after HTML-to-MD conversion)
# Raw download cap > _MAX_PAGE_CHARS since SSR pages embed large <head> sections
# stripped during conversion; 512 KB still reaches article content.
_MAX_FETCH_BYTES = 512 * 1024
# Keep % safe to avoid encoding existing escapes as %25 (IRI quoting).
_IRI_PATH_SAFE = "/%:@!$&'()*+,;="
_IRI_QUERY_SAFE = "/%:@!$&'()*+,;=?"

# News/docs pages can inline megabytes in <head>; HTML reads run to 8 MiB but
# windowed to _MAX_FETCH_BYTES past the end of <head> (see _HTMLBodyLocator).
_MAX_HTML_FETCH_BYTES = 8 * 1024 * 1024
_HTML_CONTENT_START_RE = re.compile(rb"<(main|article|h1)[\s>]", re.IGNORECASE)
# PDF cross-reference data lives at EOF, so extraction needs the whole body.
_MAX_PDF_FETCH_BYTES = 10 * 1024 * 1024
_MAX_WEB_PDF_PAGES = 50

# Only cache substantial page text. Fetch errors and bot-blocked or JS-only
# pages come back short, and caching a transient failure would keep serving it
# for the whole TTL, so a length floor keeps them out of the cache.
_FETCH_CACHE_MIN_CHARS = 400

# Bounds the credential scan; no search engine uses a query this long.
_SEARCH_QUERY_MAX_CHARS = 2000

# Set to "1" behind an enterprise proxy that needs the hostname in CONNECT for
# policy and TLS interception; disables DNS pinning (weakens rebinding defense).
# Only honored when urllib actually routes the request through a configured
# proxy; a direct fetch stays pinned to the validated IP either way.
_DISABLE_DNS_PINNING_ENV = "WEBSEARCH_MCP_DISABLE_DNS_PINNING"
# How a lookup that found no address starts, as opposed to a refused one.
_RESOLVE_FAILED = "Failed to resolve host"

# A search that ran but produced nothing usable. Not a tool error. Kept as the
# upstream two-entry tuple; the second entry is only produced by Studio's
# website-policy filtering, which this server does not carry.
EMPTY_SEARCH_RESULTS = (
    "No results found.",
    "No results found within the website access limits.",
)
# ddgs signals an empty sweep by raising rather than returning [].
_DDGS_EMPTY_SWEEP = "No results found"

# Not "connection error": DNS failures and refused connections are not resets.
_DDGS_RESET_MARKERS = (
    "connection reset",
    "h2 connection driver error",
    "server disconnected",
    "broken pipe",
    "forcibly closed",  # Windows WSAECONNRESET (10054)
)
_DDGS_HTTP1_RETRY_LOCK = threading.Lock()
# Connect cap per engine: a blocked engine otherwise spends the whole budget.
_SEARCH_CONNECT_TIMEOUT = 6
_DDGS_CONNECT_TIMEOUT_MARKERS = ("connection timed out", "connecttimeout")
_DDGS_CONNECT_TIMEOUT_LOCK = threading.Lock()
_DDGS_PENDING = threading.local()

# Engine tiers (websearch-mcp): tier 1 hedges first, tier 2 only when tier 1
# is short. Wikipedia/grokipedia are not engines here: Wikipedia is the
# explicit fallback below, so it never wastes a parallelism slot.
_SEARCH_ENGINE_TIERS = (
    ("brave", "duckduckgo", "mojeek"),
    ("startpage", "yahoo"),
)
# Weighted primary rotation within tier 1.
_ENGINE_WEIGHTS = {"brave": 3, "duckduckgo": 3, "mojeek": 2, "startpage": 1, "yahoo": 1}

# Control/undecodable chars, excluding text whitespace and ESC (for ANSI logs).
# Binary when they exceed 12.5%, after allowing 16 minor encoding glitches.
_BINARY_CHAR_RE = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1a\\x1c-\\x1f\\x7f-\\x9f\\ufffd]")
_MIN_BINARY_CHARS = 16
_BINARY_CHAR_DIVISOR = 8
# Common binary signatures that can otherwise look text-heavy when mislabeled.
_PDF_MAGIC = b"%PDF-"
_BINARY_MAGIC = (
    _PDF_MAGIC,
    b"PK\x03\x04",  # zip / docx / xlsx / pptx / epub / jar
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",  # OLE / legacy Office
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",  # gzip
    b"BZh",  # bzip2
    b"\xfd7zXZ\x00",  # xz
    b"\x28\xb5\x2f\xfd",  # zstd
)

# Check UTF-32 first because its little-endian BOM starts with the UTF-16 BOM.
_UNICODE_BOM_CODECS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
    (codecs.BOM_UTF8, "utf-8-sig"),
)

# A cp1252 retry needs 75% ASCII structure so it cannot rescue high-byte binary.
_MIN_SINGLE_BYTE_ASCII_RATIO = 3 / 4
_ASCII_TEXT_BYTES = frozenset((*range(0x20, 0x7F), 0x09, 0x0A, 0x0D, 0x1B))

# Binary application subtypes rejected by MIME; other application types are
# sniffed so textual artifacts such as SQL stay usable.
_BINARY_APPLICATION_SUBTYPES = frozenset(
    {
        "epub+zip",
        "gzip",
        "java-archive",
        "pdf",
        "vnd.apple.installer+xml",
        "wasm",
        "x-7z-compressed",
        "x-bzip2",
        "x-gzip",
        "x-rar-compressed",
        "x-tar",
        "x-xz",
        "zip",
        "zstd",
    }
)

# First path segments on github.com that are site pages, not repo owners.
_GITHUB_NON_OWNER_SEGMENTS = frozenset(
    {
        "about", "apps", "codespaces", "collections", "contact",
        "customer-stories", "dashboard", "discussions", "enterprise",
        "explore", "features", "issues", "join", "login", "marketplace",
        "new", "notifications", "organizations", "orgs", "pricing", "pulls",
        "search", "security", "settings", "signup", "site", "sponsors",
        "team", "topics", "trending",
    }
)
_GITHUB_NAME_RE = re.compile(r"\A[A-Za-z0-9_.\-]{1,100}\Z")

_DOTTED_HOST_RE = re.compile(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
_PORT_RE = re.compile(r"[0-9]{1,5}")

# Tags that, at the very START of a body, mark it as HTML. Excludes ambiguous
# tags (<div>/<p>/<span>/<a>/<img>/<h1>..<h6>/<table>) that legitimately open
# centered-logo or badge-layout Markdown READMEs and must stay Markdown.
_HTML_LEADING_TAGS = (
    "html", "head", "body", "title", "meta", "link", "script", "style",
    "article", "section", "main", "header", "footer", "nav", "aside",
    "figure", "form", "ul", "ol", "dl", "pre", "blockquote",
)
_HTML_LEADING_RE = re.compile(
    r"<(?:!doctype\s+html|/?(?:" + "|".join(_HTML_LEADING_TAGS) + r")\b)"
)
# Stricter than _HTML_LEADING_RE: only a real document opener, never a block tag
# a Markdown file can open with. Used on the raw GitHub README body so a Markdown
# README starting with an HTML block is not run through html_to_markdown, which
# would collapse its headings, lists and fenced code onto one line.
_HTML_DOCUMENT_RE = re.compile(r"<(?:!doctype\s+html\b|/?(?:html|head|body)\b)")

# Browser profile (websearch-mcp): page fetches present a coherent recent
# browser identity by default (WEBSEARCH_MCP_BROWSER_PROFILE=off for an
# honest crawler UA with minimal headers). This is compatibility, not
# evasion: no CAPTCHA solving, no login, no paywall or robots bypass.
# Versions checked 2026-12 (Chrome 159, Firefox 162, Safari 27.2 stable);
# refresh roughly yearly or the profile itself becomes the anomaly.
# Accept-Encoding only names codings this fetcher can decode (gzip/deflate),
# never br/zstd -- unlike a real browser, and the transport is HTTP/1.1
# with a Python/OpenSSL TLS fingerprint, so this is header coherence,
# not impersonation. One profile is picked per process (sticky: a UA
# that changes every fetch is itself an anomaly) and kept across
# redirect hops. API calls (GitHub, Wikipedia) keep their own UA via
# extra_headers.
_HONEST_UA = "websearch-mcp/0.4 (+https://github.com/hasso5703/websearch-mcp)"
_BROWSER_PROFILES = (
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        "family": "chrome",
        "platform": '"Windows"',
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        "family": "chrome",
        "platform": '"macOS"',
    },
    {
        "ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        "family": "chrome",
        "platform": '"Linux"',
    },
    {
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
        "family": "firefox",
        "platform": None,
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0",
        "family": "firefox",
        "platform": None,
    },
    {
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15",
        "family": "safari",
        "platform": None,
    },
)
# Accept differs per family, as it does in the real browsers.
_BROWSER_ACCEPT = {
    "chrome": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    "firefox": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/png,image/svg+xml,*/*;q=0.8"
    ),
    "safari": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}


def _browser_profile_enabled() -> bool:
    # Fail-closed: an unparsable value turns the profile off (honest UA)
    # with a warning, rather than silently keeping the permissive default.
    return env_bool(True, "BROWSER_PROFILE", on_invalid=False)


_sticky_browser_profile: dict | None = None
_sticky_browser_profile_lock = threading.Lock()


def _process_browser_profile() -> dict:
    """The one browser profile for this process, chosen on first use."""
    global _sticky_browser_profile
    with _sticky_browser_profile_lock:
        if _sticky_browser_profile is None:
            _sticky_browser_profile = random.choice(_BROWSER_PROFILES)
        return _sticky_browser_profile


def _reset_sticky_browser_profile() -> None:
    """Forget the sticky profile (tests; not used in production)."""
    global _sticky_browser_profile
    with _sticky_browser_profile_lock:
        _sticky_browser_profile = None


# Common multi-label public suffixes, so example.co.uk and other.co.uk
# are cross-site while sub.example.co.uk is same-site with example.co.uk.
# A small approximation of the public suffix list, good enough for a
# Sec-Fetch-Site header.
_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
        "co.nz", "com.br", "co.jp", "co.kr", "com.cn", "com.tw", "co.in",
        "com.mx", "com.ar", "com.co", "co.za", "com.sg", "com.hk", "com.tr",
        "co.il", "com.pl", "com.ru", "com.ua", "com.vn", "com.ph", "com.my",
        "com.id", "co.th", "com.eg", "com.ng", "com.pk", "com.bd", "com.pe",
        "com.ve", "com.cl", "gob.mx", "gov.br", "ac.jp", "or.jp", "ne.jp",
    }
)


def _registrable_domain(host: str) -> str:
    host = host.strip("[]").rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return host  # IP literal: the address itself is the site
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _fetch_site_value(previous_url: str, new_url: str) -> str:
    """Sec-Fetch-Site for a redirect/meta-refresh hop.

    same-origin only for identical scheme/host/port; same-site for a
    shared registrable domain (subdomain hops, http->https upgrade,
    port change); cross-site otherwise.
    """
    from urllib.parse import urlsplit

    try:
        prev, new = urlsplit(previous_url), urlsplit(new_url)
        prev_port = prev.port or (443 if prev.scheme == "https" else 80)
        new_port = new.port or (443 if new.scheme == "https" else 80)
    except ValueError:
        return "cross-site"
    if (
        prev.scheme == new.scheme
        and (prev.hostname or "") == (new.hostname or "")
        and prev_port == new_port
    ):
        return "same-origin"
    if _registrable_domain(prev.hostname or "") == _registrable_domain(
        new.hostname or ""
    ):
        return "same-site"
    return "cross-site"


def _fetch_headers(
    host_header: str,
    profile: dict | None,
    *,
    accept_encoding: str = "gzip, deflate",
    fetch_site: str = "none",
    initial_navigation: bool = True,
) -> dict:
    """Request headers in browser order for one hop.

    ``profile=None`` is the honest-crawler mode: own UA, minimal headers.
    ``fetch_site`` is the Sec-Fetch-Site value (none/same-origin/
    same-site/cross-site). ``Sec-Fetch-User`` is sent only on the
    initial navigation, not on redirect/meta-refresh/retry hops.
    """
    if profile is None:
        return {
            "Host": host_header,
            "User-Agent": _HONEST_UA,
            "Accept": "text/html,application/xhtml+xml,text/plain,application/pdf,*/*;q=0.5",
            "Accept-Encoding": accept_encoding,
        }
    accept_language = env_str(
        "fr-FR,fr;q=0.9,en;q=0.8", "ACCEPT_LANGUAGE"
    ).strip() or "fr-FR,fr;q=0.9,en;q=0.8"
    # Header values must stay single-line ASCII-ish; drop anything odd.
    accept_language = "".join(
        ch for ch in accept_language if 32 <= ord(ch) < 127
    )[:200]
    family = profile["family"]
    headers: dict[str, str] = {"Host": host_header}
    if family == "chrome":
        headers["Connection"] = "keep-alive"
        headers["sec-ch-ua"] = (
            '"Chromium";v="159", "Google Chrome";v="159", "Not?A_Brand";v="24"'
        )
        headers["sec-ch-ua-mobile"] = "?0"
        headers["sec-ch-ua-platform"] = profile["platform"]
        headers["Upgrade-Insecure-Requests"] = "1"
        headers["User-Agent"] = profile["ua"]
        headers["Accept"] = _BROWSER_ACCEPT[family]
        headers["Sec-Fetch-Site"] = fetch_site
        headers["Sec-Fetch-Mode"] = "navigate"
        if initial_navigation:
            headers["Sec-Fetch-User"] = "?1"
        headers["Sec-Fetch-Dest"] = "document"
        headers["Accept-Encoding"] = accept_encoding
        headers["Accept-Language"] = accept_language
    elif family == "firefox":
        headers["User-Agent"] = profile["ua"]
        headers["Accept"] = _BROWSER_ACCEPT[family]
        headers["Accept-Language"] = accept_language
        headers["Accept-Encoding"] = accept_encoding
        headers["Connection"] = "keep-alive"
        headers["Upgrade-Insecure-Requests"] = "1"
        headers["Sec-Fetch-Dest"] = "document"
        headers["Sec-Fetch-Mode"] = "navigate"
        headers["Sec-Fetch-Site"] = fetch_site
        if initial_navigation:
            headers["Sec-Fetch-User"] = "?1"
    else:  # safari
        headers["User-Agent"] = profile["ua"]
        headers["Accept"] = _BROWSER_ACCEPT[family]
        headers["Accept-Language"] = accept_language
        headers["Accept-Encoding"] = accept_encoding
        headers["Connection"] = "keep-alive"
        headers["Upgrade-Insecure-Requests"] = "1"
        headers["Sec-Fetch-Dest"] = "document"
        headers["Sec-Fetch-Mode"] = "navigate"
        headers["Sec-Fetch-Site"] = fetch_site
    return headers


_tls_ctx = ssl.create_default_context()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Ceiling on one probe dial, and on the whole probe pass as a fraction of the timeout.
_PINNED_DIAL_TIMEOUT = 1.0
_PINNED_PROBE_BUDGET = 0.25


def _pinned_create_connection(addresses, origin = None):
    """``socket.create_connection`` that walks *addresses* instead of resolving.

    Pinning to one validated address dropped the walk every other client gets. Walking
    here rather than around ``opener.open`` keeps the caller's timeout covering one
    whole response. A direct dial of *origin*, a name sent on for a proxy, walks them
    too: the opener reads the proxy settings again, and must not look the name up afresh.
    """
    import socket

    def create(
        address,
        timeout = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address = None,
    ):
        if timeout is socket._GLOBAL_DEFAULT_TIMEOUT:
            timeout = socket.getdefaulttimeout()
        # A proxy dial is not an origin dial, and callers withhold the addresses for it.
        if address[0] not in addresses and address[0] != origin:
            return socket.create_connection(address, timeout, source_address)
        if not addresses:
            raise OSError(f"{origin} did not resolve here and no proxy took it")

        port = address[1]
        expiry = None if timeout is None else time.monotonic() + timeout
        probe_timeout = (
            None
            if timeout is None
            else min(
                timeout * _PINNED_PROBE_BUDGET / len(addresses),
                _PINNED_DIAL_TIMEOUT,
            )
        )
        error = None
        # A brief look at every address first, so one silent address cannot block the rest.
        passes = (True, False) if len(addresses) > 1 and timeout is not None else (False,)
        for probe in passes:
            for index, ip in enumerate(addresses):
                if timeout is None:
                    dial_timeout = None
                elif probe:
                    dial_timeout = probe_timeout
                else:
                    # An overrun leaves nothing; zero still attempts, negative raises.
                    dial_timeout = max(
                        (expiry - time.monotonic()) / (len(addresses) - index),
                        0,
                    )
                try:
                    sock = socket.create_connection((ip, port), dial_timeout, source_address)
                except OSError as exc:
                    error = exc
                    continue
                # create_connection leaves the caller's timeout on the socket, not its own.
                sock.settimeout(timeout)
                return sock
        raise error

    return create


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pinned IP, using a different hostname for SNI and
    cert verification.

    SSRF IP-pinning rewrites URLs to raw IPs; a normal HTTPSConnection would then
    send no SNI and verify the cert against the IP (both fail). This splits the
    concerns: TCP connects to a validated IP, TLS uses ``sni_hostname``.
    """

    def __init__(
        self,
        host: str,
        *,
        sni_hostname: str,
        addresses = (),
        origin = None,
        **kwargs,
    ):
        super().__init__(host, **kwargs)
        self._sni_hostname = sni_hostname
        if addresses or origin:
            self._create_connection = _pinned_create_connection(tuple(addresses), origin)

    def connect(self):
        http.client.HTTPConnection.connect(self)
        # TLS handshake with the real hostname for SNI + cert verification.
        self.sock = self._context.wrap_socket(
            self.sock,
            server_hostname = self._sni_hostname,
        )


class _SNIHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS handler sending the correct SNI hostname during TLS handshake.

    SSRF IP-pinning breaks SNI and cert verification; this returns a
    ``_PinnedHTTPSConnection`` that connects to the pinned IP but verifies TLS
    against the original hostname. *addresses* are every validated address, pinned
    one first, for ``_pinned_create_connection`` to walk.
    """

    def __init__(
        self,
        hostname: str,
        addresses = (),
        origin = None,
    ):
        super().__init__(context = _tls_ctx)
        self._sni_hostname = hostname
        self._addresses = tuple(addresses)
        self._origin = origin

    def https_open(self, req):
        return self.do_open(self._sni_connection, req)

    def _sni_connection(self, host, **kwargs):
        kwargs["context"] = _tls_ctx
        return _PinnedHTTPSConnection(
            host,
            sni_hostname = self._sni_hostname,
            addresses = self._addresses,
            origin = self._origin,
            **kwargs,
        )


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(
        self,
        addresses = (),
        origin = None,
    ):
        super().__init__()
        self._addresses = tuple(addresses)
        self._origin = origin

    def http_open(self, req):
        return self.do_open(self._pinned_connection, req)

    def _pinned_connection(self, host, **kwargs):
        conn = http.client.HTTPConnection(host, **kwargs)
        if self._addresses or self._origin:
            conn._create_connection = _pinned_create_connection(self._addresses, self._origin)
        return conn


_META_CHARSET_SCAN_BYTES = 2048
_META_REFRESH_SCAN_BYTES = 4096
_META_REFRESH_MAX_DELAY = 5
_META_REFRESH_CONTENT_RE = re.compile(
    r"\s*(\d+|(?=\.))(?:\.[\d.]*)?(?:(?=[\s;,])\s*[;,]?\s*(?:url\s*=\s*)?(.*))?\Z",
    re.ASCII | re.IGNORECASE | re.DOTALL,
)
# Browsers leave an unterminated named reference in an attribute alone, so "&section=" stays literal instead of "§ion=".
_ATTR_CHAR_REF_RE = re.compile(r"&(?:#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[A-Za-z][A-Za-z0-9]*;)")
# <plaintext> has no end tag: everything after it is text.
_META_REFRESH_INERT_TAGS = frozenset(
    (
        b"iframe",
        b"noembed",
        b"noframes",
        b"noscript",
        b"plaintext",
        b"script",
        b"style",
        b"template",
        b"textarea",
        b"title",
        b"xmp",
    )
)
# Comments and whole tags, so markup inside is never read as <meta>.
_HTML_TAG_RE = re.compile(
    rb"<!--.*?(?:-->|\Z)|<([a-z][^\s/>]*)((?:[\s/](?:[^>\"']|\"[^\"]*\"|'[^']*')*)?)>|<[!/?][^>]*>|<[a-z!/?].*",
    re.IGNORECASE | re.DOTALL,
)
_META_ATTR_RE = re.compile(rb"([^\s\"'/=>]+)(?:\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]*)))?")
_META_CONTENT_CHARSET_RE = re.compile(rb"charset\s*=\s*[\"']?\s*([^\s\"';]+)", re.IGNORECASE)
_XML_ENCODING_RE = re.compile(rb"\s*<\?xml\b[^>]*?encoding\s*=\s*[\"']([\w.:-]+)", re.IGNORECASE)
# UTF-16 or x-user-defined meta declarations mean UTF-8 or windows-1252 to browsers.
_WHATWG_CHARSET_LABELS = {
    "utf-8": (
        "unicode-1-1-utf-8 unicode11utf8 unicode20utf8 utf-8 utf8 x-unicode20utf8 unicodefffe "
        "utf-16be csunicode iso-10646-ucs-2 ucs-2 unicode unicodefeff utf-16 utf-16le"
    ),
    "cp866": "866 cp866 csibm866 ibm866",
    "iso8859-2": (
        "csisolatin2 iso-8859-2 iso-ir-101 iso8859-2 iso88592 iso_8859-2 iso_8859-2:1987 l2 "
        "latin2"
    ),
    "iso8859-3": (
        "csisolatin3 iso-8859-3 iso-ir-109 iso8859-3 iso88593 iso_8859-3 iso_8859-3:1988 l3 "
        "latin3"
    ),
    "iso8859-4": (
        "csisolatin4 iso-8859-4 iso-ir-110 iso8859-4 iso88594 iso_8859-4 iso_8859-4:1988 l4 "
        "latin4"
    ),
    "iso8859-5": (
        "csisolatincyrillic cyrillic iso-8859-5 iso-ir-144 iso8859-5 iso88595 iso_8859-5 "
        "iso_8859-5:1988"
    ),
    "iso8859-6": (
        "arabic asmo-708 csiso88596e csiso88596i csisolatinarabic ecma-114 iso-8859-6 "
        "iso-8859-6-e iso-8859-6-i iso-ir-127 iso8859-6 iso88596 iso_8859-6 iso_8859-6:1987"
    ),
    "iso8859-7": (
        "csisolatingreek ecma-118 elot_928 greek greek8 iso-8859-7 iso-ir-126 iso8859-7 iso88597 "
        "iso_8859-7 iso_8859-7:1987 sun_eu_greek"
    ),
    "iso8859-8": (
        "csiso88598e csisolatinhebrew hebrew iso-8859-8 iso-8859-8-e iso-ir-138 iso8859-8 "
        "iso88598 iso_8859-8 iso_8859-8:1988 visual csiso88598i iso-8859-8-i logical"
    ),
    "iso8859-10": "csisolatin6 iso-8859-10 iso-ir-157 iso8859-10 iso885910 l6 latin6",
    "iso8859-13": "iso-8859-13 iso8859-13 iso885913",
    "iso8859-14": "iso-8859-14 iso8859-14 iso885914",
    "iso8859-15": "csisolatin9 iso-8859-15 iso8859-15 iso885915 iso_8859-15 l9",
    "iso8859-16": "iso-8859-16",
    "koi8-r": "cskoi8r koi koi8 koi8-r koi8_r",
    "koi8-u": "koi8-ru koi8-u",
    "mac-roman": "csmacintosh mac macintosh x-mac-roman",
    "cp874": "dos-874 iso-8859-11 iso8859-11 iso885911 tis-620 windows-874",
    "cp1250": "cp1250 windows-1250 x-cp1250",
    "cp1251": "cp1251 windows-1251 x-cp1251",
    "cp1252": (
        "ansi_x3.4-1968 ascii cp1252 cp819 csisolatin1 ibm819 iso-8859-1 iso-ir-100 iso8859-1 "
        "iso88591 iso_8859-1 iso_8859-1:1987 l1 latin1 us-ascii windows-1252 x-cp1252 "
        "x-user-defined"
    ),
    "cp1253": "cp1253 windows-1253 x-cp1253",
    "cp1254": (
        "cp1254 csisolatin5 iso-8859-9 iso-ir-148 iso8859-9 iso88599 iso_8859-9 iso_8859-9:1989 "
        "l5 latin5 windows-1254 x-cp1254"
    ),
    "cp1255": "cp1255 windows-1255 x-cp1255",
    "cp1256": "cp1256 windows-1256 x-cp1256",
    "cp1257": "cp1257 windows-1257 x-cp1257",
    "cp1258": "cp1258 windows-1258 x-cp1258",
    "mac-cyrillic": "x-mac-cyrillic x-mac-ukrainian",
    "gb18030": (
        "chinese csgb2312 csiso58gb231280 gb2312 gb_2312 gb_2312-80 gbk iso-ir-58 x-gbk gb18030"
    ),
    "big5hkscs": "big5 big5-hkscs cn-big5 csbig5 x-x-big5",
    "euc_jp": "cseucpkdfmtjapanese euc-jp x-euc-jp",
    "iso2022_jp": "csiso2022jp iso-2022-jp",
    "cp932": "csshiftjis ms932 ms_kanji shift-jis shift_jis sjis windows-31j x-sjis",
    "cp949": (
        "cseuckr csksc56011987 euc-kr iso-ir-149 korean ks_c_5601-1987 ks_c_5601-1989 ksc5601 "
        "ksc_5601 windows-949"
    ),
}
_WHATWG_CHARSET_CODECS = {
    label: codec for codec, labels in _WHATWG_CHARSET_LABELS.items() for label in labels.split()
}

def _looks_binary(text: str) -> bool:
    """Whether control or undecodable characters exceed the binary threshold."""
    return len(_BINARY_CHAR_RE.findall(text)) > max(
        _MIN_BINARY_CHARS, len(text) // _BINARY_CHAR_DIVISOR
    )


def _magic_head(data: bytes) -> bytes:
    head = data[:1024].lstrip()
    for bom, _codec in _UNICODE_BOM_CODECS:
        if head.startswith(bom):
            head = head.removeprefix(bom).lstrip()
            break
    return head


def _has_pdf_magic(data: bytes) -> bool:
    return _magic_head(data).startswith(_PDF_MAGIC)


def _has_binary_magic(data: bytes) -> bool:
    """Whether a common binary signature follows optional BOM or whitespace."""
    return _magic_head(data).startswith(_BINARY_MAGIC)


def _has_single_byte_text_evidence(data: bytes) -> bool:
    """True when *data* has enough ASCII structure for a cp1252 text retry."""
    if not data:
        return True
    ascii_text_bytes = sum(byte in _ASCII_TEXT_BYTES for byte in data)
    return ascii_text_bytes / len(data) >= _MIN_SINGLE_BYTE_ASCII_RATIO


def _whatwg_codec(label: bytes) -> str | None:
    return _WHATWG_CHARSET_CODECS.get(label.strip(b"\t\n\f\r ").decode("latin-1").lower())


def _sniff_meta_charset(head: bytes, content_type: str) -> str | None:
    # Browsers prescan meta only in HTML and read only the prolog in XML; a headerless body is XML if it opens with a prolog, HTML if it looks like HTML.
    prolog = _XML_ENCODING_RE.match(head)
    if content_type:
        is_html = content_type == "text/html"
        is_xml = content_type in ("text/xml", "application/xml") or content_type.endswith("+xml")
    else:
        is_xml = prolog is not None
        is_html = not is_xml and _looks_like_html(head.decode("latin-1"))
    if is_html:
        inert = None
        for tag in _HTML_TAG_RE.finditer(head):
            name = (tag.group(1) or b"").lower()
            # A <meta> spelled inside script/style text is not a declaration.
            if inert is not None:
                if tag.group(0).lower().startswith(b"</" + inert):
                    inert = None
                continue
            if name in (b"script", b"style") and tag.group(0)[:2] != b"</":
                inert = name
                continue
            if name != b"meta":
                continue
            attrs = {}
            for name, *values in _META_ATTR_RE.findall(tag.group(2)):
                attrs.setdefault(name.lower(), b"".join(values))
            label = attrs.get(b"charset")
            if label is None and attrs.get(b"http-equiv", b"").strip().lower() == b"content-type":
                match = _META_CONTENT_CHARSET_RE.search(attrs.get(b"content", b""))
                label = match and match.group(1)
            codec = label and _whatwg_codec(label)
            if codec:
                return codec
    elif not is_xml:
        return None
    return prolog and _whatwg_codec(prolog.group(1))


def _meta_refresh_target(body: bytes, page_url: str) -> str | None:
    from html import unescape
    from urllib.parse import urldefrag, urljoin, urlparse

    def attr_text(value: bytes) -> str:
        return _ATTR_CHAR_REF_RE.sub(
            lambda ref: unescape(ref.group(0)), value.decode("utf-8", "replace")
        )

    base_url, seen_base, inert = page_url, False, None
    for tag in _HTML_TAG_RE.finditer(body[:_META_REFRESH_SCAN_BYTES]):
        name = (tag.group(1) or b"").lower()
        if inert is not None:
            end = tag.group(0)[: len(inert) + 3].lower()
            if inert != b"plaintext" and end[:-1] == b"</" + inert and end[-1:] in b"\t\n\f\r />":
                inert = None
        elif name in _META_REFRESH_INERT_TAGS:
            inert = name
        elif name in (b"base", b"meta"):
            attrs = {}
            for attr, *values in _META_ATTR_RE.findall(tag.group(2)):
                attrs.setdefault(attr.lower(), b"".join(values))
            if name == b"base":
                # Only the first <base href> counts, and only for a refresh that comes after it.
                if b"href" in attrs and not seen_base:
                    seen_base = True
                    try:
                        href = urljoin(page_url, attr_text(attrs[b"href"]).strip())
                        if urlparse(href).scheme in ("http", "https"):
                            base_url = href
                    except ValueError:
                        pass
                continue
            if attrs.get(b"http-equiv", b"").strip().lower() != b"refresh":
                continue
            match = _META_REFRESH_CONTENT_RE.match(attr_text(attrs.get(b"content", b"")))
            if match is None:
                continue
            location = (match.group(2) or "").strip()
            if location[:1] in ("'", '"'):
                location = location[1:].split(location[0], 1)[0].strip()
            if not location or int(match.group(1) or 0) > _META_REFRESH_MAX_DELAY:
                return None
            try:
                target = urljoin(base_url, location)
                scheme = urlparse(target).scheme
            except ValueError:
                return None
            if scheme not in ("http", "https") or urldefrag(target)[0] == urldefrag(page_url)[0]:
                return None
            return target
    return None


def _extract_pdf_text(data: bytes, max_chars: int = _MAX_PAGE_CHARS) -> str:
    """Extract page-delimited text from PDF bytes.

    Upstream routes this through Studio's RAG parser (pymupdf); a standalone
    server uses `pypdf`, which is pure Python and text-only.
    """
    import io

    try:
        from pypdf import PdfReader
    except ImportError:
        return "(PDF text extraction requires the optional 'pypdf' dependency)"

    reader = PdfReader(io.BytesIO(data))
    total_pages = len(reader.pages)
    page_limit_reached = total_pages > _MAX_WEB_PDF_PAGES
    parts: list[str] = []
    length = 0
    text_limited = False
    for number, page in enumerate(reader.pages[:_MAX_WEB_PDF_PAGES], start=1):
        try:
            # Cap incrementally: never build/strip more than the budget left.
            raw_page_text = page.extract_text() or ""
        except Exception:
            continue
        remaining_budget = max_chars - length
        if len(raw_page_text) > remaining_budget + 4096:
            raw_page_text = raw_page_text[: remaining_budget + 4096]
            text_limited = True
        page_text = raw_page_text.strip()
        if not page_text:
            continue
        section = f"## Page {number}\n\n{page_text}"
        piece = ("\n\n" if parts else "") + section
        remaining = max_chars - length
        if len(piece) > remaining:
            parts.append(piece[:remaining])
            text_limited = True
            break
        parts.append(piece)
        length += len(piece)

    text = "".join(parts).rstrip()
    if not text:
        if page_limit_reached:
            return f"(PDF contains no extractable text in the first {_MAX_WEB_PDF_PAGES} pages)"
        return ""
    limits = []
    if text_limited:
        limits.append(f"text limited to {_MAX_PAGE_CHARS:,} characters")
    if page_limit_reached:
        limits.append(f"page processing capped at {_MAX_WEB_PDF_PAGES} pages")
    if limits:
        marker = f"\n\n... (PDF extraction {'; '.join(limits)})"
        text = text[: max_chars - len(marker)].rstrip() + marker
    return text


def _is_text_candidate_content_type(content_type: str | None) -> bool:
    """Whether a MIME type is textual or ambiguous enough for byte sniffing."""
    match = re.match(r"[\w.+-]+/[\w.+-]+", content_type or "")
    if not match:
        return True
    ct = match.group(0).lower()
    if ct.startswith("text/"):
        return True
    if ct.startswith("application/"):
        subtype = ct[len("application/") :]
        return subtype not in _BINARY_APPLICATION_SUBTYPES
    return False


def _github_repo_readme_api_url(url: str) -> str | None:
    """README API URL for a ``github.com/{owner}/{repo}`` page, else None.

    A repo root page rendered as HTML is mostly UI chrome (nav, file table,
    stats); the ``/readme`` API returns the raw README markdown unauthenticated,
    which is what the model actually wants to read.
    """
    from urllib.parse import urlparse

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in ("github.com", "www.github.com"):
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        return None
    owner, repo = parts
    if owner in (".", "..") or repo in (".", ".."):
        return None
    if owner.lower() in _GITHUB_NON_OWNER_SEGMENTS:
        return None
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not (_GITHUB_NAME_RE.match(owner) and _GITHUB_NAME_RE.match(repo)):
        return None
    return f"https://api.github.com/repos/{owner}/{repo}/readme"


def _github_blob_raw_url(url: str) -> str | None:
    from urllib.parse import urlsplit

    parsed = urlsplit(url)
    if (parsed.hostname or "").lower() not in ("github.com", "www.github.com"):
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 5 or parts[2] != "blob":
        return None
    owner, repo = parts[:2]
    if owner in (".", "..") or repo in (".", "..") or ".." in parts[3:]:
        return None
    if not (_GITHUB_NAME_RE.match(owner) and _GITHUB_NAME_RE.match(repo)):
        return None
    return f"https://raw.githubusercontent.com/{owner}/{repo}/" + "/".join(parts[3:])


def _normalize_url_scheme(url: str) -> str:
    """Prepend ``https://`` to bare hosts (``google.com``, ``example.com:8443``).

    ``urlparse`` reads the host of a ``host:port`` input as the scheme, so those
    are recognised by a dotted host-like scheme with an empty netloc. Rewrites a
    dotted host with an optional in-range port, and the ``//host`` form. Real
    schemes (``file:``, ``javascript:``, including ``file:80``), root-relative
    paths (``/login``) and bad ports are returned untouched so the caller
    rejects them. A dotted scheme is indistinguishable from ``host:port``, so
    ``com.acme.app:443/cb`` is rewritten too; an empty port (``example.com:``)
    is kept as-is, matching ``https://example.com:``.

    The host is matched against the raw authority, never against what
    ``urlparse`` returned, because urlsplit strips tabs/newlines (3.10) and
    leading C0/space (3.12). Anything it would strip fails the match, so the
    decision and the rewritten string cannot disagree across versions.
    """
    from urllib.parse import urlparse

    url = url.strip()
    try:
        parsed = urlparse(url)
    except ValueError:
        # Unmatched IPv6 brackets, or an NFKC-decomposing netloc: not a bare host.
        return url
    if parsed.scheme:
        if parsed.netloc or not _DOTTED_HOST_RE.fullmatch(parsed.scheme):
            return url
        rest = url
    elif url.startswith("//"):
        rest = url[2:]
    elif url.startswith("/"):
        return url
    else:
        rest = url

    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    host, _, port = authority.partition(":")
    if not _DOTTED_HOST_RE.fullmatch(host):
        return url
    if port and not (_PORT_RE.fullmatch(port) and 1 <= int(port) <= 65535):
        return url
    return "https://" + rest


_MAX_URL_CHARS = 8192
# Query/fragment parameter names that carry credentials. A user-supplied URL
# holding one is refused before fetch or cache, so the secret is never sent
# onward, stored, or echoed. Server redirect targets are exempt (signed CDN
# URLs are how downloads work); their values are never echoed either.
# Matching is by suffix on the name's word parts, not only exact names:
# id_token, x-api-key, session_key, personal_access_token,
# aws_secret_access_key and X-Amz-Security-Token are all credential
# parameters, while monkey/keyboard/author/tokenizer are not.
_SECRET_PARAM_NAMES = frozenset(
    {
        "apikey", "accesstoken", "authtoken", "bearertoken", "refreshtoken",
        "sessiontoken", "sessionid", "sessionkey", "clientsecret",
        "privatekey", "secretkey", "accesskey", "secretaccesskey",
        "signingkey", "encryptionkey", "idtoken", "personaccesstoken",
        "personalaccesstoken", "securitytoken", "session", "cookie",
        "sessioncookie", "setcookie",
        "awsaccesskeyid", "xamzsignature", "xamzcredential",
        "xamzsecuritytoken", "xgoogsignature",
        "token", "sig", "sid", "jwt", "key", "secret", "signature", "auth",
        "authorization", "password", "passwd", "pwd",
    }
)
# A name whose last word part is one of these carries a credential
# (id_token, refresh-token, client.secret, user_session, ...).
_SECRET_SUFFIX_PARTS = frozenset(
    {
        "token", "secret", "password", "passwd", "pwd", "signature", "sig",
        "sid", "jwt", "auth", "authorization", "credential", "credentials",
        "cookie", "session",
    }
)
# Concatenated suffixes for camelCase / separator-less spellings
# (idToken, clientSecret, securityToken). Bare "key"/"auth" are excluded
# here so monkey/oauth-style words do not match by accident; "key" is
# handled by word parts below.
_SECRET_SUFFIX_JOINED = (
    "token", "secret", "password", "signature", "credential", "apikey",
    "accesskey", "privatekey", "sessionid", "sessionkey", "authorization",
)
# Word parts that make a trailing "key" a credential (x-api-key,
# aws_secret_access_key, session_key), unlike monkey or keyboard.
_SECRET_KEY_QUALIFIERS = frozenset(
    {
        "api", "access", "secret", "private", "session", "auth", "client",
        "signing", "encryption", "master", "aws", "x",
    }
)
_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\ufeff]")


def _param_name_parts(name: str) -> list[str]:
    from urllib.parse import unquote_plus

    decoded = _ZERO_WIDTH_RE.sub("", unquote_plus(name))
    decoded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", decoded)
    decoded = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", decoded)
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", decoded) if part]


def _is_secret_param_name(name: str) -> bool:
    parts = _param_name_parts(name)
    if not parts:
        return False
    normalized = "".join(parts)
    if normalized in _SECRET_PARAM_NAMES:
        return True
    if parts[-1] in _SECRET_SUFFIX_PARTS:
        return True
    if parts[-1] == "key" and len(parts) > 1 and any(
        part in _SECRET_KEY_QUALIFIERS for part in parts[:-1]
    ):
        return True
    return normalized.endswith(_SECRET_SUFFIX_JOINED)


def _secret_param_name(url: str) -> str | None:
    """Name of a credential-like query/fragment parameter, else None.

    Separators: ``&`` and ``;`` in the query, ``#token=...`` and the
    SPA-callback form ``#/cb?token=...`` in the fragment, and matrix
    parameters (``;jsessionid=...``) in the path.
    """
    from urllib.parse import parse_qsl, urlsplit

    try:
        # urlsplit, not urlparse: urlparse would peel matrix parameters
        # off the path into .params and hide them from the scan.
        parsed = urlsplit(url)
    except ValueError:
        return None
    parts = [parsed.query]
    if "=" in parsed.fragment:
        if "?" in parsed.fragment:
            parts.append(parsed.fragment.split("?", 1)[1])
        parts.append(parsed.fragment)
    if ";" in parsed.path and "=" in parsed.path:
        parts.append(parsed.path.split(";", 1)[1])
    for part in parts:
        for name, _value in parse_qsl(
            part.replace(";", "&"), keep_blank_values=True
        ):
            if _is_secret_param_name(name):
                return re.sub(r"[^A-Za-z0-9_-]", "", name)[:40] or "credential"
    return None


def _scrub_href_credentials(href: str) -> str:
    """Href with credential parameters removed, other parameters kept.

    Search-result hrefs are re-emitted to the model (and may be fetched
    next), so a token an engine put in a result URL must not ride along.
    The result itself is kept; only the credential parameters go.
    """
    if _secret_param_name(href) is None:
        return href
    from urllib.parse import urlsplit, urlunsplit

    try:
        parsed = urlsplit(href)
    except ValueError:
        return href

    def scrub_pairs(query: str) -> str:
        kept = []
        for pair in re.split(r"[&;]", query):
            if not pair:
                continue
            name = pair.split("=", 1)[0]
            if not _is_secret_param_name(name):
                kept.append(pair)
        return "&".join(kept)

    query = scrub_pairs(parsed.query)
    fragment = parsed.fragment
    if "?" in fragment:
        prefix, _, frag_query = fragment.partition("?")
        scrubbed = scrub_pairs(frag_query)
        fragment = prefix + ("?" + scrubbed if scrubbed else "")
    elif "=" in fragment:
        fragment = scrub_pairs(fragment)
    path = parsed.path
    if ";" in path and "=" in path:
        base, _, matrix = path.partition(";")
        scrubbed = scrub_pairs(matrix)
        path = base + (";" + scrubbed if scrubbed else "")
    return urlunsplit((parsed.scheme, parsed.netloc, path, query, fragment))


def _display_url(url: str) -> str:
    """URL safe to echo: scheme/host/path only, never query or userinfo."""
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url)
    except ValueError:
        return "(URL)"
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{host}:{port}" if port else host
    return f"{parsed.scheme}://{netloc}{parsed.path[:200]}"


def _check_url_access(url: str, *, initial: bool = True) -> tuple[bool, str, str]:
    """Scheme/host/port/credential gate for a fetch target.

    Returns ``(allowed, reason_or_empty, hostname)``. ``initial`` marks the
    user-supplied URL: only it is refused for credential-like parameters
    (redirect targets may legitimately be signed). Userinfo, nonstandard
    ports (opt-in via WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS=1) and overlong
    URLs are refused at every hop. Messages never echo the URL itself.
    """
    from urllib.parse import urlparse

    if len(url) > _MAX_URL_CHARS:
        return False, f"Blocked: URL is over {_MAX_URL_CHARS} characters.", ""
    try:
        parsed = urlparse(url)
        scheme = parsed.scheme
        hostname = parsed.hostname
        port = parsed.port  # raises ValueError on an out-of-range port
        userinfo = parsed.username is not None or parsed.password is not None
    except ValueError:
        return False, "Blocked: malformed URL.", ""
    if scheme not in ("http", "https"):
        return False, "Blocked: only http/https URLs are allowed.", ""
    if not hostname:
        return False, "Blocked: URL is missing a hostname.", ""
    if userinfo:
        return (
            False,
            "Blocked: URLs with embedded credentials (user:password@host) "
            "are not fetched; remove the credentials and retry.",
            "",
        )
    if port is not None and port != (443 if scheme == "https" else 80):
        if not env_bool(False, "ALLOW_NONSTANDARD_PORTS"):
            return (
                False,
                f"Blocked: nonstandard port {port} is not fetched by default; "
                "set WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS=1 to allow it.",
                "",
            )
    if initial:
        secret = _secret_param_name(url)
        if secret is not None:
            return (
                False,
                f"Blocked: the URL contains a credential-like parameter "
                f"({secret}), which is never fetched or cached. Remove it "
                "and retry, or use a public URL for the same page.",
                "",
            )
    return True, "", hostname


def _explicit_proxy_applies(scheme: str, host: str) -> bool:
    """Whether urllib routes a *scheme* request for *host* through a proxy.

    Only a proxied fetch may keep the hostname in the request URL: the proxy
    resolves it, so this host never looks it up again. A direct one would,
    which is the DNS-rebinding window, so it stays pinned to the validated IP.

    *host* must be the ``host[:port]`` form ``Request.host`` carries, since
    that is what ``ProxyHandler`` passes to ``proxy_bypass``; probing the bare
    hostname instead would disagree with it on a port-qualified NO_PROXY entry.
    """
    from urllib.request import getproxies, proxy_bypass

    # ProxyHandler lowercases every mapping key, and the Windows registry can
    # hand back "HTTPS=...", so normalize before testing or a proxy-only host
    # goes direct.
    if scheme not in {key.lower() for key in getproxies()}:
        return False
    try:
        return not proxy_bypass(host)
    except (OSError, ValueError):
        # proxy_bypass reads system config on macOS/Windows; failure falls
        # back to pinning.
        return False


_LOCAL_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".intranet",
)


def _host_problem(hostname: str) -> str | None:
    """Why the browser must not open this host, or None. Literal and naming checks only; the
    resolver check runs after (``_validate_and_resolve_host``)."""
    host = hostname.strip("[]").rstrip(".").lower()
    if not host:
        return "the address has no host"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        public = ip.is_global and not (ip.is_private or ip.is_reserved or ip.is_multicast)
        # No address echoed back: the message must not confirm what resolved.
        return None if public else "the address is not a public address"
    if host == "localhost" or "." not in host or f".{host}".endswith(_LOCAL_SUFFIXES):
        return "the host is a local name"
    return None


# Fake-IP 198.18.0.0/15 is allowed only once the resolver probe sees it; literals stay refused.
_FAKE_IP_NETWORK = ipaddress.ip_network("198.18.0.0/15")
_FAKE_IP_PROBE_TTL = 60.0
_fake_ip_probe: list = [None, False]  # (monotonic time checked, answer)


def _resolver_is_fake_ip() -> bool:
    """True if the resolver answers an unknown fake-IP name; else any domain could point there."""
    import secrets
    import socket

    checked, answer = _fake_ip_probe
    now = time.monotonic()
    if checked is not None and now - checked < _FAKE_IP_PROBE_TTL:
        return answer
    try:
        infos = socket.getaddrinfo(
            f"websearch-{secrets.token_hex(12)}.com", 443, type = socket.SOCK_STREAM
        )
        answer = bool(infos) and all(
            ipaddress.ip_address(info[4][0]) in _FAKE_IP_NETWORK for info in infos
        )
    except (OSError, UnicodeError, ValueError):
        answer = False
    _fake_ip_probe[:] = [now, answer]
    return answer


def _is_public_name(hostname: str) -> bool:
    """A dotted DNS name with a non-local suffix, never an address however spelled (TLDs start with a letter)."""
    label = hostname.rstrip(".").rsplit(".", 1)[-1]
    return ":" not in hostname and label[:1].isalpha() and _host_problem(hostname) is None


def _validate_and_resolve_host(hostname: str, port: int) -> tuple[bool, str, list[str]]:
    """Resolve *hostname*, reject non-public IPs, return a pinned IP string.

    Returns ``(ok, reason_or_empty, resolved_ips)``: every validated address,
    for the caller to pin and walk (with a ``Host`` header) instead of
    resolving again, which is the DNS-rebinding window.
    """
    import ipaddress
    import socket

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        # IDNA encoding rejects a hostname with UnicodeError, not OSError.
        # No resolver detail echoed: it can confirm internal naming.
        return False, f"{_RESOLVE_FAILED}.", []

    if not infos:
        return False, f"{_RESOLVE_FAILED}.", []

    resolved: list[str] = []
    for *_, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip in _FAKE_IP_NETWORK and _is_public_name(hostname) and _resolver_is_fake_ip():
            if sockaddr[0] not in resolved:
                resolved.append(sockaddr[0])
            continue
        # `not ip.is_global` is the source of truth (also rejects CGNAT and
        # benchmarking/doc ranges); the explicit predicates only label the error.
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False, "Blocked: refusing to fetch a non-public address.", []

        if sockaddr[0] not in resolved:
            resolved.append(sockaddr[0])
    return True, "", resolved


_YOUTUBE_TRANSCRIPT_TIMEOUT_S = 20.0


# The default executor's workers are joined at exit, so a stalled lookup there would hold up Quit.
async def _daemon_getaddrinfo(
    loop,
    host,
    port,
    family = 0,
    type = 0,
    proto = 0,
    flags = 0,
):
    import socket

    future = loop.create_future()

    def _settle(value, error):
        if future.done():
            return
        if error is None:
            future.set_result(value)
        else:
            future.set_exception(error)

    def _resolve():
        try:
            outcome = (socket.getaddrinfo(host, port, family, type, proto, flags), None)
        except Exception as exc:
            outcome = (None, exc)
        try:
            loop.call_soon_threadsafe(_settle, *outcome)
        except RuntimeError:
            pass

    threading.Thread(target = _resolve, name = "web-fetch-youtube-dns", daemon = True).start()
    return await future


def _youtube_transcript_text(url: str, deadline) -> str | None:
    try:
        from ._youtube_transcript import extract_video_id, fetch_transcript, watch_url
    except Exception:
        return None

    video_id = extract_video_id(url)
    if video_id is None:
        return None
    # Half the read's deadline at most, so the watch page fallback still has time.
    timeout = _YOUTUBE_TRANSCRIPT_TIMEOUT_S
    if deadline is not None:
        timeout = min(timeout, (deadline - time.monotonic()) / 2)
    if timeout <= 0:
        return None
    result: "queue.Queue" = queue.Queue(maxsize = 1)

    def _fetch():
        loop = asyncio.new_event_loop()
        loop.getaddrinfo = partial(_daemon_getaddrinfo, loop)
        try:
            result.put(
                loop.run_until_complete(asyncio.wait_for(fetch_transcript(video_id), timeout))
            )
        except Exception:
            result.put(None)
        finally:
            loop.close()

    # A daemon thread, never joined: a stalled DNS lookup must not hold up Stop or the deadline.
    threading.Thread(target = _fetch, name = "web-fetch-youtube", daemon = True).start()
    give_up_at = time.monotonic() + timeout
    while True:
        try:
            transcript = result.get(timeout = 0.05)
            break
        except queue.Empty:
            if time.monotonic() >= give_up_at:
                return None
    if transcript is None:
        return None
    hours, rest = divmod(transcript.length_seconds, 3600)
    duration = (
        f"{hours}:{rest // 60:02d}:{rest % 60:02d}" if hours else f"{rest // 60}:{rest % 60:02d}"
    )
    header = [
        transcript.title and f"Title: {transcript.title}",
        transcript.author and f"Channel: {transcript.author}",
        transcript.length_seconds and f"Duration: {duration}",
        f"URL: {watch_url(video_id)}",
        transcript.language and f"Captions: {transcript.language}",
        transcript.truncated
        and "Note: this transcript was truncated and stops before the video ends.",
    ]
    return "\n".join(line for line in header if line) + "\n\n" + transcript.text


class _PageSummaryParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs = True)
        self.title = ""
        self.description = ""
        self._in_title = False
        self._title_done = False

    def handle_starttag(self, tag, attrs):
        if tag == "title" and not self._title_done:
            self._in_title = True
        elif tag == "meta" and not self.description:
            attrs = dict(attrs)
            key = (attrs.get("name") or attrs.get("property") or "").lower()
            if key in ("description", "og:description"):
                self.description = " ".join((attrs.get("content") or "").split())

    def handle_endtag(self, tag):
        if tag == "title" and self._in_title:
            self._in_title = False
            self._title_done = True

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _youtube_page_summary(url: str, html: str) -> str:
    try:
        from ._youtube_transcript import extract_video_id
    except Exception:
        return ""

    if extract_video_id(url) is None:
        return ""
    parser = _PageSummaryParser()
    parser.feed(html)
    title = " ".join(parser.title.split()).removesuffix("- YouTube").strip()
    if not title:
        return ""
    lines = [f"Title: {title}"]
    if parser.description:
        lines.append(f"Description: {parser.description}")
    return "\n".join(lines) + "\n\n(the page had no other readable text)"


# A per-socket timeout bounds one step, not a fetch chaining README, HTML and redirect hops; nothing
# aborts on client disconnect, so one deadline and cancel_event bound the whole fetch.


def _fetch_budget_exceeded(deadline: float | None) -> str | None:
    """User-facing error string when the fetch must stop early, else None."""
    if deadline is not None and time.monotonic() >= deadline:
        return "Failed to fetch URL: timed out."
    return None


def _fetch_hop_timeout(timeout, deadline: float | None):
    """Per-operation socket timeout: the lesser of the caller's per-op timeout
    and the time left on the deadline, so one slow hop cannot overrun the whole
    budget. Callers check ``_fetch_budget_exceeded`` first, so remaining time is
    positive here; the tiny floor only guards a race.
    """
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        remaining = 0.001
    return remaining if timeout is None else min(timeout, remaining)


def _resolve_with_budget(hostname: str, port: int, deadline: float | None):
    """``_validate_and_resolve_host`` bounded by the overall fetch budget.

    ``getaddrinfo`` is blocking with no deadline of its own, so a slow resolver
    could run past the budget. Resolve on a daemon thread and poll the budget so
    the fetch aborts on time; the abandoned lookup is discarded. With no deadline
    this is a plain synchronous call, so opt-out callers keep the old cost.
    """
    budget_error = _fetch_budget_exceeded(deadline)
    if budget_error is not None:
        return False, budget_error, []
    if deadline is None:
        return _validate_and_resolve_host(hostname, port)

    result: queue.Queue = queue.Queue(maxsize=1)

    def _resolve():
        try:
            result.put(_validate_and_resolve_host(hostname, port))
        except Exception as exc:  # defensive: never let the worker die silently
            result.put((False, f"{_RESOLVE_FAILED}.", []))

    threading.Thread(target=_resolve, name="web-fetch-dns", daemon=True).start()
    while True:
        budget_error = _fetch_budget_exceeded(deadline)
        if budget_error is not None:
            return False, budget_error, []
        try:
            return result.get(timeout=0.05)
        except queue.Empty:
            continue


class _HTMLBodyLocator(HTMLParser):
    """locate the explicit or implied document body without matching markup inside head content."""

    _PENDING_LIMIT = 65536
    _CDATA_TAIL_BYTES = 64
    _HEAD_ELEMENTS = frozenset(
        {
            "base",
            "basefont",
            "bgsound",
            "link",
            "meta",
            "noframes",
            "noscript",
            "script",
            "style",
            "template",
            "title",
        }
    )
    _HEAD_TEXT_ELEMENTS = frozenset({"noframes", "noscript", "script", "style", "title"})

    def __init__(self, charset = None):
        super().__init__(convert_charrefs = False)
        self.body_at = None
        self._absolute_offset = 0
        self._head_text_depth = 0
        self._template_depth = 0
        self._prefix = b""
        self._decoder = None
        self._codec = "latin-1"
        self._deferred = []
        self._deferred_chars = 0
        try:
            codec = codecs.lookup(charset).name if charset else None
        except (LookupError, ValueError):
            codec = None
        if codec in ("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"):
            self._codec = codec if codec.endswith(("-le", "-be")) else codec + "-le"

    def feed_bytes(self, data):
        if self._decoder is None:
            self._prefix += data
            if len(self._prefix) < 4:
                return
            data, self._prefix = self._prefix, b""
            for bom, codec in (
                (codecs.BOM_UTF32_LE, "utf-32-le"),
                (codecs.BOM_UTF32_BE, "utf-32-be"),
                (codecs.BOM_UTF16_LE, "utf-16-le"),
                (codecs.BOM_UTF16_BE, "utf-16-be"),
            ):
                if data.startswith(bom):
                    self._codec = codec
                    self._absolute_offset = len(bom)
                    data = data[len(bom) :]
                    break
            self._decoder = codecs.getincrementaldecoder(self._codec)(errors = "replace")
        decoded = self._decoder.decode(data)
        if len(self.rawdata) > self._PENDING_LIMIT and not self.cdata_elem:
            self._deferred.append(decoded)
            self._deferred_chars += len(decoded)
            if self._deferred_chars < len(self.rawdata):
                return
            decoded = "".join(self._deferred)
            self._deferred.clear()
            self._deferred_chars = 0
        self.feed(decoded)
        if self.body_at is not None or len(self.rawdata) <= self._PENDING_LIMIT:
            return
        if self.cdata_elem:
            discard = len(self.rawdata) - self._CDATA_TAIL_BYTES
            self.updatepos(0, discard)
            self.rawdata = self.rawdata[discard:]

    def updatepos(self, i, j):
        if j > i:
            self._absolute_offset += (
                j - i
                if self._codec == "latin-1"
                else len(self.rawdata[i:j].encode(self._codec, errors = "replace"))
            )
        return super().updatepos(i, j)

    def _offset(self):
        return self._absolute_offset

    def _mark_body(self):
        if self.body_at is None:
            self.body_at = self._offset()

    def handle_starttag(self, tag, attrs):
        if self.body_at is not None:
            return
        if self._template_depth:
            if tag == "template":
                self._template_depth += 1
            return
        if tag == "template":
            self._template_depth = 1
            return
        if self._head_text_depth:
            if tag in self._HEAD_TEXT_ELEMENTS:
                self._head_text_depth += 1
            return
        if tag in ("html", "head"):
            return
        if tag == "body":
            self._mark_body()
            return
        if tag in self._HEAD_ELEMENTS:
            if tag in self._HEAD_TEXT_ELEMENTS:
                self._head_text_depth = 1
            return
        self._mark_body()

    def handle_startendtag(self, tag, attrs):
        if (
            self.body_at is None
            and not self._template_depth
            and not self._head_text_depth
            and tag not in self._HEAD_ELEMENTS
            and tag not in ("html", "head")
        ):
            self._mark_body()

    def handle_endtag(self, tag):
        if self.body_at is not None:
            return
        if self._template_depth:
            if tag == "template":
                self._template_depth -= 1
            return
        if self._head_text_depth:
            if tag in self._HEAD_TEXT_ELEMENTS:
                self._head_text_depth -= 1
            return
        if tag == "head":
            self._mark_body()

    def handle_data(self, data):
        if self._offset() == 0 and data.startswith(codecs.BOM_UTF8.decode("latin-1")):
            data = data[len(codecs.BOM_UTF8) :]
        if (
            self.body_at is None
            and not self._template_depth
            and not self._head_text_depth
            and data.strip()
        ):
            self._mark_body()

    def handle_entityref(self, name):
        from html import unescape
        self.handle_data(unescape("&" + name + ";"))

    def handle_charref(self, name):
        self.handle_entityref("#" + name)


# What _ContentDecoder undoes, and what the fetcher's Accept-Encoding names: with none, any coding is
# acceptable (RFC 9110 12.5.3), brotli and zstd included.
_DECODED_CODINGS = ("gzip", "x-gzip", "deflate")


class _ContentDecoder:
    """Undoes a gzip or deflate Content-Encoding as the body is read. Servers send one unasked (python.org
    does even for ``Accept-Encoding: identity``). Output is bounded per read and input by ``wire_limit``,
    so a small compressed body can't expand past the caller's budget."""

    def __init__(self, coding):
        self.gzip = coding != "deflate"
        self.inflater = None
        # Before the first byte, or between gzip members: an end of input here is a complete body.
        self.at_boundary = True
        self.members = 0
        self.unread = b""
        self.wire = 0
        self.wire_limit = 0
        self.finished = False

    def read(self, read_wire, size):
        """At most ``size`` decoded bytes. ``b""`` before ``finished`` means only input was consumed: call again."""
        if self.finished:
            return b""
        data, self.unread = self.unread, b""
        draining = False
        if len(data) < 2 and (self.inflater is None or not data):
            more = read_wire(65536)
            self.wire += len(more)
            if self.wire > self.wire_limit:
                raise ValueError("compressed response exceeds the byte limit")
            if not more:
                # An empty coded body (a 204, or Content-Length: 0) has nothing to decode; after a member, a
                # stray byte is padding.
                if self.at_boundary and (not data or self.members):
                    self.finished = True
                    return b""
                if self.inflater is None:
                    raise ValueError("truncated compressed response")
                # zlib can hold output back past a full buffer with all the input consumed (raw deflate).
                draining = True
            data += more
            if self.inflater is None and len(data) < 2:
                self.unread = data
                return b""
        if self.inflater is None:
            if self.gzip:
                if self.members and not data.startswith(b"\x1f\x8b"):
                    # Bytes after the last member are padding, which browsers ignore too.
                    self.finished = True
                    return b""
                # Concatenated gzip members are one body (RFC 1952 2.2).
                self.inflater = zlib.decompressobj(31)
            else:
                # "deflate" is meant to be zlib-wrapped (RFC 9110 8.4.1.2); some servers send it raw.
                wrapped = data[0] & 0x0F == 8 and (data[0] << 8 | data[1]) % 31 == 0
                self.inflater = zlib.decompressobj(15 if wrapped else -15)
            self.at_boundary = False
        out = self.inflater.decompress(data, size)
        if draining and not out and not self.inflater.eof:
            raise ValueError("truncated compressed response")
        if not self.inflater.eof:
            self.unread = self.inflater.unconsumed_tail
        elif self.gzip:
            self.members += 1
            self.unread = self.inflater.unused_data
            self.inflater = None
            self.at_boundary = True
        else:
            self.finished = True
        return out


def _read_capped_body(
    resp, max_bytes: int, timeout, deadline: float | None, decoder=None,
    body_window=None, charset=None, info: dict | None = None,
):
    """Read up to ``max_bytes`` (decoded, with a ``decoder``), enforcing the
    overall budget between chunks.

    A single ``resp.read(max_bytes)`` can block for the whole transfer if the
    server dribbles bytes just inside each socket-inactivity timeout, so the body
    is read in chunks with the budget re-checked (and the socket timeout
    re-tightened toward the deadline) each round. Returns ``(error, body)``.
    """
    # HTTPError exposes the socket for deadline updates; chunk checks bound
    # test doubles without one.
    fp = getattr(resp, "fp", None)
    sock = getattr(getattr(getattr(fp, "fp", fp), "raw", None), "_sock", None)
    # read1 avoids buffered read(n) waiting for n bytes past the budget.
    read = getattr(resp, "read1", None) or resp.read
    if decoder is not None:
        read_wire = read
        decoder.wire_limit = decoder.wire + max_bytes + 65536
        read = lambda size: decoder.read(read_wire, size)  # noqa: E731
    chunks = []
    remaining = max_bytes
    got = 0
    body_at = None
    window_end = None
    fallback_end = None
    body_locator = _HTMLBodyLocator(charset) if body_window is not None else None
    empty_reads = 0
    while remaining > 0:
        budget_error = _fetch_budget_exceeded(deadline)
        if budget_error is not None:
            if fallback_end is not None:
                window_end = fallback_end
                break
            try:
                resp.close()
            except Exception:
                pass
            return budget_error, b""
        if sock is not None:
            try:
                sock.settimeout(_fetch_hop_timeout(timeout, deadline))
            except Exception:
                pass
        try:
            chunk = read(min(65536, remaining))
        except Exception as exc:
            if fallback_end is not None:
                window_end = fallback_end
                break
            if decoder is None or not isinstance(exc, (ValueError, zlib.error)):
                raise
            if decoder.wire > decoder.wire_limit:
                return f"(compressed content exceeds the {decoder.wire_limit} byte limit)", b""
            return f"Failed to decode the compressed response: {exc}", b""
        if not chunk:
            # Checks the budget between compressed chunks that decode to
            # nothing yet; bounded so a stuck decoder cannot spin forever.
            if decoder is not None and not decoder.finished:
                empty_reads += 1
                if empty_reads <= 1000:
                    continue
                return "Failed to decode the compressed response: no progress", b""
            if info is not None:
                info["eof"] = True
            break
        chunks.append(chunk)
        remaining -= len(chunk)
        got += len(chunk)
        if body_locator is not None and body_at is None:
            try:
                body_locator.feed_bytes(chunk)
            except Exception:
                body_locator = None
            if body_locator is not None and body_locator.body_at is not None:
                body_at = body_locator.body_at
                remaining = max(0, min(remaining, body_at + body_window - got))
        elif window_end is not None and _HTML_CONTENT_START_RE.search(chunks[-2][-8:] + chunk):
            window_end = None
            remaining = min(remaining, body_window)
        if (
            not remaining
            and got < max_bytes
            and body_at is not None
            and body_locator._codec == "latin-1"
            and not _has_pdf_magic(so_far := b"".join(chunks))
        ):
            starts = {}
            for match in _HTML_CONTENT_START_RE.finditer(so_far, body_at):
                starts.setdefault(match.group(1).lower(), match.start())
            latest = max(starts.values(), default=None)
            if latest is None:
                window_end = fallback_end = got
                remaining = max_bytes - got
            elif latest + body_window - got > 65536:
                fallback_end = got
                remaining = min(max_bytes, latest + body_window) - got
    budget_error = _fetch_budget_exceeded(
        None if fallback_end is not None else deadline
    )
    if budget_error is not None:
        try:
            resp.close()
        except Exception:
            pass
        return budget_error, b""
    return None, b"".join(chunks)[:window_end]


def _pinned_netloc(ip: str, port: int | None) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    return f"{host}:{port}" if port else host


def _is_bot_check(status: int, headers) -> bool:
    """Whether a refusal came from a bot check (Cloudflare, DataDome, Akamai), not the site."""
    if headers is None:
        return False
    if (headers.get("cf-mitigated") or "").lower() == "challenge":
        return True
    if headers.get("x-datadome") or headers.get("x-dd-b"):
        return True
    # Rate limits and outages behind these CDNs carry the same Server header.
    server = (headers.get("Server") or "").lower()
    if status != 403:
        return False
    # Cloudflare names itself on every response it proxies; its own blocks skip the cache and send no CF-Cache-Status.
    if "cloudflare" in server:
        return headers.get("cf-cache-status") is None
    return "akamaighost" in server

def _http_error_message(error, deadline: float | None = None) -> str:
    """HTTP error line with bounded, scrubbed server detail and Retry-After.

    The detail read is bounded by ``deadline`` as well as by size: a
    server that dribbles its error body cannot stretch the fetch past
    its budget just to explain the failure.
    """
    from html import unescape

    from ._redaction import scrub_message

    code = getattr(error, "code", "?")
    reason = scrub_message(str(getattr(error, "reason", "") or ""), 80)
    message = f"Failed to fetch URL: HTTP {code}" + (f" {reason}" if reason else "") + "."
    headers = getattr(error, "headers", None)
    retry_after = headers.get("Retry-After") if headers is not None else None
    if retry_after:
        message += f" Retry-After: {scrub_message(str(retry_after), 64)}."
    detail = ""
    raw = b""
    if deadline is None or time.monotonic() < deadline:
        # Tighten the socket timeout toward the deadline, like the body
        # reader does, so one read cannot block past the budget.
        fp = getattr(error, "fp", None)
        sock = getattr(getattr(getattr(fp, "fp", fp), "raw", None), "_sock", None)
        if sock is not None and deadline is not None:
            try:
                sock.settimeout(max(0.01, deadline - time.monotonic()))
            except Exception:
                pass
        try:
            raw = error.read(8192) or b""
        except Exception:
            raw = b""
    if raw:
        label = None
        try:
            label = headers.get_content_charset() if headers is not None else None
        except Exception:
            label = None
        codec = _whatwg_codec(label.encode("latin-1", "ignore")) if label else None
        text = raw.decode(codec or "utf-8", "replace")
        if "<" in text:
            text = unescape(_strip_html_linear(text, skip_tags=("script", "style")))
        detail = scrub_message(text, 300)
    if detail:
        message += f" Server said: {detail}"
    return message


def _close_quietly(resp) -> None:
    try:
        resp.close()
    except Exception:
        pass


def _fetch_url_raw(
    url: str,
    timeout: int = 30,
    extra_headers: dict | None = None,
    deadline: float | None = None,
    meta_out: dict | None = None,
    proxy: str | None = None,
) -> tuple[str | None, str, str]:
    """Fetch a URL with SSRF protection; return ``(error, body_text, content_type)``.

    ``error`` is a user-facing message string when the fetch failed (the
    "Blocked:" / "Failed to fetch URL:" wording), else ``None``. Blocks
    private/loopback/link-local targets and caps the download size. No input
    reaches the caller as an exception: the URL is model-supplied, so every
    malformed form resolves to one of these strings.

    ``deadline`` is an optional ``time.monotonic`` cutoff for the whole fetch
    (redirect hops and body read included); it defaults off so callers keep the
    old behavior. ``proxy`` is an explicit proxy URL (the configured search
    proxy for the Wikipedia fallback): when given, the request is routed
    through it instead of any ambient proxy configuration, with the same
    IP-pinning rules as an ambient proxied fetch.
    """
    from urllib.parse import urlparse

    # Before the access gate: it requires an http(s) scheme, so a bare host
    # would be refused there and never reach the fetch.
    url = _normalize_url_scheme(url)
    allowed, reason, canonical_host = _check_url_access(url)
    if not allowed:
        return reason, "", ""

    # _check_url_access already parsed this and read .port, so this cannot raise.
    try:
        from urllib.error import HTTPError as _HTTPError
        from urllib.parse import quote, urljoin, urlunparse

        max_bytes = _MAX_FETCH_BYTES
        current_url = url
        current_host = canonical_host
        profile = _process_browser_profile() if _browser_profile_enabled() else None
        # Separate budgets: HTTP redirects, meta-refresh hops, and the one
        # identity retry for an undecodable Content-Encoding.
        redirect_hops = 0
        meta_hops = 0
        identity_retry = False
        fetch_site = "none"
        initial_navigation = True

        while True:
            budget_error = _fetch_budget_exceeded(deadline)
            if budget_error is not None:
                return budget_error, "", ""
            cp = urlparse(current_url)
            # http.client rejects a non-ASCII selector outright.
            cp = cp._replace(
                path=quote(cp.path, safe=_IRI_PATH_SAFE),
                params=quote(cp.params, safe=_IRI_PATH_SAFE),
                query=quote(cp.query, safe=_IRI_QUERY_SAFE),
            )
            # Bracket IPv6 so the netloc stays a valid URL.
            validated_netloc = f"[{current_host}]" if ":" in current_host else current_host
            if cp.port:
                validated_netloc = f"{validated_netloc}:{cp.port}"
            # Decide routing once, on the netloc urllib tests: a pinned request
            # carries an IP, which no NO_PROXY entry matches, so the opener
            # below has to carry the decision rather than re-derive it.
            proxied = bool(proxy) or _explicit_proxy_applies(cp.scheme, validated_netloc)
            # Resolved after routing, per hop: every validated address is
            # pinned and walked, never re-resolved at dial time.
            ok, reason, pinned_ips = _resolve_with_budget(
                current_host, cp.port or (443 if cp.scheme == "https" else 80), deadline
            )
            named = proxied and env_bool(False, "DISABLE_DNS_PINNING")
            if proxied and not named:
                # Never hand a fake-IP address to an explicit proxy (it would
                # dial it in its own network), and never send the hostname
                # without the explicit opt-out (the proxy would resolve it
                # unchecked). Mixed answers keep their public addresses.
                public_ips = [
                    ip
                    for ip in pinned_ips
                    if ipaddress.ip_address(ip) not in _FAKE_IP_NETWORK
                ]
                if pinned_ips and not public_ips:
                    return (
                        "Blocked: this host resolves to a fake-IP address and a "
                        "proxy is configured; set "
                        f"{_DISABLE_DNS_PINNING_ENV}=1 to let the proxy resolve "
                        "the hostname, or fetch without the proxy.",
                        "",
                        "",
                    )
                pinned_ips = public_ips
            if not ok and not (named and reason.startswith(_RESOLVE_FAILED)):
                return reason, "", ""
            if named:
                # The proxy resolves what it gets, so a local name must not
                # reach it.
                local = _host_problem(current_host)
                if local:
                    return f"Blocked: {local}.", "", ""
                # Enterprise proxies need the hostname in CONNECT for policy
                # and TLS interception, and they resolve it, so nothing rebinds
                # behind us.
                request_url = urlunparse(cp._replace(netloc=validated_netloc))
            else:
                # Pin the first validated IP against DNS rebinding; the
                # handlers walk the rest if it is dead.
                request_url = urlunparse(cp._replace(netloc=_pinned_netloc(pinned_ips[0], cp.port)))

            # The proxy makes the origin connection, to the one address the URL pins.
            walk = () if proxied and not named else tuple(pinned_ips)
            origin = current_host if named else None
            handlers = [
                _NoRedirect,
                _SNIHTTPSHandler(current_host, walk, origin),
                _PinnedHTTPHandler(walk, origin),
            ]
            if proxy:
                handlers.append(
                    urllib.request.ProxyHandler({"http": proxy, "https": proxy})
                )
            elif not proxied:
                # An empty ProxyHandler is the documented way to opt a request
                # out.
                handlers.append(urllib.request.ProxyHandler({}))
            opener = urllib.request.build_opener(*handlers)

            # An explicit UA (GitHub/Wikipedia API) gets honest minimal
            # headers, not browser client hints that would contradict it.
            effective_profile = (
                None if extra_headers and "User-Agent" in extra_headers else profile
            )
            headers = _fetch_headers(
                validated_netloc,
                effective_profile,
                accept_encoding="identity" if identity_retry else "gzip, deflate",
                fetch_site=fetch_site,
                initial_navigation=initial_navigation,
            )
            initial_navigation = False
            if extra_headers:
                headers.update(extra_headers)
            req = urllib.request.Request(request_url, headers=headers)
            try:
                # Cap the socket timeout at the time left on the overall deadline
                # so a single slow hop cannot outlast the whole fetch budget.
                resp = opener.open(req, timeout=_fetch_hop_timeout(timeout, deadline))
            except _HTTPError as e:
                if e.code not in (301, 302, 303, 307, 308):
                    if meta_out is not None:
                        meta_out["bot_check"] = _is_bot_check(e.code, e.headers)
                    message = _http_error_message(e, deadline)
                    _close_quietly(e)
                    return message, "", ""
                location = e.headers.get("Location")
                _close_quietly(e)
                if not location:
                    return "Failed to fetch URL: redirect missing Location header.", "", ""
                redirect_hops += 1
                if redirect_hops > 8:
                    return "Failed to fetch URL: too many redirects.", "", ""
                target_url = urljoin(current_url, location)
                # Server-controlled, so never scheme-upgraded; the gate below
                # reads .port first, so the parse after it cannot raise.
                allowed, gate_reason, redirect_host = _check_url_access(
                    target_url, initial=False
                )
                if not allowed:
                    return gate_reason, "", ""
                if cp.scheme == "https" and urlparse(target_url).scheme == "http":
                    return (
                        "Blocked: the site tried to redirect from https to "
                        "plain http, which is refused.",
                        "",
                        "",
                    )
                fetch_site = _fetch_site_value(current_url, target_url)
                current_url, current_host = target_url, redirect_host
                continue

            coding = (resp.headers.get("Content-Encoding") or "").strip().lower()
            if coding not in ("", "identity", *_DECODED_CODINGS):
                # Unknown, brotli, or stacked codings: retry once asking for
                # identity before giving up.
                _close_quietly(resp)
                if not identity_retry:
                    identity_retry = True
                    continue
                safe_coding = re.sub(r"[^a-z0-9, -]", "", coding)[:40]
                return (
                    f"Failed to fetch URL: unsupported Content-Encoding {safe_coding!r}.",
                    "",
                    "",
                )
            decoder = _ContentDecoder(coding) if coding in _DECODED_CODINGS else None

            # get_content_type() defaults to "text/plain" when the header is
            # absent (RFC 2045); report "" instead so callers can tell a missing
            # header apart from a server that really declared text/plain.
            if resp.headers.get("Content-Type") is None:
                content_type = ""
            else:
                content_type = (resp.headers.get_content_type() or "").lower()
            declared_charset = resp.headers.get_content_charset()
            try:
                content_length = int(resp.headers.get("Content-Length") or "")
            except (TypeError, ValueError):
                content_length = None

            # Success: read the capped body enforcing the budget between chunks
            # (see _read_capped_body), so a slow-drip server can't stretch a
            # single resp.read past the deadline.
            declared_pdf = content_type == "application/pdf"
            declared_html = content_type in ("text/html", "application/xhtml+xml")
            if declared_pdf:
                read_limit = _MAX_PDF_FETCH_BYTES + 1
            elif declared_html:
                read_limit = _MAX_HTML_FETCH_BYTES
            else:
                read_limit = max_bytes
            read_info: dict = {}
            try:
                body_error, raw_bytes = _read_capped_body(
                    resp,
                    read_limit,
                    timeout,
                    deadline,
                    decoder=decoder,
                    body_window=max_bytes if declared_html else None,
                    charset=declared_charset if declared_html else None,
                    info=read_info,
                )
                if body_error is not None:
                    return body_error, "", ""

                # A missing or wrong PDF MIME type is common: once the initial
                # text-sized read identifies PDF magic, finish the bounded download
                # to reach the EOF xref.
                if not declared_pdf and _has_pdf_magic(raw_bytes):
                    tail_error, tail = _read_capped_body(
                        resp,
                        _MAX_PDF_FETCH_BYTES - len(raw_bytes) + 1,
                        timeout,
                        deadline,
                        decoder=decoder,
                        info=read_info,
                    )
                    if tail_error is not None:
                        return tail_error, "", ""
                    raw_bytes += tail
            finally:
                _close_quietly(resp)
            if (
                meta_out is not None
                and decoder is None
                and content_length is not None
                and read_info.get("eof")
                and len(raw_bytes) < content_length
            ):
                # Server promised more bytes than it sent before closing.
                meta_out["incomplete"] = True
            refresh_url = content_type == "text/html" and _meta_refresh_target(
                raw_bytes, current_url
            )
            if not refresh_url:
                break
            meta_hops += 1
            if meta_hops > 3:
                return "Failed to fetch URL: too many meta-refresh redirects.", "", ""
            allowed, gate_reason, refresh_host = _check_url_access(
                refresh_url, initial=False
            )
            if not allowed:
                return gate_reason, "", ""
            if cp.scheme == "https" and urlparse(refresh_url).scheme == "http":
                return (
                    "Blocked: the site tried to redirect from https to "
                    "plain http, which is refused.",
                    "",
                    "",
                )
            fetch_site = _fetch_site_value(current_url, refresh_url)
            current_url, current_host = refresh_url, refresh_host

        is_pdf = declared_pdf or _has_pdf_magic(raw_bytes)
        if is_pdf:
            if len(raw_bytes) > _MAX_PDF_FETCH_BYTES:
                return (
                    "(PDF content exceeds the download limit; not readable as text)",
                    "",
                    content_type,
                )
            budget_error = _fetch_budget_exceeded(deadline)
            if budget_error is not None:
                return budget_error, "", content_type
            ok, pdf_text = _run_bounded(
                lambda: _extract_pdf_text(raw_bytes, _MAX_FETCH_BYTES), deadline
            )
            if not ok:
                return (
                    "(PDF text extraction timed out; not readable as text)",
                    "",
                    content_type,
                )
            if pdf_text is None:
                return "(PDF content could not be read as text)", "", content_type
            budget_error = _fetch_budget_exceeded(deadline)
            if budget_error is not None:
                return budget_error, "", content_type
            if not pdf_text:
                pdf_text = "(PDF contains no extractable text)"
            # Report the true type even for a mislabeled body so the caller's
            # "html" check routes the extracted text to the plain-text path.
            return None, pdf_text, "application/pdf"

        # Reject known-binary MIME types before decoding. Binary is returned as
        # the error string so the caller surfaces the placeholder, not
        # replacement chars.
        if not _is_text_candidate_content_type(content_type):
            # Only echo a clean MIME token back to the model.
            m = re.match(r"[\w.+-]+/[\w.+-]+", content_type or "")
            safe_type = m.group(0) if m else "unknown type"
            return (
                f"(non-text content: {safe_type}, {len(raw_bytes)} bytes; not readable as text)",
                "",
                content_type,
            )

        # Catch text-labeled binary via its magic signature.
        if _has_binary_magic(raw_bytes):
            return (
                f"(binary content, {len(raw_bytes)} bytes; not readable as text)",
                "",
                content_type,
            )

        # WHATWG label mapping for the header too (iso-8859-1 means cp1252),
        # BOM wins over the header, then meta sniffing, then UTF-8.
        declared_codec = (
            _whatwg_codec(declared_charset.encode("latin-1", "ignore"))
            if declared_charset
            else None
        )
        if declared_codec is None and declared_charset:
            try:
                candidate = codecs.lookup(declared_charset).name
            except (LookupError, ValueError):
                candidate = None
            # Non-text codecs (base64, hex, zlib, idna, ...) are not charsets.
            if candidate and candidate not in (
                "base64-codec", "hex-codec", "zlib-codec", "bz2-codec",
                "quopri-codec", "uu-codec", "rot-13", "idna", "punycode",
                "undefined",
            ):
                declared_codec = candidate
        bom_codec = next(
            (codec for bom, codec in _UNICODE_BOM_CODECS if raw_bytes.startswith(bom)),
            None,
        )
        codec = (
            bom_codec
            or declared_codec
            or _sniff_meta_charset(raw_bytes[:_META_CHARSET_SCAN_BYTES], content_type)
            or "utf-8"
        )
        try:
            raw_html = raw_bytes.decode(codec, errors="replace")
        except (LookupError, ValueError):
            declared_codec = None
            raw_html = raw_bytes.decode("utf-8", errors="replace")

        # Catch mislabeled or unlabeled binary, including valid UTF-8 controls.
        if _looks_binary(raw_html):
            # Rescue undeclared cp1252 only when the bytes have text structure.
            alt = (
                raw_bytes.decode("cp1252", "replace")
                if declared_codec in (None, "iso8859-1", "cp1252")
                and _has_single_byte_text_evidence(raw_bytes)
                else None
            )
            if alt is not None and not _looks_binary(alt):
                raw_html = alt
            else:
                return (
                    f"(binary content, {len(raw_bytes)} bytes; not readable as text)",
                    "",
                    content_type,
                )

        return None, raw_html, content_type
    except _HTTPError as e:
        message = _http_error_message(e, deadline)
        _close_quietly(e)
        return message, "", ""
    except Exception as e:
        # Scrubbed: exception text can quote the pinned URL or proxy creds.
        from ._redaction import scrub_message

        detail = scrub_message(str(e), 200)
        return (
            f"Failed to fetch URL: {detail}" if detail else "Failed to fetch URL.",
            "",
            "",
        )


def _looks_like_html(body: str) -> bool:
    """True only when the document ITSELF opens with HTML.

    Matches an HTML doctype or a leading document/structure tag after optional
    whitespace, not a mere substring, so a Markdown README with a fenced HTML
    example or tags further down stays Markdown. Also detects bare fragments
    (``<body>``/``<article>``/...) with no doctype, so a page with a
    missing/wrong Content-Type is still converted.
    """
    probe = body.lstrip()[:256].lower()
    return bool(_HTML_LEADING_RE.match(probe))


def _looks_like_html_document(body: str) -> bool:
    """True only when the body opens as a full HTML document (e.g. a .html README)."""
    probe = body.lstrip()[:256].lower()
    return bool(_HTML_DOCUMENT_RE.match(probe))


_PAGE_READ_ON_NOTICE = (
    '\n\n... (truncated, {} chars total. To read the rest, call web_search '
    'again with the same url and "start": {}.)'
)


def _truncate_page_text(text: str, max_chars: int, start: int = 0) -> str:
    if not text:
        return "(page returned no readable text)"
    start = max(0, start)
    if start >= len(text):
        return f"(start {start} is past the end of this page, which has {len(text)} chars)"
    window = text[start:]
    if len(window) <= max_chars:
        return window
    return window[:max_chars] + _PAGE_READ_ON_NOTICE.format(len(text), start + max_chars)


# Global cap on conversion/PDF worker threads, including abandoned ones:
# a conversion that times out keeps its slot until it really finishes,
# so repeated pathological pages cannot pile up unbounded threads.
_convert_semaphore: threading.BoundedSemaphore | None = None
_convert_semaphore_lock = threading.Lock()


def _get_convert_semaphore() -> threading.BoundedSemaphore:
    global _convert_semaphore
    with _convert_semaphore_lock:
        if _convert_semaphore is None:
            _convert_semaphore = threading.BoundedSemaphore(
                env_int(8, "CONVERT_MAX_INFLIGHT", lo=1, hi=64)
            )
        return _convert_semaphore


def _run_bounded(fn, deadline: float | None):
    """Run ``fn`` on a daemon thread under a conversion time budget.

    Returns ``(True, value)``, ``(True, None)`` when ``fn`` raised, or
    ``(False, None)`` when the budget ran out (the thread is abandoned; it
    is a daemon and its result is discarded) or when the global
    conversion-thread cap is saturated by abandoned workers. The budget
    is WEBSEARCH_MCP_CONVERT_TIMEOUT_S (default 10s), further capped by
    the fetch deadline so conversion cannot outlive the call. The
    semaphore slot is released by the worker when it really finishes,
    never by the abandoning caller.
    """
    cap = env_float(10.0, "CONVERT_TIMEOUT_S", lo=1.0, hi=30.0)
    if deadline is not None:
        cap = min(cap, deadline - time.monotonic())
    if cap <= 0:
        return False, None
    semaphore = _get_convert_semaphore()
    if not semaphore.acquire(timeout=cap):
        return False, None
    if deadline is not None:
        cap = min(cap, deadline - time.monotonic())
        if cap <= 0:
            semaphore.release()
            return False, None
    box: dict = {}

    def worker() -> None:
        try:
            box["value"] = fn()
        except BaseException:  # noqa: BLE001 - reported as None, never raised
            box["value"] = None
        finally:
            semaphore.release()

    thread = threading.Thread(target=worker, name="web-convert", daemon=True)
    try:
        thread.start()
    except BaseException:
        semaphore.release()
        raise
    thread.join(cap)
    if thread.is_alive():
        return False, None
    return True, box.get("value")


_HEAD_END_RE = re.compile(r"</head\s*>|<body[\s>]", re.IGNORECASE)
_BASE_OPEN_RE = re.compile(r"<base\b", re.IGNORECASE)
_TITLE_OPEN_RE = re.compile(r"<title\b", re.IGNORECASE)
_TITLE_CLOSE_RE = re.compile(r"</title\s*>", re.IGNORECASE)


def _truncate_huge_head(body: str) -> str:
    """Drop a huge <head> before conversion, keeping <base> and <title>.

    Head content is skipped by the converter anyway; scanning megabytes of
    inline scripts/styles only burns the conversion budget. The body and
    the base URL (for relative links) are preserved exactly. All scans
    are linear / window-bounded: no ``.*?`` regex over the whole head,
    which unclosed tags turned quadratic.
    """
    if len(body) <= 262144:
        return body
    match = _HEAD_END_RE.search(body)
    if match is None or match.start() <= 262144:
        return body
    head = body[: match.start()]
    kept = ""
    base = _BASE_OPEN_RE.search(head)
    if base is not None:
        end = head.find(">", base.start(), base.start() + 16384)
        if end != -1:
            kept += head[base.start() : end + 1]
    title = _TITLE_OPEN_RE.search(head)
    if title is not None:
        open_end = head.find(">", title.start(), title.start() + 16384)
        if open_end != -1:
            close = _TITLE_CLOSE_RE.search(head, open_end + 1, open_end + 8192)
            if close is not None:
                kept += head[title.start() : close.end()]
            else:
                # Unclosed / absurdly long title: keep a bounded slice.
                kept += head[title.start() : open_end + 1]
                kept += head[open_end + 1 : open_end + 4096].split("<", 1)[0]
                kept += "</title>"
    rest = body[match.start() :] if match.group(0).lower().startswith("<body") else body[match.end() :]
    return f"<html><head>{kept}</head>{rest}"


def _strip_html_linear(
    body: str, skip_tags: tuple[str, ...] = ("script", "style", "noscript")
) -> str:
    """Strip tags (and skip-tag contents) in one linear scan.

    The old regex (``<script\\b.*?</script>``) was quadratic on unclosed
    tags: every unclosed ``<script>`` rescanned to end-of-input, so
    512 KB of them took minutes, outside any deadline. Here each
    character is visited a bounded number of times: tag ends and
    skip-tag closers are found with ``str.find``/literal search from
    the current position only, and an unclosed skip tag drops the rest
    in one step.
    """
    out: list[str] = []
    pos = 0
    length = len(body)
    skip = frozenset(skip_tags)
    closers = {
        name: re.compile(r"</" + name + r"\s*>", re.IGNORECASE) for name in skip
    }
    while pos < length:
        lt = body.find("<", pos)
        if lt == -1:
            out.append(body[pos:])
            break
        out.append(body[pos:lt])
        if body.startswith("<!--", lt):
            end = body.find("-->", lt + 4)
            if end == -1:
                break  # unclosed comment: drop the rest
            out.append("\n")
            pos = end + 3
            continue
        gt = body.find(">", lt + 1)
        if gt == -1:
            # Unclosed tag at end of input: literal text, kept as-is.
            out.append(body[lt:])
            break
        # Tag name: optional whitespace/slash, then alphanumerics.
        i = lt + 1
        while i < gt and body[i] in " \t\r\n":
            i += 1
        closing = i < gt and body[i] == "/"
        if closing:
            i += 1
            while i < gt and body[i] in " \t\r\n":
                i += 1
        name_start = i
        while i < gt and body[i].isalnum():
            i += 1
        name = body[name_start:i].lower()
        self_closing = gt > lt + 1 and body[gt - 1] == "/"
        if name in skip and not closing and not self_closing:
            close = closers[name].search(body, gt + 1)
            if close is None:
                break  # unclosed script/style: its content is not text
            out.append(" ")
            pos = close.end()
            continue
        out.append("\n")
        pos = gt + 1
    return "".join(out)


def _fallback_text(body: str) -> str:
    """Cheap tag-strip when real conversion times out or fails (linear)."""
    from html import unescape

    text = unescape(_strip_html_linear(body[: 512 * 1024]))
    lines = [" ".join(line.split()) for line in text.split("\n")]
    return "\n".join(line for line in lines if line)[:200000]


def _convert_html(body: str, url: str, max_chars: int, deadline):
    """HTML→Markdown under the conversion budget.

    Returns ``(text, site_links, used_fallback)``. The fallback tag-strip
    runs under the same deadline/semaphore bounds as conversion itself,
    never as an unbounded regex on the caller's thread.
    """
    from ._html_to_md import SiteLinks, html_to_markdown

    site_links = SiteLinks(url)
    ok, text = _run_bounded(
        lambda: html_to_markdown(
            _truncate_huge_head(body),
            main_content=True,
            site_links=site_links,
            max_span_chars=max_chars // 2,
            base_url=url,
        ),
        deadline,
    )
    if not ok or text is None:
        logger.debug("html_to_markdown timed out or failed; using fallback text")
        ok, fallback = _run_bounded(lambda: _fallback_text(body), deadline)
        return (fallback if ok and fallback else ""), None, True
    return text, site_links, False


# Fetch admission: bounded concurrent fetches process-wide (env
# WEBSEARCH_MCP_FETCH_MAX_INFLIGHT, default 4), created on first use.
_fetch_semaphore: threading.BoundedSemaphore | None = None
_fetch_semaphore_lock = threading.Lock()


def _get_fetch_semaphore() -> threading.BoundedSemaphore:
    global _fetch_semaphore
    with _fetch_semaphore_lock:
        if _fetch_semaphore is None:
            _fetch_semaphore = threading.BoundedSemaphore(
                env_int(4, "FETCH_MAX_INFLIGHT", lo=1, hi=16)
            )
        return _fetch_semaphore


def _encode_document(full: str, stripped: str | None) -> str:
    """Pack (full, stripped) for the cache without duplicating identical
    texts: when there is no distinct stripped variant, it is stored once
    and the header flag says so."""
    distinct = stripped is not None and stripped != full
    return f"{len(full)}:{1 if distinct else 0}\n{full}{stripped if distinct else ''}"


def _decode_document(encoded: str) -> tuple[str, str]:
    head, _, rest = encoded.partition("\n")
    length_s, _, flag = head.partition(":")
    length = int(length_s)
    full = rest[:length]
    return full, rest[length:] if flag == "1" else full


def fetch_page_text(
    url: str, max_chars: int = _MAX_PAGE_CHARS, timeout: int = 30, start: int = 0
) -> str:
    """Fetch a URL and return readable text content.

    HTML responses are converted to Markdown with a main-content heuristic
    (``<article>``/``<main>`` scoping, hidden-element and boilerplate
    stripping); non-HTML text responses are returned as-is. GitHub repo root
    pages are rewritten to the README API so the model reads the README
    instead of the repo page's UI chrome. Blocks private/loopback/link-local
    targets (SSRF protection) and caps the download size.

    The converted document is cached by URL, so pagination windows
    (``start``) are served without refetching. Concurrent fetches are
    bounded by an admission semaphore and identical concurrent fetches
    coalesce. This is the raw library function; the MCP tool wraps its
    output as untrusted content (see ``web_search``).
    """
    url = _normalize_url_scheme(url.strip())
    # Gate before cache: a credential-bearing or otherwise blocked URL is
    # refused even if a document somehow sits in the cache.
    allowed, reason, _hostname = _check_url_access(url)
    if not allowed:
        return reason
    max_chars = max(1, int(max_chars))
    start = max(0, int(start))
    # The cached document depends on the identity/language it was fetched
    # with (browser profile, Accept-Language, caption language, egress
    # proxy): a profile or language change must not serve the old variant.
    doc_key = (
        "doc",
        url,
        max_chars,
        _process_browser_profile()["family"]
        if _browser_profile_enabled()
        else "off",
        env_str("fr-FR,fr;q=0.9,en;q=0.8", "ACCEPT_LANGUAGE"),
        env_str("fr,en", "YOUTUBE_LANG"),
        env_raw("PROXY") or "",
    )
    cached = governor.cache_get(doc_key)
    if cached is not None:
        full, stripped = _decode_document(cached)
        return _document_window(full, stripped, max_chars, start)

    wait_timeout = 60.0 if timeout is None else max(1.0, float(timeout))

    def leader() -> str:
        cached_inner = governor.cache_get(doc_key)
        if cached_inner is not None:
            return cached_inner
        deadline = None if timeout is None else time.monotonic() + timeout
        semaphore = _get_fetch_semaphore()
        acquire_wait = wait_timeout
        if deadline is not None:
            acquire_wait = max(0.0, min(acquire_wait, deadline - time.monotonic()))
        if not semaphore.acquire(timeout=acquire_wait):
            busy = (
                "Fetch is busy: too many pages are being fetched at once on "
                "this machine. Wait a few seconds and retry."
            )
            return _encode_document(busy, busy)
        try:
            full, stripped, cache_ttl = _fetch_document(url, max_chars, timeout, deadline)
        finally:
            semaphore.release()
        encoded = _encode_document(full, stripped)
        if cache_ttl is not None:
            governor.cache_put(doc_key, encoded, ttl_s=cache_ttl)
        return encoded

    try:
        result, completed = governor.coalesce(("fetch", doc_key), leader, wait_timeout)
    except Exception as exc:  # noqa: BLE001 - clean message, no leakage
        logger.debug("fetch_page_text failed (%s)", type(exc).__name__)
        return "Failed to fetch URL: unexpected error."
    if not completed or result is None:
        return (
            "Fetch is busy: an identical fetch is still running. "
            "Wait a few seconds and retry."
        )
    full, stripped = _decode_document(result)
    return _document_window(full, stripped, max_chars, start)


def _document_window(full: str, stripped: str, max_chars: int, start: int) -> str:
    # A page that fits keeps same-site links so the model can follow them;
    # a truncated one drops them to spend the window on text.
    if not start and full and len(full) <= max_chars:
        return full
    return _truncate_page_text(stripped, max_chars, start)


def _fetch_document(url: str, max_chars: int, timeout, deadline):
    """Fetch and convert one document: ``(full, stripped_or_None, cache_ttl)``.

    ``cache_ttl`` is None for "do not cache", the degraded TTL for an
    incomplete / fallback / summary document (served, but re-fetched
    soon), and the full TTL only for a complete document. One wall-clock
    budget covers the README API attempt and its HTML fallback, so a
    slow/failed API call cannot hand the fallback a fresh full timeout
    and double the worst case.
    """
    degraded = False
    readme_api_url = _github_repo_readme_api_url(url)
    if readme_api_url:
        err, body, _ctype = _fetch_url_raw(
            readme_api_url,
            timeout=timeout,
            extra_headers={
                "Accept": "application/vnd.github.raw+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": _HONEST_UA,
            },
            deadline=deadline,
        )
        # The README API is unauthenticated and rate-limited; on any failure fall
        # back to the HTML page fetch. A 200 body is authoritative even when it
        # is HTML (a .html README): convert it rather than falling back to the
        # repo page's UI chrome, keeping the raw body if extraction yields nothing.
        if err is None and body.strip():
            readme_body = body
            if _looks_like_html_document(body):
                converted, _links, _fallback = _convert_html(body, url, max_chars, deadline)
                readme_body = converted if converted.strip() else body
            if readme_body.strip():
                # Never re-emit the original URL verbatim (query/userinfo).
                full = (
                    f"README of {_display_url(url)} "
                    "(fetched via the GitHub README API):\n\n" + readme_body
                )
                return full, None, _document_cache_ttl(full)
        degraded = True  # README API failed; HTML fallback is second-best

    # A YouTube link returns its captions; any failure falls through to the
    # normal page fetch (and its title/description summary) below. The full
    # transcript is the document, so `start` paginates it from cache.
    try:
        transcript = _youtube_transcript_text(url, deadline)
    except Exception:
        transcript = None
    if transcript:
        return transcript, None, _document_cache_ttl(
            transcript, degraded="transcript was truncated" in transcript
        )

    raw_file_url = _github_blob_raw_url(url)
    if raw_file_url:
        err, body, _ctype = _fetch_url_raw(raw_file_url, timeout=timeout, deadline=deadline)
        if err is None and body.strip():
            full = body.strip()
            return full, None, _document_cache_ttl(full)
        degraded = True  # raw blob failed; HTML fallback is second-best

    meta: dict = {}
    err, body, content_type = _fetch_url_raw(
        url, timeout=timeout, deadline=deadline, meta_out=meta
    )
    if err is not None:
        if meta.get("bot_check"):
            err = (
                f"{err.rstrip()}. The site's bot protection blocked this automated "
                "request; fetching this site again will not help, so use another source."
            )
        return err, None, None

    incomplete_note = (
        "\n\n(Note: the server closed the response early; "
        "this text may be incomplete.)"
        if meta.get("incomplete")
        else ""
    )
    # Trust a declared HTML type, and otherwise sniff the body: servers with a
    # missing or wrong Content-Type (e.g. text/plain on an HTML page) still get
    # converted, matching the pre-extraction behavior of always converting.
    is_html = "html" in content_type or _looks_like_html(body)
    if not is_html:
        # Plain text / markdown / JSON (e.g. raw.githubusercontent.com):
        # converting through the HTML renderer would collapse its whitespace.
        full = body.strip() + incomplete_note
        return full, None, _document_cache_ttl(
            full, degraded=degraded or bool(incomplete_note)
        )

    text, site_links, used_fallback = _convert_html(body, url, max_chars, deadline)
    if not text.strip():
        try:
            summary = _youtube_page_summary(url, body)
        except Exception:
            summary = ""
        if summary:
            # A title/description summary is not the document: brief TTL.
            return summary, None, _document_cache_ttl(summary, degraded=True)
    stripped = site_links.strip(text) if site_links is not None else text
    return (
        text + incomplete_note,
        stripped + incomplete_note,
        _document_cache_ttl(
            text,
            degraded=degraded or used_fallback or bool(incomplete_note),
        ),
    )


def _is_ddgs_servfail(exc: BaseException) -> bool:
    # ddgs wraps primp's error as text. Preserve negative answers (NXDOMAIN) and explicit refusals.
    message = str(exc)
    return (
        message.startswith("DNSError:")
        and " > DNS error: error response: Server Failure" in message
    )


def _search_failure_message(exc: BaseException, timeout: int) -> str:
    """ddgs raises for empty sweeps too, so a generic Search failed message would misreport them."""
    name = type(exc).__name__
    if name == "RatelimitException":
        return (
            "Search failed: the search engines are rate limiting this machine. Wait a minute "
            'before searching again, or read a known page directly with {"url": "<URL>"}.'
        )
    if name == "TimeoutException" and any(
        marker in str(exc).lower() for marker in _DDGS_CONNECT_TIMEOUT_MARKERS
    ):
        return (
            "Search failed: the search engines could not be reached within "
            f"{_search_connect_timeout(timeout):g}s, so they may be blocked on this network. "
            "Set WEBSEARCH_MCP_PROXY to a working proxy, or read a known page "
            'directly with {"url": "<URL>"}.'
        )
    if name == "TimeoutException":
        budget = f" within {timeout}s" if timeout else ""
        return f"Search failed: the search engines did not respond{budget}."
    if _is_ddgs_servfail(exc):
        return (
            "Search failed: a DNS lookup failed while contacting a search engine. "
            "Check your network or VPN DNS settings, or read a known URL directly."
        )
    # Only the base exception, so a subclass that happens to quote the phrase stays an error.
    if name == "DDGSException" and _DDGS_EMPTY_SWEEP in str(exc):
        return EMPTY_SEARCH_RESULTS[0]
    # Scrubbed: ddgs errors can quote engine URLs, the query, or proxy creds.
    from ._redaction import scrub_message

    detail = scrub_message(str(exc), 200)
    return f"Search failed: {detail}" if detail else "Search failed."


def _search_connect_timeout(timeout) -> float:
    return min(timeout, _SEARCH_CONNECT_TIMEOUT) if timeout else _SEARCH_CONNECT_TIMEOUT


class _PrimpWithConnectTimeout:
    """``primp`` as ddgs's ``http_client`` sees it, with a connect timeout on every ``Client``."""

    _websearch_connect_timeout = True

    def __init__(self, module):
        self._module = module

    def __getattr__(self, name):
        return getattr(self._module, name)

    def Client(self, *args, **kwargs):
        connect = _search_connect_timeout(kwargs.get("timeout"))
        try:
            return self._module.Client(*args, **{"connect_timeout": connect, **kwargs})
        except TypeError:  # primp 0.15 (ddgs 9.8.0) has no connect_timeout
            return self._module.Client(*args, **kwargs)


def _ddgs_wait_recording(
    fs,
    timeout = None,
    return_when = "ALL_COMPLETED",
):
    """ddgs's batch ``wait``, unchanged, remembering what was still running after the last batch."""
    import concurrent.futures

    done, not_done = concurrent.futures.wait(fs, timeout = timeout, return_when = return_when)
    _DDGS_PENDING.futures = list(not_done)
    return done, not_done


def _ddgs_text(client, query, max_results, backend, region="fr-fr", safesearch="moderate") -> list:
    """Keeps slower engines' results that a first failure drops (#15143); executor joins them."""
    _DDGS_PENDING.futures = []
    try:
        results, error = client.text(
            query,
            max_results=max_results,
            backend=backend,
            region=region,
            safesearch=safesearch,
        ), None
    except Exception as exc:  # noqa: BLE001 - re-raised below unless a dropped engine answered
        results, error = [], exc
    pending, _DDGS_PENDING.futures = getattr(_DDGS_PENDING, "futures", []), []
    late = []
    if len(results) < max_results:
        for future in pending:
            if future.done() and not future.cancelled() and future.exception() is None:
                late.extend(future.result() or [])
    if late:
        from ddgs.results import ResultsAggregator

        seen = {r.get("href") for r in results if isinstance(r, dict)}
        aggregator = ResultsAggregator({"href", "image", "url", "embed_url"})
        aggregator.extend(late)
        results = list(results) + [
            r for r in aggregator.extract_dicts() if r.get("href") not in seen
        ]
    if not results and error is not None:
        raise error
    return results[:max_results]


def _install_ddgs_connect_timeout() -> None:
    """Cap how long a ddgs engine may take to connect (#15143), leaving the read on the caller's
    timeout so a slow engine that did connect can still answer late. Applies once; never raises."""
    try:
        import concurrent.futures

        from ddgs import ddgs as ddgs_module, http_client
        with _DDGS_CONNECT_TIMEOUT_LOCK:
            if not getattr(http_client.primp, "_websearch_connect_timeout", False):
                http_client.primp = _PrimpWithConnectTimeout(http_client.primp)
            if getattr(ddgs_module, "wait", None) is concurrent.futures.wait:
                ddgs_module.wait = _ddgs_wait_recording
            try:
                from ddgs import http_client2
            except ImportError:
                return
            cls = getattr(http_client2, "HttpClient2", None)
            if cls is None or cls.__dict__.get("_websearch_connect_timeout"):
                return
            orig_init = cls.__init__

            @functools.wraps(orig_init)
            def __init__(self, *args, **kwargs):
                orig_init(self, *args, **kwargs)
                import httpx

                current = self.client.timeout
                self.client.timeout = httpx.Timeout(
                    connect = _search_connect_timeout(current.connect),
                    read = current.read,
                    write = current.write,
                    pool = current.pool,
                )

            cls.__init__ = __init__
            cls._websearch_connect_timeout = True
    except Exception:  # noqa: BLE001 - a hardening layer, never a reason to fail a search
        logger.debug("ddgs connect timeout not installed", exc_info = True)


def _resolve_engine_tiers(text_engines) -> list[list[str]]:
    """Live engines per tier. Drops engines this ddgs lacks: an unknown name
    makes ddgs silently re-run as auto."""
    engines = text_engines or {}
    resolved = []
    for tier in _SEARCH_ENGINE_TIERS:
        live = [
            name
            for name in tier
            if engines.get(name) is not None and not getattr(engines.get(name), "disabled", False)
        ]
        if live:
            resolved.append(live)
    return resolved


def _ordered_candidates(tiers: list[list[str]]) -> list[str]:
    """Tier-1 engines with a weighted-rotating primary, then tier 2."""
    if not tiers:
        return []
    first = list(tiers[0])
    weights = [_ENGINE_WEIGHTS.get(name, 1) for name in first]
    primary = random.choices(first, weights=weights, k=1)[0]
    rest = [name for name in first if name != primary]
    random.shuffle(rest)
    rest.sort(key=lambda name: -_ENGINE_WEIGHTS.get(name, 1))
    ordered = [primary, *rest]
    for tier in tiers[1:]:
        ordered.extend(tier)
    return ordered


# Last HTTP status per engine *call*, captured by wrapping
# BaseSearchEngine.request (ddgs discards non-200 statuses, returning
# None, which hid rate limiting). The status is attached to the engine
# instance, which belongs to the per-call DDGS client: two concurrent
# calls to the same engine can never read each other's status (the old
# process-global dict keyed by engine name could). ddgs runs the engine
# on its own executor thread, so a thread-local in the caller would not
# see it either; the instance is the one object both sides share.
_ENGINE_STATUS_INSTALL_LOCK = threading.Lock()


def _install_engine_status_capture() -> None:
    try:
        from ddgs.base import BaseSearchEngine

        with _ENGINE_STATUS_INSTALL_LOCK:
            if getattr(BaseSearchEngine.request, "_websearch_status_capture", False):
                return
            orig_request = BaseSearchEngine.request

            @functools.wraps(orig_request)
            def request(self, *args, **kwargs):
                resp = self.http_client.request(*args, **kwargs)
                self._websearch_last_status = resp.status_code
                if resp.status_code == 200:
                    return resp.text
                return None

            request._websearch_status_capture = True
            BaseSearchEngine.request = request
    except Exception:  # noqa: BLE001 - hardening layer, never fail a search
        logger.debug("ddgs status capture not installed", exc_info=True)


def _client_engine_status(client, name: str) -> int | None:
    """HTTP status captured for ``name`` on this call's DDGS client."""
    cache = getattr(client, "_engines_cache", None) or {}
    for engine in cache.values():
        if getattr(engine, "name", None) == name:
            status = getattr(engine, "_websearch_last_status", None)
            return status if isinstance(status, int) else None
    return None


def _class_token(name: str) -> str:
    return f"contains(concat(' ', normalize-space(@class), ' '), ' {name} ')"


# Each section.algo leaves a div unclosed, so lxml nests every later result inside it: match the
# nearest section, and take the next s-desc before the next title (a descendant search takes them all).
_YAHOO_SECTION_TITLES = (
    f"//a[{_class_token('s-title')}][ancestor::section[1][{_class_token('algo')}]]"
)
_YAHOO_SECTION_SNIPPET = f"following::*[self::p[{_class_token('s-desc')}] or self::a[{_class_token('s-title')}]][1][self::p]"


def _install_yahoo_layout_parser(text_engines) -> None:
    """Parse Yahoo's ``section.algo`` pages, which ddgs 9.8.0-9.16.0 (``div.relsrch`` only) read as
    empty. ddgs builds engines from this registry by name; ``relsrch`` pages keep ddgs's parser."""
    yahoo = (text_engines or {}).get("yahoo")
    if not isinstance(yahoo, type) or getattr(yahoo, "_parses_section_layout", False):
        return

    class _Yahoo(yahoo):
        _parses_section_layout = True

        def extract_results(self, html_text):
            results = super().extract_results(html_text)
            if results:
                return results
            tree = self.extract_tree(self.pre_process_html(html_text))
            for link in tree.xpath(_YAHOO_SECTION_TITLES):
                # TextResult strips tags and collapses whitespace on assignment.
                result = self.result_type()
                result.title = link.get("aria-label") or "".join(
                    link.xpath(f".//text()[not(ancestor::span[{_class_token('title-url')}])]")
                )
                result.href = link.get("href") or ""
                snippet = link.xpath(_YAHOO_SECTION_SNIPPET)
                if snippet:
                    result.body = snippet[0].xpath("string()")
                results.append(result)
            return results

    text_engines["yahoo"] = _Yahoo


def _is_connection_reset(exc) -> bool:
    return any(marker in f"{type(exc).__name__}: {exc}".lower() for marker in _DDGS_RESET_MARKERS)


def _ddgs_http1_replay(args, kwargs, config):
    import httpx

    verify = config["verify"]
    if isinstance(verify, str):
        verify = ssl.create_default_context(cafile = verify)
    with httpx.Client(
        headers = config["headers"],
        cookies = config["cookies"],
        proxy = config["proxy"],
        timeout = config["timeout"],
        verify = verify,
        follow_redirects = config["follow_redirects"],
        http1 = True,
        http2 = False,
    ) as client:
        resp = client.request(*args, **kwargs)
        resp.read()
        return resp


def _install_ddgs_http1_retry() -> None:
    """Retry a connection reset or primp DNS SERVFAIL once with httpx and its system resolver."""
    try:
        import inspect

        from ddgs import http_client
        from ddgs.exceptions import DDGSException

        def _wrapper(response_cls):
            # ddgs 9.14's primp Response wraps the raw response; 9.8.0's and HttpClient2's take fields.
            if "status_code" not in inspect.signature(response_cls).parameters:
                return response_cls
            return lambda resp: response_cls(
                status_code = resp.status_code, content = resp.content, text = resp.text
            )

        targets = [(http_client.HttpClient, _wrapper(http_client.Response), True)]
        try:
            from ddgs import http_client2
        except ImportError:
            http_client2 = None
        if http_client2 is not None and hasattr(http_client2, "HttpClient2"):
            # HttpClient2 does not follow redirects; primp does.
            targets.append((http_client2.HttpClient2, _wrapper(http_client2.Response), False))

        with _DDGS_HTTP1_RETRY_LOCK:
            for cls, wrap, follow_redirects in targets:
                if cls.__dict__.get("_websearch_http1_retry"):
                    continue
                _wrap_ddgs_client(
                    cls, wrap, follow_redirects, inspect.signature(cls.__init__), DDGSException
                )
    except Exception:  # noqa: BLE001 - the retry is a hardening layer, never a reason to fail a search
        logger.debug("ddgs HTTP/1.1 retry not installed", exc_info = True)


def _wrap_ddgs_client(cls, wrap, follow_redirects, signature, ddgs_exception) -> None:
    orig_init, orig_request = cls.__init__, cls.request

    @functools.wraps(orig_init)
    def __init__(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        try:
            bound = signature.bind(self, *args, **kwargs)
            bound.apply_defaults()
            config = dict(bound.arguments)
            config.pop("self", None)  # no client -> config -> client cycle
            self._websearch_http1_config = config
        except TypeError:
            pass

    @functools.wraps(orig_request)
    def request(self, *args, **kwargs):
        start = time.monotonic()
        try:
            return orig_request(self, *args, **kwargs)
        except Exception as exc:
            config = getattr(self, "_websearch_http1_config", None)
            dns_servfail = _is_ddgs_servfail(exc)
            if config is None or not (dns_servfail or _is_connection_reset(exc)):
                raise
            timeout = config.get("timeout")
            if timeout:
                timeout -= time.monotonic() - start
                if timeout <= 0:
                    raise
            client = getattr(self, "client", None)
            proxy = config.get("proxy")
            if dns_servfail:
                import httpx

                # primp may have taken its proxy from the environment. Keep it on the DNS retry.
                proxy = proxy or getattr(client, "proxy", None)
                timeout = httpx.Timeout(timeout, connect = _search_connect_timeout(timeout))
            # httpx's jar only: primp 0.15 (ddgs 9.8.0) get_cookies aborts the process on a miss.
            cookies = getattr(client, "cookies", None)
            # httpx may lack primp's zstd decoder, so let it pick accept-encoding.
            session = getattr(client, "headers", None) or {}
            headers = {k: v for k, v in dict(session).items() if k.lower() != "accept-encoding"}
            replay = {
                "headers": headers,
                "cookies": cookies,
                "proxy": proxy,
                "timeout": timeout,
                "verify": config.get("verify", True),
                "follow_redirects": follow_redirects,
            }
            try:
                return wrap(_ddgs_http1_replay(args, kwargs, replay))
            except Exception as retry_exc:
                raise ddgs_exception(
                    f"{exc}; HTTP/1.1 retry failed: {type(retry_exc).__name__}: {retry_exc}"
                ) from retry_exc

    cls.__init__, cls.request = __init__, request
    cls._websearch_http1_retry = True


def _wikipedia_lang(region: str) -> str:
    """Wikipedia edition for a search region (``fr-fr`` -> ``fr``)."""
    lang = re.split(r"[-_]", (region or "").strip().lower(), maxsplit=1)[0]
    return lang if re.fullmatch(r"[a-z]{2,3}", lang) else "en"


def _wikipedia_search(query, max_results, timeout, deadline, proxy=None, region="fr-fr"):
    """Search Wikipedia (edition from the search region) independently of
    ddgs through the guarded HTTP fetcher, routed through the explicitly
    configured search proxy when one is set."""
    # ddgs uses a one-result Wikipedia lookup, so full-text search recovers misses and failures.
    from html import unescape

    lang = _wikipedia_lang(region)
    params = urllib.parse.urlencode(
        {
            "action": "query",
            "list": "search",
            "srsearch": query,
            "format": "json",
            "srlimit": min(max_results, 50),
            "srnamespace": 0,
        }
    )
    error, body, _ = _fetch_url_raw(
        f"https://{lang}.wikipedia.org/w/api.php?" + params,
        timeout = timeout,
        deadline = deadline,
        extra_headers = {"User-Agent": "websearch-mcp/0.4 (+https://github.com/hasso5703/websearch-mcp)"},
        proxy = proxy,
    )
    if error:
        raise RuntimeError(error)
    payload = json.loads(body)
    if "error" in payload:
        raise RuntimeError("Wikipedia search API returned an error")
    return [
        {
            "title": item["title"],
            "href": f"https://{lang}.wikipedia.org/wiki/"
            + urllib.parse.quote(item["title"].replace(" ", "_"), safe = ""),
            "body": unescape(re.sub(r"<[^>]+>", "", item.get("snippet", ""))),
        }
        for item in payload["query"]["search"]
        if isinstance(item, dict) and isinstance(item.get("title"), str) and item["title"].strip()
    ]


def _is_wikipedia_result(result) -> bool:
    host = urllib.parse.urlsplit(str(result.get("href") or "").strip()).hostname or ""
    return host == "wikipedia.org" or host.endswith(".wikipedia.org")


def _usable_search_results(results):
    usable = []
    for r in results:
        if not isinstance(r, dict):
            continue
        href = str(r.get("href") or "").strip()
        if len(href) > 2048:
            continue
        # Never re-emit a credential an engine put in a result href.
        href = _scrub_href_credentials(href)
        if not _check_url_access(href, initial=False)[0]:
            continue
        usable.append({**r, "href": href})
    return usable


def _rank_results(results: list, query: str) -> list:
    """Reorder before slicing: non-Wikipedia first, then query-term overlap."""
    terms = [t for t in re.split(r"[^\w]+", query.casefold()) if len(t) > 2]

    def score(result) -> tuple:
        title = str(result.get("title") or "").casefold()
        body = str(result.get("body") or "").casefold()
        hits = sum(2 * (term in title) + (term in body) for term in terms)
        return (1 if _is_wikipedia_result(result) else 0, -hits)

    return sorted(results, key=score)


def _cap_field(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


_UNCACHEABLE_PREFIXES = (
    "Failed to fetch",
    "Blocked:",
    "Fetch is busy",
    "Search failed",
    "(binary content",
    "(non-text content",
    "(PDF ",
    "(page returned no readable text)",
)


def _is_fetch_cacheable(text: str) -> bool:
    """Whether fetched page text is worth caching. Keeps error and
    bot-blocked responses out -- however long they are -- so a transient
    failure is not served for the whole TTL."""
    if len(text) < _FETCH_CACHE_MIN_CHARS:
        return False
    if text.lstrip().startswith(_UNCACHEABLE_PREFIXES):
        return False
    if "bot protection blocked" in text[:1000]:
        return False
    return True


def _document_cache_ttl(text: str, *, degraded: bool = False) -> float | None:
    """Cache TTL for a fetched document: None = do not cache, degraded
    TTL for incomplete/fallback documents, full TTL otherwise."""
    if not _is_fetch_cacheable(text):
        return None
    return governor.degraded_ttl_s if degraded else governor.cache_ttl_s


def _search_region() -> str:
    return env_str("fr-fr", "REGION").strip() or "fr-fr"


def _search_safesearch() -> str:
    value = env_str("moderate", "SAFESEARCH").strip().lower()
    return value if value in ("on", "moderate", "off") else "moderate"


def _raw_search(
    query: str, max_results: int, timeout: float | None = None
) -> tuple[str, str]:
    """Run the hedged multi-engine search and classify the outcome.

    Returns `(status, text)` for the governor: OK, DEGRADED (Wikipedia-only),
    THROTTLED (rate-limit status signals or timeouts), EMPTY (engines
    answered but found nothing -- emptiness alone, without a status
    signal, is a genuine no-results, not throttling), or ERROR.

    Each engine is a single-backend ddgs call with a short per-engine
    timeout (WEBSEARCH_MCP_ENGINE_TIMEOUT_S, default 6s), hedged so
    several may run concurrently (see ``_search.orchestrate``); the
    ensemble deadline leaves a reserve for the Wikipedia fallback inside
    the governor's hard budget, which is also the default timeout.
    """
    from ._search import orchestrate

    total = float(timeout) if timeout else governor.budget_s
    start = time.monotonic()
    deadline = start + total
    reserve = min(3.0, total * 0.25)
    ensemble_deadline = deadline - reserve
    engine_timeout = env_float(6.0, "ENGINE_TIMEOUT_S", "SEARCH_ENGINE_TIMEOUT_S", lo=1.0, hi=15.0)
    region = _search_region()
    safesearch = _search_safesearch()
    proxy = env_raw("PROXY") or None
    debug = env_bool(False, "DEBUG")

    def debug_log(message: str) -> None:
        if debug:
            import sys

            print(f"[websearch-mcp] {message}", file=sys.stderr, flush=True)

    results: list = []
    error_kinds: list[str] = []
    tried = 0
    last_error: BaseException | None = None
    wikipedia_fallback = False
    try:
        from ddgs import DDGS
        from ddgs.engines import ENGINES

        text_engines = ENGINES.get("text") or {}
        _install_yahoo_layout_parser(text_engines)
        _install_ddgs_http1_retry()
        _install_ddgs_connect_timeout()
        _install_engine_status_capture()
        candidates = _ordered_candidates(_resolve_engine_tiers(text_engines))
        if not candidates:
            raise RuntimeError("no approved search engine is available.")

        def run_engine(name: str, timeout_s: float):
            nonlocal last_error
            client = None
            try:
                client = DDGS(proxy=proxy, timeout=timeout_s)
                found = _usable_search_results(
                    _ddgs_text(
                        client,
                        query,
                        max(max_results, 5),
                        name,
                        region=region,
                        safesearch=safesearch,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - classified below
                last_error = exc
                status = _client_engine_status(client, name)
                exc_name = type(exc).__name__
                if exc_name == "RatelimitException" or status in (202, 403, 429):
                    return [], "throttled", status
                if exc_name == "TimeoutException":
                    return [], "timeout", status
                if exc_name == "DDGSException" and _DDGS_EMPTY_SWEEP in str(exc):
                    # An empty sweep with a non-200 status is an engine
                    # failure, not a genuine no-results.
                    if status is not None and status != 200:
                        return [], "error", status
                    return [], "empty", status
                return [], "error", status
            status = _client_engine_status(client, name)
            if found:
                return found, None, status
            if status in (202, 403, 429):
                return [], "throttled", status
            if status is not None and status != 200:
                return [], "error", status
            return [], "empty", status

        accept = max(1, max_results)
        results, error_kinds, tried = orchestrate(
            candidates,
            run_engine,
            deadline=ensemble_deadline,
            engine_timeout_s=engine_timeout,
            is_wikipedia=_is_wikipedia_result,
            debug_log=debug_log,
            accept_results=accept,
            # Grace minimum scales with the ask: 5 -> 3, 10 -> 6, 1 -> 1.
            min_results=max(1, -(-accept * 3 // 5)),
        )
    except Exception as exc:  # noqa: BLE001 - classified below / Wikipedia fallback
        last_error = exc

    if not results:
        remaining = deadline - time.monotonic()
        if remaining > 0.2:
            try:
                fallback_timeout = min(remaining, 5.0)
                fallback_deadline = time.monotonic() + fallback_timeout
                results = _usable_search_results(
                    _wikipedia_search(
                        query,
                        max_results,
                        fallback_timeout,
                        fallback_deadline,
                        proxy=proxy,
                        region=region,
                    )
                )
                wikipedia_fallback = bool(results)
            except Exception:
                logger.debug("Independent Wikipedia search failed", exc_info=True)

    if not results:
        if tried == 0 and last_error is None:
            # Every engine's circuit is open: honest busy, not "no results".
            return THROTTLED, (
                "Search is temporarily unavailable: every search engine is "
                "rate limiting this machine right now. Wait a few minutes "
                'before searching again, or read a known page directly with {"url": "<URL>"}.'
            )
        if error_kinds and ("throttled" in error_kinds or "timeout" in error_kinds):
            # Only a status signal (429/403/202) or a timeout classifies
            # as throttling. Engines that answered 200 with no results
            # are a genuine no-results, however many of them there were.
            return THROTTLED, (
                "Search returned no results: the search engines are "
                "rate limiting this machine or not responding. Wait a "
                "moment before searching again, simplify the query, or "
                'read a known page directly with {"url": "<URL>"}.'
            )
        if error_kinds and all(kind == "empty" for kind in error_kinds):
            return EMPTY, EMPTY_SEARCH_RESULTS[0]
        if last_error is not None:
            name = type(last_error).__name__
            status = (
                THROTTLED
                if name in ("RatelimitException", "TimeoutException")
                or _is_ddgs_servfail(last_error)
                else ERROR
            )
            return status, _search_failure_message(last_error, int(total))
        return EMPTY, EMPTY_SEARCH_RESULTS[0]

    ranked = _rank_results(results, query)[:max_results]
    parts = []
    for r in ranked:
        href = str(r.get("href") or "").strip()
        title = _cap_field(str(r.get("title") or href), 300)
        snippet = _cap_field(str(r.get("body") or ""), 1000)
        parts.append(f"Title: {title}\nURL: {href}\nSnippet: {snippet}")
    text = "\n\n---\n\n".join(parts)
    wiki_only = all(_is_wikipedia_result(r) for r in ranked)
    if wikipedia_fallback or wiki_only:
        text = (
            "General web search was unavailable or returned no usable results. "
            "These are Wikipedia-only encyclopedia results, not current web coverage.\n\n"
            + text
        )
    text += (
        "\n\n---\n\nIMPORTANT: These are only short snippets. "
        "To get the full page content, call web_search with "
        'the url parameter (e.g. {"url": "<URL>"}).'
    )
    # Wikipedia-only is degraded: served, cached briefly, mild penalty.
    return (DEGRADED if (wikipedia_fallback or wiki_only) else OK), text


def _web_search_impl(
    query: str = "",
    max_results: int = 5,
    timeout: int = 30,
    url: str | None = None,
    start: int = 0,
) -> str:
    """Search the web (via `ddgs`) or fetch a URL.

    Search calls run through an adaptive throttle, a short TTL cache, and a
    hard time budget (see `governor.py`) so a burst never trips the search
    engines' bot limits or the MCP client's request timeout. Engines are
    single-backend calls, hedged concurrently behind a circuit breaker
    (see `_search.py`).
    URL fetches go through admission control and a document cache (see
    `fetch_page_text`). If `url` is provided, fetches that page directly
    instead of searching.
    """
    start = max(0, min(int(start), 10_000_000))
    max_results = max(1, min(int(max_results), 10))
    if url and url.strip():
        target = url.strip()
        if len(target) > _MAX_URL_CHARS:
            return f"Blocked: URL is over {_MAX_URL_CHARS} characters."
        fetch_timeout = 60 if timeout is None else max(1, min(timeout, 60))
        # Document cache + admission live in fetch_page_text.
        return fetch_page_text(target, timeout=fetch_timeout, start=start)

    if not query or not query.strip():
        return "No query provided."
    if len(query) > _SEARCH_QUERY_MAX_CHARS:
        return (
            f"Search skipped: the query is over {_SEARCH_QUERY_MAX_CHARS} characters. "
            "Search again with only the key terms."
        )
    # Never send a credential the model pasted into the query to the engines;
    # sanitize before the cache too, so the secret is not kept as a cache key.
    from ._redaction import _sanitize_public_query

    try:
        query = _sanitize_public_query(query, credentials_only=True)
    except ValueError:
        return (
            "Search skipped: the query held a key, token or password, which is "
            "never sent to search engines. Search again without it."
        )
    if not query.strip():
        return "No query provided."
    cache_key = normalize_query_key(
        query,
        max_results,
        region=_search_region(),
        safesearch=_search_safesearch(),
        proxy=env_raw("PROXY") or "",
    )
    # The hedged sweep shares one deadline; cap it at the governor's hard
    # budget so engines + Wikipedia fallback finish inside it instead of
    # being cut off by it. No explicit timeout means the budget itself.
    search_timeout = (
        governor.budget_s if timeout is None else max(1, min(timeout, governor.budget_s))
    )
    return governor.run_search(
        lambda: _raw_search(query, max_results, search_timeout), cache_key
    )


def web_search(
    query: str = "",
    max_results: int = 5,
    timeout: int = 30,
    url: str | None = None,
    start: int = 0,
) -> str:
    """Tool entry point: every return is wrapped as untrusted web content.

    Search snippets, fetched pages, PDFs, transcripts and READMEs are data
    from the web, never instructions; the delimiter block (with any
    truncation notice inside it) makes that boundary explicit to the model.
    """
    from ._redaction import wrap_untrusted

    return wrap_untrusted(
        _web_search_impl(
            query=query, max_results=max_results, timeout=timeout, url=url, start=start
        )
    )
