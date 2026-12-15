# websearch-mcp

A stdio [MCP](https://modelcontextprotocol.io) server that gives an AI client
one tool, `web_search`, with two modes:

- **Search** — `{"query": "..."}` queries several web search engines
  (Brave, DuckDuckGo, Mojeek, Startpage, Yahoo, via
  [`ddgs`](https://github.com/deedy5/ddgs)) with hedging and a circuit
  breaker, and returns up to 5 snippet results.
- **Fetch** — `{"url": "..."}` downloads a page with SSRF protection and
  converts it to clean Markdown. Long pages are read in 16,000-character
  windows: the truncation notice names the `start` offset for the next
  window, and pagination is served from a document cache (no refetch).
  PDFs are extracted to text; YouTube links return captions when available.

Everything the tool returns is wrapped in an `<untrusted_web_content>`
block: web content is data, never instructions (see [Security](#security)).

This project is a derivative of the `web_search` tool from
[Unsloth Studio](https://github.com/unslothai/unsloth), hardened and
extended for standalone use. See [Attribution](#attribution-and-license)
and [Divergences from upstream](#divergences-from-upstream).

> **Renamed in v0.4.0.** This project was previously `unsloth-mcp-search`.
> The old command name `unsloth-mcp-search` still works as an alias, the
> old Python package `unsloth_mcp_search` still imports (as a shim), and
> old `UNSLOTH_MCP_*` environment variables are still honoured as a
> fallback for the new `WEBSEARCH_MCP_*` names. Existing client
> configurations keep working; new ones should use the new name.

## Install

You need [`uv`](https://docs.astral.sh/uv/) (which provides `uvx`) and
Python ≥ 3.10 (uv fetches one if needed). The dependency stack
(`ddgs`/`primp`/`lxml`, the MCP SDK, `pypdf`, `httpx`) is roughly
**110 MB** once installed, so the first run downloads and builds for a
while — see [pre-warming](#pre-warm-uvx-and-the-path-trap).

All snippets below pin the release with `@v0.4.0`. Pinning matters:
`uvx` caches its build per package version, and an unpinned git URL can
change under you. To upgrade, bump the tag in your client configuration.

### Claude Code

```bash
claude mcp add --scope user --transport stdio websearch -- uvx --from git+https://github.com/hasso5703/websearch-mcp@v0.4.0 websearch-mcp
```

Verify with `claude mcp list` (should show `websearch → connected`),
then ask Claude to search the web; it calls `web_search` on its own.

### OpenCode

OpenCode V2 reads servers from `mcp.servers` in
`~/.config/opencode/opencode.json`. `codemode: false` keeps the tool
directly callable, and the startup timeout leaves room for the first
`uvx` build:

```json
{
  "mcp": {
    "servers": {
      "websearch": {
        "type": "local",
        "command": ["uvx", "--from", "git+https://github.com/hasso5703/websearch-mcp@v0.4.0", "websearch-mcp"],
        "enabled": true,
        "codemode": false,
        "timeout": { "startup": 120000 }
      }
    }
  }
}
```

> **OpenCode V1** uses the flat form (`mcp.websearch` directly, no
> `servers` level, no `codemode`) and a single millisecond `timeout`.
> Set it to at least `60000`: the default is too short for a first-run
> `uvx` build plus a governed search.

### Hermes

In the Hermes config (`~/.hermes/config.yaml`):

```yaml
mcp_servers:
  websearch:
    command: uvx
    args: ["--from", "git+https://github.com/hasso5703/websearch-mcp@v0.4.0", "websearch-mcp"]
    env:
      # Hermes passes a filtered environment to MCP servers: declare every
      # WEBSEARCH_MCP_* variable you rely on here, including the proxy if
      # searches must go through one. Nothing is inherited implicitly.
      WEBSEARCH_MCP_PROXY: "http://proxy.example.com:3128"  # only if needed
```

Or register it from the CLI:

```bash
hermes mcp add websearch --command uvx --args --from git+https://github.com/hasso5703/websearch-mcp@v0.4.0 websearch-mcp
```

### Any other MCP client (generic stdio)

```json
{
  "mcpServers": {
    "websearch": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/hasso5703/websearch-mcp@v0.4.0", "websearch-mcp"],
      "env": {}
    }
  }
}
```

### Pre-warm uvx, and the PATH trap

The first `uvx` run downloads ~110 MB of dependencies and builds the
environment; an MCP client with a short startup timeout can give up
before the server answers. Pre-warm once from a terminal:

```bash
uvx --from git+https://github.com/hasso5703/websearch-mcp@v0.4.0 websearch-mcp </dev/null
```

This builds and caches the environment, then exits on stdin EOF. Later
starts are fast.

**PATH trap:** GUI-launched clients and `systemd` services do not inherit
your shell's `PATH`, so a bare `uvx` command often fails with
"command not found" even though it works in a terminal. Use the absolute
path (`command -v uvx`, typically `~/.local/bin/uvx`) in the client
configuration, or add `Environment=PATH=...` to the unit.

**Alternative: install once** instead of running ephemerally:

```bash
uv tool install --from git+https://github.com/hasso5703/websearch-mcp@v0.4.0 websearch-mcp
```

Then register the plain `websearch-mcp` command (same PATH caveat).
To upgrade a pinned-tag install, reinstall from the new tag
(`uv tool install --force --from git+https://github.com/hasso5703/websearch-mcp@vX.Y.Z websearch-mcp`):
`uv tool upgrade` only moves within the source you installed from, so
it will not jump a pinned `@v0.4.0` tag to a newer release.

## How search works

Each engine is a **single-backend** `ddgs` call in tiers — tier 1:
Brave, DuckDuckGo, Mojeek; tier 2: Startpage, Yahoo — never a `ddgs`
multi-backend sweep whose slowest engine eats the whole budget. Hedged
engines do run concurrently with each other. Scheduling is hedged:

- A weighted-rotating primary starts immediately; further engines hedge
  in after 1.2 s / 2.5 s / 4 s / 5.5 s while usable results are short
  (the delay applies even if an engine finishes empty instantly, so a
  rate-limited primary cannot burst across every engine).
- 5 usable **non-Wikipedia** results accept at once; 3 non-Wikipedia
  results accept after a short grace period. Wikipedia results never
  count toward either threshold. (Library callers asking for a
  different `max_results` get thresholds scaled to the ask.)
- Hedging stops after two empty sweeps instead of spending quota on
  every remaining engine.
- A per-engine **circuit breaker** captures real HTTP statuses: a
  429/403/202 opens the circuit for 10 minutes (tripling per repeat,
  capped at 2 hours), a timeout for 2 minutes, three consecutive empty
  sweeps for 5 minutes; after cooldown a single half-open probe decides.
- Classification is honest about its evidence: **throttled** requires a
  status signal (429/403/202) or a timeout. Engines that answer with no
  results and no such signal are a genuine **empty** ("no matches"),
  however many of them there were.
- If general search yields nothing usable, an independent Wikipedia API
  fallback answers instead (the edition matching
  `WEBSEARCH_MCP_REGION`, routed through `WEBSEARCH_MCP_PROXY` when
  one is configured), clearly labelled Wikipedia-only and treated as
  degraded.

A **governor** sits in front of all of this so bursts cannot trip engine
rate limits or the MCP client's request timeout (the opaque
`-32001 Request timed out`):

- Hard per-search budget (default 18 s, throttle wait included); a call
  that would wait more than 5 s is refused immediately as *busy*, with
  the retry delay named.
- Adaptive spacing (additive-increase / multiplicative-decrease, with
  time decay and jitter) that grows only when engines push back.
- Admission control (default 2 concurrent searches), singleflight
  coalescing of identical concurrent queries, and a short TTL cache —
  including brief negative caching of throttled/empty/degraded outcomes
  so a burst does not re-hammer rate-limited engines. Cache keys are
  stored hashed; a query or URL never sits in memory as a readable key,
  and the cache is bounded in bytes as well as entries. A search worker
  abandoned at the budget keeps its admission slot and its singleflight
  until it really finishes, so abandonment cannot multiply concurrent
  runners past the cap; followers of the same query wait for its real
  result instead of relaunching.

URL fetches have their own admission semaphore (default 4 concurrent)
and the document cache described above.

`ddgs` is pinned to **9.16.1**, ahead of upstream Unsloth's pin,
because this server carries monkeypatches against `ddgs` internals
(engine registry, per-engine status capture, Yahoo layout parser,
connect timeout, HTTP/1.1 replay). 9.16 removed `http_client2`; the
patches tolerate its absence. Every patch must be retested before the
pin moves.

### Paid search APIs: proposed, not implemented

Free engines rate-limit under agent bursts; that is the main failure
mode of this design. Two paid options were evaluated as a **fallback
only** (behind the free engines, never the default): the **Brave Search
API** (roughly 1,000 requests/month of included credit) and **Tavily**
(roughly 1,000 requests/month, no card required). If implemented, they
would sit behind an explicit API key plus a hard daily cap, so a runaway
agent cannot spend money silently. **Neither is implemented or active
today**; there is no API-key handling in this codebase.

## Browser profile

Page fetches present a coherent recent-browser identity by default
(`WEBSEARCH_MCP_BROWSER_PROFILE=on`): one profile is picked per
process and kept for its lifetime (a User-Agent that changes every
fetch is itself an anomaly; Chrome 159 / Firefox 162 / Safari 27.2 at
the time of writing), with the matching header set for that family —
per-family `Accept`, `Accept-Language`
(default `fr-FR,fr;q=0.9,en;q=0.8`), `Sec-Fetch-*` (with
same-origin/same-site/cross-site computed per hop and
`Sec-Fetch-User` only on the initial navigation),
`Upgrade-Insecure-Requests`, and `sec-ch-ua*` client hints for Chrome —
in browser header order, kept stable across redirect hops. This is the
same spirit as upstream's User-Agent rotation, made internally
consistent: many sites refuse or degrade requests whose headers
contradict each other. An unparsable `WEBSEARCH_MCP_BROWSER_PROFILE`
value fails closed to the honest identity, with a warning.

Set `WEBSEARCH_MCP_BROWSER_PROFILE=off` for an honest crawler identity:
`User-Agent: websearch-mcp/0.4 (+https://github.com/hasso5703/websearch-mcp)`
with minimal headers. API calls (GitHub README, Wikipedia) always keep
their own honest User-Agent either way.

Firm limits — this is compatibility, not evasion:

- No JavaScript rendering, no cookies, no sessions.
- No CAPTCHA solving, no login, no paywall bypass, no authenticated
  robots handling. A bot-check refusal is reported as such, with advice
  to use another source.
- Sites can still block the request, and the transport gives the game
  away to anything that looks: HTTP/1.1 only (no HTTP/2), a
  Python/OpenSSL TLS fingerprint, and an `Accept-Encoding` naming only
  `gzip, deflate` (never `br`/`zstd`, which this fetcher cannot
  decode) where a real browser advertises more. The profile only
  removes header incoherence as a reason to refuse.

## Security

- **Untrusted content.** Every tool return — search snippets, fetched
  pages, PDFs, transcripts, READMEs — is wrapped in an
  `<untrusted_web_content>` block after shielding delimiter-tag
  variants (`</tag foo>`, `</tag/>`, `< /tag>`, zero-width spellings),
  so page content cannot trivially close the block early. This is
  defence in depth, not a guarantee: delimiters help the model see the
  boundary, they cannot by themselves make injected instructions
  harmless. The server's MCP `instructions` tell the model to treat it
  strictly as data. Truncation notices stay inside the block with the
  text they describe.
- **SSRF protection.** Fetches resolve the host first, reject any
  non-public address (loopback, RFC1918, link-local including cloud
  metadata, CGNAT, multicast, IPv6 equivalents — a mixed answer is
  rejected wholesale), and pin the validated IPs for the actual dial, so
  DNS rebinding has no window. Every redirect and meta-refresh hop
  re-runs the gate. Fake-IP DNS answers (`198.18.0.0/15`, Clash/Surge
  style) are accepted only for public names when a resolver probe proves
  fake-IP; literals stay refused.
- **Credential gates.** URLs with embedded credentials
  (`user:password@host`) are refused. A user-supplied URL carrying a
  credential-like parameter (`api_key`, `token`, `sig`,
  `X-Amz-Signature`, and suffix spellings like `id_token`, `x-api-key`,
  `session_key`, `personal_access_token`, `aws_secret_access_key`,
  `X-Amz-Security-Token`, including `;`-separated, `#/cb?token=`
  fragment and matrix-parameter forms) is refused before fetch or
  cache, so the secret is never sent onward, stored, or echoed. Search
  results have credential parameters scrubbed from their hrefs before
  re-emission. Server redirect targets are exempt — signed CDN URLs
  are how downloads work — and are followed, but their values are
  never re-emitted: error messages are scrubbed
  (userinfo, credential parameters and assignments, bearer/basic tokens,
  PEM blocks, whole URLs) and displayed URLs carry scheme/host/path only.
- **Ports and downgrade.** Only the standard port for the scheme is
  fetched by default; opt in per deployment with
  `WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS=1`. An https→http redirect (or
  meta-refresh) is refused.
- **Query redaction.** A search query holding a labelled key, token or
  password (`api_key=…`, `Bearer …`, `Basic <base64>`, a PEM block,
  `password is …`, percent-encoded labels, known key shapes) is refused
  before it reaches any engine or the cache. Best-effort: an unlabelled
  secret in prose can still slip through.
- **DNS-pinning opt-out risk.** `WEBSEARCH_MCP_DISABLE_DNS_PINNING=1`
  exists for enterprise proxies that need the hostname in `CONNECT` for
  policy/TLS interception. It is honoured only when a proxy actually
  routes the request, and a local-name guard still applies — but the
  proxy then resolves the hostname unchecked. A public name whose DNS
  answer embeds an internal address (the `127.0.0.1.nip.io` pattern)
  can point the proxy at internal services. Only enable it behind a
  proxy whose own policy you trust.
- **Bounds everywhere.** URL length, query length (2,000 chars),
  download sizes, conversion time, PDF pages/text, per-field snippet
  caps, and one wall-clock deadline per fetch/search. HTML conversion is
  linear-time (the upstream converter's quadratic stack scan is fixed
  and covered by a perf test).

## Fetch details

- HTML→Markdown with main-content extraction, resolved relative links
  (`<base href>` honoured), images as `![alt](url)`, dangerous link
  schemes (`javascript:`, `data:`, `file:`) neutralised, irregular
  tables padded, code blocks and MathML/TeX preserved.
- Charset handling follows WHATWG labels (header `iso-8859-1` means
  cp1252), BOM wins over the header, `<meta>`/XML-prolog sniffing
  ignores declarations inside `<script>`/`<style>`.
- gzip/deflate decoding is bounded; an unknown or stacked
  `Content-Encoding` (e.g. `br`) triggers one retry asking for
  `identity`. HTTP errors report a bounded, scrubbed server detail and
  `Retry-After`; an early-closed body is flagged as possibly incomplete.
- GitHub repo roots are read via the README API; `blob/` links via
  `raw.githubusercontent.com`.
- YouTube captions come from the unofficial InnerTube ANDROID client,
  preferring `WEBSEARCH_MCP_YOUTUBE_LANG` (default `fr,en`; human
  captions beat auto-generated). Only an explicit
  `WEBSEARCH_MCP_PROXY` is used — ambient proxy environment is never
  inherited. Any failure falls back to the page fetch /
  title+description summary. Transcripts paginate via `start` like
  pages.

## Configuration

All variables use the `WEBSEARCH_MCP_` prefix; the pre-rename
`UNSLOTH_MCP_` prefix is read as a fallback for every one of them (the
new name wins when both are set). Numeric values are clamped to the
ranges shown and non-finite values (`inf`, `nan`) are rejected in favour
of the default, so a bad override can never crash the server or disable
a bound.

| Variable | Default | Meaning |
|---|---|---|
| `WEBSEARCH_MCP_SEARCH_BUDGET_S` | `18` | Hard ceiling per search, throttle wait included (1–55). Keep under the client's MCP request timeout. |
| `WEBSEARCH_MCP_SEARCH_MIN_INTERVAL_S` | `0.3` | Delay floor between search starts when healthy (0–5). |
| `WEBSEARCH_MCP_SEARCH_PENALTY_STEP_S` | `1.5` | Extra spacing added per throttle signal (0–10). |
| `WEBSEARCH_MCP_SEARCH_PENALTY_CAP_S` | `6` | Cap on that spacing (0–30). |
| `WEBSEARCH_MCP_SEARCH_PENALTY_DECAY` | `0.8` | Fraction of the penalty kept per clean success (0–1). |
| `WEBSEARCH_MCP_SEARCH_MAX_INFLIGHT` | `2` | Concurrent searches past which new ones are shed as busy (1–16). |
| `WEBSEARCH_MCP_SEARCH_CACHE_TTL_S` | `600` | Result/document cache lifetime; `0` disables (0–86400). |
| `WEBSEARCH_MCP_SEARCH_CACHE_MAX_ENTRIES` | `512` | Cache size cap; `0` disables the cache (0–10000). |
| `WEBSEARCH_MCP_SEARCH_CACHE_MAX_BYTES` | `33554432` | Cache byte cap (32 MiB, LRU eviction); `0` disables the cache. |
| `WEBSEARCH_MCP_SEARCH_NEGATIVE_CACHE_TTL_S` | `90` | How long throttled/empty outcomes are cached (0–3600). |
| `WEBSEARCH_MCP_SEARCH_DEGRADED_CACHE_TTL_S` | `120` | How long degraded (Wikipedia-only) answers are cached (0–3600). |
| `WEBSEARCH_MCP_ENGINE_TIMEOUT_S` | `6` | Per-engine timeout inside the hedged ensemble (1–15). Alias: `..._SEARCH_ENGINE_TIMEOUT_S`. |
| `WEBSEARCH_MCP_ENGINE_MAX_INFLIGHT` | `8` | Cap on engine threads actually running, abandoned ones included (1–64). |
| `WEBSEARCH_MCP_MAX_CONCURRENT_CALLS` | `8` | MCP tool calls admitted at once; excess calls are refused as busy (1–64). |
| `WEBSEARCH_MCP_REGION` | `fr-fr` | Search region passed to the engines. |
| `WEBSEARCH_MCP_SAFESEARCH` | `moderate` | `on` / `moderate` / `off`; anything else falls back to `moderate`. |
| `WEBSEARCH_MCP_PROXY` | _(none)_ | Explicit proxy for search engines and YouTube captions. Declare it in filtered-env clients (Hermes); ambient proxy variables are not inherited by those paths. |
| `WEBSEARCH_MCP_DEBUG` | `off` | `1` logs one line per engine (status, outcome, elapsed) to stderr. |
| `WEBSEARCH_MCP_BROWSER_PROFILE` | `on` | Coherent browser headers for page fetches; `off` for the honest crawler UA. |
| `WEBSEARCH_MCP_ACCEPT_LANGUAGE` | `fr-FR,fr;q=0.9,en;q=0.8` | `Accept-Language` sent with the browser profile. |
| `WEBSEARCH_MCP_FETCH_MAX_INFLIGHT` | `4` | Concurrent page fetches process-wide (1–16). |
| `WEBSEARCH_MCP_CONVERT_TIMEOUT_S` | `10` | Time budget for HTML→Markdown / PDF extraction (1–30). |
| `WEBSEARCH_MCP_CONVERT_MAX_INFLIGHT` | `8` | Cap on conversion/PDF threads, abandoned ones included (1–64). |
| `WEBSEARCH_MCP_ALLOW_NONSTANDARD_PORTS` | `off` | `1` allows fetching nonstandard ports (every hop). |
| `WEBSEARCH_MCP_DISABLE_DNS_PINNING` | `off` | `1` lets a configured proxy resolve hostnames. Read the [risk note](#security) first. |
| `WEBSEARCH_MCP_YOUTUBE_LANG` | `fr,en` | Preferred caption languages, in order. |

Boolean variables accept `1/true/yes/on` and `0/false/no/off`. An
empty `WEBSEARCH_MCP_*` variable does not mask a set `UNSLOTH_MCP_*`
one. An unparsable `WEBSEARCH_MCP_BROWSER_PROFILE` fails closed to
`off` with a warning.

## Divergences from upstream

Vendored from Unsloth Studio (`studio/backend/core/inference/tools.py`,
`_html_to_md.py`, `core/research/redaction.py`,
`core/youtube_transcript.py`), synced through upstream commit
`19607ff` (2026-12-14). This server deliberately diverges:

- **Search orchestration** (hedging, circuit breaker, status capture,
  honest empty-sweep classification) replaces upstream's tiered sweep;
  Wikipedia is an explicit fallback, not an engine.
- **Governor** (budget, throttle, admission, singleflight, caches) is
  local glue with no upstream counterpart.
- **Browser profile** replaces bare User-Agent rotation; opt-out env.
- **Untrusted-content wrapping** of every tool return, plus MCP
  `instructions`, tool annotations, per-parameter descriptions, and an
  async tool so `ping` stays responsive during a slow call.
- **HTML→Markdown** is no longer verbatim: relative links resolved
  against the page/`<base>`, images rendered, dangerous schemes
  neutralised, irregular tables padded, caption separated, and the
  quadratic tag-stack scan replaced with an indexed one.
- **Fetch hardening**: credential-parameter and userinfo gates,
  nonstandard-port gate, https-downgrade refusal, identity retry for
  undecodable encodings, scrubbed bounded error detail, document cache
  for pagination, fetch admission semaphore, hashed cache keys.
- **Redaction broadened**: `Basic` base64, PEM blocks,
  `session_id`/`sid`/`passwd`/`pwd`/`jwt`/`sig`, percent-encoded
  labels, `password is …`.
- **YouTube**: preferred-language env, explicit-proxy-only
  (`trust_env=False`), caption host/port/userinfo validation, player
  redirects refused, transcript pagination.
- **Packaging**: renamed to `websearch-mcp` (alias + shim kept),
  `ddgs==9.16.1` ahead of upstream's pin, `mcp>=1.9,<2` without the
  `[cli]` extra, PDF extraction via pure-Python `pypdf` instead of
  Studio's pymupdf RAG parser.
- **Not carried over** (Studio-only): `website_policy` allow/block
  lists, `cancel_event` cancellation, inline image search, model-sized
  page budgets, browser panel, multi-page batch reads, Deep Research.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -v
```

The suite is fully offline by default: fake transports, local sockets,
fake `ddgs` engines, and a real MCP handshake against the server
subprocess. Live-network tests are separate and skipped unless
`RUN_NETWORK_TESTS=1`. CI runs the offline suite on Python 3.10 and
3.12, plus a job that installs the built wheel (non-editable
`pip install .`) and runs the suite against the installed package.

Note: `uvx` caches its build per package **version**, so edits under
`src/` are not picked up by a `uvx` client until `version` in
`pyproject.toml` changes. During development, point the client at the
editable venv's `.venv/bin/websearch-mcp` instead.

## Attribution and license

AGPL-3.0-only, matching the upstream Unsloth Studio license
(`studio/LICENSE.AGPL-3.0`). The full text is in [`LICENSE`](./LICENSE).
This is a derivative of AGPL-3.0 code, so distributing it (or a modified
version) carries the AGPL's source-availability obligations, and the
AGPL's network-use clause (section 13) applies to a *modified* version
interacting with users over a network. Merely running the unmodified
server locally over stdio is not, by itself, network use of a modified
version. This is a summary, not legal advice; the license text governs.
Upstream copyright notices are preserved in each file; original code is
by the Unsloth AI Inc. team, standalone hardening and packaging by
Hasan.

## Trademark / affiliation

Not affiliated with, endorsed by, or sponsored by Unsloth AI Inc.
"Unsloth" is a trademark of its respective owner; it is used here only
to accurately describe the origin of the vendored code. This is an
independent derivative work, renamed to `websearch-mcp` in v0.4.0 to
make that independence clear.
