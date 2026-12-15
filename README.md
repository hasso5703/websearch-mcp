# unsloth-mcp-search

Stdio MCP server exposing Unsloth Studio's `web_search` tool to Claude Code (or any MCP client).

Single tool, two modes:
- `web_search({"query": "..."})` → tiered multi-engine search via `ddgs`, returns 5 snippets
- `web_search({"url": "..."})`   → fetch URL with SSRF protection + HTML→Markdown;
  long pages read in 16k windows via `{"url": "...", "start": N}` (the truncation
  notice carries the next `start`). YouTube links return captions when available.

Code is vendored from [unslothai/unsloth `studio/backend/core/inference/`](https://github.com/unslothai/unsloth/blob/main/studio/backend/core/inference/tools.py): the web bits of `tools.py` (`web_search` / page fetch) plus `_html_to_md.py` verbatim. Same anti-DNS-rebinding IP pinning, non-global/SSRF address rejection, random User-Agent rotation, redirect handling, and minimal HTML→MD converter (no `html2text` dependency).

Synced as of upstream commit `19607ff` (2026-12-14), covering everything
web-relevant since `f2fa54f` (2026-08-24). `_html_to_md.py`,
`_redaction.py` (upstream `core/research/redaction.py`) is
byte-identical to upstream; `_youtube_transcript.py` (upstream
`core/youtube_transcript.py`) differs only in refusing player redirects and
caption ports/userinfo; the web code tracks `tools.py` with only the
standalone-glue changes (public function names, no sandbox/exec machinery,
`UNSLOTH_MCP_DISABLE_DNS_PINNING` env name, explanatory comments kept).
`ddgs` is pinned to upstream's `9.14.4` because the search hardening patches
ddgs internals.

Carried over from upstream in this sync (2026-12):

- **HTML→Markdown**: the converter more than doubled — MathML/TeX kept,
  superscripts, `<noscript>` text, tabbed docs pages read in full, merged
  table cells, intact code blocks, same-site links kept only when the page
  fits the window (`SiteLinks`).
- **Fetch fixes**: non-ASCII (IRI) URLs percent-encoded; unknown/invalid
  charsets no longer raise (WHATWG label table + `<meta>`/XML sniffing);
  GitHub `blob/` links read via `raw.githubusercontent.com`; bot-check
  refusals (Cloudflare/DataDome/Akamai) tell the model retrying won't help.
- **Pagination**: `start` offset reads past the first 16,000 characters of a
  page/PDF; the truncation notice carries the next offset.
- **Multi-address pinning**: every validated IP is pinned and walked
  (probe pass, then budget-shared pass) instead of failing on a dead first
  address. SSRF checks unchanged.
- **Meta-refresh + gzip/deflate**: `<meta http-equiv="refresh">` hops
  followed inside the hop budget with the SSRF gate re-run; compressed
  bodies decoded with a bounded decoder, unknown codings refused.
- **HTML body window**: declared-HTML reads run to 8 MiB, windowed to
  512 KiB past the end of `<head>`, so docs/news text after megabytes of
  inline JS/menus is reachable.
- **Fake-IP DNS**: `198.18.0.0/15` answers accepted only for a public name
  and only when a resolver probe proves fake-IP (Clash/Surge-style);
  literals stay refused. Behind an explicit proxy a fake-IP-only host is
  refused unless the pinning opt-out above is set (the proxy then resolves
  the hostname under a local-name guard); fake-IP addresses are never handed
  to a proxy to dial.
- **Credential redaction**: a query holding a labeled key/token/password
  (`api_key=…`, `Bearer …`, known key shapes) is refused before it reaches
  the engines (or the cache); queries capped at 2,000 chars. Best-effort,
  like upstream: an unlabeled secret in prose can still slip through.
- **Search**: engine tiers, independent Wikipedia API fallback (with an
  explicit warning), Yahoo section-layout parser, HTTP/1.1 replay on
  connection reset / DNS SERVFAIL, per-engine connect timeout, classified
  failure messages. The tiered sweep shares one deadline capped at the
  governor's hard budget.
- **YouTube**: captions via the InnerTube ANDROID client (unofficial API);
  any failure falls back to the normal fetch / title+description summary.

Earlier syncs also carried: bare-hostname `https://` upgrade, binary
rejection, PDF extraction (here via `pypdf`, upstream uses pymupdf),
main-content extraction, GitHub README routing, one fetch deadline,
enterprise-proxy pinning opt-out, classified search failures.

Deliberately not carried over (Studio-only): `website_policy` allow/block
domain lists, `cancel_event` cancellation, inline image search, model-sized
page budgets, browser panel, multi-page batch reads, Deep Research, and
upstream's comment condensation.

## Local hardening (not from upstream): throttle, cache, budget

A burst of agent searches makes the search engines rate limit this machine (slow or empty sweeps). `ddgs` then walks several slow engines within one call and the total runs past the MCP client's request timeout, which the client reports as an opaque `-32001 Request timed out`. `governor.py` sits in front of the `ddgs` call to prevent that:

- **Adaptive throttle** (additive-increase / multiplicative-decrease): near-zero spacing while sweeps succeed, growing automatically on each throttle signal, relaxing again as calls recover.
- **Hard per-call budget**: a search always returns well under the client timeout, with an actionable message instead of `-32001`.
- **Admission control**: past a concurrency cap, extra searches are refused fast with a busy message rather than queued into the timeout.
- **Short TTL cache**: repeated queries and refetched URLs return instantly. Only substantial page text is cached, so a transient error or bot-blocked page is not served for the whole TTL.

URL fetches pass straight through (they already carry their own deadline) but their result is cached. All of this is standalone glue in `governor.py`; `web.py` stays a near-verbatim mirror of upstream.

Tunable via environment (defaults shown):

| Variable | Default | Meaning |
|---|---|---|
| `UNSLOTH_MCP_SEARCH_BUDGET_S` | `18` | Hard ceiling per search. Keep under the client's MCP request timeout. |
| `UNSLOTH_MCP_SEARCH_MIN_INTERVAL_S` | `0.3` | Delay floor between search starts when healthy. |
| `UNSLOTH_MCP_SEARCH_PENALTY_STEP_S` | `1.5` | Extra spacing added on each throttle signal. |
| `UNSLOTH_MCP_SEARCH_PENALTY_CAP_S` | `6` | Cap on that spacing. `cap + budget` must stay under the client timeout. |
| `UNSLOTH_MCP_SEARCH_PENALTY_DECAY` | `0.5` | Fraction of the penalty kept per clean success. |
| `UNSLOTH_MCP_SEARCH_MAX_INFLIGHT` | `4` | Concurrent searches past which new ones are shed. |
| `UNSLOTH_MCP_SEARCH_CACHE_TTL_S` | `600` | Result cache lifetime (`0` disables). |
| `UNSLOTH_MCP_SEARCH_CACHE_MAX_ENTRIES` | `512` | Cache size cap. |

## Install (macOS)

Using `uv` (recommended):

```bash
# From the project directory:
uv tool install --from . unsloth-mcp-search
```

Or directly from a git remote once pushed:

```bash
uv tool install --from git+https://github.com/hasso5703/unsloth-mcp-search unsloth-mcp-search
```

## Register in Claude Code

```bash
claude mcp add unsloth-search unsloth-mcp-search
```

Or, if you prefer running ephemerally without install:

```bash
claude mcp add unsloth-search -- uvx --from /path/to/unsloth-mcp-search unsloth-mcp-search
```

## Register in opencode

opencode reads MCP servers from `~/.config/opencode/opencode.json`. Add a local (stdio) server under `mcp`:

```json
{
  "mcp": {
    "web_search": {
      "type": "local",
      "command": ["uvx", "--from", "git+https://github.com/hasso5703/unsloth-mcp-search", "unsloth-mcp-search"],
      "enabled": true
    }
  }
}
```

Reload with `/mcp` (or start a new session) after editing; the model then calls `web_search` on its own.

## Run from an editable checkout (development)

`uvx` caches its build per package **version**, so an edit under `src/` is not picked up until `version` in `pyproject.toml` changes. During active development, point the client at an editable virtualenv instead, which follows `src/` directly with no cache and no version bump:

```bash
uv venv
uv pip install -e .
# entry point is now .venv/bin/unsloth-mcp-search
```

Use that binary as the MCP command. For opencode, set `mcp.web_search.command` to it:

```json
{
  "mcp": {
    "web_search": {
      "type": "local",
      "command": ["/path/to/unsloth-mcp-search/.venv/bin/unsloth-mcp-search"],
      "enabled": true
    }
  }
}
```

For Claude Code the same binary works: `claude mcp add unsloth-search -- /path/to/unsloth-mcp-search/.venv/bin/unsloth-mcp-search`. Edits take effect on the next `/mcp` reload.

## Verify

```bash
claude mcp list
# should show: unsloth-search → connected
```

Then in a Claude Code session: ask the model to search the web. It will call `web_search` automatically.

## License

AGPL-3.0-only: matching the upstream Unsloth Studio license (`studio/LICENSE.AGPL-3.0`). The full text is in [`LICENSE`](./LICENSE). Because this is a derivative of AGPL-3.0 code, any distribution or network use must remain AGPL-3.0 and keep the source available; upstream copyright notices are preserved in each file.

## Trademark / affiliation

Not affiliated with, endorsed by, or sponsored by Unsloth AI Inc. "Unsloth" is a trademark of its respective owner; it is used here only to accurately describe the origin of the vendored code. This is an independent derivative work.
