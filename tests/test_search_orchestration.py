# SPDX-License-Identifier: AGPL-3.0-only
"""Hedging, circuit breaker, sweep classification with fake engines."""

from __future__ import annotations

import os
import sys
import threading
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _support import clean_env  # noqa: E402

from websearch_mcp import _search, web  # noqa: E402
from websearch_mcp._search import CircuitBreaker, orchestrate  # noqa: E402


def results(n, prefix="r", host="example.com"):
    return [
        {"href": f"https://{host}/{prefix}{i}", "title": "t", "body": "b"}
        for i in range(n)
    ]


# ddgs signals an empty sweep by raising DDGSException("No results found");
# _raw_search keys on the class name, so the fake must carry it too.
DDGSException = type("DDGSException", (Exception,), {})


def is_wiki(result):
    return "wikipedia.org" in result["href"]


class BreakerTest(unittest.TestCase):
    def test_throttle_status_opens_and_triples(self):
        b = CircuitBreaker()
        now = 1000.0
        b.record("brave", "throttled", 429, now=now)
        self.assertFalse(b.try_acquire("brave", now=now + 599))
        self.assertAlmostEqual(b.snapshot("brave")["open_until"], now + 600)
        b.record("brave", "throttled", 403, now=now)
        self.assertAlmostEqual(b.snapshot("brave")["open_until"], now + 1800)
        b.record("brave", "throttled", 202, now=now)
        self.assertAlmostEqual(b.snapshot("brave")["open_until"], now + 5400)
        b.record("brave", "throttled", 429, now=now)
        self.assertAlmostEqual(b.snapshot("brave")["open_until"], now + 7200)  # cap

    def test_timeout_and_empty_streak(self):
        b = CircuitBreaker()
        now = 1000.0
        b.record("yahoo", "timeout", None, now=now)
        self.assertFalse(b.try_acquire("yahoo", now=now + 60))
        self.assertTrue(b.try_acquire("yahoo", now=now + 121))  # half-open probe
        b.record("yahoo", "ok", 200, now=now + 122)
        self.assertTrue(b.try_acquire("yahoo", now=now + 123))

        for i in range(2):
            b.record("mojeek", "empty", 200, now=now + i)
            self.assertTrue(b.try_acquire("mojeek", now=now + i))
        b.record("mojeek", "empty", 200, now=now + 3)
        self.assertFalse(b.try_acquire("mojeek", now=now + 4))
        self.assertAlmostEqual(b.snapshot("mojeek")["open_until"], now + 303)

    def test_half_open_single_probe_and_reopen(self):
        b = CircuitBreaker()
        now = 1000.0
        b.record("brave", "throttled", 429, now=now)
        self.assertTrue(b.try_acquire("brave", now=now + 601))  # the probe
        self.assertFalse(b.try_acquire("brave", now=now + 601))  # only one
        b.record("brave", "error", None, now=now + 602)  # failed probe reopens
        self.assertFalse(b.try_acquire("brave", now=now + 603))

    def test_plain_error_no_cooldown_ok_resets(self):
        b = CircuitBreaker()
        now = 1000.0
        b.record("brave", "error", 500, now=now)
        self.assertTrue(b.try_acquire("brave", now=now))
        b.record("brave", "throttled", 429, now=now)
        b.record("brave", "ok", 200, now=now)
        snap = b.snapshot("brave")
        self.assertEqual((snap["open_until"], snap["level"]), (0.0, 0))


    def test_stale_ok_does_not_clear_fresh_circuit(self):
        b = CircuitBreaker()
        now = 1000.0
        stale = b.try_acquire("brave", now=now)  # slow call starts first
        fresh = b.try_acquire("brave", now=now + 1)  # newer call supersedes
        b.record("brave", "throttled", 429, now=now + 2, token=fresh)
        self.assertFalse(b.try_acquire("brave", now=now + 3))
        # The slow call finally succeeds: its token is stale, the circuit
        # the fresh call opened must stay open.
        b.record("brave", "ok", 200, now=now + 4, token=stale)
        self.assertFalse(b.try_acquire("brave", now=now + 5))
        self.assertAlmostEqual(b.snapshot("brave")["open_until"], now + 602)

    def test_stale_failure_does_not_reopen_closed_circuit(self):
        b = CircuitBreaker()
        now = 1000.0
        stale = b.try_acquire("brave", now=now)
        fresh = b.try_acquire("brave", now=now + 1)
        b.record("brave", "ok", 200, now=now + 2, token=fresh)
        b.record("brave", "throttled", 429, now=now + 3, token=stale)
        self.assertIsNotNone(b.try_acquire("brave", now=now + 4))

    def test_probe_release_frees_half_open_slot(self):
        b = CircuitBreaker()
        now = 1000.0
        b.record("brave", "throttled", 429, now=now)
        probe = b.try_acquire("brave", now=now + 601)
        self.assertIsNotNone(probe)
        self.assertIsNone(b.try_acquire("brave", now=now + 601))
        b.release("brave", probe)  # submit failed: probe must not leak
        self.assertIsNotNone(b.try_acquire("brave", now=now + 602))


class OrchestrateTest(unittest.TestCase):
    def run_orch(self, candidates, engine, **kw):
        kw.setdefault("hedge_delays", (0.15, 0.3, 0.45, 0.6))
        kw.setdefault("grace_s", 0.1)
        started = time.monotonic()
        out = orchestrate(
            candidates,
            engine,
            deadline=started + kw.pop("budget", 5.0),
            engine_timeout_s=2.0,
            is_wikipedia=is_wiki,
            breaker=CircuitBreaker(),
            **kw,
        )
        return out, time.monotonic() - started

    def test_primary_enough_no_hedge(self):
        calls = []

        def engine(name, timeout):
            calls.append(name)
            return results(5, name), None, 200

        (found, kinds, tried), elapsed = self.run_orch(["a", "b"], engine)
        self.assertEqual((len(found), tried, calls), (5, 1, ["a"]))
        self.assertLess(elapsed, 0.5)

    def test_hedge_when_primary_slow(self):
        calls = []

        def engine(name, timeout):
            calls.append((name, time.monotonic()))
            if name == "a":
                time.sleep(0.6)
                return results(1, "a"), None, 200
            return results(5, "b"), None, 200

        (found, _, tried), elapsed = self.run_orch(["a", "b", "c"], engine)
        self.assertEqual(tried, 2)
        self.assertGreaterEqual(len(found), 5)
        self.assertLess(elapsed, 0.6)  # did not wait for the slow primary
        self.assertGreaterEqual(calls[1][1] - calls[0][1], 0.1)  # hedged, not burst

    def test_empty_primary_waits_hedge_delay(self):
        calls = []

        def engine(name, timeout):
            calls.append((name, time.monotonic()))
            if name == "a":
                return [], "empty", 200
            return results(5, "b"), None, 200

        (_, _, tried), _ = self.run_orch(["a", "b"], engine)
        self.assertEqual(tried, 2)
        # A rate-limited (empty) primary must not burst into every engine.
        self.assertGreaterEqual(calls[1][1] - calls[0][1], 0.12)

    def test_min_results_accepted_after_grace(self):
        def engine(name, timeout):
            if name == "a":
                return results(3, "a"), None, 200
            time.sleep(1)
            return results(5, "b"), None, 200

        (found, _, _), elapsed = self.run_orch(["a", "b"], engine)
        self.assertEqual(len(found), 3)
        self.assertLess(elapsed, 0.8)

    def test_deadline_abandons_slow_engines(self):
        def engine(name, timeout):
            time.sleep(2)
            return results(5, name), None, 200

        (found, _, _), elapsed = self.run_orch(["a", "b"], engine, budget=0.4)
        self.assertEqual(found, [])
        self.assertLess(elapsed, 1.0)

    def test_wikipedia_does_not_count_toward_minimum(self):
        def engine(name, timeout):
            if name == "a":
                return results(5, "w", host="en.wikipedia.org"), None, 200
            return results(5, "b"), None, 200

        (found, _, tried), _ = self.run_orch(["a", "b"], engine)
        self.assertEqual(tried, 2)  # hedged despite 5 wiki results
        self.assertTrue(any(not is_wiki(r) for r in found))

    def test_open_breaker_skips_engine_and_dedupes(self):
        breaker = CircuitBreaker()
        breaker.record("a", "throttled", 429)
        calls = []

        def engine(name, timeout):
            calls.append(name)
            return results(3, "x") + results(3, "x"), None, 200

        found, kinds, tried = orchestrate(
            ["a", "b"],
            engine,
            deadline=time.monotonic() + 5,
            engine_timeout_s=2.0,
            is_wikipedia=is_wiki,
            breaker=breaker,
            hedge_delays=(0.1,),
            grace_s=0.05,
        )
        self.assertEqual(calls, ["b"])
        self.assertEqual(len(found), 3)  # deduped by href


    def test_stops_hedging_after_two_empty_sweeps(self):
        calls = []

        def engine(name, timeout):
            calls.append(name)
            return [], "empty", 200

        (found, kinds, tried), _ = self.run_orch(
            ["a", "b", "c", "d", "e"], engine
        )
        self.assertEqual(found, [])
        self.assertEqual(tried, 2)  # c/d/e never launched
        self.assertEqual(calls, ["a", "b"])
        self.assertEqual(kinds, ["empty", "empty"])

    def test_deadline_before_acquire_does_not_leak_probe(self):
        breaker = CircuitBreaker()
        breaker.record("a", "throttled", 429, now=time.monotonic() - 1000)
        # Cooldown over: "a" is half-open. A deadline already passed must
        # not claim (and leak) its probe.
        found, kinds, tried = orchestrate(
            ["a"],
            lambda name, timeout: (results(5), None, 200),
            deadline=time.monotonic() - 1,
            engine_timeout_s=1.0,
            is_wikipedia=is_wiki,
            breaker=breaker,
        )
        self.assertEqual((found, tried), ([], 0))
        self.assertFalse(breaker.snapshot("a")["probe_out"])
        self.assertIsNotNone(breaker.try_acquire("a"))

    def test_submit_failure_releases_probe(self):
        breaker = CircuitBreaker()
        breaker.record("a", "throttled", 429, now=time.monotonic() - 1000)
        semaphore = threading.BoundedSemaphore(1)
        with mock.patch(
            "websearch_mcp._search.ThreadPoolExecutor"
        ) as executor_cls:
            executor_cls.return_value.submit.side_effect = RuntimeError("down")
            with self.assertRaises(RuntimeError):
                orchestrate(
                    ["a"],
                    lambda name, timeout: (results(5), None, 200),
                    deadline=time.monotonic() + 5,
                    engine_timeout_s=1.0,
                    is_wikipedia=is_wiki,
                    breaker=breaker,
                    engine_semaphore=semaphore,
                )
        self.assertFalse(breaker.snapshot("a")["probe_out"])
        self.assertIsNotNone(breaker.try_acquire("a"))
        # Semaphore slot returned too (acquire would block otherwise).
        self.assertTrue(semaphore.acquire(blocking=False))
        semaphore.release()

    def test_abandoned_engines_bounded_by_semaphore(self):
        semaphore = threading.BoundedSemaphore(1)
        release = threading.Event()
        calls = []

        def engine(name, timeout):
            calls.append(name)
            release.wait(5)
            return results(5, name), None, 200

        # First search abandons its engine at the deadline; the slot is
        # held by the still-running engine, so a second search launches
        # nothing instead of piling up another abandoned thread.
        found, _, tried = orchestrate(
            ["a", "b"],
            engine,
            deadline=time.monotonic() + 0.3,
            engine_timeout_s=2.0,
            is_wikipedia=is_wiki,
            breaker=CircuitBreaker(),
            hedge_delays=(0.05,),
            engine_semaphore=semaphore,
        )
        self.assertEqual(tried, 1)
        found2, _, tried2 = orchestrate(
            ["c"],
            engine,
            deadline=time.monotonic() + 0.3,
            engine_timeout_s=2.0,
            is_wikipedia=is_wiki,
            breaker=CircuitBreaker(),
            hedge_delays=(0.05,),
            engine_semaphore=semaphore,
        )
        self.assertEqual(tried2, 0)
        self.assertEqual(calls, ["a"])
        release.set()
        time.sleep(0.2)  # abandoned engine finishes, frees the slot
        self.assertTrue(semaphore.acquire(blocking=False))
        semaphore.release()


class RawSearchClassificationTest(unittest.TestCase):
    """_raw_search with a fake ddgs module: no engine is ever contacted."""

    def run_raw(
        self, per_engine, wiki=None, candidates=("brave", "mojeek"),
        statuses=None, max_results=5, env=None,
    ):
        fake_ddgs = types.ModuleType("ddgs")
        fake_engines = types.ModuleType("ddgs.engines")
        fake_engines.ENGINES = {"text": {name: object() for name in candidates}}
        fake_ddgs.DDGS = lambda **kw: object()
        fake_ddgs.engines = fake_engines

        def fake_text(client, query, max_results, backend, region=None, safesearch=None):
            outcome = per_engine[backend]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        real_orchestrate = _search.orchestrate

        def fast_orchestrate(*args, **kwargs):
            kwargs.setdefault("hedge_delays", (0.05, 0.1, 0.15, 0.2))
            kwargs.setdefault("grace_s", 0.05)
            kwargs.setdefault("breaker", CircuitBreaker())
            return real_orchestrate(*args, **kwargs)

        with (
            clean_env(**(env or {})),
            mock.patch.dict(
                sys.modules, {"ddgs": fake_ddgs, "ddgs.engines": fake_engines}
            ),
            mock.patch.object(web, "_install_yahoo_layout_parser", lambda e: None),
            mock.patch.object(web, "_install_ddgs_http1_retry", lambda: None),
            mock.patch.object(web, "_install_ddgs_connect_timeout", lambda: None),
            mock.patch.object(web, "_install_engine_status_capture", lambda: None),
            mock.patch.object(web, "_ordered_candidates", lambda tiers: list(candidates)),
            mock.patch.object(web, "_ddgs_text", fake_text),
            mock.patch.object(
                web,
                "_client_engine_status",
                lambda client, name: (statuses or {}).get(name),
            ),
            mock.patch.object(
                web,
                "_wikipedia_search",
                wiki
                or (lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("down"))),
            ),
            mock.patch.object(_search, "orchestrate", fast_orchestrate),
        ):
            return web._raw_search("python docs", max_results, 10)

    def test_empty_sweep_multi_engine_is_genuine_empty(self):
        # Inverted post-review: emptiness alone, with no HTTP status
        # signal, is a genuine no-results -- not throttling.
        empty = DDGSException("No results found")
        status, text = self.run_raw(
            {"brave": empty, "mojeek": empty},
            statuses={"brave": 200, "mojeek": 200},
        )
        self.assertEqual(status, web.EMPTY)
        self.assertEqual(text, web.EMPTY_SEARCH_RESULTS[0])

    def test_throttle_status_signal_is_throttled(self):
        empty = DDGSException("No results found")
        status, text = self.run_raw(
            {"brave": empty, "mojeek": empty},
            statuses={"brave": 429, "mojeek": 200},
        )
        self.assertEqual(status, web.THROTTLED)
        self.assertIn("rate limiting", text)

    def test_single_empty_engine_is_empty(self):
        status, text = self.run_raw(
            {"brave": DDGSException("No results found")}, candidates=("brave",)
        )
        self.assertEqual(status, web.EMPTY)

    def test_wikipedia_fallback_is_degraded(self):
        empty = DDGSException("No results found")
        wiki = lambda *a, **kw: results(2, "w", host="fr.wikipedia.org")  # noqa: E731
        status, text = self.run_raw({"brave": empty, "mojeek": empty}, wiki=wiki)
        self.assertEqual(status, web.DEGRADED)
        self.assertIn("Wikipedia-only", text)

    def test_wiki_only_engine_results_degraded(self):
        status, text = self.run_raw(
            {"brave": results(5, "w", host="en.wikipedia.org"), "mojeek": []}
        )
        self.assertEqual(status, web.DEGRADED)
        self.assertIn("Wikipedia-only", text)

    def test_ok_ranked_non_wiki_first_fields_capped(self):
        long_title = "word " * 200
        brave = [
            {"href": "https://en.wikipedia.org/wiki/Python", "title": "wiki", "body": "b"}
        ] + [
            {
                "href": f"https://example.com/{i}",
                "title": long_title,
                "body": "snippet " * 400,
            }
            for i in range(4)
        ]
        status, text = self.run_raw({"brave": brave, "mojeek": []})
        self.assertEqual(status, web.OK)
        self.assertLess(text.index("example.com"), text.index("wikipedia.org"))
        for line in text.splitlines():
            if line.startswith("Title:"):
                self.assertLessEqual(len(line), 310)
            if line.startswith("Snippet:"):
                self.assertLessEqual(len(line), 1010)

    def test_unusable_results_filtered(self):
        brave = [
            {"href": "javascript:alert(1)", "title": "x", "body": "y"},
            {"href": "https://user:pass@example.com/", "title": "x", "body": "y"},
            {"href": "https://example.com:8443/", "title": "x", "body": "y"},
            {"href": "https://example.com/" + "a" * 3000, "title": "x", "body": "y"},
        ] + results(3, "ok")
        status, text = self.run_raw({"brave": brave, "mojeek": []})
        self.assertEqual(status, web.OK)
        self.assertNotIn("javascript:", text)
        self.assertNotIn("user:pass", text)
        self.assertNotIn(":8443", text)


    def test_acceptance_scales_with_max_results(self):
        # Asking for 1 result accepts the primary's single result at
        # once; it must not hedge for the old fixed minimum of 3/5.
        brave = [{"href": "https://example.com/a", "title": "zzz", "body": "b"}]
        mojeek = [
            {"href": "https://example.com/b", "title": "python docs", "body": "python docs"}
        ] * 5
        status, text = self.run_raw(
            {"brave": brave, "mojeek": mojeek}, max_results=1
        )
        self.assertEqual(status, web.OK)
        self.assertIn("example.com/a", text)
        self.assertNotIn("example.com/b", text)


class EngineStatusCaptureTest(unittest.TestCase):
    def test_status_attached_per_client_not_global_by_name(self):
        # Two concurrent calls to the same engine keep separate statuses.
        class FakeEngine:
            name = "brave"

        first, second = FakeEngine(), FakeEngine()
        first._websearch_last_status = 429
        second._websearch_last_status = 200
        client_a = types.SimpleNamespace(_engines_cache={object: first})
        client_b = types.SimpleNamespace(_engines_cache={object: second})
        self.assertEqual(web._client_engine_status(client_a, "brave"), 429)
        self.assertEqual(web._client_engine_status(client_b, "brave"), 200)
        self.assertIsNone(web._client_engine_status(client_a, "mojeek"))
        self.assertIsNone(web._client_engine_status(None, "brave"))
        self.assertFalse(hasattr(web, "_ENGINE_STATUS"))


class WikipediaFallbackTest(unittest.TestCase):
    def test_language_from_region_and_explicit_proxy(self):
        captured = {}

        def fake_fetch(url, **kwargs):
            captured["url"] = url
            captured.update(kwargs)
            return None, '{"query": {"search": [{"title": "Chat", "snippet": "s"}]}}', "application/json"

        with mock.patch.object(web, "_fetch_url_raw", fake_fetch):
            out = web._wikipedia_search(
                "chat", 5, 3, None,
                proxy="http://proxy.local:3128", region="fr-fr",
            )
        self.assertIn("https://fr.wikipedia.org/w/api.php?", captured["url"])
        self.assertEqual(captured["proxy"], "http://proxy.local:3128")
        self.assertEqual(out[0]["href"], "https://fr.wikipedia.org/wiki/Chat")
        self.assertEqual(web._wikipedia_lang("de-de"), "de")
        self.assertEqual(web._wikipedia_lang("pt-br"), "pt")
        self.assertEqual(web._wikipedia_lang("bogus!"), "en")
        self.assertEqual(web._wikipedia_lang(""), "en")


if __name__ == "__main__":
    unittest.main()
