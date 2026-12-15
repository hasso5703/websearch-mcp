# SPDX-License-Identifier: AGPL-3.0-only
"""Governor: env clamping, deadline, busy, singleflight, caches."""

from __future__ import annotations

import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _support import clean_env  # noqa: E402

from websearch_mcp import governor as gov  # noqa: E402
from websearch_mcp.governor import _Governor, normalize_query_key  # noqa: E402


def make(**overrides):
    base = dict(
        budget_s=2.0,
        base_interval_s=0.0,
        penalty_step_s=1.0,
        penalty_cap_s=6.0,
        penalty_decay=0.8,
        max_inflight=2,
        cache_ttl_s=60.0,
        cache_max_entries=16,
        negative_ttl_s=60.0,
        degraded_ttl_s=60.0,
    )
    base.update(overrides)
    with clean_env():
        return _Governor(**base)


class EnvClampTest(unittest.TestCase):
    def test_defaults(self):
        with clean_env():
            g = _Governor()
        self.assertEqual(g.budget_s, 18.0)
        self.assertEqual(g._max_inflight, 2)
        self.assertEqual(g._penalty_decay, 0.8)
        self.assertEqual(g._negative_ttl_s, 90.0)
        self.assertEqual(g._degraded_ttl_s, 120.0)

    def test_nonfinite_and_garbage_rejected(self):
        with clean_env(
            WEBSEARCH_MCP_SEARCH_BUDGET_S="inf",
            WEBSEARCH_MCP_SEARCH_MIN_INTERVAL_S="nan",
            WEBSEARCH_MCP_SEARCH_MAX_INFLIGHT="lots",
        ):
            g = _Governor()
        self.assertEqual(g.budget_s, 18.0)
        self.assertEqual(g._base_interval_s, 0.3)
        self.assertEqual(g._max_inflight, 2)

    def test_ranges_clamped(self):
        with clean_env(
            WEBSEARCH_MCP_SEARCH_BUDGET_S="9999",
            WEBSEARCH_MCP_SEARCH_MAX_INFLIGHT="999",
            WEBSEARCH_MCP_SEARCH_PENALTY_DECAY="7",
            WEBSEARCH_MCP_SEARCH_CACHE_TTL_S="-5",
            WEBSEARCH_MCP_SEARCH_CACHE_MAX_ENTRIES="-1",
        ):
            g = _Governor()
        self.assertEqual(g.budget_s, 55.0)
        self.assertEqual(g._max_inflight, 16)
        self.assertEqual(g._penalty_decay, 1.0)
        self.assertEqual(g._cache_ttl_s, 0.0)
        self.assertEqual(g._cache_max_entries, 0)

    def test_new_prefix_wins_old_is_fallback(self):
        with clean_env(
            WEBSEARCH_MCP_SEARCH_BUDGET_S="3",
            UNSLOTH_MCP_SEARCH_BUDGET_S="9",
        ):
            self.assertEqual(_Governor().budget_s, 3.0)
        with clean_env(UNSLOTH_MCP_SEARCH_BUDGET_S="9"):
            self.assertEqual(_Governor().budget_s, 9.0)

    def test_cache_max_entries_zero_disables_without_crash(self):
        with clean_env(WEBSEARCH_MCP_SEARCH_CACHE_MAX_ENTRIES="0"):
            g = _Governor()
        g.cache_put("k", "v")
        self.assertIsNone(g.cache_get("k"))
        calls = []

        def runner():
            calls.append(1)
            return gov.OK, "result"

        self.assertEqual(g.run_search(runner, "q"), "result")
        self.assertEqual(g.run_search(runner, "q"), "result")
        self.assertEqual(len(calls), 2)  # nothing cached, nothing crashed


class CacheTest(unittest.TestCase):
    def test_ok_cached_and_key_normalized(self):
        g = make()
        calls = []

        def runner():
            calls.append(1)
            return gov.OK, "snippets"

        key = normalize_query_key("  Python   Docs ", 5)
        self.assertEqual(key, normalize_query_key("python docs", 5))
        self.assertEqual(g.run_search(runner, key), "snippets")
        self.assertEqual(
            g.run_search(runner, normalize_query_key("PYTHON DOCS", 5)), "snippets"
        )
        self.assertEqual(len(calls), 1)

    def test_cache_keys_are_hashed(self):
        g = make()
        g.cache_put(("doc", "https://example.com/secret-path", 16000), "text")
        for stored in g._cache:
            self.assertNotIn("example.com", stored)
            self.assertEqual(len(stored), 64)  # sha256 hex

    def test_negative_and_degraded_cached_error_not(self):
        for status, cached in (
            (gov.THROTTLED, True),
            (gov.EMPTY, True),
            (gov.DEGRADED, True),
            (gov.ERROR, False),
        ):
            g = make()
            calls = []

            def runner(status=status):
                calls.append(1)
                return status, f"outcome {status}"

            g.run_search(runner, "q")
            g.run_search(runner, "q")
            self.assertEqual(len(calls), 1 if cached else 2, status)

    def test_ttl_expiry_and_eviction(self):
        g = make(cache_ttl_s=0.15, cache_max_entries=2)
        g.cache_put("a", "1")
        time.sleep(0.2)
        self.assertIsNone(g.cache_get("a"))
        g.cache_put("a", "1", ttl_s=60)
        g.cache_put("b", "2", ttl_s=60)
        g.cache_put("c", "3", ttl_s=60)
        self.assertLessEqual(len(g._cache), 2)
        self.assertEqual(g.cache_get("c"), "3")


    def test_cache_bounded_in_bytes_with_lru_eviction(self):
        g = make(cache_max_bytes=100, cache_max_entries=100)
        g.cache_put("a", "x" * 60, ttl_s=60)
        g.cache_put("b", "y" * 60, ttl_s=60)  # evicts a (LRU) to fit bytes
        self.assertIsNone(g.cache_get("a"))
        self.assertEqual(g.cache_get("b"), "y" * 60)
        self.assertLessEqual(g._cache_bytes, 100)
        # A single entry larger than the byte cap is never cached.
        g.cache_put("huge", "z" * 101, ttl_s=60)
        self.assertIsNone(g.cache_get("huge"))
        # Byte accounting tracks replacement and expiry.
        g.cache_put("b", "y" * 10, ttl_s=60)
        self.assertEqual(g._cache_bytes, 10)

    def test_cache_max_bytes_zero_disables(self):
        with clean_env(WEBSEARCH_MCP_SEARCH_CACHE_MAX_BYTES="0"):
            g = _Governor()
        g.cache_put("k", "v")
        self.assertIsNone(g.cache_get("k"))


class DeadlineAndBusyTest(unittest.TestCase):
    def test_slow_worker_cut_at_budget_slot_held_until_worker_finishes(self):
        # Inverted post-review: releasing the abandoned worker's slot let
        # max_inflight=1 run 3 runners at once. The leader still returns
        # at the budget, but admission stays occupied until the worker
        # really ends.
        g = make(budget_s=0.3, max_inflight=1)
        started = time.monotonic()
        out = g.run_search(lambda: (time.sleep(1.2), (gov.OK, "late"))[1], "q")
        elapsed = time.monotonic() - started
        self.assertIn("too slowly", out)
        self.assertLess(elapsed, 1.0)
        self.assertEqual(g._inflight, 1)  # abandoned worker still holds it
        # A different query is shed, not run concurrently.
        out2 = g.run_search(lambda: (gov.OK, "second"), "other")
        self.assertIn("busy", out2)
        deadline = time.monotonic() + 3
        while g._inflight and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(g._inflight, 0)

    def test_abandoned_workers_never_exceed_max_inflight(self):
        g = make(budget_s=0.2, max_inflight=1)
        running = []
        peak = []
        lock = threading.Lock()

        def runner():
            with lock:
                running.append(1)
                peak.append(len(running))
            time.sleep(0.8)
            with lock:
                running.pop()
            return gov.OK, "late"

        for i in range(3):
            g.run_search(runner, f"q{i}")
        self.assertEqual(max(peak), 1)  # never 3 concurrent runners
        deadline = time.monotonic() + 3
        while g._inflight and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(g._inflight, 0)

    def test_follower_waits_for_abandoned_flight_without_relaunch(self):
        g = make(budget_s=0.4, max_inflight=1)
        calls = []

        def runner():
            calls.append(1)
            time.sleep(0.7)
            return gov.OK, "late result"

        leader_out = []
        leader = threading.Thread(
            target=lambda: leader_out.append(g.run_search(runner, "same")),
            daemon=True,
        )
        leader.start()
        time.sleep(0.5)  # leader abandoned at its budget; flight kept
        self.assertEqual(len(calls), 1)
        # Follower arriving after abandonment shares the flight: it gets
        # the real result within its own budget, no second sweep.
        out = g.run_search(runner, "same")
        self.assertEqual(out, "late result")
        self.assertEqual(len(calls), 1)
        leader.join(5)
        self.assertIn("too slowly", leader_out[0])

    def test_follower_of_abandoned_flight_times_out_without_relaunch(self):
        g = make(budget_s=0.3, max_inflight=1)
        calls = []

        def runner():
            calls.append(1)
            time.sleep(1.5)
            return gov.OK, "very late"

        leader = threading.Thread(
            target=lambda: g.run_search(runner, "same"), daemon=True
        )
        leader.start()
        time.sleep(0.4)  # leader abandoned; flight kept
        started = time.monotonic()
        out = g.run_search(runner, "same")
        self.assertIn("too slowly", out)  # follower's own clean timeout
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(len(calls), 1)  # never relaunched
        leader.join(5)

    def test_late_success_warms_cache(self):
        g = make(budget_s=0.2)
        out = g.run_search(lambda: (time.sleep(0.5), (gov.OK, "late"))[1], "q")
        self.assertIn("too slowly", out)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and g.cache_get("q") is None:
            time.sleep(0.05)
        self.assertEqual(g.cache_get("q"), "late")

    def test_deadline_includes_throttle_wait(self):
        g = make(budget_s=0.6)
        g._next_start = time.monotonic() + 0.45  # most of the budget is wait
        started = time.monotonic()
        out = g.run_search(lambda: (time.sleep(0.45), (gov.OK, "done"))[1], "q")
        elapsed = time.monotonic() - started
        self.assertIn("too slowly", out)
        self.assertLess(elapsed, 1.1)

    def test_wait_within_budget_succeeds(self):
        g = make(budget_s=2.0)
        g._next_start = time.monotonic() + 0.2
        started = time.monotonic()
        out = g.run_search(lambda: (gov.OK, "done"), "q")
        self.assertEqual(out, "done")
        self.assertGreaterEqual(time.monotonic() - started, 0.15)

    def test_long_wait_refused_busy_immediately(self):
        g = make()
        g._next_start = time.monotonic() + 30
        calls = []
        started = time.monotonic()
        out = g.run_search(lambda: calls.append(1) or (gov.OK, "x"), "q")
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertIn("busy", out)
        self.assertIn("Retry in about 30s", out)
        self.assertEqual(calls, [])

    def test_max_inflight_sheds_fast(self):
        g = make(max_inflight=1, budget_s=5.0)
        release = threading.Event()
        leader = threading.Thread(
            target=lambda: g.run_search(
                lambda: (release.wait(5), (gov.OK, "leader"))[1], "first"
            ),
            daemon=True,
        )
        leader.start()
        deadline = time.monotonic() + 2
        while g._inflight < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        started = time.monotonic()
        out = g.run_search(lambda: (gov.OK, "second"), "second")
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertIn("busy", out)
        release.set()
        leader.join(5)
        self.assertEqual(g._inflight, 0)


class SingleflightTest(unittest.TestCase):
    def test_identical_concurrent_searches_coalesce(self):
        g = make(budget_s=5.0)
        calls = []
        lock = threading.Lock()

        def runner():
            with lock:
                calls.append(1)
            time.sleep(0.3)
            return gov.OK, "shared"

        results = []
        threads = [
            threading.Thread(
                target=lambda: results.append(g.run_search(runner, "same")),
                daemon=True,
            )
            for _ in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        self.assertEqual(len(calls), 1)
        self.assertEqual(results, ["shared"] * 5)

    def test_coalesce_follower_timeout_and_leader_error(self):
        g = make()
        release = threading.Event()
        leader = threading.Thread(
            target=lambda: g.coalesce(
                "k", lambda: (release.wait(5), "v")[1], timeout_s=5
            ),
            daemon=True,
        )
        leader.start()
        time.sleep(0.1)
        result, completed = g.coalesce("k", lambda: "other", timeout_s=0.1)
        self.assertEqual((result, completed), (None, False))
        release.set()
        leader.join(5)

        def boom():
            raise RuntimeError("nope")

        with self.assertRaises(RuntimeError):
            g.coalesce("k2", boom, timeout_s=1)
        # Flight cleared: a fresh call can lead again.
        self.assertEqual(g.coalesce("k2", lambda: "ok", timeout_s=1), ("ok", True))


class PenaltyTest(unittest.TestCase):
    def test_outcomes_move_penalty(self):
        g = make()
        g._note_outcome(gov.THROTTLED)
        self.assertEqual(g._penalty, 1.0)
        # EMPTY is a genuine no-results answer now, not a congestion
        # signal: it must not raise the penalty.
        g._note_outcome(gov.EMPTY)
        self.assertAlmostEqual(g._penalty, 1.0, delta=0.01)
        g._note_outcome(gov.DEGRADED)
        self.assertAlmostEqual(g._penalty, 1.5, delta=0.01)
        g._note_outcome(gov.OK)
        self.assertAlmostEqual(g._penalty, 1.2, delta=0.01)
        g._note_outcome(gov.ERROR)
        self.assertAlmostEqual(g._penalty, 1.2, delta=0.01)

    def test_penalty_capped_and_decays_with_time(self):
        g = make(penalty_step_s=10.0)
        g._note_outcome(gov.THROTTLED)
        self.assertEqual(g._penalty, 6.0)  # cap
        g._penalty_at = time.monotonic() - 60  # one half-life ago
        with g._lock:
            decayed = g._decayed_penalty_locked(time.monotonic())
        self.assertAlmostEqual(decayed, 3.0, delta=0.1)

    def test_spacing_jittered(self):
        for _ in range(20):
            g = make(base_interval_s=1.0)
            start_at, wait = g._reserve_slot()
            self.assertIsNotNone(start_at)
            interval = g._next_start - start_at
            self.assertGreaterEqual(interval, 0.8)
            self.assertLessEqual(interval, 1.2)


if __name__ == "__main__":
    unittest.main()
