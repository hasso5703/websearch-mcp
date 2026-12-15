# SPDX-License-Identifier: AGPL-3.0-only

"""Adaptive throttle, short-lived cache, and a hard per-call time budget that
sit between the MCP tool and `ddgs`.

Why this exists: `ddgs` fans each query across several engines with a per-engine
timeout, not a global one. Under a burst of agent searches the engines start
rate limiting this machine (slow or empty sweeps), a single call then walks
several slow engines back to back, and the total blows past the MCP client's
request timeout. The client reports that as an opaque `-32001 Request timed out`
with no hint that the cause was throttling.

This governor fixes both ends of that:
- A hard global budget per call (a worker thread joined with a deadline that
  includes the throttle wait) means the tool always returns well before the
  client's timeout, with an actionable message instead of `-32001`. A wait
  longer than 5s is refused immediately as busy, with the delay named.
- An additive-increase / multiplicative-decrease throttle spaces calls out only
  as much as the engines demand: near-zero delay when sweeps succeed, growing
  automatically when they come back throttled, then relaxing as calls recover.
  The penalty also decays with time (60s half-life) so an idle server does not
  keep punishing the first search of a new burst.
- A short TTL cache serves repeated queries and refetched URLs for free, which
  is where measured redundancy actually is (repeated `url` reads). Throttled,
  empty and degraded outcomes are cached briefly too, so a burst against
  rate-limited engines does not re-hammer them. Cache keys are stored hashed:
  a URL or query never sits in memory as a readable key.
- Identical concurrent searches are coalesced (singleflight): one leader runs,
  followers share its result instead of spending engine quota twice. A worker
  abandoned at the budget keeps both its admission slot and its flight until
  it really finishes, so abandonment can never multiply concurrent runners
  past ``max_inflight`` or let a follower relaunch the same sweep.

Everything here is standalone glue. Configuration is read once at construction
from ``WEBSEARCH_MCP_*`` (falling back to ``UNSLOTH_MCP_*``) and clamped to
sane ranges; non-finite values are rejected.
"""

from __future__ import annotations

import hashlib
import random
import threading
import time
from collections import OrderedDict
from typing import Callable

from ._env import env_float, env_int

# Search outcome the runner reports back, so the governor can both cache the
# good ones and read the engines' congestion signal from the bad ones.
OK = "ok"
EMPTY = "empty"
THROTTLED = "throttled"
ERROR = "error"
# Served but incomplete (e.g. Wikipedia-only): cached briefly, mild penalty.
DEGRADED = "degraded"

# A throttle wait beyond this is refused at once rather than queued.
_MAX_WAIT_S = 5.0
# Penalty half-life: congestion evidence this old counts half.
_PENALTY_HALF_LIFE_S = 60.0

_BUDGET_MESSAGE = (
    "Search failed: the search engines are responding too slowly (likely rate "
    "limiting this machine). Wait a moment before searching again, space your "
    'searches out, or read a known page directly with {"url": "<URL>"}.'
)


def _busy_message(delay_s: float | None = None) -> str:
    if delay_s is not None and delay_s > 0.5:
        return (
            "Search is busy: searches are being spaced out because the engines "
            f"are rate limiting this machine. Retry in about {delay_s:.0f}s, run "
            'one search at a time, or read a known page directly with {"url": "<URL>"}.'
        )
    return (
        "Search is busy: too many searches are running at once on this machine. "
        "Wait a few seconds and retry, run one search at a time, or read a known "
        'page directly with {"url": "<URL>"}.'
    )


def _hash_key(key: object) -> str:
    return hashlib.sha256(repr(key).encode("utf-8", "surrogatepass")).hexdigest()


def normalize_query_key(
    query: str,
    max_results: int,
    region: str = "",
    safesearch: str = "",
    proxy: str = "",
) -> tuple:
    """Cache key for a search: case and whitespace differences are one query.

    Region/safesearch/proxy are part of the key: the same words answered
    for another region (or through another egress) are a different result
    set and must not be served from this one's cache entry.
    """
    return (
        "query",
        " ".join(query.casefold().split()),
        max_results,
        region.strip().lower(),
        safesearch.strip().lower(),
        proxy,
    )


class _Flight:
    """One in-progress singleflight call; followers wait on ``done``.

    ``deferred`` marks a leader that returned at its budget while its
    worker is still running: the flight then stays registered until the
    worker calls ``complete`` with the real result, so followers arriving
    meanwhile wait for that result (or their own timeout) instead of
    launching a duplicate sweep.
    """

    __slots__ = ("done", "result", "deferred", "complete")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: str | None = None
        self.deferred = False
        self.complete: Callable[[str], None] | None = None


class _Governor:
    """Process-wide throttle, cache, and budget shared by every search call.

    One instance lives for the lifetime of the stdio server, so its penalty
    state tracks the engines' mood across the whole session. Keyword
    arguments override the environment (tests use them to avoid reloads).
    """

    def __init__(self, **overrides: float) -> None:
        def cfg(name: str, value: float) -> float:
            return overrides.get(name, value)

        # Hard ceiling on a single search, throttle wait included, kept
        # comfortably under the common 60s MCP request timeout.
        self._budget_s = cfg(
            "budget_s", env_float(18.0, "SEARCH_BUDGET_S", lo=1.0, hi=55.0)
        )
        # Delay floor between search starts when everything is healthy.
        self._base_interval_s = cfg(
            "base_interval_s",
            env_float(0.3, "SEARCH_MIN_INTERVAL_S", lo=0.0, hi=5.0),
        )
        # Extra spacing added on each throttle signal, and the cap it climbs to.
        self._penalty_step_s = cfg(
            "penalty_step_s", env_float(1.5, "SEARCH_PENALTY_STEP_S", lo=0.0, hi=10.0)
        )
        self._penalty_cap_s = cfg(
            "penalty_cap_s", env_float(6.0, "SEARCH_PENALTY_CAP_S", lo=0.0, hi=30.0)
        )
        # How much of the penalty a clean success sheds (multiplicative decrease).
        self._penalty_decay = cfg(
            "penalty_decay", env_float(0.8, "SEARCH_PENALTY_DECAY", lo=0.0, hi=1.0)
        )
        # Concurrent in-flight searches past which new ones are refused fast
        # rather than queued into the client timeout.
        self._max_inflight = int(
            cfg("max_inflight", env_int(2, "SEARCH_MAX_INFLIGHT", lo=1, hi=16))
        )
        # Result cache lifetime. Search snippets and page text both age slowly.
        # A TTL of 0 or CACHE_MAX_ENTRIES=0 disables the cache (never a crash).
        self._cache_ttl_s = cfg(
            "cache_ttl_s", env_float(600.0, "SEARCH_CACHE_TTL_S", lo=0.0, hi=86400.0)
        )
        self._cache_max_entries = int(
            cfg(
                "cache_max_entries",
                env_int(512, "SEARCH_CACHE_MAX_ENTRIES", lo=0, hi=10000),
            )
        )
        # Byte bound as well as entry bound: one cached document can hold
        # ~1 MB of text, so an entry count alone does not bound memory.
        # 0 disables caching, like CACHE_MAX_ENTRIES=0.
        self._cache_max_bytes = int(
            cfg(
                "cache_max_bytes",
                env_int(
                    32 * 1024 * 1024,
                    "SEARCH_CACHE_MAX_BYTES",
                    lo=0,
                    hi=1024 * 1024 * 1024,
                ),
            )
        )
        # Negative caching: throttled/empty sweeps and degraded answers.
        self._negative_ttl_s = cfg(
            "negative_ttl_s",
            env_float(90.0, "SEARCH_NEGATIVE_CACHE_TTL_S", lo=0.0, hi=3600.0),
        )
        self._degraded_ttl_s = cfg(
            "degraded_ttl_s",
            env_float(120.0, "SEARCH_DEGRADED_CACHE_TTL_S", lo=0.0, hi=3600.0),
        )

        self._lock = threading.Lock()
        # hashed key -> (expiry, text, size_bytes), least-recently-used first
        self._cache: OrderedDict[str, tuple[float, str, int]] = OrderedDict()
        self._cache_bytes = 0
        self._flights: dict[str, _Flight] = {}
        self._inflight = 0
        # Monotonic time before which the next search start must wait.
        self._next_start = 0.0
        self._penalty = 0.0
        self._penalty_at = time.monotonic()

    @property
    def budget_s(self) -> float:
        """Hard per-search budget, so callers can cap their own deadline to it."""
        return self._budget_s

    @property
    def cache_ttl_s(self) -> float:
        return self._cache_ttl_s

    @property
    def negative_ttl_s(self) -> float:
        return self._negative_ttl_s

    @property
    def degraded_ttl_s(self) -> float:
        return self._degraded_ttl_s

    # -- cache -----------------------------------------------------------

    def _cache_drop_locked(self, hashed: str) -> None:
        hit = self._cache.pop(hashed, None)
        if hit is not None:
            self._cache_bytes -= hit[2]

    def cache_get(self, key: object) -> str | None:
        if self._cache_max_entries <= 0 or self._cache_max_bytes <= 0:
            return None
        hashed = _hash_key(key)
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(hashed)
            if hit is None:
                return None
            expiry, text, _size = hit
            if expiry <= now:
                self._cache_drop_locked(hashed)
                return None
            self._cache.move_to_end(hashed)
            return text

    def cache_put(self, key: object, text: str, ttl_s: float | None = None) -> None:
        ttl = self._cache_ttl_s if ttl_s is None else ttl_s
        if ttl <= 0 or self._cache_max_entries <= 0 or self._cache_max_bytes <= 0:
            return
        size = len(text.encode("utf-8", "surrogatepass"))
        if size > self._cache_max_bytes:
            return  # one entry may not evict the whole cache / exceed the cap
        hashed = _hash_key(key)
        now = time.monotonic()
        with self._lock:
            self._cache_drop_locked(hashed)
            # Evict expired first, then least-recently-used, until both the
            # entry cap and the byte cap admit the new entry.
            for dead in [k for k, (exp, _t, _s) in self._cache.items() if exp <= now]:
                self._cache_drop_locked(dead)
            while self._cache and (
                len(self._cache) >= self._cache_max_entries
                or self._cache_bytes + size > self._cache_max_bytes
            ):
                self._cache_drop_locked(next(iter(self._cache)))
            if len(self._cache) < self._cache_max_entries:
                self._cache[hashed] = (now + ttl, text, size)
                self._cache_bytes += size

    # -- singleflight ------------------------------------------------------

    def coalesce(
        self,
        key: object,
        fn: Callable,
        timeout_s: float,
        *,
        flight_aware: bool = False,
    ) -> tuple[str | None, bool]:
        """Run ``fn`` once per key among concurrent callers.

        Returns ``(result, True)`` for the leader and for followers that got
        the leader's result in time, ``(None, False)`` for a follower whose
        wait ran out. Leader exceptions propagate to the leader only;
        followers then get ``(None, False)`` and may retry on their own.

        With ``flight_aware``, ``fn`` receives the flight: it may set
        ``flight.deferred`` and return its own (budget) answer while a
        worker keeps running; the flight then stays registered until the
        worker calls ``flight.complete(result)``.
        """
        hashed = _hash_key(key)
        with self._lock:
            flight = self._flights.get(hashed)
            if flight is None:
                flight = _Flight()
                self._flights[hashed] = flight
                leader = True
            else:
                leader = False
        if not leader:
            if flight.done.wait(max(0.0, timeout_s)) and flight.result is not None:
                return flight.result, True
            return None, False

        def complete(result: str | None) -> None:
            with self._lock:
                if self._flights.get(hashed) is flight:
                    self._flights.pop(hashed, None)
                if flight.result is None:
                    flight.result = result
            flight.done.set()

        flight.complete = complete
        try:
            result = fn(flight) if flight_aware else fn()
        except BaseException:
            if not flight.deferred:
                complete(None)  # followers get (None, False), may retry
            raise
        if flight.deferred:
            # The worker owns completion now; the leader's own answer is
            # not the flight result followers are waiting for.
            return result, True
        complete(result)
        return result, True

    # -- admission and throttle -----------------------------------------

    def _decayed_penalty_locked(self, now: float) -> float:
        elapsed = max(0.0, now - self._penalty_at)
        if elapsed and self._penalty:
            self._penalty *= 0.5 ** (elapsed / _PENALTY_HALF_LIFE_S)
            if self._penalty < 0.01:
                self._penalty = 0.0
        self._penalty_at = now
        return self._penalty

    def _reserve_slot(self) -> tuple[float | None, float]:
        """Claim an in-flight slot and the next throttled start time.

        Returns ``(start_at, wait_s)``; ``start_at`` is None when the call is
        shed (too many in flight, or the throttle wait exceeds the cap) and
        ``wait_s`` then names the delay to report. A shed call commits
        nothing, so it cannot push later calls further out.
        """
        with self._lock:
            now = time.monotonic()
            if self._inflight >= self._max_inflight:
                return None, 0.0
            penalty = self._decayed_penalty_locked(now)
            start_at = max(now, self._next_start)
            wait = start_at - now
            if wait > _MAX_WAIT_S:
                return None, wait
            # Jittered spacing so parallel clients do not resynchronize.
            interval = (self._base_interval_s + penalty) * random.uniform(0.8, 1.2)
            self._next_start = start_at + interval
            self._inflight += 1
            return start_at, wait

    def _note_outcome(self, status: str) -> None:
        """Move the throttle penalty on the engines' response. A throttled or
        budget-killed sweep raises it (additive, capped); a clean success
        decays it; a degraded (Wikipedia-only) answer nudges it up gently.
        EMPTY is a genuine no-results answer (throttling is classified from
        HTTP status signals, not from emptiness alone), so it does not
        punish the next search."""
        with self._lock:
            self._decayed_penalty_locked(time.monotonic())
            if status in (THROTTLED, DEGRADED):
                bump = (
                    self._penalty_step_s
                    if status == THROTTLED
                    else self._penalty_step_s / 2
                )
                self._penalty = min(self._penalty_cap_s, self._penalty + bump)
            elif status == OK:
                self._penalty *= self._penalty_decay
                if self._penalty < 0.05:
                    self._penalty = 0.0
            # EMPTY/ERROR leave the penalty untouched: not congestion.

    # -- the one entry point --------------------------------------------

    def run_search(self, runner: Callable[[], tuple[str, str]], cache_key: object) -> str:
        """Run a governed search.

        `runner` performs the raw engine sweep and returns `(status, text)`
        where status is one of OK / EMPTY / THROTTLED / DEGRADED / ERROR.
        Returns the text to hand back to the caller, substituting a busy or
        budget message when the call is shed or runs past the hard budget
        (throttle wait included). Identical concurrent calls share one run.
        """
        cached = self.cache_get(cache_key)
        if cached is not None:
            return cached
        result, completed = self.coalesce(
            ("search", cache_key),
            lambda flight: self._run_search_leader(runner, cache_key, flight),
            timeout_s=self._budget_s,
            flight_aware=True,
        )
        if completed and result is not None:
            return result
        # The leader is still running past our budget, or it failed: shed
        # with the budget message rather than starting a duplicate sweep.
        return _BUDGET_MESSAGE

    def _run_search_leader(
        self, runner: Callable[[], tuple[str, str]], cache_key: object, flight: _Flight
    ) -> str:
        # A previous flight may have filled the cache while we queued.
        cached = self.cache_get(cache_key)
        if cached is not None:
            return cached

        deadline = time.monotonic() + self._budget_s
        start_at, wait = self._reserve_slot()
        if start_at is None:
            return _busy_message(wait)

        # Shared leader/worker state, mutated only under state_lock so the
        # abandon decision and the worker's finish cannot race: exactly one
        # of them notes the outcome, and a deferred flight always completes.
        state_lock = threading.Lock()
        state: dict = {"abandoned": False, "finished": False, "text": None}
        worker_done = threading.Event()

        def worker() -> None:
            try:
                try:
                    status, text = runner()
                except BaseException:  # noqa: BLE001 - classified, never raised
                    # No exception text: it can quote engine URLs or credentials.
                    status, text = ERROR, "Search failed: unexpected error."
                with state_lock:
                    state["finished"] = True
                    state["text"] = text
                    abandoned = state["abandoned"]
                if not abandoned:
                    self._note_outcome(status)
                # A late result still warms the cache for the next caller,
                # even though the leader already got the budget message.
                if status == OK:
                    self.cache_put(cache_key, text)
                elif status in (EMPTY, THROTTLED):
                    self.cache_put(cache_key, text, ttl_s=self._negative_ttl_s)
                elif status == DEGRADED:
                    self.cache_put(cache_key, text, ttl_s=self._degraded_ttl_s)
            finally:
                # The slot is released here and only here: a worker abandoned
                # at the budget keeps holding admission until it really
                # finishes, so max_inflight bounds real concurrent runners.
                with self._lock:
                    if self._inflight > 0:
                        self._inflight -= 1
                with state_lock:
                    abandoned = state["abandoned"]
                    text = state["text"]
                worker_done.set()
                if abandoned and flight.complete is not None:
                    flight.complete(text)

        try:
            wait = start_at - time.monotonic()
            if wait > 0:
                time.sleep(min(wait, max(0.0, deadline - time.monotonic())))
            thread = threading.Thread(target=worker, name="ddgs-search", daemon=True)
            thread.start()
        except BaseException:
            # The worker never started, so there is no worker to release
            # the slot; returning it here is the only non-leaking option.
            with self._lock:
                if self._inflight > 0:
                    self._inflight -= 1
            raise

        if worker_done.wait(max(0.0, deadline - time.monotonic())):
            return state["text"]

        with state_lock:
            if state["finished"]:
                # Finished in the same instant the budget ran out; the
                # worker releases the slot and completes the flight via
                # coalesce (not deferred), so just hand back its text.
                text = state["text"]
                finished = True
            else:
                # Abandon the worker but keep its slot and its flight: the
                # stall counts as a throttle signal, followers keep waiting
                # for the real result instead of relaunching, and new
                # searches see the slot as occupied until the worker ends.
                state["abandoned"] = True
                flight.deferred = True
                finished = False
                text = None
        if finished:
            worker_done.wait(1.0)
            return text
        self._note_outcome(THROTTLED)
        return _BUDGET_MESSAGE


# Module-level singleton; import and use directly from web.py.
governor = _Governor()
