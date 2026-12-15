# SPDX-License-Identifier: AGPL-3.0-only
"""Multi-engine search orchestration: hedging + per-engine circuit breaker.

Kept separate from ``web.py`` (which mirrors upstream ddgs glue) so the
scheduling logic is testable offline with fake engines. ``web.py`` supplies
a ``run_engine(name, timeout_s)`` callable returning
``(results, error_kind, http_status)`` where results are already usable
(dicts with an ``href``) and error_kind is one of None / "empty" /
"throttled" / "timeout" / "error".

Scheduling: engines run one backend at a time (never a ddgs multi-backend
sweep, whose slowest engine used to eat the whole budget). The primary
starts immediately; further engines hedge in at 1.2s / 2.5s / 4s / 5.5s
while usable non-Wikipedia results stay below the minimum (the delay
applies even when an engine finishes empty at once, so a rate-limited
primary cannot turn into a burst across every engine). Five results accept at
once; three accept after a short grace period. The ensemble deadline is
hard: late engines are abandoned (their breaker outcome is still recorded
when they eventually finish).
"""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Callable

# Outcome kinds reported by run_engine / recorded in the breaker.
OK = "ok"
EMPTY = "empty"
THROTTLED = "throttled"
TIMEOUT = "timeout"
ERROR = "error"

_HEDGE_DELAYS_S = (1.2, 2.5, 4.0, 5.5)
_ACCEPT_RESULTS = 5
_MIN_RESULTS = 3
_GRACE_S = 0.8

# Breaker cooldowns (seconds).
_STATUS_COOLDOWN_S = 600.0  # 429/403/202, tripling per repeat, capped
_STATUS_COOLDOWN_CAP_S = 7200.0
_TIMEOUT_COOLDOWN_S = 120.0
_EMPTY_COOLDOWN_S = 300.0
_EMPTY_STREAK_LIMIT = 3
_THROTTLE_STATUSES = frozenset({202, 403, 429})


class CircuitBreaker:
    """Per-engine breaker: open after throttle signals, half-open probe after.

    A 429/403/202 opens for 10 minutes, tripling on each repeat failure up
    to 2 hours; a timeout opens for 2 minutes; three consecutive empty
    sweeps open for 5 minutes. After the cooldown exactly one probe call
    is allowed (half-open); success closes and resets, failure reopens.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # name -> [open_until, status_cooldown_level, empty_streak, probe_out]
        self._state: dict[str, list] = {}

    def _entry(self, name: str) -> list:
        return self._state.setdefault(name, [0.0, 0, 0, False])

    def try_acquire(self, name: str, now: float | None = None) -> bool:
        """Whether a call to ``name`` may start now (claims the probe slot)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            entry = self._entry(name)
            if now < entry[0]:
                return False
            if entry[0] and entry[3]:
                return False  # half-open probe already out
            if entry[0]:
                entry[3] = True  # this call is the probe
            return True

    def record(
        self,
        name: str,
        kind: str,
        status: int | None = None,
        now: float | None = None,
    ) -> None:
        now = time.monotonic() if now is None else now
        with self._lock:
            entry = self._entry(name)
            was_probe = entry[3]
            entry[3] = False
            if kind == OK:
                entry[0], entry[1], entry[2] = 0.0, 0, 0
                return
            if status in _THROTTLE_STATUSES or kind == THROTTLED:
                cooldown = min(
                    _STATUS_COOLDOWN_CAP_S,
                    _STATUS_COOLDOWN_S * (3**entry[1]),
                )
                entry[1] += 1
                entry[0] = now + cooldown
                entry[2] = 0
                return
            if kind == TIMEOUT:
                entry[0] = now + _TIMEOUT_COOLDOWN_S
                return
            if kind == EMPTY:
                entry[2] += 1
                if was_probe or entry[2] >= _EMPTY_STREAK_LIMIT:
                    entry[0] = now + _EMPTY_COOLDOWN_S
                    entry[2] = 0
                return
            # ERROR: no cooldown; a failed probe simply reopens briefly.
            if was_probe:
                entry[0] = now + _TIMEOUT_COOLDOWN_S

    def snapshot(self, name: str) -> dict:
        with self._lock:
            entry = self._entry(name)
            return {
                "open_until": entry[0],
                "level": entry[1],
                "empty_streak": entry[2],
                "probe_out": entry[3],
            }


# Process-wide breaker shared by every search in this server session.
ENGINE_BREAKER = CircuitBreaker()


def orchestrate(
    candidates: list[str],
    run_engine: Callable[[str, float], tuple[list, str | None, int | None]],
    *,
    deadline: float,
    engine_timeout_s: float,
    is_wikipedia: Callable[[dict], bool],
    breaker: CircuitBreaker | None = None,
    debug_log: Callable[[str], None] | None = None,
    hedge_delays: tuple[float, ...] = _HEDGE_DELAYS_S,
    accept_results: int = _ACCEPT_RESULTS,
    min_results: int = _MIN_RESULTS,
    grace_s: float = _GRACE_S,
) -> tuple[list, list[str], int]:
    """Run engines with hedging until enough results or the deadline.

    Returns ``(results, error_kinds, engines_tried)``. Results are deduped
    by href in arrival order; ranking/slicing is the caller's job.
    """
    breaker = ENGINE_BREAKER if breaker is None else breaker
    start = time.monotonic()
    results: list = []
    seen: set = set()
    error_kinds: list[str] = []
    tried = 0
    next_index = 0
    launched = 0
    reached_min_at: float | None = None

    def non_wiki_count() -> int:
        return sum(1 for r in results if not is_wikipedia(r))

    executor = ThreadPoolExecutor(
        max_workers=max(1, len(candidates)), thread_name_prefix="websearch-engine"
    )
    futures: dict = {}

    def launch_next() -> bool:
        nonlocal next_index, launched, tried
        while next_index < len(candidates):
            name = candidates[next_index]
            next_index += 1
            if not breaker.try_acquire(name):
                if debug_log:
                    debug_log(f"engine={name} skipped (circuit open)")
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            timeout_s = max(0.1, min(engine_timeout_s, remaining))
            launched_at = time.monotonic()
            future = executor.submit(run_engine, name, timeout_s)
            futures[future] = name
            launched += 1
            tried += 1

            def _record(fut, name=name, launched_at=launched_at):
                try:
                    found, kind, status = fut.result()
                except BaseException:  # noqa: BLE001 - breaker bookkeeping only
                    found, kind, status = [], ERROR, None
                outcome = OK if found else (kind or EMPTY)
                breaker.record(name, outcome, status)
                if debug_log:
                    debug_log(
                        f"engine={name} status={status} outcome={outcome} "
                        f"results={len(found or [])} "
                        f"elapsed={time.monotonic() - launched_at:.2f}s"
                    )

            future.add_done_callback(_record)
            return True
        return False

    try:
        launch_next()
        while True:
            if non_wiki_count() >= accept_results:
                break
            now = time.monotonic()
            if now >= deadline:
                break
            if reached_min_at is not None and now - reached_min_at >= grace_s:
                break
            if not futures:
                if next_index >= len(candidates) or non_wiki_count() >= min_results:
                    break
                # Nothing running but results are short: the next engine
                # still waits for its hedge delay, so an instantly-empty
                # primary does not turn into a burst across every engine.
                delay = hedge_delays[min(max(launched - 1, 0), len(hedge_delays) - 1)]
                wait_s = min(deadline, start + delay) - now
                if wait_s > 0:
                    time.sleep(wait_s)
                if time.monotonic() >= deadline:
                    break
                launch_next()
                continue
            # Next moment something may change: hedge time, grace expiry,
            # or the deadline; poll briefly regardless for completions.
            wake = deadline
            if next_index < len(candidates) and launched >= 1:
                delay = hedge_delays[min(launched - 1, len(hedge_delays) - 1)]
                wake = min(wake, start + delay)
            if reached_min_at is not None:
                wake = min(wake, reached_min_at + grace_s)
            done, _ = wait(futures, timeout=max(0.01, min(0.25, wake - now)))
            for future in done:
                futures.pop(future, None)
                try:
                    found, kind, _status = future.result()
                except BaseException:  # noqa: BLE001 - classified as error
                    found, kind = [], ERROR
                if kind:
                    error_kinds.append(kind)
                for result in found or []:
                    href = result.get("href")
                    if href not in seen:
                        seen.add(href)
                        results.append(result)
            if reached_min_at is None and non_wiki_count() >= min_results:
                reached_min_at = time.monotonic()
            if non_wiki_count() >= accept_results:
                break
            if reached_min_at is not None and time.monotonic() - reached_min_at >= grace_s:
                break
            # Hedge: launch the next engine when its delay has passed and
            # results are still short.
            now = time.monotonic()
            if next_index < len(candidates) and non_wiki_count() < min_results:
                delay = hedge_delays[min(max(launched - 1, 0), len(hedge_delays) - 1)]
                if now >= start + delay:
                    launch_next()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    return results, error_kinds, tried
