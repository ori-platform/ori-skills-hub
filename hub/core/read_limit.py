# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

"""The per-client rate bound on skills-hub-api/v1's public reads.

skills-hub-api/v1 *Bounds*: the Hub bounds per-client rate and answers
overload with an explicit 429 or 503. A client is its peer address, which the
Hub sees directly because it terminates TLS itself: an IPv4 address, or the
/64 that holds an IPv6 address, the prefix one end site is given. Each client
has one fixed window of ``window_seconds`` holding at most
``reads_per_window`` reads.

The table of windows holds at most ``max_clients`` entries. When it is full of
windows that have not ended, a client without one is answered 503 rather than
admitted, so a flood of addresses cannot grow memory without bound.

The windows live in one process. Each process the Hub runs counts on its own,
so a client may make ``reads_per_window`` reads in each.
"""

from __future__ import annotations

import ipaddress
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True, slots=True)
class Admitted:
    kind: Literal["admitted"] = "admitted"


@dataclass(frozen=True, slots=True)
class Refused:
    """A read refused: ``rate_limited`` for a client over its budget,
    ``unavailable`` when the table has no room for a new client."""

    error: Literal["rate_limited", "unavailable"]
    retry_after_seconds: int


Decision = Admitted | Refused

DEFAULT_READS_PER_WINDOW = 300
DEFAULT_WINDOW_SECONDS = 60
DEFAULT_MAX_CLIENTS = 10_000


def client_key(host: str) -> str:
    """The client a peer address counts as: an IPv4 address as it is, an
    IPv4-mapped IPv6 address as its IPv4 address, any other IPv6 address as
    its /64. A host that is not an address counts as itself."""

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.IPv6Network((address, 64), strict=False))
    return str(address)


@dataclass(slots=True)
class _Window:
    started: float
    reads: int


class ReadLimiter:
    def __init__(
        self,
        *,
        reads_per_window: int,
        window_seconds: int,
        max_clients: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if reads_per_window < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("read limits must be positive")
        self._reads_per_window = reads_per_window
        self._window_seconds = window_seconds
        self._max_clients = max_clients
        self._clock = clock
        self._windows: dict[str, _Window] = {}

    def admit(self, client: str) -> Decision:
        now = self._clock()
        self._drop_ended(now)
        window = self._windows.get(client)
        if window is None:
            if len(self._windows) >= self._max_clients:
                oldest = next(iter(self._windows.values()))
                return Refused("unavailable", self._seconds_until_end(oldest, now))
            self._windows[client] = _Window(started=now, reads=1)
            return Admitted()
        if window.reads >= self._reads_per_window:
            return Refused("rate_limited", self._seconds_until_end(window, now))
        window.reads += 1
        return Admitted()

    def _drop_ended(self, now: float) -> None:
        # Windows enter the table in the order they start, so the ended ones
        # are always at its front.
        while self._windows:
            client, window = next(iter(self._windows.items()))
            if now - window.started < self._window_seconds:
                return
            del self._windows[client]

    def _seconds_until_end(self, window: _Window, now: float) -> int:
        return max(1, math.ceil(window.started + self._window_seconds - now))
