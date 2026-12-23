# Copyright 2026 Ori Nexus Systems LTD
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import pytest

from hub.core.read_limit import Admitted, ReadLimiter, Refused, client_key


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _limiter(clock: _Clock, *, reads: int = 2, clients: int = 3) -> ReadLimiter:
    return ReadLimiter(
        reads_per_window=reads, window_seconds=60, max_clients=clients, clock=clock
    )


def test_a_client_gets_its_budget_then_429_until_its_window_ends() -> None:
    clock = _Clock()
    limiter = _limiter(clock)
    assert limiter.admit("a") == Admitted()
    clock.now += 10
    assert limiter.admit("a") == Admitted()
    clock.now += 0.5
    assert limiter.admit("a") == Refused("rate_limited", 50)
    clock.now += 49.4
    assert limiter.admit("a") == Refused("rate_limited", 1)
    clock.now += 0.1
    # The window started at 1000 has ended at 1060.
    assert limiter.admit("a") == Admitted()


def test_clients_are_counted_apart() -> None:
    clock = _Clock()
    limiter = _limiter(clock, reads=1)
    assert limiter.admit("a") == Admitted()
    assert limiter.admit("b") == Admitted()
    assert limiter.admit("a") == Refused("rate_limited", 60)
    assert limiter.admit("b") == Refused("rate_limited", 60)


def test_a_full_table_refuses_a_new_client_until_the_oldest_window_ends() -> None:
    clock = _Clock()
    limiter = _limiter(clock, clients=2)
    assert limiter.admit("a") == Admitted()
    clock.now += 20
    assert limiter.admit("b") == Admitted()
    clock.now += 5
    assert limiter.admit("c") == Refused("unavailable", 35)
    # Clients already tracked keep their budgets.
    assert limiter.admit("b") == Admitted()
    clock.now += 35
    # a's window has ended, so c takes its place.
    assert limiter.admit("c") == Admitted()
    assert limiter.admit("d") == Refused("unavailable", 20)


def test_a_refused_new_client_takes_no_place_in_the_table() -> None:
    clock = _Clock()
    limiter = _limiter(clock, clients=1)
    assert limiter.admit("a") == Admitted()
    for client in ("b", "c", "d"):
        assert limiter.admit(client) == Refused("unavailable", 60)
    clock.now += 60
    assert limiter.admit("d") == Admitted()


@pytest.mark.parametrize(
    ("reads", "window", "clients", "concurrent"),
    [(0, 60, 1, 1), (1, 0, 1, 1), (1, 60, 0, 1), (1, 60, 1, 0)],
)
def test_limits_must_be_positive(
    reads: int, window: int, clients: int, concurrent: int
) -> None:
    with pytest.raises(ValueError, match="positive"):
        ReadLimiter(
            reads_per_window=reads,
            window_seconds=window,
            max_clients=clients,
            max_concurrent=concurrent,
        )


def test_concurrent_slots_are_bounded_and_given_back() -> None:
    limiter = ReadLimiter(
        reads_per_window=1, window_seconds=60, max_clients=1, max_concurrent=2
    )
    assert limiter.enter() and limiter.enter()
    assert not limiter.enter()
    limiter.leave()
    assert limiter.enter()


@pytest.mark.parametrize(
    ("host", "key"),
    [
        ("192.0.2.7", "192.0.2.7"),
        ("::ffff:192.0.2.7", "192.0.2.7"),
        ("2001:db8::1", "2001:db8::/64"),
        ("2001:DB8:0:0:ffff::9", "2001:db8::/64"),
        ("2001:db8:0:1::1", "2001:db8:0:1::/64"),
        ("::1", "::/64"),
        ("testclient", "testclient"),
    ],
)
def test_client_key(host: str, key: str) -> None:
    assert client_key(host) == key
