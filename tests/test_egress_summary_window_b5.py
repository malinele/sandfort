"""B5 phase 2b window math of the pure domain module (round 120, lane W1-B).

Covers the constants, ``window_of``, ``closed_through_for``, ``place``, ``split_denied``,
``summary_details`` and ``saturating_add`` of ``sandfort.domain.egress_summary``.
"""

from datetime import UTC, datetime, timedelta

import pytest

from sandfort.domain import egress_summary as es
from sandfort.egress.metrics import REASON_CLASSES
from sandfort.egress.summary import NODE_LEVEL_CLASSES

H = 3600
T0 = datetime(2026, 12, 7, 10, 0, 0, tzinfo=UTC)  # a window boundary for every allowed W


def _s(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


def test_constants_match_the_decisions() -> None:
    assert es.ALLOWED_WINDOWS_S == (900, 1800, 3600)
    assert es.MAX_REPORT_S == 300
    assert es.DEADLINE_S == 605 == 2 * es.MAX_REPORT_S + 5
    assert es.CLOSE_BATCH == 50
    assert es.MAX_BUCKET_INSTANCES == 8
    assert es.REPORTER_RETAIN_S == 604800
    assert es.MAX_APPLY_AGE_S == 518400
    assert es.MAX_ORIGIN_AGE_S == 604800
    assert es.SUCCESSOR_LOOKBACK_S == 86400
    assert es.DESTROYED_ACCEPT_S == 86400
    assert es.RESEND_TALLY_TOLERANCE_S == 65
    assert es.SEEN_HEADER_S == 65
    assert es.SEEN_HEADER_MAX == 65536
    assert es.STOP_HANDLER_WAIT_S == 2
    assert es.REPORTER_WARN_COUNT == 4096
    assert es.BODY_READ_LIMIT == 16
    assert es.VERIFIED_LIMIT == 4
    assert es.REPORT_LOCK_TIMEOUT_S == 2
    assert es.MAX_STORED_COUNT == 2**53 - 1


def test_per_sandbox_classes_follow_the_proxy_class_sets() -> None:
    assert es.PER_SANDBOX_CLASSES == REASON_CLASSES - NODE_LEVEL_CLASSES - {"allowed"}
    assert "tls_bridge" in es.PER_SANDBOX_CLASSES
    assert isinstance(es.PER_SANDBOX_CLASSES, frozenset)


@pytest.mark.parametrize("window_s", [900, 1800, 3600])
def test_window_of_is_a_utc_multiple_of_w(window_s: int) -> None:
    start, end = es.window_of(T0 + _s(window_s - 1), window_s)
    assert (start, end) == (T0, T0 + _s(window_s))
    assert start.tzinfo is not None


def test_a_tally_end_on_a_boundary_belongs_to_the_later_window() -> None:
    start, end = es.window_of(T0, H)
    assert start == T0
    assert end == T0 + _s(H)
    before = es.window_of(T0 - timedelta(microseconds=1), H)
    assert before == (T0 - _s(H), T0)


def test_window_of_converts_other_zones_to_utc() -> None:
    from datetime import timezone

    plus2 = timezone(timedelta(hours=2))
    t = datetime(2026, 12, 7, 12, 30, tzinfo=plus2)  # 10:30 UTC
    assert es.window_of(t, H) == (T0, T0 + _s(H))


@pytest.mark.parametrize("window_s", [0, 60, 1200, 7200])
def test_window_of_refuses_a_size_that_is_not_allowed(window_s: int) -> None:
    with pytest.raises(ValueError):
        es.window_of(T0, window_s)


def test_window_of_refuses_a_naive_time() -> None:
    with pytest.raises(ValueError):
        es.window_of(datetime(2026, 12, 7, 10, 0), H)


def test_closed_through_uses_a_deadline_of_605_seconds() -> None:
    end = T0 + _s(H)
    assert es.closed_through_for(end + _s(605), H) == end
    assert es.closed_through_for(end + _s(604), H) == T0
    assert es.closed_through_for(end + _s(605) - timedelta(microseconds=1), H) == T0
    # A deadline of 600 or 610 would move the answer at one of these points.
    assert es.closed_through_for(end + _s(600), H) == T0
    assert es.closed_through_for(end + _s(610), H) == end


def test_closed_through_is_the_latest_closed_end() -> None:
    now = T0 + _s(5 * H + 1000)
    assert es.closed_through_for(now, H) == T0 + _s(5 * H)


def test_place_an_open_target_window() -> None:
    closed = T0
    p = es.place(T0 + _s(10), closed, T0 + _s(700), H)
    assert p.window == (T0, T0 + _s(H))
    assert p.carried is False
    assert p.origin_start == T0


def test_place_a_target_at_or_before_closed_through_is_carried() -> None:
    now = T0 + _s(H + 700)
    closed = T0  # the window [T0 - H, T0) is closed
    p = es.place(T0 - _s(1), closed, now, H)
    assert p.carried is True
    assert p.window == (T0 + _s(H), T0 + _s(2 * H))  # the window that holds the database clock
    assert p.origin_start == T0 - _s(H)
    # The target window ends exactly at closed_through: closed, so carried.
    p_edge = es.place(T0 - _s(H), closed, now, H)
    assert p_edge.carried is True


def test_a_carried_placement_never_lands_at_or_before_closed_through() -> None:
    # The database clock lags closed_through (SQLite with two host clocks): the carried body
    # still goes to an open window.
    closed = T0 + _s(2 * H)
    now = T0 + _s(10)
    p = es.place(T0 - _s(30), closed, now, H)
    assert p.carried is True
    assert p.window[1] > closed
    assert p.window == (closed, closed + _s(H))


def test_a_carried_body_skips_a_database_window_that_ends_at_closed_through() -> None:
    # The database clock lies in [T0, T0 + H), and that window ends exactly at closed_through,
    # so it is closed: the carried body goes to the next window.
    closed = T0 + _s(H)
    p = es.place(T0 - _s(30), closed, T0 + _s(10), H)
    assert p.carried is True
    assert p.window == (closed, closed + _s(H))
    assert p.origin_start == T0 - _s(H)


def test_place_target_after_closed_through_is_open_even_far_ahead() -> None:
    p = es.place(T0 + _s(H), T0, T0 + _s(H + 1), H)
    assert p.carried is False
    assert p.window == (T0 + _s(H), T0 + _s(2 * H))


def test_saturating_add_stops_at_the_safe_integer() -> None:
    top = 2**53 - 1
    assert es.saturating_add(1, 2) == 3
    assert es.saturating_add(top - 1, 1) == top
    assert es.saturating_add(top, 1) == top
    assert es.saturating_add(top, top) == top


def test_split_denied_keeps_known_classes_and_totals_the_rest() -> None:
    known, unknown = es.split_denied(
        {"allowlist": 3, "port": 0, "brand_new_class": 4, "credential": 2, "allowed": 1}
    )
    assert known == {"allowlist": 3}
    assert unknown == 7  # node-level, allowed and unknown names are not per-sandbox classes


def test_split_denied_saturates() -> None:
    top = 2**53 - 1
    known, unknown = es.split_denied({"x1": top, "x2": top, "port": top})
    assert known == {"port": top}
    assert unknown == top


DETAIL_KEYS = {
    "window_start",
    "window_end",
    "allowed",
    "denied",
    "unknown",
    "dropped",
    "cap_hits",
    "carried",
    "carried_from",
    "lost",
    "complete",
}


def _details(**over: object) -> dict[str, object]:
    args: dict[str, object] = {
        "window_start": T0,
        "window_end": T0 + _s(H),
        "allowed": 5,
        "denied": {"allowlist": 2, "cap_sandbox": 3, "port": 0},
        "unknown": 1,
        "dropped": 4,
        "carried": 0,
        "carried_from": None,
        "lost": 0,
        "complete": True,
    }
    args.update(over)
    return es.summary_details(**args)  # type: ignore[arg-type]


def test_summary_details_has_exactly_the_documented_keys() -> None:
    d = _details()
    assert set(d) == DETAIL_KEYS
    assert d["window_start"] == T0.isoformat()
    assert d["window_end"] == (T0 + _s(H)).isoformat()
    assert d["denied"] == {"allowlist": 2, "cap_sandbox": 3}
    assert d["cap_hits"] == 3
    assert d["carried_from"] is None
    assert d["complete"] is True
    assert (d["allowed"], d["unknown"], d["dropped"], d["carried"], d["lost"]) == (5, 1, 4, 0, 0)


def test_summary_details_carried_from_is_iso() -> None:
    d = _details(carried_from=T0 - _s(H), carried=2, complete=False)
    assert d["carried_from"] == (T0 - _s(H)).isoformat()
    assert d["cap_hits"] == 3


def test_summary_details_drops_class_names_that_are_not_per_sandbox() -> None:
    d = _details(denied={"allowlist": 1, "evil-host.example": 9, "credential": 2})
    assert d["denied"] == {"allowlist": 1}
    assert d["cap_hits"] == 0
    assert "evil-host.example" not in repr(d)


def test_summary_details_adds_other_denied_names_to_unknown() -> None:
    # A caller that stores denied counts without split_denied loses no decision from the row.
    d = _details(
        denied={"allowlist": 1, "cap_sandbox": 2, "credential": 3, "allowed": 4, "brand_new": 5},
        unknown=6,
    )
    assert d["denied"] == {"allowlist": 1, "cap_sandbox": 2}
    assert d["cap_hits"] == 2
    assert d["unknown"] == 18
    assert set(d) == DETAIL_KEYS


def test_summary_details_unknown_saturates() -> None:
    top = 2**53 - 1
    d = _details(denied={"credential": 10, "port": 1}, unknown=top - 3)
    assert d["unknown"] == top
    assert d["denied"] == {"port": 1}


def test_summary_details_holds_no_instance_id_or_other_text() -> None:
    d = _details()
    for value in d.values():
        if isinstance(value, str):
            datetime.fromisoformat(value)  # only timestamps are text
    denied = d["denied"]
    assert isinstance(denied, dict)
    assert set(denied) <= es.PER_SANDBOX_CLASSES


def test_summary_details_saturates_counts() -> None:
    top = 2**53 - 1
    d = _details(allowed=top + 5, denied={"port": top + 1}, lost=top * 2)
    assert d["allowed"] == top
    assert d["denied"] == {"port": top}
    assert d["lost"] == top
