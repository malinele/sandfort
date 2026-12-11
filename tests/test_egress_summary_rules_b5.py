"""B5 phase 3 completeness rules a to e and carried_from (round 120, lane W1-B, design note 4.5).

Covers ``is_complete`` and ``carried_from_for`` of ``sandfort.domain.egress_summary_rules``.
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from sandfort.domain.egress_summary import Window
from sandfort.domain.egress_summary_rules import (
    BucketMarks,
    InstanceState,
    carried_from_for,
    is_complete,
)
from sandfort.domain.loss_intervals import LossInterval

H = 3600
S = datetime(2026, 12, 7, 10, 0, 0, tzinfo=UTC)
E = S + timedelta(seconds=H)
WIN = Window(S, E)
Y = "instance-y"
Z = "instance-z"


def _s(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


CLEAN_BUCKET = BucketMarks(lossy=False, carried=0, lost=0, instances=(Y,), carried_from=None)
LIVE = InstanceState(
    acked_until=E + _s(700),
    first_seen_at=S - _s(5 * H),
    ended_at=None,
    loss_intervals=(),
)


def _check(
    bucket: BucketMarks = CLEAN_BUCKET,
    reporters: dict[str, InstanceState] | None = None,
    floors: dict[str, datetime | None] | None = None,
) -> tuple[bool, datetime | None]:
    reps = {Y: LIVE} if reporters is None else reporters
    fl = {} if floors is None else floors
    return is_complete(bucket, WIN, reps, fl), carried_from_for(bucket, WIN, reps, fl)


def test_a_live_reporter_without_loss_is_complete() -> None:
    assert _check() == (True, None)


def test_a_bucket_with_no_instance_and_no_marks_is_complete() -> None:
    assert _check(replace(CLEAN_BUCKET, instances=()), {}) == (True, None)


# --- rule a --------------------------------------------------------------------------------


def test_rule_a_lossy() -> None:
    assert _check(replace(CLEAN_BUCKET, lossy=True))[0] is False


def test_rule_a_carried() -> None:
    assert _check(replace(CLEAN_BUCKET, carried=1))[0] is False


def test_rule_a_lost() -> None:
    assert _check(replace(CLEAN_BUCKET, lost=1))[0] is False


def test_rule_a_carried_from_of_the_bucket() -> None:
    b = replace(CLEAN_BUCKET, carried=2, carried_from=S - _s(2 * H))
    assert _check(b) == (False, S - _s(2 * H))


@dataclass(frozen=True)
class _BucketWithDropped:
    lossy: bool
    carried: int
    lost: int
    instances: Sequence[str]
    carried_from: datetime | None
    dropped: int


def test_per_entry_dropped_alone_does_not_make_a_row_incomplete() -> None:
    b = _BucketWithDropped(False, 0, 0, (Y,), None, dropped=50)
    reps = {Y: LIVE}
    assert is_complete(b, WIN, reps, {}) is True
    assert carried_from_for(b, WIN, reps, {}) is None


# --- rule b --------------------------------------------------------------------------------


def test_rule_b_instance_without_a_reporter_row() -> None:
    b = replace(CLEAN_BUCKET, instances=(Y, Z))
    assert _check(b, {Y: LIVE}) == (False, None)


# --- rule c --------------------------------------------------------------------------------


def _lossy(since: datetime, until: datetime) -> dict[str, InstanceState]:
    return {Y: replace(LIVE, loss_intervals=(LossInterval(since, until),))}


def test_rule_c_loss_interval_touching_the_window() -> None:
    assert _check(reporters=_lossy(S + _s(10), S + _s(20))) == (False, None)


def test_rule_c_carried_from_is_the_window_start_of_loss_since() -> None:
    assert _check(reporters=_lossy(S - _s(H - 10), E + _s(30))) == (False, S - _s(H))


def test_rule_c_interval_ending_exactly_at_the_window_start_touches_it() -> None:
    assert _check(reporters=_lossy(S - _s(2 * H + 1), S)) == (False, S - _s(3 * H))


def test_rule_c_interval_before_the_window_does_not_touch_it() -> None:
    assert _check(reporters=_lossy(S - _s(2 * H), S - _s(1))) == (True, None)


def test_rule_c_interval_starting_at_the_window_end_does_not_touch_it() -> None:
    assert _check(reporters=_lossy(E, E + _s(100))) == (True, None)


def _losses(*pairs: tuple[datetime, datetime]) -> dict[str, InstanceState]:
    return {Y: replace(LIVE, loss_intervals=tuple(LossInterval(*p) for p in pairs))}


def test_rule_c_a_window_between_two_intervals_is_not_touched() -> None:  # B210
    reps = _losses((S - _s(2 * H), S - _s(H)), (E + _s(10), E + _s(H)))
    assert _check(reporters=reps) == (True, None)


def test_rule_c_carried_from_is_the_earliest_since_of_the_touching_intervals() -> None:
    reps = _losses((S - _s(5 * H), S - _s(4 * H)), (S - _s(2 * H), S + _s(1)), (S + _s(9), E))
    assert _check(reporters=reps) == (False, S - _s(2 * H))


# --- rule d --------------------------------------------------------------------------------


def _acked(acked: datetime, ended: datetime | None = None) -> dict[str, InstanceState]:
    return {Y: replace(LIVE, acked_until=acked, ended_at=ended)}


def test_rule_d_fires_60_seconds_past_the_window_end() -> None:
    assert _check(reporters=_acked(E + _s(60))) == (False, None)


def test_rule_d_fires_at_64_and_is_silent_at_65_and_66() -> None:
    assert _check(reporters=_acked(E + _s(64)))[0] is False
    assert _check(reporters=_acked(E + _s(65))) == (True, None)
    assert _check(reporters=_acked(E + _s(66))) == (True, None)


def test_rule_d_carried_from_is_the_window_start_of_acked_until() -> None:
    assert _check(reporters=_acked(S - _s(2 * H - 5))) == (False, S - _s(2 * H))


def test_rule_d_is_silent_after_final() -> None:
    assert _check(reporters=_acked(S - _s(2 * H), ended=S - _s(H))) == (True, None)


# --- rule e --------------------------------------------------------------------------------


def _new_y(first_seen: datetime) -> dict[str, InstanceState]:
    return {Y: replace(LIVE, first_seen_at=first_seen)}


def test_rule_e_new_instance_after_an_unclean_stop() -> None:
    floor = S - _s(3 * H - 1)
    got = _check(reporters=_new_y(S + _s(100)), floors={Y: floor})
    assert got == (False, S - _s(3 * H))


def test_rule_e_first_seen_exactly_at_the_window_start() -> None:
    assert _check(reporters=_new_y(S), floors={Y: S - _s(10)}) == (False, S - _s(H))


def test_rule_e_floor_inside_the_window_gives_no_carried_from() -> None:
    assert _check(reporters=_new_y(S + _s(100)), floors={Y: S + _s(50)}) == (False, None)


def test_rule_e_silent_without_a_successor_floor() -> None:
    assert _check(reporters=_new_y(S + _s(100)), floors={Y: None}) == (True, None)
    assert _check(reporters=_new_y(S + _s(100)), floors={}) == (True, None)


def test_rule_e_silent_for_a_live_x_floor_at_or_after_first_seen() -> None:
    # The floor is X.acked_until with X.acked_until < Y.first_seen_at (strict). An X that
    # acknowledged a tally ending at or after Y's first sight was alive then: no successor case.
    first = S + _s(100)
    assert _check(reporters=_new_y(first), floors={Y: first}) == (True, None)
    assert _check(reporters=_new_y(first), floors={Y: first + _s(1)}) == (True, None)


def test_rule_e_fires_for_a_floor_one_second_before_first_seen() -> None:
    first = S + _s(100)
    assert _check(reporters=_new_y(first), floors={Y: first - _s(1)}) == (False, None)


def test_rule_e_has_no_upper_bound_on_first_seen() -> None:
    # Decision 23 bounds first_seen_at only from below. A Y first seen after the window end is
    # listed in this bucket only through a body whose tally ended inside the window, so Y existed
    # during the window and its predecessor's unreported tail can fall in it. Over-marking is the
    # safe side, so a later "< window end" bound must fail this test.
    got = _check(reporters=_new_y(E + _s(30)), floors={Y: E - _s(10)})
    assert got == (False, None)


def test_rule_e_silent_for_an_instance_first_seen_before_the_window() -> None:
    got = _check(reporters=_new_y(S - _s(1)), floors={Y: S - _s(3 * H)})
    assert got == (True, None)


# --- several causes ------------------------------------------------------------------------


def test_carried_from_is_the_earliest_of_all_causes() -> None:
    reps = {
        Y: replace(LIVE, first_seen_at=S + _s(5),
                   loss_intervals=(LossInterval(S - _s(H), S + _s(1)),)),
        Z: replace(LIVE, acked_until=S - _s(4 * H + 1)),
    }
    b = replace(CLEAN_BUCKET, instances=(Y, Z), lossy=True, carried_from=S - _s(2 * H))
    assert _check(b, reps, {Y: S - _s(3 * H)}) == (False, S - _s(5 * H))


def test_bucket_carried_from_at_the_window_start_is_null() -> None:
    b = replace(CLEAN_BUCKET, lossy=True, carried_from=S)
    assert _check(b) == (False, None)


def test_rules_use_the_stored_window_size() -> None:
    small = Window(S, S + _s(900))
    reps = _losses((S - _s(10), S + _s(10)))
    assert carried_from_for(CLEAN_BUCKET, small, reps, {}) == S - _s(900)
    assert is_complete(CLEAN_BUCKET, small, reps, {}) is False
