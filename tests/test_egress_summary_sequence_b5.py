"""B5 phase 2b sequence rules and loss intervals (round 120, lane W1-B, design note 4.3 and 4.4).

Covers ``classify``, ``next_state``, ``loss_origin`` and ``later``.
"""

from datetime import UTC, datetime, timedelta

import pytest

from sandfort.domain import egress_summary as es
from sandfort.domain.egress_summary import Outcome, SeqState

NOW = datetime(2026, 12, 7, 10, 30, 0, tzinfo=UTC)
D1 = "a" * 64
D2 = "b" * 64


def _s(seconds: float) -> timedelta:
    return timedelta(seconds=seconds)


def _row(
    last_seq: int = 5, digest: str | None = D1, acked: datetime = NOW, ended: bool = False
) -> SeqState:
    return SeqState(last_seq=last_seq, last_digest=digest, acked_until=acked, ended=ended)


# --- rules 1 and 2: no reporter row -------------------------------------------------------


def test_rule1_seq_1_without_a_row_counts() -> None:
    c = es.classify(None, 1, D1, NOW - _s(30), NOW)
    assert c.outcome is Outcome.COUNT
    assert c.writes_loss is False
    assert c.records_body is True


def test_rule1_count_reporting_a_loss_writes_the_interval() -> None:
    c = es.classify(None, 1, D1, NOW - _s(30), NOW, reports_loss=True)
    assert c.outcome is Outcome.COUNT
    assert c.writes_loss is True


@pytest.mark.parametrize("seq", [2, 3, 1000])
def test_rule2_seq_above_1_without_a_row_is_lost_only(seq: int) -> None:
    c = es.classify(None, seq, D1, NOW - _s(30), NOW)
    assert c.outcome is Outcome.LOST_ONLY
    assert c.writes_loss is True
    assert c.records_body is True  # the new row stores last_seq, digest and tally end


def test_rule2_the_same_lost_only_body_sent_again_is_a_resend() -> None:
    first_end = NOW - _s(30)
    c = es.classify(None, 3, D1, first_end, NOW)
    state = es.next_state(None, c, 3, D1, first_end, final=False)
    assert state == SeqState(last_seq=3, last_digest=D1, acked_until=first_end, ended=False)
    # The ack was lost: the client resends with a fresh nonce, the api clock moved 40 s.
    again = es.classify(state, 3, D1, first_end + _s(40), NOW + _s(40))
    assert again.outcome is Outcome.RESEND
    assert again.writes_loss is False


def test_seq_0_without_a_row_records_nothing() -> None:
    c = es.classify(None, 0, D1, NOW, NOW)
    assert c.outcome is Outcome.CONFLICT
    assert c.writes_loss is False
    assert c.records_body is False


# --- rule 3: resend ------------------------------------------------------------------------


def test_rule3_resend_within_65_seconds() -> None:
    row = _row(acked=NOW - _s(100))
    for delta in (0, 65, -65):
        c = es.classify(row, 5, D1, NOW - _s(100) + _s(delta), NOW, reports_loss=True)
        assert c.outcome is Outcome.RESEND, delta
        assert c.writes_loss is False
        assert c.records_body is False


def test_rule3_66_seconds_away_is_a_conflict() -> None:
    row = _row(acked=NOW - _s(100))
    for delta in (66, -66):
        c = es.classify(row, 5, D1, NOW - _s(100) + _s(delta), NOW)
        assert c.outcome is Outcome.CONFLICT, delta
        assert c.writes_loss is True  # same seq, not lower


def test_rule3_same_seq_other_digest_is_a_conflict() -> None:
    c = es.classify(_row(), 5, D2, NOW, NOW)
    assert c.outcome is Outcome.CONFLICT
    assert c.writes_loss is True


def test_rule3_stored_digest_missing_is_a_conflict() -> None:
    c = es.classify(_row(digest=None), 5, D1, NOW, NOW)
    assert c.outcome is Outcome.CONFLICT


def test_rule3_comes_before_the_ended_rule() -> None:
    # A lost ack of the final body: the resend of that body is a resend, not a conflict.
    c = es.classify(_row(ended=True), 5, D1, NOW + _s(10), NOW + _s(10))
    assert c.outcome is Outcome.RESEND


# --- rule 4: next seq ----------------------------------------------------------------------


def test_rule4_next_seq_counts() -> None:
    c = es.classify(_row(), 6, D2, NOW, NOW)
    assert c.outcome is Outcome.COUNT
    assert c.writes_loss is False
    assert c.records_body is True


def test_rule4_next_seq_on_an_ended_reporter_is_a_conflict() -> None:
    c = es.classify(_row(ended=True), 6, D2, NOW, NOW)
    assert c.outcome is Outcome.CONFLICT
    assert c.writes_loss is True
    assert c.records_body is False


# --- rule 5: conflict ----------------------------------------------------------------------


@pytest.mark.parametrize("seq", [1, 4])
def test_rule5_lower_seq_writes_no_loss_interval(seq: int) -> None:
    c = es.classify(_row(), seq, D2, NOW, NOW, reports_loss=True)
    assert c.outcome is Outcome.CONFLICT
    assert c.writes_loss is False
    assert c.records_body is False


@pytest.mark.parametrize("seq", [7, 100])
def test_rule5_seq_above_next_is_a_conflict_with_loss(seq: int) -> None:
    c = es.classify(_row(), seq, D2, NOW, NOW)
    assert c.outcome is Outcome.CONFLICT
    assert c.writes_loss is True


# --- age rule ------------------------------------------------------------------------------


def test_age_rule_six_days_and_one_second_is_lost_only() -> None:
    old = NOW - _s(6 * 86400 + 1)
    for state, seq in ((None, 1), (_row(), 6)):
        c = es.classify(state, seq, D2, old, NOW)
        assert c.outcome is Outcome.LOST_ONLY
        assert c.writes_loss is True
        assert c.records_body is True


def test_age_rule_six_days_exactly_still_counts() -> None:
    c = es.classify(_row(), 6, D2, NOW - _s(6 * 86400), NOW)
    assert c.outcome is Outcome.COUNT


# --- next_state ----------------------------------------------------------------------------


def test_next_state_count_moves_acked_until_forward_only() -> None:
    row = _row(acked=NOW)
    c = es.classify(row, 6, D2, NOW - _s(50), NOW)
    assert c.outcome is Outcome.COUNT  # seq 6 on last_seq 5, a tally end 50 s behind the row
    new = es.next_state(row, c, 6, D2, NOW - _s(50), final=True)
    assert new == SeqState(last_seq=6, last_digest=D2, acked_until=NOW, ended=True)


def test_next_state_conflict_and_resend_change_nothing() -> None:
    row = _row()
    for c in (es.classify(row, 9, D2, NOW, NOW), es.classify(row, 5, D1, NOW, NOW)):
        assert es.next_state(row, c, 9, D2, NOW + _s(10), final=True) == row


# --- loss_origin ---------------------------------------------------------------------------


RECEIVED = NOW
TOL = _s(65)


def test_origin_of_a_reported_loss_on_count() -> None:
    o = es.loss_origin(Outcome.COUNT, NOW - _s(500), NOW - _s(20), 60, RECEIVED, 300, True)
    assert o == RECEIVED - _s(300) - TOL


def test_origin_of_a_conflict_is_the_earliest_candidate() -> None:
    tally_end = NOW - _s(20)
    # The stored acked_until is the earliest.
    o = es.loss_origin(Outcome.CONFLICT, NOW - _s(900), tally_end, 60, RECEIVED, 0, False)
    assert o == NOW - _s(900) - TOL
    # The body's tally start is the earliest.
    o = es.loss_origin(Outcome.CONFLICT, NOW - _s(10), tally_end, 600, RECEIVED, 0, False)
    assert o == tally_end - _s(600) - TOL
    # The reported loss is the earliest.
    o = es.loss_origin(Outcome.CONFLICT, NOW - _s(10), tally_end, 60, RECEIVED, 4000, True)
    assert o == RECEIVED - _s(4000) - TOL


def test_origin_of_a_conflict_ignores_lost_age_without_a_reported_loss() -> None:
    o = es.loss_origin(Outcome.CONFLICT, NOW - _s(10), NOW - _s(20), 60, RECEIVED, 4000, False)
    assert o == NOW - _s(80) - TOL


def test_origin_of_lost_only() -> None:
    tally_end = NOW - _s(20)
    o = es.loss_origin(Outcome.LOST_ONLY, None, tally_end, 60, RECEIVED, 0, False)
    assert o == tally_end - _s(60) - TOL
    o = es.loss_origin(Outcome.LOST_ONLY, None, tally_end, 60, RECEIVED, 4000, True)
    assert o == RECEIVED - _s(4000) - TOL
    # lost-only ignores the stored acked_until
    o = es.loss_origin(Outcome.LOST_ONLY, NOW - _s(9000), tally_end, 60, RECEIVED, 0, False)
    assert o == tally_end - _s(60) - TOL


def test_origin_is_clamped_to_seven_days_before_received_at() -> None:
    o = es.loss_origin(Outcome.COUNT, None, NOW, 0, RECEIVED, 10**9, True)
    assert o == RECEIVED - _s(604800)
    o = es.loss_origin(Outcome.CONFLICT, NOW - _s(30 * 86400), NOW, 0, RECEIVED, 0, False)
    assert o == RECEIVED - _s(604800)


def test_origin_is_never_after_received_at() -> None:
    o = es.loss_origin(Outcome.CONFLICT, NOW + _s(900), NOW + _s(900), 0, RECEIVED, 0, False)
    assert o <= RECEIVED


def test_a_late_body_still_reaches_the_window_its_loss_belongs_to() -> None:
    # Sent at S, the loss began 17 s before the send, the window ended 5 s before the send,
    # and the request was held 30 s on the path.
    send = datetime(2026, 12, 7, 11, 0, 5, tzinfo=UTC)
    window = es.window_of(send - _s(10), 3600)
    assert window[1] == send - _s(5)
    received = send + _s(30)
    o = es.loss_origin(Outcome.COUNT, None, received, 0, received, 17, True)
    assert o < window[1]


def test_origin_of_a_resend_is_refused() -> None:
    with pytest.raises(ValueError):
        es.loss_origin(Outcome.RESEND, NOW, NOW, 0, RECEIVED, 0, False)


# --- later ---------------------------------------------------------------------------------


def test_later() -> None:
    assert es.later(None, NOW) == NOW
    assert es.later(NOW, None) == NOW
    assert es.later(NOW, NOW - _s(1)) == NOW
    assert es.later(NOW - _s(1), NOW) == NOW
    assert es.later(None, None) is None
