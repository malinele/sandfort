"""Duplicate and rate rules of the B55 issue report over audit rows already fetched (W1-L10).

The expected numbers come from the B55.0 decisions: a 24 hour dedupe over at most 200 rows,
10 reports per sandbox and 30 per key in a rolling hour, and a retry delay of 1 to 3600 seconds.
"""

from datetime import UTC, datetime, timedelta

from sandfort.domain.events import ActorType, AuditEvent
from sandfort.domain.issue_report import (
    DEDUPE_SCAN_ROWS,
    DEDUPE_WINDOW_S,
    ISSUE_ACTION,
    PER_KEY_HOURLY,
    PER_SANDBOX_HOURLY,
)
from sandfort.services.issue_policy import find_duplicate, retry_after_s

NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)
DIGEST = "d" * 64
OTHER = "e" * 64


def row(age: timedelta, digest: str = DIGEST, row_id: str = "evt_x") -> AuditEvent:
    return AuditEvent(
        id=row_id,
        org_id="org_1",
        actor_type=ActorType.API_KEY,
        actor_id="key_1",
        action=ISSUE_ACTION,
        target_type="sandbox",
        target_id="sbx_1",
        details={"sha256": digest},
        occurred_at=NOW - age,
    )


def rows_aged(*seconds: float) -> list[AuditEvent]:
    return [row(timedelta(seconds=s), row_id=f"evt_{i}") for i, s in enumerate(seconds)]


def test_constants_match_the_decisions() -> None:
    assert (PER_SANDBOX_HOURLY, PER_KEY_HOURLY) == (10, 30)
    assert (DEDUPE_WINDOW_S, DEDUPE_SCAN_ROWS) == (86400, 200)
    assert ISSUE_ACTION == "sandbox.issue_reported"


def test_a_duplicate_at_23h59_is_found() -> None:
    hit = row(timedelta(hours=23, minutes=59))

    assert find_duplicate([hit], DIGEST, NOW) is hit


def test_a_duplicate_at_24h01_is_not_found() -> None:
    assert find_duplicate([row(timedelta(hours=24, minutes=1))], DIGEST, NOW) is None


def test_the_window_edge_is_exclusive() -> None:
    assert find_duplicate([row(timedelta(seconds=DEDUPE_WINDOW_S))], DIGEST, NOW) is None
    assert find_duplicate([row(timedelta(seconds=DEDUPE_WINDOW_S - 1))], DIGEST, NOW) is not None


def test_a_row_with_another_digest_is_not_a_duplicate() -> None:
    assert find_duplicate([row(timedelta(hours=1), OTHER)], DIGEST, NOW) is None


def test_rows_without_a_digest_are_skipped() -> None:
    bare = row(timedelta(hours=1)).model_copy(update={"details": {}})

    assert find_duplicate([bare], DIGEST, NOW) is None


def test_the_newest_matching_row_wins_in_any_order() -> None:
    older = row(timedelta(hours=5), row_id="evt_old")
    newer = row(timedelta(hours=1), row_id="evt_new")

    assert find_duplicate([older, newer], DIGEST, NOW) is newer
    assert find_duplicate([newer, older], DIGEST, NOW) is newer


def test_only_the_first_200_rows_are_scanned() -> None:
    filler = [row(timedelta(hours=1), OTHER, f"evt_{i}") for i in range(DEDUPE_SCAN_ROWS)]
    late = row(timedelta(hours=1), DIGEST, "evt_late")

    assert find_duplicate([*filler, late], DIGEST, NOW) is None
    assert find_duplicate([*filler[:-1], late], DIGEST, NOW) is late


def test_an_empty_listing_has_no_duplicate() -> None:
    assert find_duplicate([], DIGEST, NOW) is None


def test_a_naive_timestamp_is_read_as_utc() -> None:
    moment = (NOW - timedelta(hours=1)).replace(tzinfo=None)
    naive = row(timedelta(hours=1)).model_copy(update={"occurred_at": moment})

    assert find_duplicate([naive], DIGEST, NOW) is naive


def test_under_both_limits_no_wait() -> None:
    sandbox = rows_aged(*[60.0 * i + 1 for i in range(PER_SANDBOX_HOURLY - 1)])
    key = rows_aged(*[60.0 * i + 1 for i in range(PER_KEY_HOURLY - 1)])

    assert retry_after_s(sandbox, key, NOW) == 0
    assert retry_after_s([], [], NOW) == 0


def test_the_tenth_sandbox_report_is_allowed_and_the_eleventh_waits() -> None:
    nine = rows_aged(*[100.0 * i + 10 for i in range(9)])
    ten = rows_aged(*[100.0 * i + 10 for i in range(10)])

    assert retry_after_s(nine, [], NOW) == 0
    # the oldest of the ten rows is 910 seconds old, so it leaves the hour in 2690 seconds
    assert retry_after_s(ten, [], NOW) == 2690


def test_a_row_leaves_the_window_exactly_one_hour_after_it_was_written() -> None:
    assert retry_after_s(rows_aged(3599.0, *[10.0] * 9), [], NOW) == 1
    assert retry_after_s(rows_aged(3600.0, *[10.0] * 9), [], NOW) == 0


def test_the_per_key_limit_of_30_works_the_same_way() -> None:
    twenty_nine = rows_aged(*[10.0 * i + 5 for i in range(29)])
    thirty = rows_aged(*[10.0 * i + 5 for i in range(30)])

    assert retry_after_s([], twenty_nine, NOW) == 0
    # the oldest of the thirty rows is 295 seconds old
    assert retry_after_s([], thirty, NOW) == 3305


def test_the_sandbox_and_the_key_limits_are_counted_apart() -> None:
    ten = rows_aged(*[10.0] * 10)

    assert retry_after_s([], ten, NOW) == 0
    assert retry_after_s(ten, [], NOW) == 3590


def test_the_longer_of_the_two_waits_is_returned() -> None:
    sandbox = rows_aged(*[3000.0 + i for i in range(10)])
    key = rows_aged(*[100.0 + i for i in range(30)])

    assert retry_after_s(sandbox, [], NOW) == 591
    assert retry_after_s([], key, NOW) == 3471
    assert retry_after_s(sandbox, key, NOW) == 3471


def test_when_over_the_limit_the_wait_frees_a_slot_not_just_the_oldest_row() -> None:
    # twelve rows against a limit of ten: three must leave before one more fits
    twelve = rows_aged(*[3000.0 + 10 * i for i in range(12)])

    # ages 3110, 3100, 3090 leave first, the third of them at 3600 - 3090 seconds
    assert retry_after_s(twelve, [], NOW) == 510


def test_the_wait_is_between_1_and_3600_seconds() -> None:
    assert retry_after_s(rows_aged(*[0.0] * 10), [], NOW) == 3600
    assert retry_after_s(rows_aged(*[-500.0] * 10), [], NOW) == 3600
    assert retry_after_s(rows_aged(3599.5, *[1.0] * 9), [], NOW) == 1
