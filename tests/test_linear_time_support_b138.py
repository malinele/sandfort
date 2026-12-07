"""The linear-time helper must tell growth from load (B138, review of round 115).

The helper's own contract, pinned with synthetic stages so it does not depend on the sanitiser:
a stage that is descheduled (sleeps) for a time that grows faster than the input is a loaded
machine, not a quadratic stage, and must pass; a stage that burns CPU quadratically must fail;
a linear one must pass.
"""

import time

import pytest
from tests.linear_time_support import NOISE_FLOOR_SECONDS, SIZE_FACTOR, assert_linear_time

LARGE_CHARS = 8_000
SMALL_CHARS = LARGE_CHARS // SIZE_FACTOR
# About 6 ms on the small input and about 380 ms on the large one when it grows with its square:
# above the allowed 24 times the noise floor, so wall-clock timing would reject it.
SLEEP_AT_SMALL = 0.006


def _text(chars: int) -> str:
    return "a" * chars


def _sleeping_quadratically(text: str) -> None:
    time.sleep(SLEEP_AT_SMALL * (len(text) / SMALL_CHARS) ** 2)


def _spinning(rounds: int) -> None:
    total = 0
    for value in range(rounds):
        total += value


def _spinning_linearly(text: str) -> None:
    _spinning(len(text) * 40)


def _spinning_quadratically(text: str) -> None:
    _spinning(len(text) * len(text) // 4)


def test_time_spent_descheduled_does_not_count_as_growth() -> None:
    assert SLEEP_AT_SMALL * SIZE_FACTOR**2 > 24 * NOISE_FLOOR_SECONDS

    assert_linear_time(_sleeping_quadratically, _text, LARGE_CHARS)


def test_a_linear_stage_passes() -> None:
    assert_linear_time(_spinning_linearly, _text, LARGE_CHARS)


def test_a_quadratic_stage_fails() -> None:
    with pytest.raises(AssertionError, match="growth is not linear"):
        assert_linear_time(_spinning_quadratically, _text, LARGE_CHARS)
