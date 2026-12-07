"""B150 (round 117): the Python ``GitCredential.allowed_host`` port is at most five digits.

``int("065535")`` is 65535, so a pattern that let a sixth digit through (``[0-9]{1,6}``) would
pass the range check. The TypeScript twin is ``sdk/typescript/tests/git-allowed-host-port.test.ts``.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"))

import pytest  # noqa: E402
from sandfort_sdk import GitCredential  # noqa: E402


@pytest.mark.parametrize("value", ["host:065535", "host:000080", "host:000001", "[::1]:008080"])
def test_a_six_digit_port_is_refused_even_when_it_is_in_range(value: str) -> None:
    with pytest.raises(ValueError, match="allowed_host"):
        GitCredential("bot", "token", allowed_host=value)


def test_the_largest_five_digit_port_is_still_accepted() -> None:
    assert GitCredential("bot", "token", allowed_host="Host:65535").allowed_host == "host:65535"
