"""B240: the landing page names the first benchmark host by its conditions, not as a laptop.

The project metrics snapshot records macOS arm64 with Docker 29.8.2 for the first run and no
source says laptop. The ledger line and the "How were the numbers on this page measured?" block
state those conditions, and the Linux run keeps its note that the isolation tier was not recorded.

The tests read `site/index.html` only (it is exported), no browser and no network.
"""

from __future__ import annotations

import re
from pathlib import Path

INDEX = Path(__file__).resolve().parent.parent / "site" / "index.html"


def _html() -> str:
    return INDEX.read_text(encoding="utf-8")


def _ledger() -> str:
    match = re.search(r'<p class="ledger">.*?</p>', _html(), re.DOTALL)
    assert match is not None, "no ledger paragraph"
    return match.group(0)


def _measured() -> str:
    match = re.search(r'<details id="measured">.*?</details>', _html(), re.DOTALL)
    assert match is not None, "no measured block"
    return match.group(0)


def test_ledger_does_not_say_laptop() -> None:
    assert "laptop" not in _ledger().lower()


def test_measured_block_does_not_say_laptop() -> None:
    assert "laptop" not in _measured().lower()


def test_ledger_names_the_first_host_by_its_conditions() -> None:
    assert "<b>107 ms</b> macOS arm64" in _ledger()
    assert "<b>248 ms</b> beta VM" in _ledger()


def test_measured_block_keeps_the_conditions() -> None:
    block = _measured()

    assert "macOS arm64" in block
    assert "Docker 29.8.2" in block
    assert "isolation tier of that run not recorded" in block
