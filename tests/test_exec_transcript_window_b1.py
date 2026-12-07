"""Round 116 (B1 review): the command text is built from a bounded window of the command.

A code-run body or a command can be as large as the 16 MiB request body cap. Redacting all of it
on the event loop stalled every other request on the api process for one to two seconds, so
``command_text`` redacts only the first ``REDACT_WINDOW_CHARS`` characters (512 stored plus a
lookahead) and quotes ``argv`` items only until that window is full. A secret that starts in the
stored part is still redacted whole, including a URL userinfo that runs past the window.
"""

import shlex
import time
from collections.abc import Callable

import pytest

from sandfort.services import exec_transcript_audit as module
from sandfort.services.exec_transcript_audit import REDACT_WINDOW_CHARS, command_text

MARKER = "[redacted]"
LIMIT = 512
SIXTEEN_MIB = 16 * 1024 * 1024
API_KEY_SECRET = "sf_ABCDEFGHIJKLMNOPQRSTUV0123.sigpart"
# The old full-text redaction took about 1.9 s on these inputs; the window takes well under 10 ms.
TIME_BOUND_S = 0.25


def spy_on_redact(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    seen: list[int] = []
    real: Callable[[str], tuple[str, bool]] = module.redact

    def spy(text: str) -> tuple[str, bool]:
        seen.append(len(text))
        return real(text)

    monkeypatch.setattr(module, "redact", spy)
    return seen


def test_the_window_covers_the_stored_text_and_a_lookahead() -> None:
    assert REDACT_WINDOW_CHARS >= LIMIT + 4096


def test_a_16_mib_command_is_redacted_only_within_the_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = spy_on_redact(monkeypatch)
    command = "basic " * (SIXTEEN_MIB // 6)

    started = time.perf_counter()
    result = command_text(command)
    elapsed = time.perf_counter() - started

    assert seen and max(seen) <= REDACT_WINDOW_CHARS
    assert elapsed < TIME_BOUND_S
    assert result.text == command[:LIMIT]
    assert result.truncated is True


def test_a_huge_argv_is_quoted_only_until_the_window_is_full(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = spy_on_redact(monkeypatch)
    argv = ["echo", *(["two words"] * 2_600_000)]

    started = time.perf_counter()
    result = command_text(argv)
    elapsed = time.perf_counter() - started

    assert seen and max(seen) <= REDACT_WINDOW_CHARS
    assert elapsed < TIME_BOUND_S
    assert result.text == shlex.join(argv[:200])[:LIMIT]
    assert result.truncated is True


def test_one_huge_argv_item_is_quoted_from_its_start() -> None:
    started = time.perf_counter()
    result = command_text(["echo", "x" * SIXTEEN_MIB])

    assert time.perf_counter() - started < TIME_BOUND_S
    assert result.text == ("echo " + "x" * SIXTEEN_MIB)[:LIMIT]
    assert result.truncated is True


def test_an_argv_one_character_over_the_window_is_marked_cut() -> None:
    # A key needs no shell quoting and redacts to the short marker, so only the window flag can
    # say that the command went past what was looked at.
    over = ["sf_" + "A" * (REDACT_WINDOW_CHARS - 2)]
    exact = ["sf_" + "A" * (REDACT_WINDOW_CHARS - 3)]

    assert command_text(over) == (MARKER, True, True)
    assert command_text(exact) == (MARKER, False, True)
    assert command_text(over[0]) == (MARKER, True, True)


def test_a_key_across_the_cut_of_a_long_command_is_redacted() -> None:
    command = "a" * (LIMIT - 12) + " " + API_KEY_SECRET + " " + "b" * 50_000

    result = command_text(command)

    assert "ABCDEFGH" not in result.text
    assert result.text.startswith("a" * (LIMIT - 12) + " " + MARKER)
    assert result.truncated is True
    assert result.redacted is True


def test_a_private_key_block_running_past_the_window_is_redacted() -> None:
    block = "-----BEGIN RSA PRIVATE KEY-----\n" + "Q" * 20_000 + "\n-----END RSA PRIVATE KEY-----"

    result = command_text("x " + block)

    assert result.text == "x " + MARKER
    assert result.truncated is True


def test_a_userinfo_longer_than_the_window_is_redacted() -> None:
    command = "git clone https://deploy:" + "p" * 20_000 + "@git.internal/team/app.git"

    result = command_text(command)

    assert "deploy" not in result.text
    assert "ppp" not in result.text
    assert result.text == "git clone https://" + MARKER
    assert result.redacted is True


def test_a_userinfo_whose_last_at_sign_is_past_the_window_is_redacted() -> None:
    command = "curl https://u:a@" + "p" * 20_000 + "@host/path"

    result = command_text(command)

    assert "ppp" not in result.text
    assert result.text == "curl https://" + MARKER


def test_a_long_command_with_a_short_url_keeps_its_host() -> None:
    command = "curl https://deploy:hunter2@host.internal/v2/ " + "z" * 20_000

    result = command_text(command)

    assert result.text.startswith(f"curl https://{MARKER}@host.internal/v2/ zzz")
    assert "hunter2" not in result.text


def test_a_short_command_gives_the_same_text_as_before() -> None:
    command = "curl -H 'Authorization: Bearer abc123' https://x"

    result = command_text(command)

    assert result.text == "curl -H 'Authorization: [redacted]' https://x"
    assert result.truncated is False
    assert result.redacted is True


def test_a_command_without_a_secret_is_not_marked_redacted() -> None:
    assert command_text("ls -la").redacted is False
