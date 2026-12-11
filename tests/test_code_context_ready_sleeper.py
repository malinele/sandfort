"""The interrupt script tests' stand-in kernel must die on SIGINT whatever the runner inherited.

Regression for the round 122 full-gate failure (B262): a test runner started as a background
job from a shell without job control inherits SIGINT as ignored. An ignored signal stays
ignored across exec, and Python installs its KeyboardInterrupt handler only when SIGINT is not
ignored at start-up, so the sleeper ignored the interrupt script's SIGINT and the four tests
that wait for it to die timed out. The real kernel installs its own SIGINT handler
(``code_context_kernel.py``), so only the stand-in was affected.
"""

import os
import signal

from code_context_sleeper_support import ready_sleeper
from test_code_contexts import stop

SIGINT_DEADLINE_S = 10.0


def test_a_ready_sleeper_dies_on_sigint_when_the_runner_ignores_sigint() -> None:
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        sleeper = ready_sleeper()
    finally:
        signal.signal(signal.SIGINT, previous)
    try:
        os.kill(sleeper.pid, signal.SIGINT)

        assert sleeper.wait(timeout=SIGINT_DEADLINE_S) != 0
    finally:
        stop(sleeper)


def test_a_ready_sleeper_dies_on_sigint_when_the_runner_handles_sigint() -> None:
    sleeper = ready_sleeper()
    try:
        os.kill(sleeper.pid, signal.SIGINT)

        assert sleeper.wait(timeout=SIGINT_DEADLINE_S) != 0
    finally:
        stop(sleeper)
