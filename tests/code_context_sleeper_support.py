"""A stand-in kernel process for the interrupt script tests: a sleeper that dies on SIGINT.

Shared by ``test_code_context_interrupt`` and ``test_code_context_polish_r64``.
"""

import select
import subprocess
import sys

from test_code_contexts import stop

READY_DEADLINE_S = 30.0
# The sleeper installs the KeyboardInterrupt handler itself, before it reports ready. A runner
# started as a background job without job control hands its children SIGINT as ignored, and
# Python then installs no handler at start-up, so the interrupt never ended the sleeper (B262).
READY_SLEEPER_CODE = (
    "import signal, time; signal.signal(signal.SIGINT, signal.default_int_handler); "
    "print('ready', flush=True); time.sleep(60)"
)


def ready_sleeper() -> subprocess.Popen[bytes]:
    """A sleeper that has finished interpreter start-up and is about to sleep.

    A SIGINT that lands while a fresh interpreter is still importing (slow under load) can be
    swallowed by the start-up code, leaving a process that never dies. Tests that assert the
    sleeper ends on SIGINT must therefore signal it only after it reports ready.

    Diagnosis of the earlier flake: the SIGINT landed before the fresh interpreter had installed
    its default SIGINT handler, so it never became a KeyboardInterrupt and the sleeper lived on.
    The sleeper also installs that handler itself, because an inherited ignored SIGINT would
    otherwise leave it without one (B262).
    """
    process = subprocess.Popen([sys.executable, "-c", READY_SLEEPER_CODE], stdout=subprocess.PIPE)
    assert process.stdout is not None
    try:
        readable, _, _ = select.select([process.stdout], [], [], READY_DEADLINE_S)
        assert readable, "the sleeper never reported ready"
        assert process.stdout.readline() == b"ready\n"
    except BaseException:
        stop(process)
        raise
    finally:
        process.stdout.close()
    return process
