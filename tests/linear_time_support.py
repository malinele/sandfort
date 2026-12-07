"""Check that a text function grows linearly with its input, whatever the machine load (B138).

A fixed wall-clock limit fails on a loaded machine and proves nothing about growth. This helper
times the same function on two input sizes, ``SIZE_FACTOR`` apart, in the same test, and compares
the two best-of-``REPEATS`` times. The times are the CPU time of the calling thread
(``time.thread_time``), not wall-clock time: the small input often finishes inside one scheduler
slice while the large one spans many, so under wall-clock timing a loaded machine inflates only
the large time and the ratio grows with the load. CPU time is not charged while the thread is
descheduled, so the ratio stays near ``SIZE_FACTOR`` for linear work under any load, and near its
square for quadratic work. ``MAX_TIME_RATIO`` sits between the two (about 2.5 times either side).

``NOISE_FLOOR_SECONDS`` keeps a function that is nearly free (a few microseconds) from failing on
the coarse resolution of a CPU timer or one slow sample. It also bounds what the check can see:
when the small input takes less than the floor, the large input is held only to
``MAX_TIME_RATIO`` times the floor (an absolute 120 ms), so a quadratic cost below that passes.
The same holds above the floor: the check fails only when the quadratic part is about 30 percent
of the small input's time (8 * 0.7 + 64 * 0.3 = 24), so a quadratic cost that is a small share of
a stage's linear work (a scan of the whole word at every tenth mark was about 5 percent) passes.
"""

import time
from collections.abc import Callable

SIZE_FACTOR = 8
MAX_TIME_RATIO = 24.0
REPEATS = 3
NOISE_FLOOR_SECONDS = 0.005


def _timed(work: Callable[[str], object], text: str) -> float:
    started = time.thread_time()
    work(text)
    return time.thread_time() - started


def best_times(
    work: Callable[[str], object], small: str, large: str, repeats: int = REPEATS
) -> tuple[float, float]:
    """The best of ``repeats`` timings of ``work`` on ``small`` and on ``large``, measured in
    turns."""
    best_small = float("inf")
    best_large = float("inf")
    for _ in range(repeats):
        best_small = min(best_small, _timed(work, small))
        best_large = min(best_large, _timed(work, large))
    return best_small, best_large


def assert_linear_time(
    work: Callable[[str], object], make_text: Callable[[int], str], large_chars: int
) -> None:
    """Fail when ``work`` on ``large_chars`` characters takes more than ``MAX_TIME_RATIO`` times
    as long as on ``large_chars // SIZE_FACTOR`` characters (plus the noise floor)."""
    small = make_text(large_chars // SIZE_FACTOR)
    large = make_text(large_chars)
    assert len(large) >= large_chars
    assert len(large) >= SIZE_FACTOR * len(small) * 0.9, "the two inputs must differ in size"
    best_small, best_large = best_times(work, small, large)
    allowed = MAX_TIME_RATIO * max(best_small, NOISE_FLOOR_SECONDS)
    assert best_large <= allowed, (
        f"{SIZE_FACTOR}x the input took {best_large:.4f}s against {best_small:.4f}s "
        f"(allowed {allowed:.4f}s): growth is not linear"
    )
