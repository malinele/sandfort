"""B250: ``merge_loss`` (the single pair loss widening B210 replaced) is gone.

The live loss interval code is ``sandfort.domain.loss_intervals`` (a bounded list of intervals).
This guard keeps the dead helper from coming back and keeps ``later``, which is still used.
"""

from sandfort.domain import egress_summary, loss_intervals


def test_the_old_single_pair_merge_is_removed() -> None:
    assert not hasattr(egress_summary, "merge_loss")


def test_the_bounded_interval_code_is_the_one_that_remains() -> None:
    assert hasattr(loss_intervals, "bounded")
    assert hasattr(egress_summary, "later")
