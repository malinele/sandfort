"""Run an SDK export into a ``-o`` file that is only replaced when that is allowed.

The SDK export methods end with an unconditional rename onto their target. Without ``--force``
that would replace a file another process created while a long download ran. So the export goes
to a placeholder file beside the target, and the placeholder is published with
:func:`sandfort_cli.atomic_write.publish`, which checks the target again just before the rename.
A target that is not a regular file (the null device, a fifo) is written in place, as before.
"""

import os
import tempfile
from collections.abc import Callable
from pathlib import Path

from sandfort_cli.atomic_write import Target, cannot_create_temporary, publish

PLACEHOLDER_SUFFIX = ".part"


def export_to_target(target: Target, export: Callable[[Path], int], *, force: bool) -> int:
    """The bytes ``export`` wrote; ``export`` receives the path to write to.

    A failed export, or a target that appeared during it without ``force``, leaves no
    temporary file behind and keeps whatever is at the target.
    """
    if target.direct:
        return export(target.final)
    directory = target.final.parent
    try:
        descriptor, name = tempfile.mkstemp(
            prefix=f".{target.final.name}.", suffix=PLACEHOLDER_SUFFIX, dir=directory
        )
    except OSError as exc:
        raise cannot_create_temporary(target.path, directory, exc) from None
    os.close(descriptor)
    placeholder = Path(name)
    try:
        written = export(placeholder)
        publish(placeholder, target, force=force)
    except BaseException:
        placeholder.unlink(missing_ok=True)
        raise
    return written
