"""Reading helpers of ``audit verify-head``: the export file (or standard input) with bounded
lines, an earlier export for ``--previous``, the line format watch behind the BOM / CRLF hint,
and the command class that refuses a repeated single-value option.

``sandfort_cli.audit_verify_cmd`` re-exports these names.
"""

import io
import sys
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TextIO

from sandfort_sdk.audit_continuation import event_lines
from sandfort_sdk.audit_export import ExportScan, bounded_lines, scan_export
from sandfort_sdk.audit_since_head import SinceWatch
from typer.core import TyperCommand, TyperOption

try:  # typer 0.27+ vendors click; its classes are not the installed click's
    from typer._click import core as click_core
    from typer._click import exceptions as click_exceptions
except ImportError:  # pragma: no cover - older typer builds on the installed click
    from click import core as click_core  # type: ignore[no-redef]
    from click import exceptions as click_exceptions  # type: ignore[no-redef]

from sandfort_cli.output import CliError, shown
from sandfort_cli.sanitise import caller_key

NO_TRAILER = "{name} does not end with an audit_head trailer line"
STDIN_ARGUMENT = "-"
STDIN_NAME = "standard input"
EMPTY_PREVIOUS = "the previous export has no event rows: {name}"
BYTE_FOR_BYTE = "exports must be verified byte for byte as downloaded"
BOM = "\ufeff"


def option_name(token: str) -> str:
    return token.split("=", 1)[0]


class SingleValueCommand(TyperCommand):
    """A command that refuses a single-value option given more than once.

    Click keeps the last value of a repeated option without a word; for an audit query that
    silently changes what is asked, so a repeat is a usage error naming the option.
    """

    def value_options(self) -> dict[str, TyperOption]:
        return {
            name: param
            for param in self.params
            if isinstance(param, TyperOption) and not param.is_flag and not param.multiple
            for name in param.opts
        }

    def parse_args(self, ctx: click_core.Context, args: list[str]) -> list[str]:
        options = self.value_options()
        seen: set[str] = set()
        tokens = iter(args)
        for token in tokens:
            if token == "--":
                break
            name = option_name(token)
            if not name.startswith("--") or name not in options:
                continue
            if name in seen:
                raise click_exceptions.UsageError(f"{name} was given more than once", ctx=ctx)
            seen.add(name)
            if "=" not in token:
                next(tokens, None)  # the option's value
        return super().parse_args(ctx, args)


class LineFormat:
    """Notes, while an export is read, whether it has a BOM or CRLF line endings."""

    def __init__(self, since: SinceWatch | None = None) -> None:
        self.bom = False
        self.crlf = False
        self.since = since  # also looks for the --since-head row in the lines it passes on

    def watch(self, lines: Iterable[str]) -> Iterator[str]:
        for number, line in enumerate(lines):
            if self.since is not None:
                self.since.feed(line)
            self.bom = self.bom or (number == 0 and line.startswith(BOM))
            self.crlf = self.crlf or line.endswith("\r\n")
            yield line

    def hint(self) -> str | None:
        """The hint line when the file was changed after the download; else ``None``."""
        found = [
            text for flag, text in ((self.crlf, "CRLF line endings"), (self.bom, "a BOM")) if flag
        ]
        return f"the file has {' and '.join(found)}; {BYTE_FOR_BYTE}" if found else None


def open_export(path: Path) -> TextIO:
    """``path`` opened for line-by-line reading; undecodable bytes survive as escapes."""
    return path.open(encoding="utf-8", errors="surrogateescape", newline="\n")


@contextmanager
def open_source(path: Path) -> Iterator[TextIO]:
    """The export ``path`` for reading; ``-`` is standard input (left open afterwards)."""
    if str(path) != STDIN_ARGUMENT:
        with open_export(path) as handle:
            yield handle
        return
    wrapper = io.TextIOWrapper(
        sys.stdin.buffer, encoding="utf-8", errors="surrogateescape", newline="\n"
    )
    try:
        yield wrapper
    finally:
        wrapper.detach()


def display_name(path: Path) -> str:
    return STDIN_NAME if str(path) == STDIN_ARGUMENT else shown(str(path), caller_key())


def read_export(
    path: Path, previous: Path | None = None, line_format: LineFormat | None = None
) -> ExportScan:
    """The trailer and the row linkage of an export file, read once with bounded lines.

    A missing or unreadable file, an empty one, or one without any valid event row whose last
    non-blank line is not a usable ``audit_head``, is a usage error; a bad row, bytes that are
    not UTF-8 inside a row, and a missing trailer after valid rows are not (they fail the check
    later). The file is decoded line by line (undecodable bytes survive as surrogate escapes,
    which the scan reports as ``malformed_row``). With ``previous``, that earlier export is read
    in step and its event lines must be a byte prefix of this file's.
    """
    name = display_name(path)
    watch = (line_format or LineFormat()).watch
    try:
        with open_source(path) as handle:
            if previous is None:
                return scan_export(watch(bounded_lines(handle)))
            return scan_earlier(watch(bounded_lines(handle)), previous)
    except FileNotFoundError:
        raise CliError(f"no such file: {name}", client=True) from None
    except OSError as exc:
        raise CliError(f"cannot read {name}: {type(exc).__name__}", client=True) from None
    except ValueError as exc:
        detail = shown(str(exc), caller_key())
        raise CliError(f"{NO_TRAILER.format(name=name)} ({detail})", client=True) from None


def scan_earlier(lines: Iterable[str], previous: Path) -> ExportScan:
    """The scan of the export ``lines`` compared with the earlier export ``previous``, which
    must hold at least one event row (an empty one proves nothing)."""
    earlier = shown(str(previous), caller_key())
    try:
        with open_export(previous) as probe:
            if next(event_lines(bounded_lines(probe)), None) is None:
                raise CliError(EMPTY_PREVIOUS.format(name=earlier), client=True)
        with open_export(previous) as other:
            return scan_export(lines, bounded_lines(other))
    except FileNotFoundError:
        raise CliError(f"no such file: {earlier}", client=True) from None
    except OSError as exc:
        raise CliError(f"cannot read {earlier}: {type(exc).__name__}", client=True) from None
