"""Error and exit code rendering: relayed server text, validation lines and the error object.

Moved, unchanged, out of :mod:`sandfort_cli.output`, which re-exports every name here.
``cli_errors``, ``set_json_errors``, ``error_payload`` and the exit code helpers stay there.
"""

import ast
import json
import re
from collections.abc import Container, Mapping
from dataclasses import dataclass
from typing import Any

from sandfort_sdk import ApiError, InvalidResponseError, SandboxFailedError, SandfortSDKError
from sandfort_sdk.exceptions import request_id_tail

from sandfort_cli.error_hints import hint_for, plain_error_names
from sandfort_cli.escapes import DANGEROUS_SEQUENCE_RE
from sandfort_cli.name_rules import plain_name_rule, plain_name_rules
from sandfort_cli.sanitise import (
    ELLIPSIS,
    MAX_ECHOED_VALUE_CHARS,
    MAX_RELAYED_CHARS,
    MAX_RELAYED_CODE_CHARS,
    MAX_RELAYED_DEPTH,
    MAX_RELAYED_ENTRIES,
    MAX_RELAYED_ID_CHARS,
    USAGE_MESSAGE_CHARS,
    caller_key,
    clean_value,
    sanitise_text,
    scrub_local,
)

# A python string literal as ``repr`` writes it: single or double quoted, backslash escapes.
REPR_LITERAL_RE = re.compile(r"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*\"""")


class CliError(Exception):
    """``error: <message>``, exit status 1; ``client=True`` only for bad local input found
    before any request of the step was sent (json ``"source": "client"``)."""

    def __init__(self, *args: object, client: bool = False) -> None:
        super().__init__(*args)
        self.client = client


def _free_key(name: str, taken: Container[str]) -> str:
    """``name``, or ``name#<n>`` when sanitising made two keys the same (never overwritten)."""
    if name not in taken:
        return name
    number = 2
    while f"{name}#{number}" in taken:
        number += 1
    return f"{name}#{number}"


# A collection cut to ``MAX_RELAYED_ENTRIES`` stays pure; its dropped count is a sibling number
# named ``<key>_beyond_cap`` (the same name the missing scopes use).
BEYOND_CAP_SUFFIX = "_beyond_cap"
# Validation errors written out in the text line before the rest is only counted.
MAX_VALIDATION_LINES = 5
MAX_VALIDATION_LOC_PARTS = 10
VALIDATION_ERRORS_KEY = "errors"
# Text-line cap of one validation message: wide enough for a full list of allowed values (the
# twelve documented api key scopes come to about 200 characters). The json is cut as before.
MAX_VALIDATION_MESSAGE_CHARS = 600


@dataclass(frozen=True)
class RelayedEntry:
    """One kept entry of a relayed mapping: its printed name, its cleaned value and how many
    entries were cut from that value (``0`` when none)."""

    name: str
    value: Any
    omitted: int


@dataclass(frozen=True)
class RelayedMapping:
    """A relayed mapping: the json shape (cut children with their ``<key>_beyond_cap``
    sibling), the kept entries without those siblings, and how many entries were cut."""

    cleaned: dict[str, Any]
    entries: tuple[RelayedEntry, ...]
    omitted: int


def relay_mapping(value: Mapping[Any, Any], api_key: str, depth: int = 0) -> RelayedMapping:
    """The mapping branch of :func:`relay_value`, keeping the kept entries apart from the
    sibling counts so the text line can say ``and N more`` instead of the raw sibling."""
    pairs = sorted(value.items(), key=lambda pair: str(pair[0]))
    cleaned: dict[str, Any] = {}
    entries: list[RelayedEntry] = []
    for key, item in pairs[:MAX_RELAYED_ENTRIES]:
        shown_key = sanitise_text(str(key), api_key=api_key, limit=MAX_RELAYED_CODE_CHARS)
        name = _free_key(shown_key, cleaned)
        child, child_omitted = relay_value(item, api_key, depth + 1)
        cleaned[name] = child
        entries.append(RelayedEntry(name, child, child_omitted))
        if child_omitted:
            cleaned[_free_key(f"{name}{BEYOND_CAP_SUFFIX}", cleaned)] = child_omitted
    return RelayedMapping(cleaned, tuple(entries), max(0, len(pairs) - MAX_RELAYED_ENTRIES))


def _relay_mapping(
    value: Mapping[Any, Any], api_key: str, depth: int
) -> tuple[dict[str, Any], int]:
    """The mapping branch of :func:`relay_value`; sibling counts for cut children."""
    relayed = relay_mapping(value, api_key, depth)
    return relayed.cleaned, relayed.omitted


def relay_value(value: Any, api_key: str, depth: int = 0) -> tuple[Any, int]:
    """``value`` (a json-like server value) sanitised for printing, and how many entries of
    ``value`` itself were dropped by the entry cap.

    Strings are sanitised exactly as :func:`clean_value` does (also mapping keys); numbers,
    booleans and ``None`` stay; a level deeper than ``MAX_RELAYED_DEPTH`` becomes the ellipsis.
    A mapping or list holds at most ``MAX_RELAYED_ENTRIES`` entries and is never given a marker
    entry: the data stays what the server sent. A cut child of a mapping is reported by the
    sibling number ``<key>_beyond_cap``; a list has no room for a sibling, so the entries cut
    from the collections inside it are added to its own count. That count is the second result
    (the caller says it), so no cut is silent. Colliding keys are kept apart with ``#<n>``.
    """
    if isinstance(value, dict | list | tuple):
        if depth >= MAX_RELAYED_DEPTH:
            return ELLIPSIS, 0
        if isinstance(value, dict):
            return _relay_mapping(value, api_key, depth)
        return _relay_list(list(value), api_key, depth)
    return clean_value(value, api_key), 0


def _relay_list(items: list[Any], api_key: str, depth: int) -> tuple[list[Any], int]:
    """The list branch of :func:`relay_value`: the kept items, and the entries cut from the list
    itself plus those cut from the collections nested in it."""
    shown_items: list[Any] = []
    omitted = max(0, len(items) - MAX_RELAYED_ENTRIES)
    for item in items[:MAX_RELAYED_ENTRIES]:
        child, child_omitted = relay_value(item, api_key, depth + 1)
        shown_items.append(child)
        omitted += child_omitted
    return shown_items, omitted


def omitted_note(omitted: int) -> str:
    """``and N more`` for the text line of a cut collection (empty when nothing was cut)."""
    return f"and {omitted} more" if omitted > 0 else ""


def _detail_text(cleaned: Any) -> str:
    """One already-cleaned ``details`` value on one line: a string plain, the rest as json."""
    if isinstance(cleaned, str):
        return cleaned
    # Real characters, not \uXXXX escapes (the strings are already sanitised). A lone surrogate
    # cannot be written to a terminal, so it stays an escape instead of failing the echo.
    text = json.dumps(
        cleaned, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False
    )
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _validation_location(entry: Mapping[Any, Any], api_key: str) -> str:
    """The dotted ``loc`` of one validation error entry, sanitised (empty when it has none)."""
    loc = entry.get("loc")
    parts = loc[:MAX_VALIDATION_LOC_PARTS] if isinstance(loc, list | tuple) else [loc]
    plain = [str(part) for part in parts if isinstance(part, str | int)]
    return sanitise_text(".".join(plain), api_key=api_key, limit=MAX_ECHOED_VALUE_CHARS)


def _validation_line(entry: object, api_key: str) -> str | None:
    """``location: message`` for one validation error entry, or ``None`` if it has no message."""
    if not isinstance(entry, Mapping):
        return None
    message = entry.get("msg")
    if not isinstance(message, str) or not message.strip():
        return None
    where = _validation_location(entry, api_key)
    what = sanitise_text(message, api_key=api_key, limit=MAX_VALIDATION_MESSAGE_CHARS)
    return f"{where}: {what}" if where else what


def validation_head(message: str, errors: object, api_key: str) -> str:
    """``message`` without the first issue the server repeated after it.

    The server's validation message is ``<base>: <location>: <msg>`` (plus ``(and N more)``),
    which the pair list says again; the text line keeps only ``<base>``. A message that does
    not repeat the first issue's location is kept whole.
    """
    if not isinstance(errors, list | tuple) or not errors or not isinstance(errors[0], Mapping):
        return message
    where = _validation_location(errors[0], api_key)
    cut = message.find(f": {where}") if where else -1
    return message[:cut] if cut > 0 else message


def validation_summary(errors: object, api_key: str) -> str | None:
    """The server's validation ``errors`` list as ``location: message`` pairs joined by ``; ``
    (at most ``MAX_VALIDATION_LINES``, then ``and N more``), each part sanitised and capped.

    ``None`` when ``errors`` is not such a list (every shown entry needs a message), so the
    caller shows the value as it shows any other detail.
    """
    if not isinstance(errors, list | tuple) or not errors:
        return None
    lines: list[str] = []
    for entry in errors[:MAX_VALIDATION_LINES]:
        line = _validation_line(entry, api_key)
        if line is None:
            return None
        lines.append(line)
    note = omitted_note(len(errors) - len(lines))
    return "; ".join([*lines, note] if note else lines)


def _entry_text(entry: RelayedEntry) -> str:
    """``name=value`` for one kept detail; a cut collection ends in ``; and N more`` inside its
    closing bracket (as the validation list does), never in a raw ``_beyond_cap`` pair."""
    text = _detail_text(entry.value)
    if not entry.omitted:
        return f"{entry.name}={text}"
    note = omitted_note(entry.omitted)
    if text[-1:] in ("]", "}"):
        return f"{entry.name}={text[:-1]}; {note}{text[-1]}"
    return f"{entry.name}={text} ({note})"


def _details_pairs(details: Mapping[str, Any], api_key: str, *, skip_errors: bool) -> str:
    """The ``key=value`` pairs of ``details`` (without ``errors`` when ``skip_errors``)."""
    rest = {k: v for k, v in details.items() if not (skip_errors and k == VALIDATION_ERRORS_KEY)}
    relayed = relay_mapping(rest, api_key)
    parts = [_entry_text(entry) for entry in relayed.entries]
    if relayed.omitted:
        parts.append(omitted_note(relayed.omitted))
    return "; ".join(parts)


def describe_details(details: Mapping[str, Any], api_key: str | None = None) -> str:
    """``key=value`` pairs on one line; strings plain, everything else as compact json.

    The mapping is cleaned by the same rule the ``--json`` error uses (:func:`relay_value`):
    sanitising, the entry cap, colliding keys and the nesting depth. A cut says ``and N more``
    here: after the pairs for the mapping itself, inside the brackets for a cut child (the
    json's ``<key>_beyond_cap`` sibling is not printed). A validation ``errors`` list is written
    as ``errors=[location: message; ...]``.
    """
    key_for_masking = caller_key() if api_key is None else api_key
    summary = validation_summary(details.get(VALIDATION_ERRORS_KEY), key_for_masking)
    rest = _details_pairs(details, key_for_masking, skip_errors=summary is not None)
    if summary is None:
        return rest
    head = f"{VALIDATION_ERRORS_KEY}=[{summary}]"
    return f"{head}; {rest}" if rest else head


def details_text(details: object, api_key: str | None = None) -> str:
    """The text form of a server ``details`` value: an object as ``key=value`` pairs
    (:func:`describe_details`); anything else (a string, a list) as ``details=<value>``,
    cleaned by the same rule the ``--json`` error uses."""
    if isinstance(details, Mapping):
        return describe_details(details, api_key)
    key = caller_key() if api_key is None else api_key
    cleaned, omitted = relay_value(details, key)
    note = f", {omitted_note(omitted)}" if omitted else ""
    return f"details={_detail_text(cleaned)}{note}"


def _clean_id(value: object, api_key: str) -> str | None:
    """A request id from the server, sanitised and short; ``None`` stays ``None``."""
    if not isinstance(value, str):
        return None
    return sanitise_text(value, api_key=api_key, limit=MAX_RELAYED_ID_CHARS) or None


def clean_hint(hint: str, api_key: str | None = None) -> str:
    """A hint line (it may repeat what the user typed or an id from the server), sanitised."""
    key = caller_key() if api_key is None else api_key
    return sanitise_text(hint, api_key=key, limit=USAGE_MESSAGE_CHARS)


def clean_repr_literals(text: str, api_key: str) -> str:
    """``text`` with every quoted python literal in it (a value written with ``!r``) cleaned.

    A repr shows an escape byte as the four characters ``\\x1b``, so a key split by a terminal
    sequence would read as plain text to the sanitiser. Each literal is therefore evaluated back
    to the string it stands for, sanitised on its own (bounded by ``MAX_ECHOED_VALUE_CHARS``)
    and written again with ``repr``. A literal that does not evaluate to a string stays as is.
    """

    def clean(match: "re.Match[str]") -> str:
        try:
            value = ast.literal_eval(match.group(0))
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            return match.group(0)
        if not isinstance(value, str):
            return match.group(0)
        return repr(sanitise_text(value, api_key=api_key, limit=MAX_ECHOED_VALUE_CHARS))

    return REPR_LITERAL_RE.sub(clean, text)


def strip_dangerous_terminal(text: str) -> str:
    """``text`` without OSC (the clipboard write included), DCS, SOS, PM and APC sequences and
    their C1 introducers; everything else, CSI included, is kept exactly as it is.

    For program output that is relayed faithfully: nothing is masked or reshaped.
    """
    return DANGEROUS_SEQUENCE_RE.sub("", text)


def _message_text(exc: SandfortSDKError | CliError, api_key: str) -> str:
    """``str(exc)`` as it may be printed: SDK errors carry server or network text (sanitised
    and capped), a CLI error is the CLI's own text (control characters and keys removed). A
    Python exception class name in it (``IsADirectoryError``) is written in plain words."""
    if isinstance(exc, SandfortSDKError):
        text = plain_error_names(str(exc))
        if isinstance(exc, InvalidResponseError):  # its messages quote the bad value with !r
            text = clean_repr_literals(text, api_key)
        return sanitise_text(text, api_key=api_key, limit=USAGE_MESSAGE_CHARS)
    return scrub_local(plain_error_names(str(exc)), api_key)


def api_error_text(exc: ApiError, api_key: str) -> str:
    """The server error line (:func:`_api_error_line`); a CAPACITY error gets one more line,
    its hint (:mod:`sandfort_cli.error_hints`). Text mode only: the json error object is built
    elsewhere."""
    line = _api_error_line(exc, api_key)
    hint = hint_for(exc)
    return line if hint is None else f"{line}\n{hint}"


def _api_error_line(exc: ApiError, api_key: str) -> str:
    """``<code>: <message> (<details>)`` for a server error.

    A validation answer is ``<code>: <base message>: <location: message>; ...`` with the pair
    list written once (the server's copy of the first pair and its count are dropped from the
    message), and any other details in the parentheses.
    """
    code = sanitise_text(exc.code, api_key=api_key, limit=MAX_RELAYED_CODE_CHARS)
    details = plain_name_rules(exc.details)
    errors = details.get(VALIDATION_ERRORS_KEY) if isinstance(details, Mapping) else None
    summary = validation_summary(errors, api_key)
    message = sanitise_text(
        plain_name_rule(exc.message),
        api_key=api_key,
        limit=MAX_RELAYED_CHARS if summary is None else MAX_VALIDATION_MESSAGE_CHARS,
    )
    if summary is None or not isinstance(details, Mapping):
        shown_details = details_text(details, api_key) if details else ""
        base = f"{code}: {message}"
        return f"{base} ({shown_details})" if shown_details else base
    head = validation_head(message, errors, api_key)
    base = f"{code}: {head}: {summary}" if head else f"{code}: {summary}"
    rest = _details_pairs(details, api_key, skip_errors=True)
    return f"{base} ({rest})" if rest else base


def describe_error(exc: SandfortSDKError | CliError) -> str:
    """The text line of ``exc``; a ``request_id`` is named once, at the end (the SDK's tail).

    Everything the server said (code, message, details, ids) is sanitised and capped, so a
    hostile reply cannot put terminal escapes, credentials or the caller's key on the terminal.
    """
    api_key = caller_key()
    if isinstance(exc, ApiError):
        text = api_error_text(exc, api_key)
    elif isinstance(exc, SandboxFailedError):
        text = with_error_code(exc, api_key)
    else:
        text = _message_text(exc, api_key)
    request_id = _clean_id(getattr(exc, "request_id", None), api_key)
    if isinstance(exc, ApiError):  # the id ends the error line, ahead of any hint line
        head, newline, hint = text.partition("\n")
        return head + request_id_tail(text, request_id) + newline + hint
    return text + request_id_tail(text, request_id)


def with_error_code(failed: SandboxFailedError, api_key: str | None = None) -> str:
    """The failure text with ``[<error_code>]`` after the state: "... is error [code]: ...".

    Built from the code-free message. With a code that does not fit after the state (the text
    does not name it in the SDK's form), the code is appended at the end instead. The message,
    code, id and state are server text and are sanitised.
    """
    key = caller_key() if api_key is None else api_key
    text = sanitise_text(failed.message, api_key=key, limit=USAGE_MESSAGE_CHARS)
    if not failed.error_code:
        return text
    code = sanitise_text(failed.error_code, api_key=key, limit=MAX_RELAYED_CODE_CHARS)
    sandbox_id = sanitise_text(failed.sandbox_id, api_key=key, limit=MAX_RELAYED_ID_CHARS)
    state = sanitise_text(failed.state, api_key=key, limit=MAX_RELAYED_CODE_CHARS)
    prefix = f"sandbox {sandbox_id} is {state}"
    if not text.startswith(prefix):
        return f"{text} [{code}]"
    return f"{prefix} [{code}]{text[len(prefix) :]}"
