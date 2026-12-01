"""SDK round 113 (B77): the SSE decoder, the audit export stream and ``fs.read_bytes`` are bounded.

The decoder keeps one pending line and the data of one pending event, each capped at 8 MiB, and
scans every chunk once (no re-concatenation). The audit export stream caps its pending line.
"""

import sys
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_sdk import AsyncAudit, Audit, InvalidResponseError  # noqa: E402
from sandfort_sdk._sse import MAX_PENDING_BYTES, SseDecoder  # noqa: E402
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402
from sandfort_sdk.audit_continuation import MAX_LINE_CHARS  # noqa: E402
from sandfort_sdk.process import SseDecoder as ReexportedDecoder  # noqa: E402
from sandfort_sdk.process import SseFrame as ReexportedFrame  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
MIB = 1024 * 1024


def feed_all(decoder: SseDecoder, chunks: Iterator[bytes]) -> None:
    for chunk in chunks:
        decoder.feed(chunk)


def pieces(total: int, size: int, filler: bytes = b"x") -> Iterator[bytes]:
    block = filler * size
    for _ in range(total // size):
        yield block


def test_process_module_still_exports_the_decoder() -> None:
    from sandfort_sdk._sse import SseFrame

    assert ReexportedDecoder is SseDecoder
    assert ReexportedFrame is SseFrame


def test_decoder_still_decodes_frames_split_across_chunks() -> None:
    decoder = SseDecoder()
    frames = decoder.feed(b"event: stdout\ndata: {\"a\"")
    frames += decoder.feed(b": 1}\r\nid: 7\n\n: keepalive\n\n")
    frames += decoder.feed(b"data: one\ndata: two\n\n")

    assert [(f.event, f.data, f.id) for f in frames] == [
        ("stdout", '{"a": 1}', "7"),
        ("message", "one\ntwo", None),
    ]


def test_a_line_over_the_cap_without_a_newline_raises() -> None:
    decoder = SseDecoder()

    with pytest.raises(InvalidResponseError):
        feed_all(decoder, pieces(MAX_PENDING_BYTES + 64 * 1024, 64 * 1024))


def test_a_line_of_exactly_the_cap_is_accepted() -> None:
    decoder = SseDecoder()
    feed_all(decoder, pieces(MAX_PENDING_BYTES, 64 * 1024))

    decoder.feed(b"\n")  # a data-less line: no frame, no error


def test_many_data_lines_without_a_blank_line_raise() -> None:
    decoder = SseDecoder()
    line = b"data: " + b"y" * 1000 + b"\n"

    with pytest.raises(InvalidResponseError):
        for _ in range((MAX_PENDING_BYTES // 1000) + 100):
            decoder.feed(line)


def data_lines(count: int, value: bytes) -> list[bytes]:
    return [b"data: " + value + b"\n"] * count


def test_event_data_of_exactly_the_cap_is_accepted() -> None:
    # Each data line counts its encoded bytes plus 1 for the newline that joins it to the next.
    # 8 lines of 1 MiB - 1 bytes are 8 * 1 MiB = MAX_PENDING_BYTES accounted bytes.
    decoder = SseDecoder()
    value = b"x" * (MAX_PENDING_BYTES // 8 - 1)

    for line in data_lines(8, value):
        assert decoder.feed(line) == []
    frames = decoder.feed(b"\n")

    assert [f.data for f in frames] == ["\n".join([value.decode()] * 8)]


def test_event_data_one_byte_over_the_cap_raises() -> None:
    decoder = SseDecoder()
    value = b"x" * (MAX_PENDING_BYTES // 8 - 1)
    for line in data_lines(7, value):
        decoder.feed(line)

    with pytest.raises(InvalidResponseError, match="data of one"):
        decoder.feed(b"data: " + value + b"x\n")

    assert decoder.pending_bytes() == 0


def test_event_data_cap_counts_encoded_bytes_not_characters() -> None:
    # "e" with an acute accent is 2 UTF-8 bytes. 8 lines of 524287 of them plus one ASCII byte
    # are 1 MiB - 1 bytes each: exactly the cap. One more ASCII byte on the last line is over.
    value = "\u00e9".encode() * 524287 + b"x"
    assert len(value) == MIB - 1
    ok = SseDecoder()
    for line in data_lines(8, value):
        ok.feed(line)
    assert len(ok.feed(b"\n")) == 1

    over = SseDecoder()
    for line in data_lines(7, value):
        over.feed(line)
    with pytest.raises(InvalidResponseError):
        over.feed(b"data: " + value + b"x\n")


def test_event_data_cap_restarts_after_a_dispatched_event() -> None:
    decoder = SseDecoder()
    value = b"x" * (MAX_PENDING_BYTES // 8 - 1)
    for _ in range(3):
        for line in data_lines(8, value):
            decoder.feed(line)
        assert len(decoder.feed(b"\n")) == 1


def test_a_long_valid_stream_of_small_frames_is_not_limited() -> None:
    decoder = SseDecoder()
    total = 0
    for _ in range(20_000):
        total += len(decoder.feed(b"event: stdout\ndata: " + b"z" * 1000 + b"\n\n"))

    assert total == 20_000


def test_feeding_a_huge_unterminated_line_in_small_chunks_is_not_quadratic() -> None:
    decoder = SseDecoder()
    started = time.monotonic()

    with pytest.raises(InvalidResponseError):
        feed_all(decoder, pieces(32 * MIB, 4096))

    assert time.monotonic() - started < 2.0


def test_a_line_just_under_the_cap_in_tiny_chunks_finishes_quickly() -> None:
    decoder = SseDecoder()
    started = time.monotonic()
    feed_all(decoder, pieces(4 * MIB, 4096))
    decoder.feed(b"\n")

    assert time.monotonic() - started < 2.0


def test_a_failed_decoder_does_not_keep_the_oversized_buffer() -> None:
    decoder = SseDecoder()
    with pytest.raises(InvalidResponseError):
        feed_all(decoder, pieces(MAX_PENDING_BYTES + 64 * 1024, 64 * 1024))

    assert decoder.pending_bytes() == 0


# --- audit export stream ----------------------------------------------------------------------


class ChunkedBody(httpx.SyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    def __iter__(self) -> Iterator[bytes]:
        yield from self._chunks


class AsyncChunkedBody(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


def sync_audit(chunks: list[bytes]) -> Audit:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=ChunkedBody(chunks))

    transport = SyncTransport(BASE, KEY, 30.0, max_retries=0)
    transport._http.close()
    transport._http = httpx.Client(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, 30.0)
    )
    return Audit(transport)


def async_audit(chunks: list[bytes]) -> AsyncAudit:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=AsyncChunkedBody(chunks))

    transport = AsyncTransport(BASE, KEY, 30.0, max_retries=0)
    transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, 30.0)
    )
    return AsyncAudit(transport)


def test_sync_audit_export_of_a_2_mib_body_without_a_newline_raises() -> None:
    audit = sync_audit([b"a" * (64 * 1024)] * 32)

    with pytest.raises(InvalidResponseError):
        list(audit.export_lines())


async def test_async_audit_export_of_a_2_mib_body_without_a_newline_raises() -> None:
    audit = async_audit([b"a" * (64 * 1024)] * 32)

    with pytest.raises(InvalidResponseError):
        _ = [line async for line in audit.export_lines()]


def test_sync_audit_export_with_normal_lines_is_unchanged() -> None:
    body = [b'{"a":1}\n{"b"', b':2}\n', b"tail"]

    assert list(sync_audit(body).export_lines()) == ['{"a":1}\n', '{"b":2}\n', "tail"]


async def test_async_audit_export_with_a_line_at_the_cap_is_accepted() -> None:
    line = b"a" * MAX_LINE_CHARS + b"\n"
    audit = async_audit([line[i : i + 65536] for i in range(0, len(line), 65536)])

    lines = [item async for item in audit.export_lines()]

    assert len(lines) == 1
    assert len(lines[0]) == MAX_LINE_CHARS + 1


def test_sync_audit_export_yields_the_complete_lines_before_the_too_long_line_raises() -> None:
    audit = sync_audit([b'{"a":1}\n' + b"a" * (MAX_LINE_CHARS + 10)])
    seen: list[str] = []

    with pytest.raises(InvalidResponseError):
        for line in audit.export_lines():
            seen.append(line)

    assert seen == ['{"a":1}\n']


async def test_async_audit_export_yields_the_complete_lines_before_the_too_long_line_raises() -> (
    None
):
    audit = async_audit([b'{"a":1}\n' + b"a" * (MAX_LINE_CHARS + 10)])
    seen: list[str] = []

    with pytest.raises(InvalidResponseError):
        async for line in audit.export_lines():
            seen.append(line)

    assert seen == ['{"a":1}\n']


# --- audit export: the unfinished rest (no newline yet) may hold MAX_LINE_CHARS + 1 characters ---
# The rule (backlog B77): the pending line is capped at MAX_LINE_CHARS + 1, the longest valid
# line (MAX_LINE_CHARS characters) plus its line end.

REST_LIMIT = MAX_LINE_CHARS + 1


def split_body(size: int, parts: int) -> list[bytes]:
    cut = size // parts
    return [b"a" * cut] * (parts - 1) + [b"a" * (size - cut * (parts - 1))]


@pytest.mark.parametrize("parts", [1, 4])
def test_sync_export_rest_of_exactly_the_limit_is_accepted(parts: int) -> None:
    lines = list(sync_audit(split_body(REST_LIMIT, parts)).export_lines())

    assert lines == ["a" * REST_LIMIT]


@pytest.mark.parametrize("parts", [1, 4])
def test_sync_export_rest_one_over_the_limit_raises(parts: int) -> None:
    audit = sync_audit(split_body(REST_LIMIT + 1, parts))

    with pytest.raises(InvalidResponseError, match="audit export line"):
        list(audit.export_lines())


@pytest.mark.parametrize("parts", [1, 4])
async def test_async_export_rest_of_exactly_the_limit_is_accepted(parts: int) -> None:
    lines = [item async for item in async_audit(split_body(REST_LIMIT, parts)).export_lines()]

    assert lines == ["a" * REST_LIMIT]


@pytest.mark.parametrize("parts", [1, 4])
async def test_async_export_rest_one_over_the_limit_raises(parts: int) -> None:
    audit = async_audit(split_body(REST_LIMIT + 1, parts))

    with pytest.raises(InvalidResponseError, match="audit export line"):
        _ = [item async for item in audit.export_lines()]
