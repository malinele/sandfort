"""SDK round 113 (B77): ``fs.read_bytes(..., max_bytes=N)`` stops a download that grows past N."""

import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_sdk import InvalidResponseError  # noqa: E402
from sandfort_sdk._transport import AsyncTransport, SyncTransport, client_kwargs  # noqa: E402
from sandfort_sdk.fs import DOWNLOAD_CHUNK_BYTES, AsyncFs, Fs  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
OCTET = {"Content-Type": "application/octet-stream"}


class Body(httpx.SyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False
        self.sent = 0

    def __iter__(self) -> Iterator[bytes]:
        for chunk in self._chunks:
            self.sent += 1
            yield chunk

    def close(self) -> None:
        self.closed = True


class AsyncBody(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            self.sent += 1
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


def sync_fs(body: Body) -> Fs:
    transport = SyncTransport(BASE, KEY, 30.0, max_retries=0)
    transport._http.close()
    transport._http = httpx.Client(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, headers=OCTET, stream=body)),
        **client_kwargs(BASE, KEY, 30.0),
    )
    return Fs("sbx_1", transport)


def async_fs(body: AsyncBody) -> AsyncFs:
    transport = AsyncTransport(BASE, KEY, 30.0, max_retries=0)
    transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, headers=OCTET, stream=body)),
        **client_kwargs(BASE, KEY, 30.0),
    )
    return AsyncFs("sbx_1", transport)


def test_read_bytes_without_a_limit_is_unchanged() -> None:
    assert sync_fs(Body([b"ab", b"cd"])).read_bytes("/w/f") == b"abcd"


def test_read_bytes_within_the_limit_returns_the_file() -> None:
    assert sync_fs(Body([b"ab", b"cd"])).read_bytes("/w/f", max_bytes=4) == b"abcd"


def test_read_bytes_past_the_limit_raises_and_releases_the_response() -> None:
    body = Body([b"a" * 10] * 50)

    with pytest.raises(InvalidResponseError, match="max_bytes"):
        sync_fs(body).read_bytes("/w/f", max_bytes=25)

    assert body.closed


def test_read_bytes_stops_pulling_the_body_once_the_limit_is_passed() -> None:
    # The SDK re-chunks the body to DOWNLOAD_CHUNK_BYTES, so use whole chunks: two fit in
    # 2.5 chunks, the third trips the limit and the other 47 are never pulled from the wire.
    body = Body([b"a" * DOWNLOAD_CHUNK_BYTES] * 50)

    with pytest.raises(InvalidResponseError, match="max_bytes"):
        sync_fs(body).read_bytes("/w/f", max_bytes=DOWNLOAD_CHUNK_BYTES * 5 // 2)

    assert body.closed
    assert body.sent == 3


def test_read_bytes_one_byte_over_the_limit_raises() -> None:
    with pytest.raises(InvalidResponseError, match="max_bytes"):
        sync_fs(Body([b"ab", b"cde"])).read_bytes("/w/f", max_bytes=4)


def test_read_bytes_of_exactly_the_limit_in_many_chunks_returns_the_file() -> None:
    body = Body([b"a"] * 4)

    assert sync_fs(body).read_bytes("/w/f", max_bytes=4) == b"aaaa"
    assert body.sent == 4


@pytest.mark.parametrize("bad", [0, -1, True, 1.5])
def test_read_bytes_rejects_a_bad_limit(bad: object) -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        sync_fs(Body([b"x"])).read_bytes("/w/f", max_bytes=bad)  # type: ignore[arg-type]


async def test_async_read_bytes_within_the_limit_returns_the_file() -> None:
    assert await async_fs(AsyncBody([b"ab", b"cd"])).read_bytes("/w/f", max_bytes=4) == b"abcd"


async def test_async_read_bytes_past_the_limit_raises_and_releases_the_response() -> None:
    body = AsyncBody([b"a" * 10] * 50)

    with pytest.raises(InvalidResponseError, match="max_bytes"):
        await async_fs(body).read_bytes("/w/f", max_bytes=25)

    assert body.closed


async def test_async_read_bytes_stops_pulling_the_body_once_the_limit_is_passed() -> None:
    body = AsyncBody([b"a" * DOWNLOAD_CHUNK_BYTES] * 50)

    with pytest.raises(InvalidResponseError, match="max_bytes"):
        await async_fs(body).read_bytes("/w/f", max_bytes=DOWNLOAD_CHUNK_BYTES * 5 // 2)

    assert body.closed
    assert body.sent == 3


async def test_async_read_bytes_one_byte_over_the_limit_raises() -> None:
    with pytest.raises(InvalidResponseError, match="max_bytes"):
        await async_fs(AsyncBody([b"ab", b"cde"])).read_bytes("/w/f", max_bytes=4)
