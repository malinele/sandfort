"""SDK round 113 (B76, SDK half): snapshot and volume export write the target atomically.

The body goes to a 0600 temporary file in the target's directory and replaces the target with
``os.replace`` only after the last byte arrived. A failed download therefore leaves a file that
was already there untouched and no temporary file behind. A symlink at the target path is
replaced by the new file, never written through (a behaviour change, marked BREAKING).
"""

import os
import stat
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
from sandfort_sdk import AsyncClient, Client, TransportError  # noqa: E402
from sandfort_sdk._transport import client_kwargs  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key"
EXPORT = "/v1/volumes/vol_1/export"


class BrokenStream(httpx.SyncByteStream):
    def __iter__(self) -> Iterator[bytes]:
        yield b"partial"
        raise httpx.ReadError("connection lost")


class AsyncBrokenStream(httpx.AsyncByteStream):
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"partial"
        raise httpx.ReadError("connection lost")


def sync_client(response: httpx.Response) -> Client:
    client = Client(BASE, KEY)
    client._transport._http.close()
    client._transport._http = httpx.Client(
        transport=httpx.MockTransport(lambda request: response), **client_kwargs(BASE, KEY, 30.0)
    )
    return client


async def async_client(response: httpx.Response) -> AsyncClient:
    client = AsyncClient(BASE, KEY)
    await client._transport._http.aclose()
    client._transport._http = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: response), **client_kwargs(BASE, KEY, 30.0)
    )
    return client


def good() -> httpx.Response:
    return httpx.Response(200, content=b"new-bytes")


def broken() -> httpx.Response:
    return httpx.Response(200, stream=BrokenStream())


def listing(directory: Path) -> list[str]:
    return sorted(item.name for item in directory.iterdir())


def test_failed_volume_export_keeps_an_existing_target(tmp_path: Path) -> None:
    target = tmp_path / "data.tar.gz"
    target.write_bytes(b"keep")

    with pytest.raises(TransportError):
        sync_client(broken()).volumes.export("vol_1", target)

    assert target.read_bytes() == b"keep"
    assert listing(tmp_path) == ["data.tar.gz"]


def test_failed_snapshot_export_keeps_an_existing_target(tmp_path: Path) -> None:
    target = tmp_path / "snap.tar"
    target.write_bytes(b"keep")

    with pytest.raises(TransportError):
        sync_client(broken()).snapshots.export("snap_1", target)

    assert target.read_bytes() == b"keep"
    assert listing(tmp_path) == ["snap.tar"]


async def test_async_failed_volume_export_keeps_an_existing_target(tmp_path: Path) -> None:
    target = tmp_path / "data.tar.gz"
    target.write_bytes(b"keep")
    client = await async_client(httpx.Response(200, stream=AsyncBrokenStream()))

    with pytest.raises(TransportError):
        await client.volumes.export("vol_1", target)
    await client.aclose()

    assert target.read_bytes() == b"keep"
    assert listing(tmp_path) == ["data.tar.gz"]


async def test_async_failed_snapshot_export_keeps_an_existing_target(tmp_path: Path) -> None:
    target = tmp_path / "snap.tar"
    target.write_bytes(b"keep")
    client = await async_client(httpx.Response(200, stream=AsyncBrokenStream()))

    with pytest.raises(TransportError):
        await client.snapshots.export("snap_1", target)
    await client.aclose()

    assert target.read_bytes() == b"keep"
    assert listing(tmp_path) == ["snap.tar"]


def test_failed_export_without_a_target_leaves_nothing(tmp_path: Path) -> None:
    with pytest.raises(TransportError):
        sync_client(broken()).volumes.export("vol_1", tmp_path / "data.tar.gz")

    assert listing(tmp_path) == []


def test_successful_export_replaces_the_target_with_a_0600_file(tmp_path: Path) -> None:
    target = tmp_path / "data.tar.gz"
    target.write_bytes(b"old content that is longer")
    target.chmod(0o644)

    written = sync_client(good()).volumes.export("vol_1", target)

    assert written == 9
    assert target.read_bytes() == b"new-bytes"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert listing(tmp_path) == ["data.tar.gz"]


async def test_async_successful_export_is_0600(tmp_path: Path) -> None:
    target = tmp_path / "snap.tar"
    client = await async_client(good())

    written = await client.snapshots.export("snap_1", target)
    await client.aclose()

    assert written == 9
    assert target.read_bytes() == b"new-bytes"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert listing(tmp_path) == ["snap.tar"]


def test_failed_download_through_a_symlink_leaves_the_victim_and_the_link(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"precious")
    link = tmp_path / "out.tar"
    link.symlink_to(victim)

    with pytest.raises(TransportError):
        sync_client(broken()).volumes.export("vol_1", link)

    assert victim.read_bytes() == b"precious"
    assert link.is_symlink()
    assert listing(tmp_path) == ["out.tar", "victim.txt"]


def test_successful_download_replaces_a_symlink_and_does_not_write_through(
    tmp_path: Path,
) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"precious")
    link = tmp_path / "out.tar"
    link.symlink_to(victim)

    sync_client(good()).volumes.export("vol_1", link)

    assert victim.read_bytes() == b"precious"
    assert not link.is_symlink()
    assert link.read_bytes() == b"new-bytes"


async def test_async_download_through_a_symlink_does_not_write_through(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"precious")
    link = tmp_path / "out.tar"
    link.symlink_to(victim)
    client = await async_client(good())

    await client.snapshots.export("snap_1", link)
    await client.aclose()

    assert victim.read_bytes() == b"precious"
    assert not link.is_symlink()
    assert link.read_bytes() == b"new-bytes"


def test_the_temporary_file_is_created_next_to_the_target_with_mode_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, int]] = []
    real_replace = os.replace

    def spy(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        seen.append((str(Path(src).parent), stat.S_IMODE(os.stat(src).st_mode)))
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", spy)

    sync_client(good()).volumes.export("vol_1", tmp_path / "data.tar.gz")

    assert seen == [(str(tmp_path), 0o600)]


def test_a_missing_directory_raises_oserror_and_creates_nothing(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return good()

    client = Client(BASE, KEY)
    client._transport._http.close()
    client._transport._http = httpx.Client(
        transport=httpx.MockTransport(handler), **client_kwargs(BASE, KEY, 30.0)
    )

    with pytest.raises(OSError):
        client.volumes.export("vol_1", tmp_path / "missing" / "data.tar.gz")

    assert [r.url.path for r in requests] == [EXPORT]
    assert not (tmp_path / "missing").exists()


def test_a_character_device_target_is_written_in_place(tmp_path: Path) -> None:
    written = sync_client(good()).volumes.export("vol_1", Path(os.devnull))

    assert written == 9
    assert stat.S_ISCHR(os.stat(os.devnull).st_mode)


def test_a_fifo_target_receives_the_bytes_and_stays_a_fifo(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        written = sync_client(good()).volumes.export("vol_1", fifo)
        data = os.read(reader, 64)
    finally:
        os.close(reader)

    assert written == 9
    assert data == b"new-bytes"
    assert stat.S_ISFIFO(fifo.lstat().st_mode)
    assert listing(tmp_path) == ["pipe"]


async def test_async_fifo_target_receives_the_bytes(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    client = await async_client(good())
    try:
        written = await client.snapshots.export("snap_1", fifo)
        data = os.read(reader, 64)
    finally:
        os.close(reader)
        await client.aclose()

    assert written == 9
    assert data == b"new-bytes"
    assert listing(tmp_path) == ["pipe"]


def test_a_directory_target_fails_before_the_body_is_read(tmp_path: Path) -> None:
    target = tmp_path / "outdir"
    target.mkdir()
    pulled: list[bytes] = []

    class Counting(httpx.SyncByteStream):
        def __iter__(self) -> Iterator[bytes]:
            pulled.append(b"x")
            yield b"never-needed"

    with pytest.raises(IsADirectoryError):
        sync_client(httpx.Response(200, stream=Counting())).volumes.export("vol_1", target)

    assert pulled == []
    assert listing(tmp_path) == ["outdir"]


def test_a_directory_target_names_the_directory_in_the_error(tmp_path: Path) -> None:
    target = tmp_path / "outdir"
    target.mkdir()

    with pytest.raises(IsADirectoryError, match="export target is a directory") as caught:
        sync_client(good()).volumes.export("vol_1", target)

    assert str(target) in str(caught.value)


def spy_sync_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd: int) -> None:
        calls.append("fsync")
        real_fsync(fd)

    def replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        calls.append("replace")
        real_replace(src, dst)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return calls


def test_the_temporary_file_is_synced_before_it_replaces_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = spy_sync_calls(monkeypatch)

    sync_client(good()).volumes.export("vol_1", tmp_path / "data.tar.gz")

    assert calls == ["fsync", "replace"]


async def test_async_temporary_file_is_synced_before_it_replaces_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = spy_sync_calls(monkeypatch)
    client = await async_client(good())

    await client.snapshots.export("snap_1", tmp_path / "snap.tar")
    await client.aclose()

    assert calls == ["fsync", "replace"]


def test_a_failed_download_neither_syncs_nor_replaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = spy_sync_calls(monkeypatch)

    with pytest.raises(TransportError):
        sync_client(broken()).volumes.export("vol_1", tmp_path / "data.tar.gz")

    assert calls == []


async def test_async_directory_target_fails_before_the_body_is_read(tmp_path: Path) -> None:
    target = tmp_path / "outdir"
    target.mkdir()
    client = await async_client(good())

    with pytest.raises(IsADirectoryError):
        await client.snapshots.export("snap_1", target)
    await client.aclose()

    assert listing(tmp_path) == ["outdir"]
