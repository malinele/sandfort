"""CLI round 116 (B76, CLI half): `snapshot export` and `volume export` need --force to replace
an existing -o file, and refuse before any request is sent."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

BASE = "http://sandfort.test"
KEY = "sf_test_key_do_not_print"
RUNNER = CliRunner()
OLD = b"old contents"
NEW = b"new-export-bytes" * 10

# (command words, route url, content type)
CASES = {
    "snapshot": (
        ["snapshot", "export", "snap_1"],
        "/v1/snapshots/snap_1/export",
        "application/x-tar",
    ),
    "volume": (["volume", "export", "vol_1"], "/v1/volumes/vol_1/export", "application/gzip"),
}


def invoke(args):
    return RUNNER.invoke(create_app(), args)


@pytest.fixture(autouse=True)
def profile_env(monkeypatch, tmp_path):
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(BASE, KEY)


@pytest.fixture
def api():
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


def serve(api, kind):
    words, url, content_type = CASES[kind]
    route = api.get(url).respond(200, content=NEW, headers={"Content-Type": content_type})
    return words, route


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_existing_file_without_force_is_refused_before_any_request(api, tmp_path, kind):
    words, route = serve(api, kind)
    target = tmp_path / "out.bin"
    target.write_bytes(OLD)

    result = invoke([*words, "-o", str(target)])

    assert result.exit_code == 1, result.output
    assert f"{target} already exists; use --force to overwrite" in result.stderr
    assert target.read_bytes() == OLD
    assert route.call_count == 0
    assert len(api.calls) == 0


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_existing_file_with_force_is_replaced(api, tmp_path, kind):
    words, route = serve(api, kind)
    target = tmp_path / "out.bin"
    target.write_bytes(OLD)

    result = invoke([*words, "-o", str(target), "--force"])

    assert result.exit_code == 0, result.output
    assert target.read_bytes() == NEW
    assert route.call_count == 1


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_new_path_needs_no_force(api, tmp_path, kind):
    words, route = serve(api, kind)
    target = tmp_path / "fresh.bin"

    result = invoke([*words, "-o", str(target)])

    assert result.exit_code == 0, result.output
    assert target.read_bytes() == NEW
    assert route.call_count == 1


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_output_long_option_is_refused_too(api, tmp_path, kind):
    words, route = serve(api, kind)
    target = tmp_path / "out.bin"
    target.write_bytes(OLD)

    result = invoke([*words, "--output", str(target)])

    assert result.exit_code == 1, result.output
    assert target.read_bytes() == OLD
    assert route.call_count == 0


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_character_device_is_not_refused(api, kind):
    # /dev/stdout is the same case, but under pytest capture it points at a regular file, so
    # the null device stands in for it here.
    words, route = serve(api, kind)

    result = invoke([*words, "-o", os.devnull])

    assert result.exit_code == 0, result.output

    assert "already exists" not in result.output + result.stderr
    assert route.call_count == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_fifo_target_is_not_refused(api, tmp_path, kind):
    from sandfort_cli.atomic_write import plan_target

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)

    # A fifo is a non-regular target, so it is planned as a direct write and never refused.
    assert plan_target(fifo, force=False).direct is True


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_directory_target_is_refused_before_any_request(api, tmp_path, kind):
    words, route = serve(api, kind)

    result = invoke([*words, "-o", str(tmp_path)])

    assert result.exit_code == 1, result.output
    assert "it is a directory" in result.stderr
    assert route.call_count == 0


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_help_names_force(kind):
    result = invoke([*CASES[kind][0][:2], "--help"])

    assert result.exit_code == 0
    assert "--force" in result.output


def test_volume_name_is_refused_before_the_name_lookup(api, tmp_path):
    # A name (not a vol_ id) needs a lookup request; the -o check must come first.
    lookup = api.get("/v1/volumes").respond(
        200, json={"items": [], "next_cursor": None, "has_more": False}
    )
    target = tmp_path / "out.tar.gz"
    target.write_bytes(OLD)

    result = invoke(["volume", "export", "dataset", "-o", str(target)])

    assert result.exit_code == 1, result.output
    assert f"{target} already exists; use --force to overwrite" in result.stderr
    assert target.read_bytes() == OLD
    assert lookup.call_count == 0
    assert len(api.calls) == 0


VICTIM = b"VICTIM CONTENT created during the download"


def appearing_body(target):
    """A response body that creates ``target`` between two chunks, as a second process would."""

    def chunks():
        yield b"a" * 20
        target.write_bytes(VICTIM)
        yield b"b" * 20

    return chunks()


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_file_created_during_the_download_is_kept_without_force(api, tmp_path, kind):
    words, url, content_type = CASES[kind]
    out = tmp_path / "out"
    out.mkdir()
    target = out / "race.bin"
    api.get(url).respond(
        200, content=appearing_body(target), headers={"Content-Type": content_type}
    )

    result = invoke([*words, "-o", str(target)])

    assert result.exit_code == 1, result.output
    assert f"{target} was created during the export and was not overwritten" in result.stderr
    assert target.read_bytes() == VICTIM
    assert [p.name for p in out.iterdir()] == ["race.bin"]  # no temporary left behind


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_file_created_during_the_download_is_replaced_with_force(api, tmp_path, kind):
    words, url, content_type = CASES[kind]
    out = tmp_path / "out"
    out.mkdir()
    target = out / "race.bin"
    api.get(url).respond(
        200, content=appearing_body(target), headers={"Content-Type": content_type}
    )

    result = invoke([*words, "-o", str(target), "--force"])

    assert result.exit_code == 0, result.output
    assert target.read_bytes() == b"a" * 20 + b"b" * 20
    assert [p.name for p in out.iterdir()] == ["race.bin"]


@pytest.mark.parametrize("kind", ["snapshot", "volume"])
def test_failed_download_leaves_no_temporary_and_no_target(api, tmp_path, kind):
    _, url, _ = CASES[kind]
    words = CASES[kind][0]
    api.get(url).respond(409, json={"error": {"code": "INVALID_STATE", "message": "not ready"}})
    out = tmp_path / "out"
    out.mkdir()

    result = invoke([*words, "-o", str(out / "never.bin")])

    assert result.exit_code != 0
    assert list(out.iterdir()) == []
