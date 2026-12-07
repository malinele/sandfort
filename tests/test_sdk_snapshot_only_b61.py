"""B61 step 2: the ``snapshot_only`` create option of the Python SDK and the CLI flag.

The flag is sent as ``true`` only when set. ``False`` and an omitted option leave the key out.
"""

# ruff: noqa: F811  (pytest fixtures imported from test_sdk are shadowed by test parameters)

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_cli import config  # noqa: E402
from sandfort_cli.main import create_app  # noqa: E402
from sandfort_sdk import AsyncClient  # noqa: E402
from typer.testing import CliRunner  # noqa: E402

from test_sdk import api, call, client, envelope, kind, sandbox_json  # noqa: E402, F401

RUNNER = CliRunner()
CLI_BASE = "http://sandfort.test"
CLI_KEY = "sf_test_key_do_not_print"


async def test_create_with_snapshot_only_sends_the_flag(api, client):
    route = api.post("/v1/sandboxes").respond(201, json=envelope(sandbox_json("started")))

    await call(client.create_sandbox, snapshot="base", snapshot_only=True)

    assert json.loads(route.calls.last.request.content) == {
        "snapshot": "base",
        "snapshot_only": True,
    }


@pytest.mark.parametrize("extra", [{}, {"snapshot_only": False}], ids=["omitted", "false"])
async def test_create_without_snapshot_only_leaves_the_field_out(api, client, extra):
    route = api.post("/v1/sandboxes").respond(201, json=envelope(sandbox_json("started")))

    await call(client.create_sandbox, snapshot="base", **extra)

    assert "snapshot_only" not in json.loads(route.calls.last.request.content)


async def test_async_client_create_with_snapshot_only_sends_the_flag(api):
    route = api.post("/v1/sandboxes").respond(201, json=envelope(sandbox_json("started")))
    async_client = AsyncClient("http://sandfort.test", "sf_test_key", max_retries=0)

    try:
        await async_client.create_sandbox(snapshot="base", snapshot_only=True)
    finally:
        await async_client.aclose()

    assert json.loads(route.calls.last.request.content) == {
        "snapshot": "base",
        "snapshot_only": True,
    }


async def test_async_client_create_without_snapshot_only_leaves_the_field_out(api):
    route = api.post("/v1/sandboxes").respond(201, json=envelope(sandbox_json("started")))
    async_client = AsyncClient("http://sandfort.test", "sf_test_key", max_retries=0)

    try:
        await async_client.create_sandbox(snapshot="base")
    finally:
        await async_client.aclose()

    assert "snapshot_only" not in json.loads(route.calls.last.request.content)


@pytest.fixture
def cli_api(monkeypatch, tmp_path):
    """A saved CLI profile in a temporary config directory and a mocked server."""
    monkeypatch.setenv(config.CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    monkeypatch.delenv(config.BASE_URL_ENV, raising=False)
    monkeypatch.delenv(config.API_KEY_ENV, raising=False)
    config.save_profile(CLI_BASE, CLI_KEY)
    with respx.mock(base_url=CLI_BASE, assert_all_called=False) as router:
        yield router


def cli_sandbox():
    return sandbox_json("creating")


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["--snapshot", "base", "--snapshot-only"], {"snapshot": "base", "snapshot_only": True}),
        (["--snapshot", "base"], {"snapshot": "base"}),
    ],
    ids=["flag", "no-flag"],
)
def test_cli_create_sends_snapshot_only_only_when_set(cli_api, args, expected):
    route = cli_api.post("/v1/sandboxes").respond(201, json=envelope(cli_sandbox()))

    result = RUNNER.invoke(create_app(), ["sandbox", "create", "demo", *args])

    assert result.exit_code == 0, result.output
    assert json.loads(route.calls.last.request.content) == {"name": "demo", **expected}


def test_cli_help_describes_the_flag(cli_api):
    result = RUNNER.invoke(create_app(), ["sandbox", "create", "--help"])

    assert "--snapshot-only" in result.output
