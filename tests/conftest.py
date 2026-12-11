"""Shared pytest options: ``--driver`` picks the target of the driver certification test.

``fake`` (default), ``docker`` (needs a daemon, skipped otherwise), ``firecracker`` (the
skeleton against an in-process mock agent) or any installed ``sandfort.drivers`` entry point.
"""

from collections.abc import Iterator

import pytest

DRIVER_OPTION = "--driver"
DEFAULT_DRIVER = "fake"
AUDIT_KEY_VARIABLES = (
    "SANDFORT_AUDIT_CHAIN_KEY",
    "SANDFORT_AUDIT_SIGNING_KEY",
    "SANDFORT_UNKEYED_AUDIT_CHAIN_ACKNOWLEDGED",
)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        DRIVER_OPTION,
        action="store",
        default=DEFAULT_DRIVER,
        help="driver certified by tests/test_driver_contract.py: fake, docker, firecracker "
        "or a sandfort.drivers entry point name",
    )


@pytest.fixture(scope="session", autouse=True)
def plain_typer_help() -> Iterator[None]:
    """Keep Typer's help and usage-error rendering plain text for the whole session.

    GitHub Actions sets ``GITHUB_ACTIONS`` (and some runners ``FORCE_COLOR`` or ``PY_COLORS``);
    Typer's ``rich_utils`` then sets ``FORCE_TERMINAL`` and renders every ``--help`` and usage
    error with ANSI codes and box-drawing panels. The CLI tests assert the plain text a non-tty
    user sees, so the flag is switched off here. Typer reads the module global when it builds
    its console, so the patch takes effect at call time.
    """
    import typer.rich_utils

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(typer.rich_utils, "FORCE_TERMINAL", False)
        yield


@pytest.fixture(autouse=True)
def unset_audit_key_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide a chain or signing key exported in the developer shell (B201).

    ``Settings`` reads these variables, so an exported key turns every chained row into an HMAC
    row and breaks tests that recompute the plain sha256 link. A test that wants a key sets it
    itself with ``monkeypatch.setenv``, which runs after this fixture.
    """
    for name in AUDIT_KEY_VARIABLES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def reopen_docker_lanes() -> Iterator[None]:
    """Undo a test's ``close_lanes``: the closed flag is process-wide and leaks by file order."""
    yield
    from sandfort.drivers.docker.lanes import reopen_lanes

    reopen_lanes()


@pytest.fixture
def selected_driver(request: pytest.FixtureRequest) -> str:
    """The ``--driver`` value."""
    return str(request.config.getoption(DRIVER_OPTION))


@pytest.fixture
def reads_unaudited(monkeypatch: pytest.MonkeyPatch) -> None:
    """Switch the audit routes' read rows off (``audit.exported``, ``audit.read``).

    For tests of the chain, export and verify mechanics that seed an exact set of rows and count
    them back. The rows themselves are covered by ``tests/test_audit_read_rows_b5.py``.
    """
    from sandfort.services.audit_reads import AuditReadRows

    async def no_row(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(AuditReadRows, "read", no_row)
    monkeypatch.setattr(AuditReadRows, "exported", no_row)
