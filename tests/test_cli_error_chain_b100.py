"""B100: the unauthenticated CLI probes drop the httpx error chain."""

import contextlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import httpx  # noqa: E402
import pytest  # noqa: E402
import typer  # noqa: E402
from sandfort_cli import audit_verify_status, login_url  # noqa: E402
from sandfort_cli.output import CliError  # noqa: E402


def refuse(url: object, **kwargs: object) -> None:
    raise httpx.ConnectError("refused", request=httpx.Request("GET", str(url)))


def test_probe_server_chain_is_empty(monkeypatch) -> None:
    monkeypatch.setattr(login_url.httpx, "get", refuse)
    with pytest.raises(CliError) as info:
        login_url.probe_server("https://sandfort.test")
    assert info.value.__cause__ is None
    assert info.value.__context__ is None


def test_server_public_key_chain_holds_no_httpx_error(monkeypatch) -> None:
    monkeypatch.setattr(audit_verify_status.httpx, "get", refuse)
    monkeypatch.setattr(audit_verify_status, "status_url", lambda: "https://sandfort.test/v1/status")
    with pytest.raises(typer.Exit) as info:  # cli_errors reports the CliError and exits
        audit_verify_status.server_public_key()
    link: BaseException | None = info.value
    while link is not None:
        assert not isinstance(link, httpx.HTTPError)
        assert link.__cause__ is None
        link = link.__context__


@pytest.mark.parametrize(
    "content",
    [b'{"data": "x"}', b'{"data": null}', b"[1]", b'{"data": {"audit_public_key": 5}}'],
)
def test_server_public_key_malformed_status_exits_one(monkeypatch, content: bytes) -> None:
    def answer(url: object, **kwargs: object) -> httpx.Response:
        return httpx.Response(200, content=content, request=httpx.Request("GET", str(url)))

    monkeypatch.setattr(audit_verify_status.httpx, "get", answer)
    monkeypatch.setattr(audit_verify_status, "status_url", lambda: "https://sandfort.test/v1/status")
    with pytest.raises(typer.Exit) as info:
        audit_verify_status.server_public_key()
    assert info.value.exit_code == 1
    link: BaseException | None = info.value
    while link is not None:
        assert not isinstance(link, httpx.HTTPError)
        link = link.__context__


STATUS_URL = "https://sandfort.test/v1/status"
PREFIX = "cannot read the public key from /v1/status: "
FAILURES = [
    pytest.param(200, b"not json", "JSONDecodeError", "not valid JSON", id="non-json"),
    pytest.param(200, b"", "JSONDecodeError", "not valid JSON", id="empty-body"),
    pytest.param(500, b'{"data": {}}', "HTTPStatusError", None, id="http-500"),
    pytest.param(404, b"", "HTTPStatusError", None, id="http-404"),
]


def serve(monkeypatch, module: object, status: int, content: bytes) -> None:
    def answer(url: object, **kwargs: object) -> httpx.Response:
        return httpx.Response(status, content=content, request=httpx.Request("GET", str(url)))

    monkeypatch.setattr(module.httpx, "get", answer)  # type: ignore[attr-defined]


def no_chain(error: BaseException) -> None:
    link: BaseException | None = error
    while link is not None:
        assert not isinstance(link, httpx.HTTPError | ValueError)
        assert link.__cause__ is None
        link = link.__context__


def raw_error(monkeypatch) -> CliError:
    """The CliError ``server_public_key`` raises, before ``cli_errors`` turns it into exit 1."""

    @contextlib.contextmanager
    def passthrough(*args: object, **kwargs: object):
        yield

    monkeypatch.setattr(audit_verify_status, "cli_errors", passthrough)
    monkeypatch.setattr(audit_verify_status, "status_url", lambda: STATUS_URL)
    with pytest.raises(CliError) as info:
        audit_verify_status.server_public_key()
    no_chain(info.value)
    return info.value


@pytest.mark.parametrize(("status", "content", "name", "plain"), FAILURES)
def test_server_public_key_failure_names_the_exception_class(
    monkeypatch, status: int, content: bytes, name: str, plain: str | None
) -> None:
    serve(monkeypatch, audit_verify_status, status, content)

    assert str(raw_error(monkeypatch)) == f"{PREFIX}{name}"


@pytest.mark.parametrize(("status", "content", "name", "plain"), FAILURES)
def test_server_public_key_failure_exits_one_with_the_reason_on_stderr(
    monkeypatch, capsys, status: int, content: bytes, name: str, plain: str | None
) -> None:
    serve(monkeypatch, audit_verify_status, status, content)
    monkeypatch.setattr(audit_verify_status, "status_url", lambda: STATUS_URL)

    with pytest.raises(typer.Exit) as info:
        audit_verify_status.server_public_key()

    assert info.value.exit_code == 1
    no_chain(info.value)
    shown = capsys.readouterr().err.strip()
    assert shown.startswith(f"error: {PREFIX}")
    if plain is not None:  # the CLI writes a Python exception class name in plain words
        assert shown == f"error: {PREFIX}{plain}"


def test_server_public_key_connect_failure_names_the_exception_class(monkeypatch) -> None:
    monkeypatch.setattr(audit_verify_status.httpx, "get", refuse)

    assert str(raw_error(monkeypatch)) == f"{PREFIX}ConnectError"


def test_server_public_key_malformed_status_names_the_sdk_error_class(monkeypatch) -> None:
    serve(monkeypatch, audit_verify_status, 200, b'{"data": {"audit_public_key": 5}}')

    message = str(raw_error(monkeypatch))

    assert message.startswith(PREFIX)
    assert message.removeprefix(PREFIX).isidentifier()


def test_probe_server_answers_that_are_not_a_status_document_chain_nothing(monkeypatch) -> None:
    for content in (b"not json", b"[1]", b'{"data": {}}'):
        serve(monkeypatch, login_url, 200, content)
        with pytest.raises(CliError) as info:
            login_url.probe_server("https://sandfort.test")
        assert "the reply is not a status document" in str(info.value)
        assert "did not answer the status endpoint (/v1/status)" in str(info.value)
        assert info.value.__cause__ is None
        assert info.value.__context__ is None


def test_probe_server_500_names_the_status_and_chains_nothing(monkeypatch) -> None:
    serve(monkeypatch, login_url, 500, b"boom")

    with pytest.raises(CliError) as info:
        login_url.probe_server("https://sandfort.test")

    assert "HTTP 500" in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__context__ is None


def test_probe_server_reports_the_class_name_of_an_error_without_a_message(monkeypatch) -> None:
    def refuse_silently(url: object, **kwargs: object) -> None:
        raise httpx.ConnectError("", request=httpx.Request("GET", str(url)))

    monkeypatch.setattr(login_url.httpx, "get", refuse_silently)

    with pytest.raises(CliError) as info:
        login_url.probe_server("https://sandfort.test")

    assert "ConnectError" in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__context__ is None
