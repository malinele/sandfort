"""Round 115 (B13-1g): h11 is a direct dependency with a floor and an upper bound.

The HTTP layer of TLS termination (phase 1g) parses in-tunnel requests with h11, which was
only installed through uvicorn and httpcore. The floor is 0.16 (0.16.0 fixed the chunked
trailer smuggling of CVE-2025-43859) and h11 is pre-1.0, so the bound keeps a new major an
explicit step. The second half pins what the round 115 probe found: h11 hands a request with
both ``Content-Length`` and ``Transfer-Encoding`` through to the ``Request`` event, so
Sandfort's own check (``sandfort.egress.http_rules.framing_problem``) is what refuses it. If
a later h11 starts refusing it, this test fails and the own check is still kept.
"""

import tomllib
from importlib.metadata import version
from pathlib import Path

import h11
import pytest
from packaging.requirements import Requirement
from packaging.version import Version

from sandfort.egress import http_rules
from sandfort.egress.http_rules import REASON_FRAMING, framing_problem

ROOT = Path(__file__).resolve().parent.parent
FLOOR = Version("0.16")
UPPER_BOUND = Version("1")
CL_TE = (
    b"POST /v1/x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n"
)


def _h11_requirement() -> Requirement:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    found = [req for req in map(Requirement, project["dependencies"]) if req.name == "h11"]
    inactive = [str(req) for req in found if req.marker and not req.marker.evaluate()]
    assert not inactive, f"h11 requirement does not apply on this Python: {inactive}"
    [requirement] = found
    return requirement


def test_pyproject_lists_h11_with_the_0_16_floor_and_an_upper_bound() -> None:
    spec = _h11_requirement().specifier
    floors = [Version(s.version) for s in spec if s.operator in (">=", ">")]
    uppers = [Version(s.version) for s in spec if s.operator == "<"]

    assert floors == [FLOOR] and uppers == [UPPER_BOUND]
    assert not spec.contains("0.15.0")
    assert spec.contains("0.16.0")
    assert not spec.contains("1.0", prereleases=True)
    assert not spec.contains("1.0.0a1", prereleases=True)


def test_installed_h11_is_inside_the_bound() -> None:
    assert Version(version("h11")) in _h11_requirement().specifier


def test_installed_h11_still_passes_cl_and_te_through_to_the_request_event() -> None:
    connection = h11.Connection(h11.SERVER)
    connection.receive_data(CL_TE)
    event = connection.next_event()

    assert isinstance(event, h11.Request)
    names = [name for name, _ in event.headers]
    assert b"content-length" in names and b"transfer-encoding" in names
    assert framing_problem(event.headers) == REASON_FRAMING


HEAD = b"POST /v1/x HTTP/1.1\r\nHost: api.example.com\r\n"


def _request(raw: bytes) -> h11.Request:
    connection = h11.Connection(h11.SERVER)
    connection.receive_data(raw)
    event = connection.next_event()
    assert isinstance(event, h11.Request)
    return event


@pytest.mark.parametrize(
    "lengths", [b"Content-Length: 5\r\nContent-Length: 5\r\n", b"Content-Length: 5, 5\r\n"]
)
def test_installed_h11_merges_a_repeated_equal_content_length(lengths: bytes) -> None:
    # Design 4.1 refuses a repeated Content-Length with 400. h11 hands the bridge one header,
    # so framing_problem cannot see the repetition: re-serialization sends one length.
    event = _request(HEAD + lengths + b"\r\n")
    assert [value for name, value in event.headers if name == b"content-length"] == [b"5"]
    assert framing_problem(event.headers) is None


def test_installed_h11_refuses_differing_content_lengths() -> None:
    connection = h11.Connection(h11.SERVER)
    connection.receive_data(HEAD + b"Content-Length: 5\r\nContent-Length: 6\r\n\r\n")
    with pytest.raises(h11.RemoteProtocolError):
        connection.next_event()


def test_installed_h11_unfolds_obsolete_line_folding() -> None:
    # Design 4.1 refuses obs-fold with 400. h11 joins the lines, so only one value remains.
    event = _request(b"GET /v1/x HTTP/1.1\r\nHost: api.example.com\r\nX-A: a\r\n b\r\n\r\n")
    assert [(name, value) for name, value in event.headers if name == b"x-a"] == [(b"x-a", b"a b")]


def test_http_rules_states_what_h11_already_did_and_that_reasons_are_not_metric_classes() -> None:
    doc = " ".join((http_rules.__doc__ or "").split())
    assert "the repeated-length check covers raw header lists only" in doc
    assert "h11 merges a repeated equal ``Content-Length``" in doc
    assert "unfolds obsolete line folding" in doc
    assert "not ``metrics.REASON_CLASSES``" in doc
