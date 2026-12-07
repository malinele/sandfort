"""B13 (round 116 lane W3-N6): the counter of refusals inside a terminated tunnel.

``sandfort_egress_http_denied_total{reason}`` counts each request the HTTP layer of a terminated
tunnel refuses by one of the eight ``http_rules`` reasons. It is a counter of its own, not a
``reason_class`` of the decisions counter, and its label is the reason alone: no sandbox, host,
method, path or header is ever a label. The bridge only counts: what it forwards and what it
refuses is pinned by tests/test_egress_http_bridge_b13.py and the desync file. The loopback proxy,
PKI and origin are those of that file.
"""

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from tests.test_egress_http_bridge_b13 import (
    FREE,
    GET,
    HEAD_A,
    NARROW,
    A,
    _Origin,
    _origin_env,
    _read_all,
    _Responses,
    _send,
    ok,
)
from tests.test_egress_tls_bridge_b13 import _Answer, _Env, _env
from tests.test_egress_tunnels_terminated_b13 import TLS_SECRET, _config

from sandfort.egress import http_bridge, http_rules
from sandfort.egress.metrics import (
    EGRESS_METRIC_NAMES,
    HTTP_DENIED_REASONS,
    HTTP_DENIED_TOTAL,
    EgressMetrics,
)
from sandfort.egress.proxy import EgressProxy
from sandfort.egress.summary import NODE_LEVEL_CLASSES

ALL_REASONS = {
    http_rules.REASON_FRAMING,
    http_rules.REASON_TARGET,
    http_rules.REASON_UPGRADE,
    http_rules.REASON_EXPECT,
    http_rules.REASON_PROXY_AUTHORIZATION,
    http_rules.REASON_METHOD,
    http_rules.REASON_NAME,
    http_rules.REASON_PATH,
}
OPERATIONS = Path(__file__).resolve().parents[1] / "docs" / "operations.md"
CL_TE = b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n"


def _counts(metrics: EgressMetrics) -> dict[str, float]:
    return {r: metrics.value(HTTP_DENIED_TOTAL, {"reason": r}) for r in sorted(ALL_REASONS)}


def _only(reason: str, count: float = 1.0) -> dict[str, float]:
    return {r: (count if r == reason else 0.0) for r in sorted(ALL_REASONS)}


@asynccontextmanager
async def _counted(
    tmp_path: Path, rule: dict[str, Any] | None = None
) -> AsyncIterator[tuple[_Env, _Origin, _Answer]]:
    """The tunnel of the bridge tests, with the HTTP layer counting into the proxy's metrics."""
    async with _env(tmp_path) as env:
        env.route.set([A, "b.example.com"], [rule or FREE])
        origin = await _origin_env(env, ok)
        assert env.bridge is not None
        env.bridge._http_layer = http_bridge.counting(env.proxy.metrics)
        answer = await env.connect(f"{A}:443")
        assert answer.status == 200
        await answer.tls()
        yield env, origin, answer


# ---- the catalog and the label set --------------------------------------------------------------


def test_the_labels_are_exactly_the_eight_http_rules_reasons() -> None:
    assert HTTP_DENIED_REASONS == ALL_REASONS
    assert set(http_rules.STATUS_BY_REASON) == HTTP_DENIED_REASONS
    assert len(HTTP_DENIED_REASONS) == 8


def test_the_name_is_in_the_egress_catalog_and_renders_as_a_counter() -> None:
    metrics = EgressMetrics()
    metrics.http_denied(http_rules.REASON_PATH)

    text = metrics.render().decode()

    assert HTTP_DENIED_TOTAL == "sandfort_egress_http_denied_total"
    assert HTTP_DENIED_TOTAL in EGRESS_METRIC_NAMES
    assert f"# TYPE {HTTP_DENIED_TOTAL} counter" in text
    assert f'{HTTP_DENIED_TOTAL}{{reason="http_path"}} 1.0' in text
    assert "_created" not in text


def test_nothing_is_exposed_for_a_reason_that_was_never_counted() -> None:
    text = EgressMetrics().render().decode()

    assert re.findall(rf"^{HTTP_DENIED_TOTAL}\{{", text, re.MULTILINE) == []


@pytest.mark.parametrize("reason", sorted(ALL_REASONS))
def test_each_reason_counts_its_own_label_by_one(reason: str) -> None:
    metrics = EgressMetrics()

    metrics.http_denied(reason)

    assert _counts(metrics) == _only(reason)


def test_counts_add_up_per_reason() -> None:
    metrics = EgressMetrics()

    for reason in (http_rules.REASON_PATH, http_rules.REASON_PATH, http_rules.REASON_METHOD):
        metrics.http_denied(reason)

    expected = _only(http_rules.REASON_PATH, 2.0) | {http_rules.REASON_METHOD: 1.0}
    assert _counts(metrics) == expected


@pytest.mark.parametrize("reason", ["http_malformed", "upstream_http", "other", "", "a" * 500])
def test_a_reason_outside_the_eight_is_not_counted_and_creates_no_label(reason: str) -> None:
    metrics = EgressMetrics()

    metrics.http_denied(reason)

    assert _counts(metrics) == dict.fromkeys(sorted(ALL_REASONS), 0.0)
    assert HTTP_DENIED_TOTAL + "{" not in metrics.render().decode()
    assert metrics.failures == 0


def test_a_failing_counter_is_tallied_and_never_raises() -> None:
    class _Raising:
        def labels(self, *args: str, **kwargs: str) -> object:
            raise RuntimeError("boom")

    metrics = EgressMetrics()
    metrics._http_denied = _Raising()  # type: ignore[assignment]

    metrics.http_denied(http_rules.REASON_PATH)
    metrics.http_denied(http_rules.REASON_PATH)

    assert metrics.failures == 2


# ---- through the bridge -------------------------------------------------------------------------


def _head(first: bytes, *extra: bytes, host: bytes = HEAD_A) -> bytes:
    return first + b" HTTP/1.1\r\n" + host + b"".join(extra) + b"\r\n"


REFUSALS = [
    (http_rules.REASON_FRAMING, _head(b"POST /v1/x", CL_TE), 400),
    (http_rules.REASON_TARGET, _head(b"GET *"), 400),
    (http_rules.REASON_UPGRADE, _head(b"GET /v1/x", b"Upgrade: x\r\n"), 403),
    (http_rules.REASON_EXPECT, _head(b"POST /v1/x", b"Expect: 100-continue\r\n"), 403),
    (
        http_rules.REASON_PROXY_AUTHORIZATION,
        _head(b"GET /v1/x", b"Proxy-Authorization: Basic eDp5\r\n"),
        403,
    ),
    (http_rules.REASON_METHOD, _head(b"TRACE /v1/x"), 403),
    (http_rules.REASON_NAME, _head(b"GET /v1/x", host=b"Host: b.example.com\r\n"), 403),
    (http_rules.REASON_PATH, _head(b"GET /v2/x"), 403),
]


@pytest.mark.parametrize(
    ("reason", "raw", "status"),
    REFUSALS,
    ids=["framing", "target", "upgrade", "expect", "proxy auth", "method", "name", "path"],
)
async def test_a_refusal_in_the_tunnel_counts_exactly_its_reason_by_one(
    tmp_path: Path, reason: str, raw: bytes, status: int
) -> None:
    async with _counted(tmp_path, NARROW) as (env, origin, answer):
        await _send(answer, raw)
        data = await _read_all(answer)
        await env.all_handled()

        assert data.startswith(b"HTTP/1.1 %d " % status), data[:40]
        assert _counts(env.proxy.metrics) == _only(reason)
        assert origin.requests == []


async def test_an_allowed_request_counts_nothing(tmp_path: Path) -> None:
    async with _counted(tmp_path, NARROW) as (env, origin, answer):
        await _send(answer, GET)
        response, _, _ = await _Responses(answer).next()

        assert response.status_code == 200 and len(origin.requests) == 1
        assert _counts(env.proxy.metrics) == dict.fromkeys(sorted(ALL_REASONS), 0.0)
        assert HTTP_DENIED_TOTAL + "{" not in env.proxy.metrics.render().decode()


async def test_a_refusal_after_allowed_requests_counts_once(tmp_path: Path) -> None:
    async with _counted(tmp_path, NARROW) as (env, _, answer):
        responses = _Responses(answer)
        await _send(answer, GET)
        assert (await responses.next())[0].status_code == 200
        await _send(answer, b"GET /v2/y HTTP/1.1\r\n" + HEAD_A + b"\r\n")
        assert (await _read_all(answer)).startswith(b"HTTP/1.1 403 ")
        await env.all_handled()

        assert _counts(env.proxy.metrics) == _only(http_rules.REASON_PATH)


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"Bad Name: x\r\n\r\n",  # h11 refuses the head
        b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + b"X-Big: " + b"a" * 20000 + b"\r\n\r\n",
        b"POST /v1/x HTTP/1.1\r\n" + HEAD_A + b"Content-Length: 5\r\nContent-Length: 6\r\n\r\n",
        b"GET /v1/\xc3\xa9 HTTP/1.1\r\n" + HEAD_A + b"\r\n",
        b"G\xc3\x89T /v1/x HTTP/1.1\r\n" + HEAD_A + b"\r\n",
        b"GET /v1/x HTTP/1.1\r\n\r\n",
        b"GET /v1/x HTTP/1.1\r\n" + HEAD_A + HEAD_A + b"\r\n",
    ],
    ids=[
        "unparsable head",
        "oversize head",
        "differing content-length",
        "non-ascii target",
        "non-ascii method",
        "missing host",
        "repeated host",
    ],
)
async def test_a_head_h11_or_the_size_check_refuses_is_not_a_rules_refusal(
    tmp_path: Path, raw: bytes
) -> None:
    async with _counted(tmp_path, NARROW) as (env, _, answer):
        await _send(answer, raw)
        assert (await _read_all(answer)).startswith(b"HTTP/1.1 4")
        await env.all_handled()

        assert _counts(env.proxy.metrics) == dict.fromkeys(sorted(ALL_REASONS), 0.0)


async def test_the_layer_without_metrics_still_refuses_and_forwards(tmp_path: Path) -> None:
    async with _env(tmp_path) as env:
        env.route.set([A], [NARROW])
        origin = await _origin_env(env, ok)  # the plain serve_http, no sink
        answer = await env.connect(f"{A}:443")
        await answer.tls()
        await _send(answer, b"GET /v2/x HTTP/1.1\r\n" + HEAD_A + b"\r\n")

        assert (await _read_all(answer)).startswith(b"HTTP/1.1 403 ")
        assert origin.requests == []
        assert _counts(env.proxy.metrics) == dict.fromkeys(sorted(ALL_REASONS), 0.0)


async def test_a_refusal_adds_no_row_to_the_decisions_counter_or_the_tally(tmp_path: Path) -> None:
    async with _counted(tmp_path, NARROW) as (env, _, answer):
        before = env.proxy.metrics.render().decode()
        before_tally = env.proxy.tally.snapshot()
        await _send(answer, b"GET /v2/x HTTP/1.1\r\n" + HEAD_A + b"\r\n")
        await _read_all(answer)
        await env.all_handled()

        decision_lines = lambda text: [  # noqa: E731
            line for line in text.splitlines() if line.startswith("sandfort_egress_decisions")
        ]
        assert decision_lines(env.proxy.metrics.render().decode()) == decision_lines(before)
        assert env.proxy.tally.snapshot() == before_tally
        assert all(not c.denied for c in env.proxy.tally.snapshot().sandboxes.values())


# ---- wiring and the node-level pin --------------------------------------------------------------


def test_the_configured_proxy_counts_into_its_own_metrics() -> None:
    on = EgressProxy.from_config(_config(TLS_SECRET))
    off = EgressProxy.from_config(_config(""))

    assert on._bridge is not None and off._bridge is None
    layer: Any = on._bridge._http_layer
    assert layer.func is http_bridge.serve_http
    assert layer.keywords == {"metrics": on.metrics}


def test_the_operations_guide_lists_the_counter_and_every_reason() -> None:
    guide = " ".join(OPERATIONS.read_text("utf-8").split())
    listed = set(re.findall(r"^- `([a-z_]+)`: ", OPERATIONS.read_text("utf-8"), re.MULTILINE))

    assert f"`{HTTP_DENIED_TOTAL}`" in guide
    assert HTTP_DENIED_REASONS <= listed, sorted(HTTP_DENIED_REASONS - listed)


def test_inner_reasons_never_become_node_level_classes() -> None:
    assert NODE_LEVEL_CLASSES == {"credential", "method", "cap_source", "cap_global"}
    assert NODE_LEVEL_CLASSES.isdisjoint(HTTP_DENIED_REASONS)


def _bullet(reason: str) -> str:
    text = OPERATIONS.read_text("utf-8")
    match = re.search(rf"^- `{reason}`: (.*?)(?=^- `|\n\n)", text, re.MULTILINE | re.DOTALL)
    assert match, reason
    return " ".join(match.group(1).split())


@pytest.mark.parametrize(
    ("reason", "clause"),
    [
        ("http_framing", "two different"),
        ("http_target", "non-ASCII"),
        ("http_method", "non-ASCII"),
        ("name_mismatch", "missing or repeated"),
    ],
)
def test_the_guide_lists_no_refusal_that_h11_answers_before_the_rules(
    reason: str, clause: str
) -> None:
    assert clause not in _bullet(reason)


def test_the_guide_names_what_h11_refuses_among_the_uncounted_heads() -> None:
    guide = " ".join(OPERATIONS.read_text("utf-8").split())
    start = guide.index("A head that cannot be parsed")
    uncounted = guide[start : guide.index("The label is the reason alone", start)]

    for clause in (
        "differing `Content-Length`",
        "non-ASCII method or target",
        "missing or repeated `Host`",
    ):
        assert clause in uncounted, clause
