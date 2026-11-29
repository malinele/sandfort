"""SDK ``egress_tls`` (credential injection phase 1a, round 108): create, update and parsing.

Respx-mocked and daemon-free, sync and async clients alike.
"""

import dataclasses
import inspect
import json
import sys
from pathlib import Path

SDK_SRC = Path(__file__).resolve().parents[1] / "sdk" / "python" / "src"
sys.path.insert(0, str(SDK_SRC))

import httpx  # noqa: E402
import pytest  # noqa: E402
import respx  # noqa: E402
from sandfort_sdk import (  # noqa: E402
    AsyncClient,
    Client,
    EgressTlsRule,
    InvalidResponseError,
    InvalidState,
    SandboxInfo,
)

BASE = "http://sandfort.test"
KEY = "sf_test_key"
SID = "sbx_01HZZZZZZZZZZZZZZZZZZZZZZZ"
SANDBOX_URL = f"/v1/sandboxes/{SID}"
WIRE = [{"host": "api.example.com", "methods": ["GET"], "path_prefixes": ["/v1/"]}]
RULE = EgressTlsRule("api.example.com", methods=("GET",), path_prefixes=("/v1/",))


def sandbox_json(**extra: object) -> dict[str, object]:
    return {
        "id": SID,
        "name": "demo",
        "state": "started",
        "resources": {"cpu_millicores": 1000, "memory_mib": 512, "disk_gib": 3},
        "env": {},
        "labels": {},
        "network": {"block_all": False},
        "public": False,
        "auto_stop_minutes": 15,
        "auto_delete_minutes": -1,
        "error_reason": None,
        "job_id": None,
        **extra,
    }


def envelope(data: object) -> dict[str, object]:
    return {"success": True, "data": data, "error": None, "meta": None}


async def call(fn, *args, **kwargs):  # type: ignore[no-untyped-def]
    result = fn(*args, **kwargs)
    return await result if inspect.isawaitable(result) else result


@pytest.fixture
def api():  # type: ignore[no-untyped-def]
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


@pytest.fixture(params=["sync", "async"])
def kind(request) -> str:  # type: ignore[no-untyped-def]
    return request.param


@pytest.fixture
async def client(kind):  # type: ignore[no-untyped-def]
    instance = (Client if kind == "sync" else AsyncClient)(BASE, KEY, max_retries=0)
    yield instance
    await call(instance.close if isinstance(instance, Client) else instance.aclose)


def sent_body(route) -> dict[str, object]:  # type: ignore[no-untyped-def]
    return json.loads(route.calls.last.request.content)


# --- the rule value ------------------------------------------------------------------------


def test_a_rule_serializes_only_the_fields_it_sets() -> None:
    assert EgressTlsRule("a.example").to_payload() == {"host": "a.example"}
    assert RULE.to_payload() == WIRE[0]


def test_a_rule_parses_the_response_form_with_nulls() -> None:
    parsed = EgressTlsRule.from_payload(
        {"host": "a.example", "methods": None, "path_prefixes": ["/x"]}
    )

    assert parsed == EgressTlsRule("a.example", methods=None, path_prefixes=("/x",))


@pytest.mark.parametrize("bad", ["a.example", None, 3, {"methods": ["GET"]}, {"host": 4}])
def test_a_malformed_rule_payload_is_refused(bad: object) -> None:
    with pytest.raises(InvalidResponseError):
        EgressTlsRule.from_payload(bad)


# --- create ----------------------------------------------------------------------------------


async def test_create_sends_the_rules_next_to_the_allowlist(api, client):
    route = api.post("/v1/sandboxes").respond(
        201, json=envelope(sandbox_json(egress_allowlist=["api.example.com"], egress_tls=WIRE))
    )

    sandbox = await call(
        client.create_sandbox,
        egress_allowlist=["api.example.com"],
        egress_tls=[RULE],
        wait=False,
    )

    assert sent_body(route)["egress_allowlist"] == ["api.example.com"]
    assert sent_body(route)["egress_tls"] == WIRE
    assert sandbox.info.egress_tls == (RULE,)


async def test_create_leaves_the_field_out_when_none_and_sends_an_empty_list(api, client):
    route = api.post("/v1/sandboxes").respond(201, json=envelope(sandbox_json()))

    await call(client.create_sandbox, wait=False)
    assert "egress_tls" not in sent_body(route)

    await call(client.create_sandbox, egress_allowlist=[], egress_tls=[], wait=False)
    assert sent_body(route)["egress_tls"] == []


# --- update ----------------------------------------------------------------------------------


async def test_set_egress_tls_patches_the_rules(api, client):
    route = api.patch(SANDBOX_URL).respond(
        200, json=envelope(sandbox_json(egress_tls=WIRE, egress_policy_generation=2))
    )

    sandbox = await call(client.set_egress_tls, SID, [RULE])

    assert sent_body(route) == {"egress_tls": WIRE}
    assert sandbox.info.egress_tls == (RULE,)
    assert sandbox.info.egress_policy_generation == 2


async def test_set_egress_tls_accepts_an_empty_list_and_refuses_none_or_a_string(api, client):
    route = api.patch(SANDBOX_URL).respond(200, json=envelope(sandbox_json(egress_tls=[])))

    await call(client.set_egress_tls, SID, [])
    assert sent_body(route) == {"egress_tls": []}
    for bad in (None, "api.example.com"):
        with pytest.raises(TypeError):
            await call(client.set_egress_tls, SID, bad)


async def test_a_409_for_a_sandbox_without_the_mode_is_invalid_state(api, client):
    error = {"code": "INVALID_STATE", "message": "no egress_tls", "details": {}, "request_id": "r"}
    api.patch(SANDBOX_URL).mock(
        return_value=httpx.Response(
            409, json={"success": False, "data": None, "error": error, "meta": None}
        )
    )

    with pytest.raises(InvalidState):
        await call(client.set_egress_tls, SID, [RULE])


# --- parsing ---------------------------------------------------------------------------------


def test_info_defaults_to_none_and_parses_rules() -> None:
    assert SandboxInfo.from_payload(sandbox_json()).egress_tls is None
    assert SandboxInfo.from_payload(sandbox_json(egress_tls=None)).egress_tls is None
    assert SandboxInfo.from_payload(sandbox_json(egress_tls=[])).egress_tls == ()
    assert SandboxInfo.from_payload(sandbox_json(egress_tls=WIRE)).egress_tls == (RULE,)


@pytest.mark.parametrize("bad", ["x", {}, [1], [{"host": 1}]])
def test_a_wrong_typed_egress_tls_is_refused(bad: object) -> None:
    with pytest.raises(InvalidResponseError):
        SandboxInfo.from_payload(sandbox_json(egress_tls=bad))


def test_the_new_field_is_appended_after_the_existing_ones() -> None:
    names = [field.name for field in dataclasses.fields(SandboxInfo)]

    assert names.index("egress_allowlist") < names.index("egress_tls")
    assert names[-1] == "egress_tls"
