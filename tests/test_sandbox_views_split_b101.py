"""B101a: the sandbox response views live in ``schemas/sandbox_views.py``.

``schemas/sandboxes.py`` re-exports them as the same objects, so the class names and the
OpenAPI document stay as they were.
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest

import sandfort.api.schemas.sandbox_views as views
import sandfort.api.schemas.sandboxes as sandboxes
from sandfort.api.openapi import OPENAPI_PATH, build_document, render_spec
from sandfort.auth.label_scope import set_label_scope
from sandfort.domain.sandbox import Sandbox
from sandfort.egress.env import PROXY_VARIABLES

ROOT = Path(__file__).resolve().parents[1]
SANDBOXES_PATH = ROOT / "src/sandfort/api/schemas/sandboxes.py"
VIEWS_PATH = ROOT / "src/sandfort/api/schemas/sandbox_views.py"
LINE_CEILING = 400

MOVED = (
    "SandboxResponse",
    "public_env",
    "IsolationResponse",
    "sandbox_response",
    "VolumeMountView",
    "ENV_VALUE_MASK",
)


@pytest.mark.parametrize("name", MOVED)
def test_sandboxes_re_exports_the_sandbox_views_object(name: str) -> None:
    assert getattr(sandboxes, name) is getattr(views, name)


@pytest.mark.parametrize("name", ("SandboxResponse", "IsolationResponse", "VolumeMountView"))
def test_the_model_class_names_are_unchanged(name: str) -> None:
    assert getattr(views, name).__name__ == name


def test_both_files_stay_under_the_line_ceiling() -> None:
    assert len(SANDBOXES_PATH.read_text(encoding="utf-8").splitlines()) < LINE_CEILING
    assert len(VIEWS_PATH.read_text(encoding="utf-8").splitlines()) < LINE_CEILING


def test_the_rendered_openapi_document_equals_the_committed_spec() -> None:
    assert OPENAPI_PATH.read_text(encoding="utf-8") == render_spec(build_document())


NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def make_sandbox(**changes: object) -> Sandbox:
    base: dict[str, object] = {
        "id": "sbx_1",
        "org_id": "org_1",
        "name": "demo",
        "image_ref": "alpine:3.20",
        "driver": "fake",
        "created_at": NOW,
        "updated_at": NOW,
        "node_id": "node-a",
        "snapshot": "snap_1",
        "env": {"USER_VAR": "secret", PROXY_VARIABLES[0]: "http://token@proxy:3128"},
    }
    return Sandbox.model_validate({**base, **changes})


def test_sandbox_response_masks_env_values_and_drops_the_proxy_variables() -> None:
    view = views.sandbox_response(make_sandbox())

    assert view.env == {"USER_VAR": views.ENV_VALUE_MASK}
    assert views.public_env({"A": "1", PROXY_VARIABLES[0]: "x"}) == {"A": "1"}


def test_an_org_wide_caller_sees_the_node_and_the_snapshot() -> None:
    view = views.sandbox_response(make_sandbox())

    assert (view.node_id, view.snapshot, view.job_id) == ("node-a", "snap_1", None)


def test_a_label_scoped_caller_does_not_see_the_node_or_the_snapshot() -> None:
    token = set_label_scope({"team": "a"})
    try:
        view = views.sandbox_response(make_sandbox(labels={"team": "a"}))
    finally:
        set_label_scope(None)
        del token

    assert (view.node_id, view.snapshot) == (None, None)


def test_the_isolation_tier_falls_back_to_the_default_given() -> None:
    assert views.sandbox_response(make_sandbox(), "gvisor").isolation == "gvisor"
