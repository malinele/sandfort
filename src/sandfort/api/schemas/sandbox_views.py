"""Response views of ``/v1/sandboxes``, split out of ``sandboxes.py`` (B101a, round 116).

``sandboxes.py`` re-exports every public name here as the same object, so the class names, the
imports of other modules and the OpenAPI document stay as they were.
"""

from collections.abc import Mapping
from typing import Annotated

from pydantic import AwareDatetime, BaseModel, Field, WithJsonSchema

from sandfort.api.schemas.egress_tls import EGRESS_TLS_RESPONSE, EgressTlsRuleView, egress_tls_views
from sandfort.auth.label_scope import current_label_scope
from sandfort.domain.isolation import DEFAULT_TIER, tier_of
from sandfort.domain.resources import ResourceSpec
from sandfort.domain.sandbox import (
    NetworkPolicy,
    Sandbox,
    SandboxState,
    visible_stop_cause,
    visible_stopped_at,
)
from sandfort.drivers.base import IMAGE_MOUNTS_LABEL, decode_image_mounts
from sandfort.egress.env import NO_PROXY_VARIABLES, PROXY_VARIABLES
from sandfort.egress.trust_bundle import TRUST_ENV
from sandfort.services.volumes import decode_mounts, user_labels

ENV_VALUE_MASK = "***"  # what a response shows in place of every environment value


class VolumeMountView(BaseModel):
    """A mount as a sandbox response reports it."""

    volume_id: str
    mount_path: str
    read_only: bool = Field(default=False, description="True when the volume is mounted read-only.")


class SandboxResponse(BaseModel):
    id: str
    name: str
    state: SandboxState
    resources: ResourceSpec
    env: dict[str, str]
    labels: dict[str, str]
    network: NetworkPolicy
    public: bool
    auto_stop_minutes: int
    auto_delete_minutes: int
    volumes: list[VolumeMountView] = Field(default_factory=list)
    image_mounts: list[str] = Field(
        default_factory=list,
        description=(
            "Paths the image declares as volumes (a snapshot of a sandbox that had a volume "
            "mounted declares its mount path too) that none of `volumes` covers. Each is "
            "backed by a per-sandbox scratch volume, mounted read-write, that lives outside "
            "`disk_gib` and is deleted with the sandbox. The volume soft limit does not cover "
            "them. Sorted; empty when the image declares none."
        ),
    )
    isolation: str  # the sandbox's isolation tier
    error_reason: str | None = None
    error_code: str | None = Field(
        default=None,
        description=(
            "Machine-readable code set with error_reason, null when there is none: "
            "image_not_found, registry_unreachable (retryable: the registry did not answer, "
            "throttled the pull or failed on its side), registry_tls_error (not retryable: "
            "the registry's TLS certificate failed validation), "
            "image_access_denied (not retryable: the registry refused the pull), "
            "invalid_image_reference (not retryable: the reference cannot be parsed), "
            "start_failed, timeout, reset_failed, container_missing, "
            "container_exited, node_lost, egress_unavailable (the node that ran the create job "
            "has no egress proxy settings, so no container was created) or internal. "
            "Branch on this, not on the reason text."
        ),
    )
    job_id: str | None = Field(
        default=None,
        description=(
            "Reserved. Currently always null for every caller, org-wide and label-scoped "
            "keys alike; do not rely on it."
        ),
    )
    # Documented as a string that may be null (an OpenAPI 3.1 type union), so the published
    # schema keeps its plain string type instead of an ``anyOf``.
    node_id: Annotated[str | None, WithJsonSchema({"type": ["string", "null"]})] = Field(
        default=None,
        description=(
            "Id of the node that runs the sandbox. Null when the caller is a label-scoped "
            "key: node placement is internal. Org-wide keys see it."
        ),
    )
    egress_allowlist: list[str] | None = Field(
        default=None,
        description=(
            "Host names, leading-dot domains or CIDR ranges the sandbox may reach through the "
            "egress proxy; null means the network policy default."
        ),
    )
    egress_tls: list[EgressTlsRuleView] | None = Field(
        default=None, description=EGRESS_TLS_RESPONSE
    )
    egress_policy_generation: int | None = Field(
        default=None,
        description=(
            "Version of the egress allowlist: 1 at create, plus 1 per PATCH that changes it. "
            "Null when egress_allowlist is null; 0 for a sandbox that predates egress v2 "
            "(reset it to upgrade its egress credential)."
        ),
    )
    snapshot: str | None = Field(
        default=None,
        description=(
            "The snapshot id or image reference the sandbox was created from; null for "
            "sandboxes created before this field existed or with no snapshot. Also null "
            "when the caller is a label-scoped key: the source may be a snapshot outside "
            "its scope, and such a caller learns nothing about those. Org-wide keys see it."
        ),
    )
    created_at: AwareDatetime | None = Field(
        default=None,
        description=(
            "When the sandbox was created (UTC, ISO 8601 with offset). Never changes. "
            "The server sets it on every sandbox object."
        ),
    )
    updated_at: AwareDatetime | None = Field(
        default=None,
        description=(
            "When the sandbox record last changed (UTC, ISO 8601 with offset); "
            "a state change moves it forward. The server sets it on every sandbox object."
        ),
    )
    stop_cause: str | None = Field(
        default=None,
        description=(
            "Why the sandbox stopped; null unless the state is stopping or stopped. "
            "requested: stopped on purpose by a stop request; auto_stop: stopped on purpose "
            "by the idle timer (auto_stop_minutes); container_exited: the process tree "
            "exited, start it again; oom_killed: the container was killed for exceeding its "
            "memory limit and exited with code 137 (container and gvisor isolation tiers, while "
            "microvm reports container_exited); unknown: stopped before this field existed."
        ),
    )
    stopped_at: AwareDatetime | None = Field(
        default=None,
        description="When the sandbox stopped (UTC, ISO 8601 with offset); null unless the "
        "state is stopped.",
    )


def public_env(env: Mapping[str, str], *, egress_tls: bool = False) -> dict[str, str]:
    """``env`` without the variables the platform injects.

    The proxy urls carry the minted egress token as userinfo, so they must not reach a
    response body (and from there CI logs). The ``no_proxy`` names are platform-injected too
    and the user never set them. A sandbox with ``egress_tls`` has the six trust variables the
    service set (a create naming one is a 422), so they are hidden for it. Without
    ``egress_tls`` the same names are the user's own and pass. The user's own entries pass
    unchanged.
    """
    hidden = {*PROXY_VARIABLES, *NO_PROXY_VARIABLES, *(TRUST_ENV if egress_tls else ())}
    return {name: value for name, value in env.items() if name not in hidden}


class IsolationResponse(BaseModel):
    """The isolation tiers this deployment offers and the one a create gets by default."""

    default: str
    available: list[str]


def sandbox_response(sandbox: Sandbox, default_isolation: str = DEFAULT_TIER) -> SandboxResponse:
    """The API view of ``sandbox``; ``default_isolation`` is reported when no tier is recorded.

    ``snapshot`` is withheld (null) from a label-scoped caller, as ``created_by`` is on an API
    key: the sandbox may come from a snapshot that caller is not allowed to know about. The
    internal ``node_id`` is withheld from such a caller as well. ``job_id`` is reserved and
    always null for every caller.
    """
    allowlist = sandbox.egress_allowlist
    label_scoped = current_label_scope() is not None
    mounts = [
        VolumeMountView(
            volume_id=mount.volume_id, mount_path=mount.mount_path, read_only=mount.read_only
        )
        for mount in decode_mounts(sandbox.labels)
    ]
    return SandboxResponse(
        id=sandbox.id,
        name=sandbox.name,
        state=sandbox.state,
        resources=sandbox.resources,
        env=dict.fromkeys(
            public_env(sandbox.env, egress_tls=sandbox.egress_tls is not None), ENV_VALUE_MASK
        ),
        labels=user_labels(sandbox.labels),
        network=sandbox.network,
        public=sandbox.public,
        auto_stop_minutes=sandbox.auto_stop_minutes,
        auto_delete_minutes=sandbox.auto_delete_minutes,
        volumes=mounts,
        image_mounts=decode_image_mounts(sandbox.labels.get(IMAGE_MOUNTS_LABEL)),
        isolation=tier_of(sandbox.labels, default_isolation),
        error_reason=sandbox.error_reason,
        error_code=sandbox.error_code,
        job_id=None,
        node_id=None if label_scoped else sandbox.node_id,
        egress_allowlist=None if allowlist is None else list(allowlist),
        egress_tls=egress_tls_views(sandbox.egress_tls),
        egress_policy_generation=None if allowlist is None else sandbox.egress_policy_generation,
        snapshot=None if label_scoped else sandbox.snapshot,
        created_at=sandbox.created_at,
        updated_at=sandbox.updated_at,
        stop_cause=visible_stop_cause(sandbox),
        stopped_at=visible_stopped_at(sandbox),
    )
