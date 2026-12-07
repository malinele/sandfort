"""Request/response models for ``/v1/sandboxes`` (architecture.md section 3)."""

from typing import Annotated, ClassVar, Self, TypeVar

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from sandfort.api.schemas.common import RequestModel
from sandfort.api.schemas.egress_tls import (
    EGRESS_TLS_CREATE,
    EGRESS_TLS_UPDATE,
    EgressTlsRuleRequest,
)
from sandfort.api.schemas.mount_paths import check_mount_path
from sandfort.api.schemas.sandbox_views import (
    ENV_VALUE_MASK,
    IsolationResponse,
    SandboxResponse,
    VolumeMountView,
    public_env,
    sandbox_response,
)
from sandfort.api.schemas.snapshot_field import (
    SNAPSHOT_FIELD_DESCRIPTION,
    SNAPSHOT_ONLY_DESCRIPTION,
)
from sandfort.api.schemas.text_checks import (
    MAX_LABEL_KEY_LENGTH,
    MAX_LABEL_VALUE_LENGTH,
    MAX_LABELS,
    check_egress_hosts,
    check_env,
    check_label_content,
    check_reserved_labels,
    plain_error,
)
from sandfort.domain.isolation import IsolationTier
from sandfort.domain.resources import (
    DEFAULT_CPU_MILLICORES,
    DEFAULT_DISK_GIB,
    DEFAULT_MEMORY_MIB,
    MIN_CPU_MILLICORES,
    MIN_DISK_GIB,
    MIN_MEMORY_MIB,
    ResourceSpec,
)
from sandfort.domain.sandbox import (
    NetworkPolicy,
    encode_egress_allowlist,
)
from sandfort.services.volumes import (
    MAX_MOUNT_PATH_LENGTH,
    MAX_MOUNTS,
    MountRequest,
    encode_mount_requests,
)

__all__ = (
    # Re-exported from sandfort.api.schemas.sandbox_views (B101a), the same objects.
    "ENV_VALUE_MASK",
    "IsolationResponse",
    "SandboxResponse",
    "VolumeMountView",
    "public_env",
    "sandbox_response",
)

NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"
MAX_NAME_LENGTH = 63
MIN_AUTO_MINUTES = -1  # -1 disables the timer
MAX_AUTO_MINUTES = 525_600  # one year of minutes; far below the 32-bit column limit
# Schema-level sanity ceilings, well above the configurable per-sandbox maxima (defaults
# 4000 millicores, 8192 MiB, 20 GiB: `SANDFORT_MAX_SANDBOX_*`). The service still enforces
# the deployment's real maximum; these only keep a value out of the database integer range.
MAX_CPU_MILLICORES = 1_000_000  # 1000 cores
MAX_MEMORY_MIB = 16_777_216  # 16 TiB
MAX_DISK_GIB = 1_048_576  # 1 PiB
MAX_VOLUME_ID_LENGTH = 64
BOOL_NOT_NUMBER_TYPE = "number_not_bool"  # validation error type for a JSON boolean
BOOL_NOT_NUMBER_MESSAGE = "Input should be a number, not a boolean"


def _reject_bool(value: object) -> object:
    """Refuse a JSON boolean before lax number coercion reads ``true`` as 1 (round 53)."""
    if isinstance(value, bool):
        raise PydanticCustomError(BOOL_NOT_NUMBER_TYPE, BOOL_NOT_NUMBER_MESSAGE)
    return value


_Number = TypeVar("_Number")
# A request number (``NoBool[int]``): every numeric form accepted before, except ``true`` and
# ``false``. It wraps the whole type, so ``ge``/``le`` still render as ``minimum``/``maximum``.
NoBool = Annotated[_Number, BeforeValidator(_reject_bool)]

# Request labels (round 58): at most ``MAX_LABELS`` entries, bounded keys and values. The
# bounds sit on the types, so the spec publishes ``maxProperties``, ``propertyNames.maxLength``
# and ``additionalProperties.maxLength``; a breach is a 422 naming the limit.
LabelKey = Annotated[str, StringConstraints(max_length=MAX_LABEL_KEY_LENGTH)]
LabelValue = Annotated[str, StringConstraints(max_length=MAX_LABEL_VALUE_LENGTH)]
RequestLabels = Annotated[dict[LabelKey, LabelValue], Field(max_length=MAX_LABELS)]
UPDATE_LABELS_DESCRIPTION = (
    f"Replaces every user label (at most {MAX_LABELS}). null removes all labels; omit the "
    "field to keep them."
)


class VolumeMountSpec(RequestModel):
    """Mount the org's volume ``volume_id`` at the absolute ``mount_path``.

    Several sandboxes may mount the same volume at once, read-write in each. Every mount points
    at the same Docker volume, with no copy per sandbox and no locking, so a write in one
    sandbox is readable in the others and concurrent writers race. Set ``read_only`` where one
    sandbox must not change files another sandbox reads or runs.
    """

    volume_id: str = Field(min_length=1, max_length=MAX_VOLUME_ID_LENGTH)
    mount_path: str = Field(min_length=1, max_length=MAX_MOUNT_PATH_LENGTH)
    read_only: StrictBool = Field(
        default=False,
        description=(
            "Mount the volume read-only. A read-only mount needs `volumes:read`, a read-write "
            "mount needs `volumes:write`. Other sandboxes can mount the same volume at the same "
            "time, and a read-write mount changes the files they see, with no locking."
        ),
    )

    @field_validator("mount_path")
    @classmethod
    def valid_mount_path(cls, value: str) -> str:
        """Visible text, absolute and normalised, and not a system directory or guarded tree."""
        return check_mount_path(value)


class ResourceSpecRequest(ResourceSpec):
    """``ResourceSpec`` as a request accepts it: the same lower bounds plus an upper bound."""

    # Like every request model: an unknown field is a 422 naming it, never silently dropped.
    model_config = ConfigDict(frozen=True, extra="forbid")

    cpu_millicores: NoBool[int] = Field(
        default=DEFAULT_CPU_MILLICORES, ge=MIN_CPU_MILLICORES, le=MAX_CPU_MILLICORES
    )
    memory_mib: NoBool[int] = Field(
        default=DEFAULT_MEMORY_MIB, ge=MIN_MEMORY_MIB, le=MAX_MEMORY_MIB
    )
    disk_gib: NoBool[int] = Field(default=DEFAULT_DISK_GIB, ge=MIN_DISK_GIB, le=MAX_DISK_GIB)


class CreateSandboxRequest(BaseModel):
    # An unknown field is a 422 naming it, not a silently ignored request.
    model_config = ConfigDict(extra="forbid")
    # Left out of the idempotency hash while false: a retry across the upgrade still replays.
    IDEMPOTENCY_OMIT_WHEN_DEFAULT: ClassVar[frozenset[str]] = frozenset({"snapshot_only"})

    name: str | None = Field(
        default=None, min_length=1, max_length=MAX_NAME_LENGTH, pattern=NAME_PATTERN
    )
    snapshot: str | None = Field(
        default=None,
        min_length=1,
        max_length=512,
        description=SNAPSHOT_FIELD_DESCRIPTION,
    )
    snapshot_only: StrictBool = Field(default=False, description=SNAPSHOT_ONLY_DESCRIPTION)
    resources: ResourceSpecRequest = Field(default_factory=ResourceSpecRequest)
    inherit_resources: StrictBool = Field(
        default=False,
        description=(
            "When true and `snapshot` is a snapshot (id or name) that recorded the resources "
            "of its source sandbox, every field of `resources` you leave out is taken from "
            "that record instead of the default; a field you set always wins. The merged "
            "values must fit the per-sandbox maximum (422 otherwise, never clamped). Has no "
            "effect for an image reference, for a snapshot without recorded resources, or "
            "when no snapshot is given."
        ),
    )
    env: dict[str, str] = Field(default_factory=dict)
    labels: RequestLabels = Field(default_factory=dict)
    network: NetworkPolicy = Field(default_factory=NetworkPolicy)
    auto_stop_minutes: NoBool[int] = Field(default=15, ge=MIN_AUTO_MINUTES, le=MAX_AUTO_MINUTES)
    auto_delete_minutes: NoBool[int] = Field(default=-1, ge=MIN_AUTO_MINUTES, le=MAX_AUTO_MINUTES)
    public: bool = False
    volumes: list[VolumeMountSpec] = Field(default_factory=list, max_length=MAX_MOUNTS)
    # The service validates the entries (domain ``check_egress_allowlist``).
    egress_allowlist: list[str] | None = Field(
        default=None,
        description=(
            "Host names, leading-dot domains or CIDR ranges the sandbox may reach through the "
            "egress proxy. An empty list means no network at all (block-all). Omitting the "
            "field keeps the operator default."
        ),
    )
    egress_tls: list[EgressTlsRuleRequest] | None = Field(
        default=None, description=EGRESS_TLS_CREATE
    )

    isolation: IsolationTier | None = Field(
        default=None,
        description=(
            "Isolation tier to run the sandbox on (`GET /v1/isolation` lists the tiers this "
            "deployment offers); absent means the deployment default."
        ),
    )

    @field_validator("network", mode="before")
    @classmethod
    def unset_block_all(cls, value: object) -> object:
        """Read a null ``network`` or ``network.block_all`` as "not set" (deployment default).

        An explicit ``true`` or ``false`` is always kept.
        """
        if value is None:
            return {}
        if isinstance(value, dict) and value.get("block_all", False) is None:
            return {key: item for key, item in value.items() if key != "block_all"}
        return value

    @field_validator("env")
    @classmethod
    def valid_env(cls, value: dict[str, str]) -> dict[str, str]:
        """Env keys and values without control, invisible or private-use characters."""
        check_env(value)
        return value

    @field_validator("egress_allowlist")
    @classmethod
    def valid_egress_hosts(cls, value: list[str] | None) -> list[str] | None:
        """Allowlist hosts without whitespace, controls or invisible characters."""
        return check_egress_hosts(value)

    @field_validator("labels")
    @classmethod
    def visible_label_keys(cls, value: dict[str, str]) -> dict[str, str]:
        """Visible label names, none of them reserved (the one ``RESERVED_LABEL`` refusal)."""
        check_label_content(value)
        check_reserved_labels(value)
        return value

    @model_validator(mode="after")
    def carry_volumes(self) -> Self:
        """Carry ``volumes`` and the allowlist in ``labels``, the one field the create route
        copies onto the service command; the service takes the carriers out again."""
        requests = [
            MountRequest(item.volume_id, item.mount_path, item.read_only) for item in self.volumes
        ]
        self.labels = {
            **self.labels,
            **encode_mount_requests(requests),
            **encode_egress_allowlist(self.egress_allowlist),
        }
        return self


class UpdateSandboxRequest(RequestModel):
    labels: RequestLabels | None = Field(default=None, description=UPDATE_LABELS_DESCRIPTION)
    auto_stop_minutes: NoBool[int | None] = Field(
        default=None, ge=MIN_AUTO_MINUTES, le=MAX_AUTO_MINUTES
    )
    auto_delete_minutes: NoBool[int | None] = Field(
        default=None, ge=MIN_AUTO_MINUTES, le=MAX_AUTO_MINUTES
    )
    public: bool | None = None
    egress_allowlist: list[str] | None = Field(
        default=None,
        description=(
            "Replaces the egress allowlist of a sandbox created with a non-empty one, and "
            "raises its egress_policy_generation by 1. Omitting the field keeps egress as "
            "it is, a list replaces the stored one, `[]` refuses every connection, and null "
            "is refused with 422: an allowlist cannot be removed. Only the database changes, "
            "so the proxy applies the new list within its cache window."
        ),
    )
    egress_tls: list[EgressTlsRuleRequest] | None = Field(
        default=None, description=EGRESS_TLS_UPDATE
    )

    @field_validator("egress_allowlist")
    @classmethod
    def valid_egress_hosts(cls, value: list[str] | None) -> list[str] | None:
        """Allowlist hosts without whitespace, controls or invisible characters."""
        return check_egress_hosts(value)

    @field_validator("labels", mode="before")
    @classmethod
    def null_clears_labels(cls, value: object) -> object:
        """An explicit ``"labels": null`` is an empty label set: every user label is removed.

        Runs only for a sent field, so an omitted ``labels`` stays ``None`` (labels kept).
        """
        return {} if value is None else value

    @field_validator("labels")
    @classmethod
    def visible_label_keys(cls, value: dict[str, str] | None) -> dict[str, str] | None:
        """Visible label names, none of them reserved (the one ``RESERVED_LABEL`` refusal)."""
        check_label_content(value)
        check_reserved_labels(value)
        return value


class ResizeSandboxRequest(RequestModel):
    """Resource fields to change on a stopped sandbox; omitted fields keep their value."""

    cpu_millicores: NoBool[int | None] = Field(
        default=None, ge=MIN_CPU_MILLICORES, le=MAX_CPU_MILLICORES
    )
    memory_mib: NoBool[int | None] = Field(default=None, ge=MIN_MEMORY_MIB, le=MAX_MEMORY_MIB)
    disk_gib: NoBool[int | None] = Field(default=None, ge=MIN_DISK_GIB, le=MAX_DISK_GIB)

    @model_validator(mode="after")
    def require_a_change(self) -> Self:
        if self.cpu_millicores is None and self.memory_mib is None and self.disk_gib is None:
            raise plain_error("at least one of cpu_millicores, memory_mib, disk_gib is required")
        return self
