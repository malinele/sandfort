"""Host-side key and quota commands of ``sandfort-admin``: ``set-quota`` and ``--scope``.

``set-quota`` replaces an org's quota limits straight in the database with the bounds and row
shape of ``PUT /v1/org/quota``. It records one ``quota.updated`` audit row as the
``platform_admin`` ``sandfort-admin`` in the same transaction, so a host operator needs no
standing platform-admin key in a tenant org. ``--scope`` (repeatable) narrows the scopes of a
key minted by ``create-key`` or ``create-org``. ``admin_cli`` imports this module, never the
other way round.
"""

import asyncio
import json
from typing import Annotated

import typer

from sandfort.admin_provision_audit import audit_writer_settings, record_key_created
from sandfort.api.schemas.orgs import QuotaLimitsBody
from sandfort.auth.api_keys import generate_api_key
from sandfort.auth.scopes import ALL_SCOPES
from sandfort.clock import SystemClock
from sandfort.config import Settings
from sandfort.db.engine import create_engine, create_session_factory
from sandfort.db.locking import lock_quota
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.db.unit_of_work import UnitOfWork
from sandfort.domain.events import ActorType
from sandfort.domain.org import ApiKey, Org, Scope
from sandfort.domain.quota import OrgQuota
from sandfort.errors import NotFound, SandfortError, ValidationFailed
from sandfort.ids import new_api_key_id
from sandfort.services.audit import AuditRecorder
from sandfort.services.quota import QUOTA_UPDATED

ADMIN_ACTOR = "sandfort-admin"
MAX_KEY_NAME_LENGTH = 255
QUOTA_TARGET_TYPE = "org"
USAGE_EXIT_CODE = 2  # the code click/typer use for a bad command line
VALID_SCOPES = tuple(scope.value for scope in Scope)
SCOPE_HELP = (
    "Scope of the new key (repeatable). Default: every scope. "
    f"Known scopes: {', '.join(VALID_SCOPES)}."
)
ScopeOption = Annotated[list[str] | None, typer.Option("--scope", help=SCOPE_HELP)]


def parse_scopes(values: list[str] | None) -> frozenset[Scope]:
    """The scopes named by repeated ``--scope`` options; none given means every scope."""
    if not values:
        return ALL_SCOPES
    known = set(VALID_SCOPES)
    for value in values:
        if value not in known:
            raise ValidationFailed(
                f"unknown scope '{value}'; the valid scopes are {', '.join(VALID_SCOPES)}"
            )
    return frozenset(Scope(value) for value in values)


def provisioning_settings() -> Settings:
    settings = audit_writer_settings()
    if not settings.api_key_pepper:
        raise ValidationFailed("SANDFORT_API_KEY_PEPPER must be set before provisioning")
    return settings


def _require_one_org(org_slug: str | None, org_id: str | None) -> None:
    if (org_slug is None) == (org_id is None):
        raise ValidationFailed("give exactly one of --org-slug and --org-id")


async def _find_org(uow: UnitOfWorkPort, org_slug: str | None, org_id: str | None) -> Org:
    if org_slug is not None:
        org = await uow.orgs.get_by_slug(org_slug)
    else:
        org = await uow.orgs.get(org_id or "")
    if org is None:
        raise NotFound(f"unknown organisation {org_slug or org_id}")
    return org


def create_key(
    org_slug: str | None,
    org_id: str | None,
    name: str,
    *,
    platform_admin: bool = False,
    scopes: frozenset[Scope] = ALL_SCOPES,
) -> str:
    """Issue an org-wide key (``scopes``, every scope by default) for an existing org."""
    _require_one_org(org_slug, org_id)
    if not name.strip() or len(name) > MAX_KEY_NAME_LENGTH:
        raise ValidationFailed(f"key name must be 1-{MAX_KEY_NAME_LENGTH} characters")
    settings = provisioning_settings()
    return asyncio.run(_create_key_async(settings, org_slug, org_id, name, platform_admin, scopes))


async def _create_key_async(
    settings: Settings,
    org_slug: str | None,
    org_id: str | None,
    name: str,
    platform_admin: bool,
    scopes: frozenset[Scope],
) -> str:
    engine = create_engine(settings)
    try:
        async with UnitOfWork(create_session_factory(engine)) as uow:
            org = await _find_org(uow, org_slug, org_id)
            generated = generate_api_key(settings.api_key_pepper)
            key = ApiKey(
                id=new_api_key_id(),
                org_id=org.id,
                name=name,
                prefix=generated.prefix,
                secret_hash=generated.secret_hash,
                scopes=scopes,
                is_platform_admin=platform_admin,
                created_by=ADMIN_ACTOR,
                created_at=SystemClock().now(),
            )
            await uow.api_keys.add(key)
            await record_key_created(uow, key, actor_id=ADMIN_ACTOR)
            await uow.commit()
    finally:
        await engine.dispose()
    return generated.key


def set_quota(org_slug: str | None, org_id: str | None, limits: OrgQuota) -> OrgQuota:
    """Replace the org's quota limits and record ``quota.updated``; return the stored limits."""
    _require_one_org(org_slug, org_id)
    return asyncio.run(_set_quota_async(audit_writer_settings(), org_slug, org_id, limits))


async def _set_quota_async(
    settings: Settings, org_slug: str | None, org_id: str | None, limits: OrgQuota
) -> OrgQuota:
    clock = SystemClock()
    engine = create_engine(settings)
    try:
        async with UnitOfWork(create_session_factory(engine)) as uow:
            org = await _find_org(uow, org_slug, org_id)
            await lock_quota(uow, org.id)  # org row, then quota row (db/locking.py lock order)
            saved = await uow.quotas.upsert_limits(org.id, limits, clock.now())
            await AuditRecorder(clock).record(
                uow,
                org_id=org.id,
                actor_type=ActorType.PLATFORM_ADMIN,
                actor_id=ADMIN_ACTOR,
                action=QUOTA_UPDATED,
                target_type=QUOTA_TARGET_TYPE,
                target_id=org.id,
                details={"limits": saved.model_dump(mode="json")},
            )
            await uow.commit()
    finally:
        await engine.dispose()
    return saved


def set_quota_command(
    org_slug: Annotated[str | None, typer.Option(help="Slug of the existing org.")] = None,
    org_id: Annotated[str | None, typer.Option(help="Id of the existing org, not slug.")] = None,
    max_vcpus: Annotated[float | None, typer.Option(help="Limit in vCPUs.")] = None,
    max_memory_mib: Annotated[int | None, typer.Option(help="Limit in MiB of memory.")] = None,
    max_disk_gib: Annotated[int | None, typer.Option(help="Limit in GiB of disk.")] = None,
    max_sandboxes: Annotated[int | None, typer.Option(help="Limit on sandboxes.")] = None,
) -> None:
    """Replace an org's quota limits from the host. No API key is needed.

    Like PUT /v1/org/quota it replaces all four limits, and a --max-* option you leave out
    becomes unlimited. Give at least one. It writes a quota.updated audit event in the org as
    the platform admin sandfort-admin and prints the stored limits as one JSON object.
    """
    given = {
        "max_vcpus": max_vcpus,
        "max_memory_mib": max_memory_mib,
        "max_disk_gib": max_disk_gib,
        "max_sandboxes": max_sandboxes,
    }
    if all(value is None for value in given.values()):
        typer.echo("error: give at least one --max-* option", err=True)
        raise typer.Exit(code=USAGE_EXIT_CODE)
    try:
        limits = QuotaLimitsBody.model_validate(given).to_domain()
        saved = set_quota(org_slug, org_id, limits)
    except (SandfortError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(json.dumps(saved.model_dump(mode="json"), sort_keys=True))


def register(app: typer.Typer) -> None:
    app.command("set-quota")(set_quota_command)
