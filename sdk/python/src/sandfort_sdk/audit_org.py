"""Which org an offline audit check expects: a named org, ``ANY_ORG``, or (deprecated) none.

The server signs every org's heads with one platform-wide key, so a genuine export of org B
verifies under that key as well as org A's. The org named in the signed head is what tells them
apart, and a check that names no org accepts either. ``ANY_ORG`` says that on purpose, for a
deliberate check of another org's file. Without either, the free functions keep the old result
for now and emit :class:`UnboundOrgWarning`: sandfort-sdk 0.2.0 requires one of them. The
``client.audit`` facades default to the caller's org instead (``GET /v1/auth/whoami``).
"""

import enum
import warnings
from typing import Any, Final

from sandfort_sdk.exceptions import InvalidResponseError
from sandfort_sdk.models import _as_dict, _str

EXPECTED_ORG_EMPTY = "expected_org_id must be a non-empty text"
UNBOUND_ORG_MESSAGE = (
    "{name} was called without expected_org_id, so a genuine export of any org signed by "
    "this key verifies; pass the org id, or ANY_ORG for a deliberate check of another org. "
    "sandfort-sdk 0.2.0 requires one of them"
)


class AnyOrg(enum.Enum):
    """The type of :data:`ANY_ORG`."""

    ANY_ORG = "any_org"


WHOAMI_PATH = "/v1/auth/whoami"
ANY_ORG: Final = AnyOrg.ANY_ORG
"""Pass as ``expected_org_id`` to accept a signed head of any org, without a warning."""

ExpectedOrg = str | AnyOrg | None


class UnboundOrgWarning(UserWarning):
    """A free verification function was called without ``expected_org_id``.

    The result is the old one (no org check); sandfort-sdk 0.2.0 makes the argument required.
    """


def check_expected_org(expected_org_id: ExpectedOrg) -> None:
    """``ValueError`` for an empty ``expected_org_id``."""
    if expected_org_id == "":
        raise ValueError(EXPECTED_ORG_EMPTY)


def org_or_warn(expected_org_id: ExpectedOrg, name: str, stacklevel: int) -> str | AnyOrg:
    """``expected_org_id`` itself, or ``ANY_ORG`` with an :class:`UnboundOrgWarning` for ``None``.

    ``stacklevel`` counts from the caller of this function, as for :func:`warnings.warn`, so the
    warning names the line that called the public function.
    """
    check_expected_org(expected_org_id)
    if expected_org_id is not None:
        return expected_org_id
    warnings.warn(
        UNBOUND_ORG_MESSAGE.format(name=name), UnboundOrgWarning, stacklevel=stacklevel + 1
    )
    return ANY_ORG


def org_to_check(expected_org_id: str | AnyOrg) -> str | None:
    """The org a head must name; ``None`` for ``ANY_ORG`` (no org check)."""
    return None if expected_org_id is ANY_ORG else expected_org_id


def org_from_whoami(data: Any) -> str:
    """``org_id`` of a ``GET /v1/auth/whoami`` document; ``InvalidResponseError`` without one."""
    org_id = _str(_as_dict(data, "whoami").get("org_id"), "whoami org_id")
    if not org_id:
        raise InvalidResponseError("whoami returned an empty org_id")
    return org_id
