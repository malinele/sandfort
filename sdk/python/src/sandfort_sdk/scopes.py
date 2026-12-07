"""The API key scopes the server grants (B82).

``Scope`` is a ``Literal`` for type checkers and ``ALL_SCOPES`` lists the same values in the
server's order. The calls that take scopes still accept plain ``str``, so a scope added by a
newer server keeps working. ``tests/test_sdk_scope_parity_b82.py`` keeps this list equal to
``sandfort.domain.org.Scope``, the CLI's known scopes and the TypeScript ``SCOPES``.
"""

from typing import Literal, get_args

Scope = Literal[
    "org:read",
    "sandboxes:read",
    "sandboxes:write",
    "toolbox:use",
    "snapshots:read",
    "snapshots:write",
    "volumes:read",
    "volumes:write",
    "api_keys:admin",
    "webhooks:write",
    "usage:read",
    "audit:read",
]

ALL_SCOPES: tuple[Scope, ...] = get_args(Scope)
