"""The routes ``create_app`` mounts only under a setting; when off they are not mounted (404).

- The egress policy route (``/internal/egress/v1/policies`` and v2) and the egress report route
  (``/internal/egress/v1/reports``): internal, MAC-authenticated under keys derived from the
  egress secret, out of the spec. Each needs its own switch and a non-empty egress secret.
  Mounting the report route installs the sampler of its refusal access log lines (B227). Mounting
  either route installs the sampler of the policy route refusals and of the 307 for an internal
  path with a trailing slash, with the middleware that marks that 307 (B254).
- SCIM (``/scim/v2``) and the SCIM token routes: off by default, authenticated by SCIM tokens only.
"""

from fastapi import FastAPI

from sandfort.api.egress_report_access_log import (
    InternalRedirectMarker,
    install_internal_access_log_sampler,
    install_report_access_log_sampler,
)
from sandfort.api.routes import egress_policy, egress_report, scim, scim_tokens
from sandfort.config import Settings


def include_optional_routes(app: FastAPI, settings: Settings) -> None:
    if settings.egress_policy_route_enabled and settings.egress_secret:
        app.include_router(egress_policy.router)
    if settings.egress_report_route_enabled and settings.egress_secret:
        app.include_router(egress_report.router)
        install_report_access_log_sampler()  # first: it clears the samplers installed before
    if settings.egress_secret and (
        settings.egress_policy_route_enabled or settings.egress_report_route_enabled
    ):
        install_internal_access_log_sampler()
        # Added last so it wraps TelemetryMiddleware: its mark must be live when the access
        # line is written.
        app.add_middleware(InternalRedirectMarker)
    if settings.scim_enabled:
        app.include_router(scim_tokens.router)
        app.include_router(scim.router)
