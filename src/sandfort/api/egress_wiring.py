"""Egress parts of the api wiring: node readiness and the egress summary closer (B5 phase 3).

Split out of ``sandfort.api.wiring``, which is at its recorded size. ``wiring`` still exports
``node_egress_ready`` (``tests/test_placement_egress_v2.py`` imports it from there) and puts the
closer on ``app.state``; ``app._start_workers`` starts it in every process that runs workers.
"""

from collections.abc import Callable, Mapping

from sandfort.clock import Clock
from sandfort.config import Settings
from sandfort.db.repositories.ports import UnitOfWorkPort
from sandfort.egress.proxy_limits import ENV_POLICY_URL
from sandfort.services.audit import AuditRecorder
from sandfort.workers.egress_summary import EgressSummaryCloser


def node_egress_ready(settings: Settings, environ: Mapping[str, str]) -> bool:
    """True when this node has a proxy address, a secret and a policy URL; its heartbeat says so.

    The policy URL is read from the same variable the proxy process uses (``environ``).
    """
    policy_url = environ.get(ENV_POLICY_URL, "").strip()
    return bool(settings.egress_proxy_address and settings.egress_secret and policy_url)


def build_egress_summary_closer(
    uow_factory: Callable[[], UnitOfWorkPort], clock: Clock, settings: Settings
) -> EgressSummaryCloser:
    """The closer that writes one ``sandbox.egress_summary`` row per bucket of a closed window.

    It has no flag (decision 22): it is built in every process and started wherever workers run.
    The window size is ``settings.egress_summary_window_s``, the size the report route places
    bodies in.
    """
    return EgressSummaryCloser(
        uow_factory, AuditRecorder(clock), clock, window_s=settings.egress_summary_window_s
    )
