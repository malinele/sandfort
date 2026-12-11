"""B13 phase 0 (docs/credential-injection-design.md section 11): room in the egress proxy.

``proxy.py`` was at 398 lines, so the after-admission path lives in
``sandfort.egress.after_admission``. These pins keep both files under the 400 line rule and
keep the three decision calls (``metrics`` in phase 0, ``tally`` since B5 phase 1,
docs/egress-v2-design.md section 16.8) in one place, not back in ``EgressProxy.handle``.
"""

import re
from pathlib import Path
from types import ModuleType

import pytest

import sandfort.egress.after_admission as after_admission
import sandfort.egress.auth as auth
import sandfort.egress.proxy as proxy

LINE_LIMIT = 400
METRIC_CALL = re.compile(r"\b(?:metrics|tally)\.(allowed|denied|dropped)\(")


def _source(module: ModuleType) -> str:
    return Path(str(module.__file__)).read_text(encoding="utf-8")


@pytest.mark.parametrize("module", [proxy, after_admission], ids=["proxy", "after_admission"])
def test_each_module_stays_under_the_line_limit(module: ModuleType) -> None:
    assert len(_source(module).splitlines()) < LINE_LIMIT


def test_the_proxy_leaves_room_for_later_phases() -> None:
    assert len(_source(proxy).splitlines()) <= 380


def test_the_credential_step_lives_in_auth_so_the_proxy_has_room_for_phase_1f() -> None:
    """Round 115 (B13-prep): the body of ``_authenticate`` moved to ``auth.authenticate_connect``.

    The 380 pin above stays as it is; this one leaves phase 1f nine lines under it. Round 116
    (W3-N6) raised it by two, to 373, for the shared ``EgressMetrics`` that the bridge counts
    into (an import, a parameter and a keyword), so seven lines are left under 380. Round 120
    (B5 phase 4) raised it by five, to 378, for the stop sequence (an import, the handler set, its
    release and two docstring lines on reporting), the rest of it lives in ``stop_signal``.
    """
    assert callable(getattr(auth, "authenticate_connect", None))
    assert "authenticate_connect(" in _source(proxy)
    assert "note_legacy(" not in _source(proxy)
    assert len(_source(proxy).splitlines()) <= 378


def test_the_three_decision_calls_live_only_in_the_after_admission_module() -> None:
    assert METRIC_CALL.findall(_source(proxy)) == []
    assert sorted(METRIC_CALL.findall(_source(after_admission))) == ["allowed", "denied", "dropped"]


def test_the_proxy_keeps_its_public_names() -> None:
    for name in ("EgressProxy", "ProxyConfig", "build_proxy", "main", "relay", "Connection"):
        assert hasattr(proxy, name)
    assert proxy.REQUEST_TIMEOUT_S == 15.0
