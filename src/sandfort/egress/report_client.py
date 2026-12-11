"""The egress proxy's report client (backlog B5 phase 4, docs/egress-v2-design.md 16.4).

Every ``interval_s`` (``SANDFORT_EGRESS_REPORT_S``) the client seals the proxy tally, queues it
(``sandfort.egress.report_queue``) and sends what is pending to ``POST
/internal/egress/v1/reports`` on the policy URL base, one body in flight at a time, the next one
right after an ack. Each request is signed with the report request key, carries ``Content-Type:
application/json`` and no ``Authorization`` header, and is bounded by
``SANDFORT_EGRESS_REPORT_TIMEOUT_S``. ``sandfort.egress.report_answers`` decides each answer from
its verified body: an ack resolves the body, anything unverified is sent again under the same seq
with a fresh nonce at the next tick (without a limit), a signed reject moves the body to
``unattributed_lost`` and ``REJECTS_FOR_PROBE`` rejects in a row start the reject state, in which
each sealed tally goes to the lost ledger and one probe (the ledger body) goes out at most every
``PROBE_INTERVAL_S`` until one is acknowledged. A signed conflict moves the body to the ledger
per sandbox and starts a new instance id at seq 1 (never during the stop).

``stop`` is the report part of the proxy stop (``sandfort.egress.stop_signal``): it cancels the
loop and calls ``freeze_and_seal`` in one synchronous step, sends the ledger, the queue and a
final heartbeat within ``timeout_s``, and returns whether a heartbeat with ``final`` true was
acknowledged. ``final`` is true only when every earlier body was acknowledged, the caller says
every waited-for handler ended, and no decision was counted after the stop seal.
"""

import asyncio
import base64
import logging
import secrets
import time
from collections.abc import Callable
from typing import Final, Protocol, Self

import httpx

from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.proxy_limits import ProxyConfig
from sandfort.egress.report_answers import (
    Answer,
    FailureLog,
    OncePer,
    Outcome,
    decide,
    post_report,
)
from sandfort.egress.report_queue import Body, ReportQueue, build_report
from sandfort.egress.report_wire import (
    REPORT_PATH,
    ReportWireError,
    encode_report,
    report_request_key,
    report_response_key,
)
from sandfort.egress.summary import TallySnapshot

REJECTS_FOR_PROBE: Final = 3
PROBE_INTERVAL_S: Final = 300.0
STOP_RETRY_PAUSE_S: Final = 0.2  # between resends inside the stop budget
INSTANCE_BYTES: Final = 16
NONCE_BYTES: Final = 16

_log = logging.getLogger("sandfort.egress")


class SealingTally(Protocol):
    @property
    def stop_late(self) -> int: ...

    def seal(self) -> TallySnapshot: ...

    def freeze_and_seal(self) -> TallySnapshot: ...


def new_instance_id() -> str:
    """16 random bytes in unpadded base64url (22 characters)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(INSTANCE_BYTES)).rstrip(b"=").decode()


def _wall_clock() -> int:
    return int(time.time())


class ReportClient:
    """Seals, queues and sends the tally of one proxy process."""

    def __init__(
        self,
        tally: SealingTally,
        *,
        base_url: str,
        secret: str,
        interval_s: float,
        timeout_s: float,
        metrics: EgressMetrics | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], int] = _wall_clock,
    ) -> None:
        self.url = base_url.rstrip("/") + REPORT_PATH
        self.interval_s, self.timeout_s = interval_s, timeout_s
        self.instance = new_instance_id()
        self._tally, self._metrics, self._clock, self._now = tally, metrics, clock, now
        self._request_key = report_request_key(secret)
        self._response_key = report_response_key(secret)
        self.queue = ReportQueue(on_lost=metrics.report_lost if metrics else None)
        self._http = httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False)
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._failures = FailureLog(clock)
        self._encode_log, self._loop_log = OncePer(clock), OncePer(clock)
        self._rejects = 0
        self._last_probe: float | None = None
        self._stopping = False

    @classmethod
    def from_config(
        cls, config: ProxyConfig, tally: SealingTally, metrics: EgressMetrics | None = None
    ) -> Self | None:
        """The client for ``config``; ``None`` when reports are off (``report_s`` 0)."""
        if not config.report_s or not config.policy_url:
            return None
        return cls(
            tally,
            base_url=config.policy_url,
            secret=config.secret,
            interval_s=config.report_s,
            timeout_s=config.report_timeout_s,
            metrics=metrics,
        )

    @property
    def reject_state(self) -> bool:
        return self._rejects >= REJECTS_FOR_PROBE

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run())

    async def tick(self) -> None:
        """Seal the tally, queue it (the ledger in the reject state) and send what is due."""
        snapshot = self._tally.seal()
        if self.reject_state:
            self.queue.to_ledger(snapshot)
        else:
            self.queue.add_tally(snapshot)
        self._gauges()
        await self.send_pending()

    async def send_pending(self) -> None:
        """Send bodies one at a time until one is not acknowledged or nothing is left.

        After a conflict the ledger body goes out under the new instance at once, but a second
        conflict in the same pass waits for the next tick, so an api that answers conflict to
        everything gets two sends a tick, not a loop.
        """
        conflicts = 0
        async with self._lock:
            while True:
                if self.reject_state and not self._probe_due():
                    return
                picked = self.queue.next(self._clock())
                if picked is None:
                    return
                outcome = await self._send(*picked)
                conflicts += outcome is Outcome.CONFLICT
                if outcome not in (Outcome.ACKED, Outcome.CONFLICT) or conflicts > 1:
                    return

    async def stop(self, handlers_clean: bool) -> bool:
        """The stop seal, then the rest and a final heartbeat within ``timeout_s``."""
        self._stopping = True
        if self._task is not None:
            self._task.cancel()
        snapshot = self._tally.freeze_and_seal()  # no await between the seal and the freeze
        if self.reject_state:
            self.queue.to_ledger(snapshot)
        else:
            self.queue.add_tally(snapshot, heartbeat=False)
        end = self._clock() if snapshot.sealed_at is None else snapshot.sealed_at
        try:
            async with asyncio.timeout(self.timeout_s):
                if self._task is not None:
                    await asyncio.wait([self._task])
                if not await self._drain():
                    return False
                final = handlers_clean and self._tally.stop_late == 0
                self.queue.add_final(end, final)
                return await self._drain() and final
        except TimeoutError:
            _log.warning("egress report stop ran out of time, no final report")
            return False

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.wait([self._task])
        await self._http.aclose()

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self.interval_s)
            try:
                await self.tick()
            except Exception:  # the loop outlives any one tick
                if self._loop_log.due():  # once a minute, with the traceback
                    _log.exception("egress report tick failed, the loop goes on")

    async def _drain(self) -> bool:
        """Stop mode: resend until acknowledged; a reject or a conflict ends the stop."""
        async with self._lock:
            while (picked := self.queue.next(self._clock())) is not None:
                outcome = await self._send(*picked)
                if outcome is Outcome.RETRY:
                    await asyncio.sleep(STOP_RETRY_PAUSE_S)
                elif outcome is not Outcome.ACKED:
                    return False
            return True

    async def _send(self, body: Body, seq: int) -> Outcome:
        nonce = secrets.token_urlsafe(NONCE_BYTES)
        report = build_report(body, seq, instance=self.instance, nonce=nonce, now=self._clock())
        try:
            raw = encode_report(report)
        except ReportWireError:
            if self._encode_log.due():
                _log.error("egress report body could not be encoded, its decisions are lost")
            self.queue.drop_in_flight()
            return Outcome.ACKED  # nothing is in flight: go on with the next body
        if self.reject_state:
            self._last_probe = self._clock()
        answer = await post_report(
            self._http, self.url, self._request_key, raw, self._now(), self.timeout_s
        )
        outcome = decide(self._response_key, answer.signature, raw, answer.body, seq, self._now())
        self._apply(outcome, answer)
        return outcome

    def _apply(self, outcome: Outcome, answer: Answer) -> None:
        if outcome is Outcome.ACKED:
            self.queue.resolved()
            self._rejects = 0
        elif outcome is Outcome.REJECTED:
            self.queue.rejected()
            self._rejects += 1
            self._last_probe = self._clock()
            _log.warning("egress report rejected by the api, its decisions are lost")
        elif outcome is Outcome.CONFLICT:
            self.queue.conflicted()
            if not self._stopping:
                self.instance = new_instance_id()
                self.queue.restart_seq()
                _log.warning("egress report conflict, a new reporter instance starts at seq 1")
        else:
            self._failures.note(answer)
        if self._metrics is not None:
            self._metrics.report_sent(outcome.value)
        self._gauges()

    def _probe_due(self) -> bool:
        last = self._last_probe
        return last is None or self._clock() - last >= PROBE_INTERVAL_S

    def _gauges(self) -> None:
        if self._metrics is not None:
            self._metrics.report_queue(self.queue.waiting_entries)
            self._metrics.report_reject_state(self.reject_state)
