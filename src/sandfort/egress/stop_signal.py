"""The stop sequence of the egress proxy process (backlog B5 phase 4, design note 16.4).

SIGTERM and SIGINT set a stop event; ``serve_until_stopped`` waits on it instead of
``serve_forever`` and then runs ``stop_proxy``:

1. ``server.close()``: the listener accepts nothing more.
2. Wait at most ``STOP_HANDLER_WAIT_S`` for every handler that is not relaying (reading its
   request, in admission, answering, or holding a TLS bridge, which can still count http
   refusals), then cancel the rest. A cancelled handler counts nothing.
3. The report client's stop: ``freeze_and_seal`` (later counts go to ``stop_late``), the ledger
   body, the queue and a final heartbeat, all within ``report_timeout_s``. ``final`` is true only
   when every earlier body was acknowledged, no handler had to be cancelled in step 2 and
   ``stop_late`` is 0. A fault in this step is logged with its traceback and means no final.
4. Cancel every tunnel through the registry and every handler still open, wait at most
   ``CANCEL_WAIT_S`` for them, abort the sockets of every handler that has still not ended (a
   peer that stopped reading keeps a socket with unsent data from ever closing), close the
   proxy (the policy sweeper and client) and wait at most ``CLOSE_WAIT_S`` for the server.

A relaying handler is one whose plain tunnel is registered: its allow is already counted and a
tunnel that ends adds nothing to the tally, so cutting it only after the report stop loses no
decision.

The stop needs a grace period of STOP_HANDLER_WAIT_S + report_timeout_s + 1 s (step 2, step 3
and 1 s for the two CANCEL_WAIT_S waits, CLOSE_WAIT_S and the proxy close): 13 s with the
default report_timeout_s of 10, 33 s at its maximum of 30, above the Kubernetes default
terminationGracePeriodSeconds of 30.
"""

import asyncio
import logging
import signal
from collections.abc import Callable
from contextlib import suppress
from typing import Final, Protocol

from sandfort.egress.admission import Seen
from sandfort.egress.metrics import EgressMetrics
from sandfort.egress.proxy_limits import ProxyConfig
from sandfort.egress.report_client import ReportClient
from sandfort.egress.summary import EgressTally
from sandfort.egress.tunnels import TunnelRegistry

STOP_HANDLER_WAIT_S: Final = 2.0
CANCEL_WAIT_S: Final = 0.4  # for cancelled handlers to clean up; twice this fits in the 1 s
CLOSE_WAIT_S: Final = 0.1  # for the listener once the sockets that did not close are aborted
POLL_S: Final = 0.02
STOP_SIGNALS: Final = (signal.SIGTERM, signal.SIGINT)

_log = logging.getLogger("sandfort.egress")


class HandlerSet:
    """The open connection handlers and what each one has reached, keyed by its task.

    A handler leaves ``_seen`` before it closes its sockets, so its client socket (and the
    upstream one) stay in ``_open`` until the task ends: step 4 aborts those that did not close.
    """

    def __init__(self) -> None:
        self._seen: dict[asyncio.Task[object], Seen] = {}
        self._open: dict[asyncio.Task[object], tuple[Seen, asyncio.StreamWriter]] = {}

    def add(self, seen: Seen, writer: asyncio.StreamWriter | None = None) -> Seen:
        task = asyncio.current_task()
        if task is not None:
            self._seen[task] = seen
            if writer is not None:
                self._open[task] = (seen, writer)
                task.add_done_callback(self._ended)
        return seen

    def _ended(self, task: asyncio.Task[object]) -> None:
        self._open.pop(task, None)

    def abort_open(self) -> int:
        """Abort the sockets of every handler that has not ended; returns how many."""
        stuck = [held for task, held in self._open.items() if not task.done()]
        for seen, writer in stuck:
            if seen.upstream is not None:
                seen.upstream[1].transport.abort()
            writer.transport.abort()  # drops what a peer that stopped reading never took
        return len(stuck)

    def discard(self) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._seen.pop(task, None)

    def not_relaying(self) -> list[asyncio.Task[object]]:
        seen = self._seen.items()
        return [task for task, held in seen if not task.done() and not _relaying(held)]

    def cancel_all(self) -> list[asyncio.Task[object]]:
        tasks = [task for task in self._seen if not task.done()]
        for task in tasks:
            task.cancel()
        return tasks


def _relaying(seen: Seen) -> bool:
    return seen.tunnel is not None and not seen.tunnel.terminated


class Stoppable(Protocol):
    @property
    def handlers(self) -> HandlerSet: ...

    @property
    def tunnels(self) -> TunnelRegistry: ...

    async def aclose(self) -> None: ...


class Serving(Stoppable, Protocol):
    @property
    def tally(self) -> EgressTally: ...

    @property
    def metrics(self) -> EgressMetrics: ...


class Listener(Protocol):
    def close(self) -> None: ...

    async def wait_closed(self) -> None: ...


async def _settle(handlers: HandlerSet, wait_s: float) -> bool:
    """Step 2: True when every handler that is not relaying ended within ``wait_s``."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait_s
    while pending := handlers.not_relaying():
        remaining = deadline - loop.time()
        if remaining <= 0:
            for task in pending:
                task.cancel()
            await asyncio.wait(pending, timeout=CANCEL_WAIT_S)
            _log.info("egress stop cancelled %d handlers", len(pending))
            return False
        await asyncio.wait(pending, timeout=min(remaining, POLL_S))
    return True


def cut_tunnels(tunnels: TunnelRegistry) -> list[asyncio.Task[None]]:
    """Cancel the task of every registered tunnel; returns the tasks."""
    tasks = [
        record.task
        for sandbox_id in tunnels.sandbox_ids_with_tunnels()
        for record in tunnels.tunnels_of(sandbox_id)
    ]
    for task in tasks:
        task.cancel()
    return tasks


async def stop_proxy(
    server: Listener,
    proxy: Stoppable,
    client: ReportClient | None,
    *,
    wait_s: float | None = None,
) -> bool:
    """Run steps 1 to 4; True when a final report was acknowledged."""
    server.close()
    await asyncio.sleep(0)  # a connection accepted just before the close registers its handler
    clean = await _settle(proxy.handlers, STOP_HANDLER_WAIT_S if wait_s is None else wait_s)
    final = await _report_stop(client, clean)
    cut: set[asyncio.Task[object]] = {*cut_tunnels(proxy.tunnels), *proxy.handlers.cancel_all()}
    if cut:
        await asyncio.wait(cut, timeout=CANCEL_WAIT_S)
    if aborted := proxy.handlers.abort_open():
        _log.info("egress stop aborted %d connections that did not close", aborted)
    await proxy.aclose()
    try:
        async with asyncio.timeout(CLOSE_WAIT_S):
            await server.wait_closed()
    except TimeoutError:
        _log.warning("egress stop: the listener still had open connections")
    return final


async def _report_stop(client: ReportClient | None, clean: bool) -> bool:
    """Step 3; a fault in it is logged and means no final, and step 4 runs all the same."""
    if client is None:
        return False
    try:
        return await client.stop(clean)
    except Exception:  # never BaseException: a cancel of the stop goes on up
        _log.exception("egress report stop failed, no final report")
        return False


def stop_on_signals(event: asyncio.Event) -> Callable[[], None]:
    """Set ``event`` on SIGTERM and SIGINT; returns the function that removes the handlers."""
    loop = asyncio.get_running_loop()
    installed: list[signal.Signals] = []
    for signum in STOP_SIGNALS:
        try:
            loop.add_signal_handler(signum, event.set)
        except (NotImplementedError, RuntimeError, ValueError):
            continue
        installed.append(signum)

    def remove() -> None:
        for signum in installed:
            with suppress(NotImplementedError, RuntimeError, ValueError):
                loop.remove_signal_handler(signum)

    return remove


async def serve_until_stopped(server: Listener, proxy: Serving, config: ProxyConfig) -> None:
    """Serve and report until a stop signal, then run the stop sequence."""
    client = ReportClient.from_config(config, proxy.tally, proxy.metrics)
    stop = asyncio.Event()
    remove = stop_on_signals(stop)
    try:
        if client is not None:
            client.start()
        await stop.wait()
        _log.info("egress proxy stopping")
        final = await stop_proxy(server, proxy, client)
        _log.info("egress proxy stopped, final report %s", "acknowledged" if final else "not sent")
    finally:
        remove()
        if client is not None:
            await client.aclose()
