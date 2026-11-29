"""The load side of the descriptor measurement (round 108, B48): upstream, clients, terminals.

Run as ``python -m tests.fd_reserve_child <api_port> <proxy_port> <api_key>`` by
``tests/fd_reserve_harness.py``. It lives in its own process so every socket it opens counts
against it and not against the server whose descriptors are being measured. It reads one JSON
command per line on stdin and answers one JSON line on stdout:

``init``                 start the upstream HTTP server; reports its port
``seed``                 create a public sandbox through the API; reports its id and preview host
``streams`` ``n``        open ``n`` server-sent event streams through the preview proxy
``terminals`` ``n``      create ``n`` terminals and connect their websockets
``keepalives`` ``n``     open ``n`` idle keep-alive connections to the API
``close``                close everything opened by the three commands above
``quit``                 exit
"""

import asyncio
import json
import sys
from typing import Any

import httpx
from websockets.asyncio.client import connect

from sandfort.proxy.routing import preview_host

LOOPBACK = "127.0.0.1"
TICK_S = 1.0
REQUEST_END = b"\r\n\r\n"
TICK = b"data: tick\n\n"
PREVIEW_DOMAIN = "preview.localtest.me"
PREVIEW_PORT = 8080


class Child:
    def __init__(self, api_port: int, proxy_port: int, key: str) -> None:
        self.api_port = api_port
        self.proxy_port = proxy_port
        self.key = key
        self.sandbox_id = ""
        self.upstream: asyncio.Server | None = None
        self.writers: list[asyncio.StreamWriter] = []
        self.sockets: list[Any] = []  # websocket connections

    async def serve_upstream(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """An endless server-sent event stream, one chunk per tick."""
        try:
            await reader.readuntil(REQUEST_END)
            head = (
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
            )
            writer.write(head)
            while True:
                writer.write(f"{len(TICK):x}\r\n".encode() + TICK + b"\r\n")
                await writer.drain()
                await asyncio.sleep(TICK_S)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def init(self) -> dict[str, Any]:
        self.upstream = await asyncio.start_server(self.serve_upstream, LOOPBACK, 0)
        port: int = self.upstream.sockets[0].getsockname()[1]
        return {"upstream_port": port}

    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.key}"}

    async def seed(self) -> dict[str, Any]:
        base = f"http://{LOOPBACK}:{self.api_port}"
        async with httpx.AsyncClient(base_url=base, headers=self.headers()) as client:
            response = await client.post("/v1/sandboxes", json={"public": True})
            response.raise_for_status()
            self.sandbox_id = response.json()["data"]["id"]
        host = preview_host(PREVIEW_PORT, self.sandbox_id, PREVIEW_DOMAIN)
        return {"sandbox_id": self.sandbox_id, "host": host}

    async def streams(self, count: int) -> dict[str, Any]:
        host = preview_host(PREVIEW_PORT, self.sandbox_id, PREVIEW_DOMAIN)
        request = f"GET /stream HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
        for _ in range(count):
            reader, writer = await asyncio.open_connection(LOOPBACK, self.proxy_port)
            self.writers.append(writer)
            writer.write(request)
            status = await reader.readline()
            if not status.startswith(b"HTTP/1.1 200"):
                raise RuntimeError(f"preview stream answered {status!r}")
        return {"opened": count}

    async def terminals(self, count: int) -> dict[str, Any]:
        base = f"http://{LOOPBACK}:{self.api_port}"
        pty_path = f"/v1/sandboxes/{self.sandbox_id}/toolbox/pty"
        async with httpx.AsyncClient(base_url=base, headers=self.headers()) as client:
            created = []
            for _ in range(count):
                response = await client.post(pty_path, json={})
                response.raise_for_status()
                created.append(response.json()["data"])
        for data in created:
            url = f"ws://{LOOPBACK}:{self.api_port}{pty_path}/{data['pty_id']}/connect"
            self.sockets.append(await connect(f"{url}?token={data['token']}"))
        return {"opened": count}

    async def keepalives(self, count: int) -> dict[str, Any]:
        request = f"GET /healthz HTTP/1.1\r\nHost: {LOOPBACK}\r\n\r\n".encode()
        for _ in range(count):
            reader, writer = await asyncio.open_connection(LOOPBACK, self.api_port)
            self.writers.append(writer)
            writer.write(request)
            await reader.readuntil(REQUEST_END)
        return {"opened": count}

    async def close(self) -> dict[str, Any]:
        for writer in self.writers:
            writer.close()
        for socket in self.sockets:
            await socket.close()
        self.writers, self.sockets = [], []
        return {"closed": True}

    async def run(self, command: dict[str, Any]) -> dict[str, Any]:
        name = command["cmd"]
        count = command.get("n", 0)
        handlers = {
            "init": self.init,
            "seed": self.seed,
            "close": self.close,
        }
        counted = {
            "streams": self.streams,
            "terminals": self.terminals,
            "keepalives": self.keepalives,
        }
        if name in handlers:
            return await handlers[name]()
        return await counted[name](count)


async def main(argv: list[str]) -> None:
    child = Child(int(argv[0]), int(argv[1]), argv[2])
    loop = asyncio.get_running_loop()
    stdin = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(stdin), sys.stdin)
    while line := await stdin.readline():
        command = json.loads(line)
        if command["cmd"] == "quit":
            break
        try:
            answer = await child.run(command)
        except Exception as error:  # reported to the harness, which fails the measurement
            answer = {"error": f"{type(error).__name__}: {error}"}
        sys.stdout.write(json.dumps(answer) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
