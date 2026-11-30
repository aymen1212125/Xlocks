"""Asyncio UDP + TCP DNS server."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct
import time

from xlocks.core import domains
from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.dns import wire
from xlocks.dns.upstream import Forwarder

log = logging.getLogger("xlocks.dns")

# Firefox turns off its automatic DNS-over-HTTPS when this name does not resolve.
DOH_CANARY = "use-application-dns.net"
MAX_INFLIGHT = 256


def _checkable_name(name: str) -> str:
    """The name, or its nearest parent that is a valid host name (e.g. a-.bad.test)."""
    labels = name.split(".")
    for index in range(max(1, len(labels) - 1)):
        try:
            return domains.normalize(".".join(labels[index:]))
        except ValueError:
            continue
    return ""


class DNSService:
    def __init__(self, config: Config, store: Store, forwarder: Forwarder | None = None) -> None:
        self.config = config
        self.store = store
        self.forwarder = forwarder or Forwarder(config.upstreams, config.upstream_timeout)
        self._networks = [ipaddress.ip_network(n) for n in config.allowed_clients]
        self._slots = asyncio.Semaphore(32)
        self._tasks: set[asyncio.Task] = set()
        self._udp: asyncio.DatagramTransport | None = None
        self._tcp: asyncio.Server | None = None
        self._last_logged: dict[tuple[str, str], float] = {}
        self.port = config.dns_port

    def client_allowed(self, address: str) -> bool:
        try:
            ip = ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            return False
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip in network for network in self._networks)

    async def handle(self, packet: bytes, client: str, tcp: bool = False) -> bytes | None:
        """Return the reply for one DNS message, or None to drop it."""
        try:
            query = wire.parse_query(packet)
        except wire.DNSError:
            return None
        if query.opcode != 0:
            return wire.reply(query, wire.RCODE_NOTIMP)
        started = time.perf_counter()
        if self.store.mode() == "ON":
            if query.name == DOH_CANARY:
                return wire.reply(query, wire.RCODE_NXDOMAIN)
            if host := _checkable_name(query.name):
                decision = self.store.decide(host)
                if decision.action == "BLOCK":
                    response = wire.sinkhole_reply(query, self.config.block_mode)
                    self._log_block(host, client, decision, started)
                    return response
        try:
            async with self._slots:
                response = await asyncio.to_thread(self.forwarder.resolve, query, packet, tcp)
        except OSError:
            return wire.reply(query, wire.RCODE_SERVFAIL)
        if not tcp and len(response) > query.udp_size:
            return wire.reply(query, truncated=True)  # client retries over TCP
        return response

    def _log_block(self, host, client, decision, started) -> None:
        key, now = (host, client), time.monotonic()
        if now - self._last_logged.get(key, -60.0) < 5:
            return  # A and AAAA queries arrive together; keep the feed readable
        if len(self._last_logged) > 2000:
            self._last_logged.clear()
        self._last_logged[key] = now
        try:
            self.store.log_event("dns", host, "BLOCK", reason=decision.reason,
                                 confidence=decision.confidence, client=client,
                                 latency_ms=(time.perf_counter() - started) * 1000)
        except Exception:  # logging must never break resolution
            log.exception("could not record event")

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        service = self

        class UDPProtocol(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                if not service.client_allowed(addr[0]) or len(service._tasks) >= MAX_INFLIGHT:
                    return
                task = loop.create_task(self.answer(data, addr))
                service._tasks.add(task)
                task.add_done_callback(service._tasks.discard)

            async def answer(self, data, addr):
                try:
                    response = await service.handle(data, addr[0])
                    if response is not None:
                        self.transport.sendto(response, addr)
                except Exception:
                    log.exception("failed to answer query")

        self._udp, _ = await loop.create_datagram_endpoint(
            UDPProtocol, local_addr=(self.config.dns_host, self.config.dns_port))
        self.port = self._udp.get_extra_info("sockname")[1]
        self._tcp = await asyncio.start_server(self._serve_tcp, self.config.dns_host, self.port)
        log.info("DNS listening on %s:%d (UDP and TCP)", self.config.dns_host, self.port)

    async def _serve_tcp(self, reader, writer) -> None:
        client = writer.get_extra_info("peername")[0]
        try:
            if not self.client_allowed(client):
                return
            while True:
                header = await asyncio.wait_for(reader.readexactly(2), 10)
                size = struct.unpack("!H", header)[0]
                packet = await asyncio.wait_for(reader.readexactly(size), 10)
                response = await self.handle(packet, client, tcp=True)
                if response is None:
                    return
                writer.write(struct.pack("!H", len(response)) + response)
                await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    async def stop(self) -> None:
        if self._udp:
            self._udp.close()
        if self._tcp:
            self._tcp.close()
        for task in list(self._tasks):
            task.cancel()
