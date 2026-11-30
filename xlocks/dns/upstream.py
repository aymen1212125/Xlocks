"""Forward raw DNS messages to DoH or plain UDP/TCP upstreams, with fallback."""

from __future__ import annotations

import http.client
import logging
import socket
import struct
import threading
import time
from urllib.parse import urlsplit

from xlocks.dns import wire

log = logging.getLogger("xlocks.dns.upstream")


class UpstreamError(OSError):
    pass


class Forwarder:
    def __init__(self, upstreams: list[str], timeout: float = 3.0) -> None:
        if not upstreams:
            raise ValueError("at least one upstream is required")
        for url in upstreams:
            parts = urlsplit(url)
            if parts.scheme not in {"https", "udp"} or not parts.hostname:
                raise ValueError(f"unsupported upstream: {url}")
        self.upstreams = list(upstreams)
        self.timeout = timeout
        self._local = threading.local()  # one keep-alive DoH connection per thread
        self._down_until: dict[str, float] = {}

    def resolve(self, query: wire.Query, packet: bytes, tcp: bool = False) -> bytes:
        now = time.monotonic()
        # Recently failed upstreams go to the back of the queue instead of being skipped.
        ordered = sorted(self.upstreams, key=lambda u: self._down_until.get(u, 0) > now)
        for url in ordered:
            try:
                if url.startswith("https://"):
                    response = self._doh(url, packet)
                else:
                    response = self._plain(url, packet, tcp)
                if not wire.matches(query, response):
                    raise UpstreamError("response does not match the question")
                self._down_until.pop(url, None)
                return response
            except (OSError, http.client.HTTPException) as exc:
                self._down_until[url] = time.monotonic() + 30
                log.warning("upstream %s failed: %s", url, exc)
        raise UpstreamError("all upstreams failed")

    def _doh(self, url: str, packet: bytes) -> bytes:
        # http.client ignores HTTP(S)_PROXY, so lookups can never loop through our proxy.
        parts = urlsplit(url)
        pool = self._local.__dict__.setdefault("pool", {})
        for attempt in (1, 2):
            reused = url in pool
            connection = pool.get(url) or http.client.HTTPSConnection(
                parts.hostname, parts.port or 443, timeout=self.timeout)
            pool[url] = connection
            try:
                connection.request("POST", parts.path or "/dns-query", body=packet, headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message"})
                response = connection.getresponse()
                body = response.read(65536)
                if response.status != 200:
                    raise UpstreamError(f"DoH HTTP {response.status}")
                return body
            except (OSError, http.client.HTTPException):
                connection.close()
                pool.pop(url, None)
                if not reused or attempt == 2:
                    raise
        raise UpstreamError("DoH request failed")

    def _plain(self, url: str, packet: bytes, tcp: bool) -> bytes:
        parts = urlsplit(url)
        address = (parts.hostname, parts.port or 53)
        if tcp:
            with socket.create_connection(address, timeout=self.timeout) as sock:
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                size = struct.unpack("!H", _read_exact(sock, 2))[0]
                return _read_exact(sock, size)
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(address)
            sock.send(packet)
            return sock.recv(65535)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise UpstreamError("connection closed early")
        data += chunk
    return data
