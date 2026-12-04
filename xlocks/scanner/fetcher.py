"""Fetch pages and images safely: public addresses only, resolved through our own upstreams."""

from __future__ import annotations

import http.client
import ipaddress
import random
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from xlocks.core import domains
from xlocks.dns import wire
from xlocks.dns.upstream import Forwarder

MAX_REDIRECTS = 3


class FetchError(Exception):
    pass


@dataclass(frozen=True)
class Page:
    url: str
    status: int
    content_type: str
    body: bytes
    truncated: bool


class Fetcher:
    def __init__(self, forwarder: Forwarder | None, timeout: float = 6.0,
                 user_agent: str = "Xlocks-scanner", allow_private: bool = False,
                 resolver: Callable[[str], list[str]] | None = None) -> None:
        self.forwarder, self.timeout, self.user_agent = forwarder, timeout, user_agent
        self.allow_private = allow_private  # tests only
        self._resolver = resolver

    def resolve(self, host: str) -> list[str]:
        """Look the name up through the configured upstreams, never the system resolver.

        The system resolver may be Xlocks itself, which would make every scan wait on itself.
        """
        if domains.is_ip(host):
            return [host]
        if self._resolver:
            return self._resolver(host)
        if self.forwarder is None:
            raise FetchError("no resolver configured")
        for qtype in (wire.TYPE_A, wire.TYPE_AAAA):
            packet = wire.build_query(host, qtype, txid=random.randrange(65536))
            try:
                response = self.forwarder.resolve(wire.parse_query(packet), packet)
            except OSError as exc:
                raise FetchError(f"lookup failed: {exc}") from exc
            if addresses := wire.parse_addresses(response, qtype):
                return addresses
        return []

    def _connect(self, host: str, port: int, tls: bool) -> http.client.HTTPConnection:
        addresses = []
        for text in self.resolve(host):
            ip = ipaddress.ip_address(text)
            if self.allow_private or ip.is_global:
                addresses.append(text)
        if not addresses:
            raise FetchError("no public address")
        last: Exception | None = None
        for address in addresses[:3]:
            try:
                raw = socket.create_connection((address, port), timeout=self.timeout)
            except OSError as exc:
                last = exc
                continue
            try:
                if tls:
                    raw = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
            except (OSError, ssl.SSLError) as exc:
                raw.close()
                raise FetchError(f"TLS failed: {exc}") from exc
            connection = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(
                host, port, timeout=self.timeout)
            connection.sock = raw  # we connected to the vetted address ourselves
            return connection
        raise FetchError(f"could not connect: {last}")

    def get(self, url: str, max_bytes: int, accept: str = "text/html,*/*;q=0.5") -> Page:
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            if parts.scheme not in {"http", "https"} or not parts.hostname:
                raise FetchError("unsupported URL")
            tls = parts.scheme == "https"
            port = parts.port or (443 if tls else 80)
            if not self.allow_private and port not in (80, 443):
                raise FetchError("unusual port")
            try:
                host = domains.normalize(parts.hostname)
            except ValueError as exc:
                raise FetchError("bad host name") from exc
            connection = self._connect(host, port, tls)
            try:
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                connection.request("GET", path, headers={
                    "User-Agent": self.user_agent, "Accept": accept,
                    "Accept-Encoding": "identity", "Connection": "close"})
                response = connection.getresponse()
                if response.status in (301, 302, 303, 307, 308) and response.getheader("Location"):
                    url = urljoin(url, response.getheader("Location"))
                    continue
                body = response.read(max_bytes + 1)
                return Page(url, response.status, response.getheader("Content-Type", ""),
                            body[:max_bytes], len(body) > max_bytes)
            except (OSError, http.client.HTTPException) as exc:
                raise FetchError(f"request failed: {exc}") from exc
            finally:
                connection.close()
        raise FetchError("too many redirects")
