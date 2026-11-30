"""Which clients may use the proxy, and which targets it may open for them."""

from __future__ import annotations

import ipaddress
import socket


def is_loopback_address(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%")[0])
    except ValueError:
        return False
    return (getattr(ip, "ipv4_mapped", None) or ip).is_loopback


def _belongs_to_this_machine(address: str) -> bool:
    """Binding only succeeds for addresses assigned to a local interface."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((address, 0))
    except OSError:
        return False
    return True


def refusal(client: str, host: str, port: int, allowed_clients: list[str]) -> str | None:
    """Return why this connection must be refused, or None if it is fine.

    The name is resolved first, so forms such as 127.1, 2130706433 or a public DNS
    name pointing at 127.0.0.1 are all judged by the address they lead to.
    """
    if is_loopback_address(client):
        return None  # a program on this machine gains nothing by going through us
    try:
        source = ipaddress.ip_address(client.split("%")[0])
    except ValueError:
        return "unknown client"
    source = getattr(source, "ipv4_mapped", None) or source
    if not any(source in ipaddress.ip_network(n) for n in allowed_clients):
        return "client is not on an allowed network"
    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return "target does not resolve"
    for result in results:
        address = result[4][0]
        ip = ipaddress.ip_address(address.split("%")[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast \
                or _belongs_to_this_machine(address):
            return "target is a local or reserved address"
    return None
