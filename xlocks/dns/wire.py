"""The small part of the DNS wire format (RFC 1035) the sinkhole needs."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

TYPE_A, TYPE_AAAA, TYPE_OPT = 1, 28, 41
RCODE_OK, RCODE_FORMERR, RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_NOTIMP = 0, 1, 2, 3, 4
RCODE_REFUSED = 5


class DNSError(ValueError):
    pass


@dataclass(frozen=True)
class Query:
    txid: int
    flags: int
    name: str
    qtype: int
    qclass: int
    question: bytes
    udp_size: int = 512

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    total = 0
    while True:
        if offset >= len(data):
            raise DNSError("truncated name")
        length = data[offset]
        offset += 1
        if length == 0:
            return ".".join(labels).lower(), offset
        if length > 63:
            raise DNSError("compressed or invalid label in question")
        label = data[offset:offset + length]
        total += length + 1
        if len(label) != length or total > 254:
            raise DNSError("truncated or oversized name")
        labels.append(label.decode("ascii", "backslashreplace"))
        offset += length


def parse_query(data: bytes) -> Query:
    if len(data) < 12:
        raise DNSError("short packet")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!6H", data)
    if flags & 0x8000:
        raise DNSError("not a query")
    if qdcount != 1:
        raise DNSError("exactly one question expected")
    name, offset = _read_name(data, 12)
    if offset + 4 > len(data):
        raise DNSError("truncated question")
    qtype, qclass = struct.unpack_from("!2H", data, offset)
    offset += 4
    question = data[12:offset]
    udp_size = 512
    if arcount and not ancount and not nscount and offset + 11 <= len(data):
        if data[offset] == 0 and struct.unpack_from("!H", data, offset + 1)[0] == TYPE_OPT:
            udp_size = max(512, struct.unpack_from("!H", data, offset + 3)[0])
    return Query(txid, flags, name, qtype, qclass, question, udp_size)


def build_query(name: str, qtype: int = TYPE_A, txid: int = 0x1234) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".") if p)
    return struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(
        "!2H", qtype, 1)


def _header(query: Query, rcode: int, answers: int, truncated: bool = False) -> bytes:
    flags = 0x8000 | (query.flags & 0x7900) | 0x0080 | rcode  # QR, opcode, RD, RA
    if truncated:
        flags |= 0x0200
    return struct.pack("!6H", query.txid, flags, 1, answers, 0, 0)


def reply(query: Query, rcode: int = RCODE_OK, *, truncated: bool = False) -> bytes:
    return _header(query, rcode, 0, truncated) + query.question


def sinkhole_reply(query: Query, mode: str = "zero_ip", ttl: int = 10) -> bytes:
    """0.0.0.0 / :: for address queries, empty answer for other types, or NXDOMAIN."""
    if mode == "nxdomain":
        return reply(query, RCODE_NXDOMAIN)
    size = {TYPE_A: 4, TYPE_AAAA: 16}.get(query.qtype)
    if size is None or query.qclass != 1:
        return reply(query)
    record = struct.pack("!HHHIH", 0xC00C, query.qtype, 1, ttl, size) + bytes(size)
    return _header(query, RCODE_OK, 1) + query.question + record


def matches(query: Query, response: bytes) -> bool:
    """Is `response` a reply to `query`? Guards against stray or spoofed packets."""
    if len(response) < 12:
        return False
    txid, flags, qdcount = struct.unpack_from("!3H", response)
    if txid != query.txid or not flags & 0x8000 or qdcount != 1:
        return False
    try:
        name, offset = _read_name(response, 12)
        qtype, qclass = struct.unpack_from("!2H", response, offset)
    except (DNSError, struct.error):
        return False
    return (name, qtype, qclass) == (query.name, query.qtype, query.qclass)


def _skip_name(data: bytes, offset: int) -> int:
    while True:
        if offset >= len(data):
            raise DNSError("truncated name")
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += length + 1


def min_ttl(response: bytes) -> int | None:
    """Smallest TTL among the answer records, or None if there are no answers."""
    if len(response) < 12:
        return None
    _, flags, questions, answers = struct.unpack_from("!4H", response)
    if flags & 0xF or not answers:
        return None
    ttls: list[int] = []
    try:
        offset = 12
        for _ in range(questions):
            offset = _skip_name(response, offset) + 4
        for _ in range(answers):
            offset = _skip_name(response, offset)
            _, _, ttl, length = struct.unpack_from("!HHIH", response, offset)
            offset += 10 + length
            ttls.append(ttl)
    except (DNSError, struct.error):
        return None
    return min(ttls) if ttls else None


def parse_addresses(response: bytes, qtype: int) -> list[str]:
    """IP addresses of the requested type found in a DNS response (CNAMEs are skipped)."""
    found: list[str] = []
    if len(response) < 12:
        return found
    _, flags, questions, answers = struct.unpack_from("!4H", response)
    if flags & 0xF:
        return found
    try:
        offset = 12
        for _ in range(questions):
            offset = _skip_name(response, offset) + 4
        for _ in range(answers):
            offset = _skip_name(response, offset)
            rtype, _, _, length = struct.unpack_from("!HHIH", response, offset)
            offset += 10
            data = response[offset:offset + length]
            offset += length
            if rtype == qtype == TYPE_A and length == 4:
                found.append(socket.inet_ntoa(data))
            elif rtype == qtype == TYPE_AAAA and length == 16:
                found.append(socket.inet_ntop(socket.AF_INET6, data))
    except (DNSError, struct.error):
        pass
    return found
