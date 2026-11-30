import asyncio
import socket
import struct

from xlocks.dns import wire
from xlocks.dns.server import DNSService
from xlocks.dns.upstream import Forwarder, UpstreamError


class FakeForwarder:
    def __init__(self, fail=False, size=0):
        self.calls, self.fail, self.size = [], fail, size

    def resolve(self, query, packet, tcp=False):
        self.calls.append(query.name)
        if self.fail:
            raise UpstreamError("down")
        return wire.reply(query) + bytes(self.size)


def ask(service, name, qtype=wire.TYPE_A, tcp=False):
    return asyncio.run(service.handle(wire.build_query(name, qtype), "127.0.0.1", tcp))


def rcode(response):
    return response[3] & 0xF


def answers(response):
    return struct.unpack_from("!H", response, 6)[0]


def test_blocked_a_and_aaaa_are_sinkholed(config, store):
    store.set_rule("bad.test", "BLOCK")
    upstream = FakeForwarder()
    service = DNSService(config, store, upstream)
    a = ask(service, "WWW.Bad.Test")
    assert answers(a) == 1 and a[-4:] == bytes(4)
    aaaa = ask(service, "bad.test", wire.TYPE_AAAA)
    assert answers(aaaa) == 1 and aaaa[-16:] == bytes(16)
    https_record = ask(service, "bad.test", 65)
    assert rcode(https_record) == 0 and answers(https_record) == 0
    assert upstream.calls == []
    assert store.events()[0]["verdict"] == "BLOCK"


def test_nxdomain_mode(config, store):
    config.block_mode = "nxdomain"
    store.set_rule("bad.test", "BLOCK")
    assert rcode(ask(DNSService(config, store, FakeForwarder()), "bad.test")) == 3


def test_toggle_states(config, store):
    store.set_rule("bad.test", "BLOCK")
    upstream = FakeForwarder()
    service = DNSService(config, store, upstream)
    for mode in ("OFF", "PAUSED"):
        store.set_mode(mode)
        assert answers(ask(service, "bad.test")) == 0
        assert rcode(ask(service, "use-application-dns.net")) == 0
    assert len(upstream.calls) == 4
    store.set_mode("ON")
    assert answers(ask(service, "bad.test")) == 1
    assert rcode(ask(service, "use-application-dns.net")) == 3


def test_servfail_truncation_and_garbage(config, store):
    assert rcode(ask(DNSService(config, store, FakeForwarder(fail=True)), "a.test")) == 2
    big = DNSService(config, store, FakeForwarder(size=900))
    assert ask(big, "a.test")[2] & 0x02  # TC bit over UDP
    assert len(ask(big, "a.test", tcp=True)) > 900
    for junk in (b"", b"\x00" * 5, wire.reply(wire.parse_query(wire.build_query("a.test")))):
        assert asyncio.run(big.handle(junk, "127.0.0.1")) is None


def test_edns_buffer_size_is_honoured():
    packet = bytearray(wire.build_query("a.test"))
    packet[11] = 1  # one additional record: OPT
    packet += b"\0" + struct.pack("!HHIH", wire.TYPE_OPT, 1232, 0, 0)
    query = wire.parse_query(bytes(packet))
    assert query.udp_size == 1232
    assert len(query.question) == len(wire.build_query("a.test")) - 12


def test_only_private_clients(config, store):
    service = DNSService(config, store, FakeForwarder())
    assert service.client_allowed("192.168.1.9")
    assert service.client_allowed("::ffff:10.0.0.2")
    assert not service.client_allowed("8.8.8.8")


def test_forwarder_falls_back_and_rejects_mismatched_reply(monkeypatch):
    forwarder = Forwarder(["https://a.invalid/dns-query", "udp://192.0.2.1:53"])
    packet = wire.build_query("a.test")
    query = wire.parse_query(packet)
    other = wire.reply(wire.parse_query(wire.build_query("evil.test")))
    monkeypatch.setattr(forwarder, "_doh", lambda *a: other)
    monkeypatch.setattr(forwarder, "_plain", lambda *a: wire.reply(query))
    assert forwarder.resolve(query, packet) == wire.reply(query)


def test_real_udp_and_tcp_sockets(config, store):
    store.set_rule("bad.test", "BLOCK")

    async def scenario():
        service = DNSService(config, store, FakeForwarder())
        await service.start()
        packet = wire.build_query("bad.test")

        def udp():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(3)
                sock.sendto(packet, ("127.0.0.1", service.port))
                return sock.recv(512)

        udp_reply = await asyncio.to_thread(udp)
        reader, writer = await asyncio.open_connection("127.0.0.1", service.port)
        writer.write(struct.pack("!H", len(packet)) + packet)
        size = struct.unpack("!H", await reader.readexactly(2))[0]
        tcp_reply = await reader.readexactly(size)
        writer.close()
        await service.stop()
        return udp_reply, tcp_reply

    for response in asyncio.run(scenario()):
        assert response[-4:] == bytes(4)
