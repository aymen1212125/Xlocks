"""Stages 1, 3 and 4 of the pipeline, plus the optional server-side scanner."""

import asyncio
import http.server
import json
import threading

import pytest

from xlocks.classifier.base import Verdict
from xlocks.classifier.engine import Engine
from xlocks.classifier.ollama import ClassifierError, OpenAICompatClassifier, parse_verdict
from xlocks.core.config import Config
from xlocks.dns import wire
from xlocks.dns.server import DNSService
from xlocks.proxy.extractor import extract
from xlocks.proxy.inspector import Inspector
from xlocks.scanner.fetcher import FetchError, Fetcher
from xlocks.scanner.pipeline import SiteScanner, combine
from xlocks.scanner.service import ScanService


class CountingForwarder:
    def __init__(self):
        self.calls = 0

    def resolve(self, query, packet, tcp=False):
        self.calls += 1
        return wire.sinkhole_reply(query, ttl=60)  # any reply that carries an A record


def ask(service, name, txid=1):
    return asyncio.run(service.handle(wire.build_query(name, txid=txid), "127.0.0.1"))


# ---- stage 1: DNS cache and pending marking
def test_answers_are_cached_with_the_right_transaction_id(config, store):
    upstream = CountingForwarder()
    service = DNSService(config, store, upstream)
    first, second = ask(service, "site.test", txid=0x1111), ask(service, "site.test", txid=0x2222)
    assert upstream.calls == 1
    assert first[:2] == b"\x11\x11" and second[:2] == b"\x22\x22" and first[2:] == second[2:]


def test_block_wins_over_a_cached_answer(config, store):
    service = DNSService(config, store, CountingForwarder())
    ask(service, "site.test")
    store.set_rule("site.test", "BLOCK")
    assert ask(service, "site.test")[-4:] == bytes(4)
    assert min(wire.min_ttl(ask(service, "site.test")), 1) == 1  # still a sinkhole answer


def test_unknown_sites_are_marked_pending_once(config, store):
    service = DNSService(config, store, CountingForwarder())
    ask(service, "new.test")
    ask(service, "new.test")
    events = store.events()
    assert [(e["domain"], e["verdict"]) for e in events] == [("new.test", "PENDING")]
    assert store.events(exclude="PENDING") == []
    store.set_rule("known.test", "ALLOW")
    ask(service, "known.test")
    assert len(store.events()) == 1


def test_wire_helpers():
    reply = wire.sinkhole_reply(wire.parse_query(wire.build_query("a.test")), ttl=42)
    assert wire.min_ttl(reply) == 42 and wire.parse_addresses(reply, wire.TYPE_A) == ["0.0.0.0"]
    assert wire.parse_addresses(reply, wire.TYPE_AAAA) == []
    assert wire.min_ttl(b"\0" * 12) is None


# ---- stage 3: URL pre-check and scraping
def test_url_precheck_needs_explicit_words(config, store):
    inspector = Inspector(config, store)
    assert inspector.check_url("new.test", "/free-porn-xxx-videos/page1")
    assert inspector.check_url("new.test", "/a?q=porn%20xxx%20videos")
    for opaque in ["/", "/p/Cx92kL0aB", "/user/9918273645", "/search?q=porn", "/a#frag"]:
        assert inspector.check_url("new.test", opaque) is None
    assert store.decide("new.test").action == "UNKNOWN"  # a URL never teaches a verdict
    store.set_rule("trusted.test", "ALLOW")
    assert inspector.check_url("trusted.test", "/free-porn-xxx-videos") is None
    store.set_mode("OFF")
    assert inspector.check_url("new.test", "/free-porn-xxx-videos") is None


def test_headings_are_extracted_and_scored():
    page = extract("<h1>Free porn videos</h1><h2>XXX sex videos</h2><p>Hello</p>", "a.test")
    assert page.headings == "Free porn videos | XXX sex videos"
    from xlocks.classifier.heuristic import HeuristicClassifier
    assert HeuristicClassifier().classify(page).is_nsfw


# ---- stage 4: llama.cpp backend
GOOD = {"is_nsfw": True, "confidence": 0.9, "reason": "explicit"}


def test_category_is_optional():
    assert parse_verdict(json.dumps(GOOD)).category == "adult"
    assert parse_verdict(json.dumps({**GOOD, "is_nsfw": False})).category == "safe"
    for bad in [{"is_nsfw": True, "confidence": 0.9}, {**GOOD, "extra": 1}]:
        with pytest.raises(ClassifierError):
            parse_verdict(json.dumps(bad))


@pytest.fixture
def llama_server():
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        reply = {"choices": [{"message": {"content": json.dumps(GOOD)}}]}

        def do_POST(self):
            seen.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            body = json.dumps(Handler.reply).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", seen, Handler
    server.shutdown()


def test_llamacpp_request_and_response(llama_server):
    url, seen, handler = llama_server
    verdict = OpenAICompatClassifier(url, "m", 3).classify(extract("<title>x</title>", "a.test"))
    assert verdict.is_nsfw and verdict.backend == "llamacpp"
    path, body = seen[0]
    assert path == "/v1/chat/completions" and body["temperature"] == 0
    assert "a.test" in body["messages"][1]["content"]
    handler.reply = {"oops": 1}
    with pytest.raises(ClassifierError):
        OpenAICompatClassifier(url, "m", 3).classify(extract("", "a.test"))


def test_engine_uses_selected_backend_and_falls_back(config, llama_server):
    url, _, _ = llama_server
    config.llamacpp_url = url
    page = extract("<title>A quiet page about gardens</title>", "a.test")
    assert Engine(config).classify(page, "llamacpp", 0.8).backend == "llamacpp"
    config.llamacpp_url = "http://127.0.0.1:9"
    assert Engine(config).classify(page, "llamacpp", 0.8).degraded


def test_llm_safe_verdict_is_cached(config, store):
    class SafeLLM:
        def classify(self, page):
            return Verdict(False, 0.9, "safe", "ok", "llamacpp")

    store.set_backend("llamacpp")
    engine = Engine(config, llamacpp=SafeLLM())
    html = "<title>Gardens</title><p>" + "plants and soil " * 30 + "</p>"
    assert not asyncio.run(Inspector(config, store, engine).inspect("g.test", "/", html))
    assert store.decide("g.test").action == "ALLOW"


# ---- optional server-side scanner
def test_combine_text_and_images():
    safe = Verdict(False, 0.02, "safe", "no signals")
    mild = Verdict(True, 0.6, "adult", "mild words")
    assert combine(safe, [0.99, 0.97, 0.1, 0.2], 0.8)[0]  # two flagged images
    assert combine(safe, [0.99], 0.8)[0]  # one image page with a strong hit
    assert not combine(safe, [0.99, 0.1, 0.1, 0.1], 0.8)[0]  # one hit among many
    assert combine(mild, [0.9, 0.1, 0.1, 0.1], 0.8)[0]  # weak text confirmed by an image
    assert not combine(mild, [0.1, 0.2], 0.8)[0]
    assert combine(Verdict(True, 0.95, "adult", "x"), [], 0.8)[0]


def test_fetcher_refuses_private_targets_and_odd_ports():
    for address in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1"]:
        with pytest.raises(FetchError):
            Fetcher(None, resolver=lambda host, a=address: [a]).get("http://x.test/", 1000)
    with pytest.raises(FetchError):
        Fetcher(None, resolver=lambda host: ["93.184.216.34"]).get("http://x.test:6379/", 1000)
    with pytest.raises(FetchError):
        Fetcher(None, resolver=lambda host: ["93.184.216.34"]).get("ftp://x.test/", 1000)


@pytest.fixture
def web():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/page")
                self.end_headers()
                return
            body = b"<title>Free porn xxx</title><h1>sex videos</h1>" if self.path == "/page" \
                else b"x" * 5000
            self.send_response(200)
            self.send_header("Content-Type", "text/html" if self.path == "/page" else "image/png")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://local.test:{server.server_port}"
    server.shutdown()


def test_fetcher_follows_redirects_and_caps_size(web):
    fetcher = Fetcher(None, allow_private=True, resolver=lambda host: ["127.0.0.1"])
    page = fetcher.get(web + "/redirect", 1000)
    assert page.url.endswith("/page") and b"porn" in page.body
    big = fetcher.get(web + "/image.png", 100)
    assert big.truncated and len(big.body) == 100


class FakeImages:
    name = "fake"

    def __init__(self, scores):
        self.scores, self.seen = scores, 0

    def warm(self):
        pass

    def score(self, blobs):
        self.seen = len(blobs)
        return self.scores[:len(blobs)]


def make_scanner(config, store, web, images):
    fetcher = Fetcher(None, allow_private=True, resolver=lambda host: ["127.0.0.1"])
    scanner = SiteScanner(config, store, fetcher, Engine(config), images)
    scanner._front_page = lambda key: fetcher.get(web + "/page", 100000)
    return scanner


def test_scanner_judges_text(config, store, web):
    result = make_scanner(config, store, web, None).scan_sync("local.test")
    assert result.block and "porn" in result.reason


def test_dns_holds_first_lookup_until_scanned(config, store, web):
    config.dns_scan = True
    scanner = make_scanner(config, store, web, None)
    service = DNSService(config, store, CountingForwarder())
    service.scanner = ScanService(config, store, scanner)
    reply = ask(service, "local.test")
    assert reply[-4:] == bytes(4) and store.decide("local.test").source == "learned"
    assert store.decide("www.local.test").action == "BLOCK"


def test_unscannable_names_and_shared_platforms_are_skipped():
    key = ScanService.key_for
    assert key("www.example.com") == "example.com" and key("a.b.example.co.uk") == "example.co.uk"
    for name in ["www.reddit.com", "printer.lan", "10.0.0.1", "_dmarc.example.com", "localhost"]:
        assert key(name) is None


def test_background_mode_answers_immediately(config, store, web):
    config.dns_scan_wait = 0
    scanner = make_scanner(config, store, web, None)

    async def scenario():
        upstream = CountingForwarder()
        service = DNSService(config, store, upstream)
        service.scanner = ScanService(config, store, scanner)
        await service.handle(wire.build_query("local.test"), "127.0.0.1")
        after_first = upstream.calls  # answered by the upstream without waiting for the scan
        await asyncio.sleep(0.5)
        await service.handle(wire.build_query("local.test", txid=9), "127.0.0.1")
        return after_first, upstream.calls

    after_first, after_second = asyncio.run(scenario())
    assert after_first == 1 and after_second == 1  # second lookup was blocked, not forwarded
    assert store.decide("local.test").action == "BLOCK"


def test_image_classifier_is_off_when_packages_are_missing(monkeypatch):
    import importlib.util

    from xlocks.scanner.images import load_image_classifier
    assert load_image_classifier(Config(image_backend="none")) is None
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert load_image_classifier(Config(image_backend="auto")) is None


# ---- image inspection in the proxy
class ScoreByName:
    name = "fake"

    def __init__(self, score):
        self.value = score

    def warm(self):
        pass

    def score(self, blobs):
        return [self.value] * len(blobs)


def gate_for(config, store, score):
    from xlocks.proxy.imagegate import ImageGate
    return ImageGate(config, store, ScoreByName(score))


def look(gate, page, n, host_url="https://cdn.test/{}.jpg"):
    return [asyncio.run(gate.inspect(page, host_url.format(i), bytes([i]) * 5000)) for i in range(n)]


def test_gate_decides_which_images_to_look_at(config, store):
    gate = gate_for(config, store, 0.99)
    assert gate.wants("cdn.test", "https://www.page.test/a", "image/jpeg", 50000) == "www.page.test"
    assert gate.wants("cdn.test", "", "image/png", None) == "cdn.test"
    assert gate.wants("cdn.test", "", "image/svg+xml", 9000) is None
    assert gate.wants("cdn.test", "", "image/jpeg", 100) is None
    assert gate.wants("cdn.test", "", "text/html", 9000) is None
    store.set_rule("www.page.test", "ALLOW")
    assert gate.wants("cdn.test", "https://www.page.test/", "image/jpeg", 9000) is None
    store.set_mode("OFF")
    assert gate.wants("cdn.test", "", "image/jpeg", 9000) is None


def test_flagged_images_are_hidden_and_the_site_is_learned(config, store):
    gate = gate_for(config, store, 0.90)
    assert look(gate, "www.bad.test", 2) == [True, True]
    assert store.decide("bad.test").action == "UNKNOWN"  # two moderate hits are not enough
    assert look(gate, "www.bad.test", 3)[2] is True
    assert store.decide("bad.test").source == "learned"
    assert any(e["kind"] == "image" for e in store.events())


def test_two_near_certain_images_are_enough(config, store):
    assert all(look(gate_for(config, store, 0.97), "www.sure.test", 2))
    assert store.decide("sure.test").action == "BLOCK"


def test_safe_unreadable_and_tiny_images_pass(config, store):
    assert look(gate_for(config, store, 0.05), "ok.test", 5) == [False] * 5
    assert look(gate_for(config, store, None), "ok.test", 2) == [False] * 2
    assert not asyncio.run(gate_for(config, store, 0.99).inspect("ok.test", "u", b"tiny"))
    assert store.decide("ok.test").action == "UNKNOWN"


def test_shared_platform_hides_images_but_is_never_blocked(config, store):
    gate = gate_for(config, store, 0.99)
    assert all(look(gate, "www.reddit.com", 6))
    assert store.decide("www.reddit.com").action == "UNKNOWN"


def test_broken_classifier_lets_images_through(config, store):
    class Broken:
        name = "broken"

        def score(self, blobs):
            raise RuntimeError("model crashed")

    from xlocks.proxy.imagegate import ImageGate
    assert not asyncio.run(ImageGate(config, store, Broken()).inspect("a.test", "u", b"x" * 5000))
