import asyncio
from pathlib import Path

from xlocks.classifier.base import Verdict
from xlocks.dns import wire
from xlocks.dns.server import DNSService
from xlocks.proxy import blockpage
from xlocks.proxy.inspector import Inspector

EXAMPLES = Path(__file__).parents[1] / "examples"
ADULT = (EXAMPLES / "adult-keywords.html").read_text()
SAFE = (EXAMPLES / "safe.html").read_text()


def inspect(inspector, host, html, status=200):
    return asyncio.run(inspector.inspect(host, "/", html, "127.0.0.1", status))


def test_auto_block_reaches_the_dns_sinkhole(config, store):
    inspector = Inspector(config, store)
    assert inspect(inspector, "www.bad.test", ADULT)
    assert store.decide("cdn.bad.test").source == "learned"
    dns = DNSService(config, store, forwarder=object())  # must not be called
    reply = asyncio.run(dns.handle(wire.build_query("bad.test"), "127.0.0.1"))
    assert reply[-4:] == bytes(4)
    assert inspector.check_request("bad.test")


def test_shared_platform_blocks_page_only(config, store):
    inspector = Inspector(config, store)
    assert inspect(inspector, "www.reddit.com", ADULT)
    assert store.decide("www.reddit.com").action == "UNKNOWN"
    assert not inspect(inspector, "www.reddit.com", SAFE)
    assert store.decide("www.reddit.com").action == "UNKNOWN"  # never whitelisted either


def test_safe_site_is_cached_and_then_not_decrypted(config, store):
    inspector = Inspector(config, store)
    assert inspector.should_intercept("good.test")
    assert not inspect(inspector, "good.test", SAFE)
    assert not inspector.should_intercept("good.test")
    assert not inspector.wants_response("good.test", "GET", 200, "text/html")


def test_thin_or_error_pages_are_not_whitelisted(config, store):
    inspector = Inspector(config, store)
    inspect(inspector, "thin.test", "<title>Loading</title>")
    inspect(inspector, "err.test", SAFE, status=203)
    assert store.decide("thin.test").action == "UNKNOWN"
    assert store.decide("err.test").action == "UNKNOWN"


def test_threshold_is_respected(config, store):
    store.set_threshold(0.99)
    page = "<title>porn xxx</title>"
    verdict = Inspector(config, store).engine.heuristic
    from xlocks.proxy.extractor import extract
    score = verdict.classify(extract(page, "t.test")).confidence
    assert 0.8 <= score < 0.99
    assert not inspect(Inspector(config, store), "t.test", page)
    store.set_threshold(0.8)
    assert inspect(Inspector(config, store), "t.test", page)


def test_toggle_and_bypass_disable_interception(config, store):
    inspector = Inspector(config, store)
    store.set_rule("bad.test", "BLOCK")
    assert inspector.should_intercept("bad.test")
    assert not inspector.should_intercept("www.paypal.com")
    assert not inspector.should_intercept(None)
    for mode in ("OFF", "PAUSED"):
        store.set_mode(mode)
        assert not inspector.should_intercept("bad.test")
        assert inspector.check_request("bad.test") is None
        assert not inspector.wants_response("new.test", "GET", 200, "text/html")


def test_only_top_level_html_is_inspected(config, store):
    wants = Inspector(config, store).wants_response
    assert wants("a.test", "GET", 200, "text/html; charset=utf-8")
    assert wants("a.test", "GET", 200, "text/html", "document")
    assert not wants("a.test", "GET", 200, "text/html", "iframe")
    assert not wants("a.test", "GET", 200, "application/json")
    assert not wants("a.test", "POST", 200, "text/html")
    assert not wants("a.test", "GET", 302, "text/html")


def test_user_allow_during_slow_classification_wins(config, store):
    class Slow:
        def classify(self, page, backend, threshold):
            store.set_rule("race.test", "ALLOW")
            return Verdict(True, 0.99, "adult", "x")

    assert inspect(Inspector(config, store, Slow()), "race.test", ADULT) is None
    assert store.decide("race.test").action == "ALLOW"


def test_block_page_escapes_untrusted_text():
    page = blockpage.render("<script>x</script>", '"><img src=x>', 0.9).decode()
    assert "<script>" not in page and "<img" not in page
