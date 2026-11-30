import time

import pytest

from xlocks.cli import lists
from xlocks.core import domains
from xlocks.core.config import load_config
from xlocks.core.store import Store


def test_normalize_and_learn_scope():
    assert domains.normalize("HTTPS://User@WWW.Example.COM:443/a?b") == "www.example.com"
    assert domains.normalize("münchen.de") == "xn--mnchen-3ya.de"
    assert domains.normalize("[::1]:80") == "::1"
    for bad in ["", "a b.com", "-x.com", "a..com"]:
        with pytest.raises(ValueError):
            domains.normalize(bad)
    assert domains.learnable_domain("www.bad.test", "host") == "bad.test"
    assert domains.learnable_domain("a.b.bad.co.uk", "root") == "bad.co.uk"
    assert domains.learnable_domain("someone.github.io", "root") == "someone.github.io"
    for shared in ["old.reddit.com", "github.io", "co.uk", "10.0.0.1", "router"]:
        assert domains.learnable_domain(shared, "root") is None


def test_suffix_matching_does_not_cross_label_boundaries(store):
    store.replace_list("adult", ["bad.test"])
    assert store.decide("cdn.bad.test").action == "BLOCK"
    assert store.decide("notbad.test").action == "UNKNOWN"


def test_manual_rules_override_lists_and_ai(store):
    store.replace_list("adult", ["bad.test"])
    store.remember("learned.test", "BLOCK", 0.9, "ai", 0)
    store.set_rule("bad.test", "ALLOW")
    store.set_rule("learned.test", "ALLOW")
    assert store.decide("bad.test").source == "manual"
    assert store.decide("learned.test").action == "ALLOW"
    assert store.remove_rule("bad.test")
    assert store.decide("bad.test").action == "BLOCK"


def test_cache_hit_miss_expiry_and_exact_host(store):
    assert store.decide("safe.test").action == "UNKNOWN"
    store.remember("safe.test", "ALLOW", 0.02, "ok", 60)
    assert store.decide("safe.test").source == "cache"
    assert store.decide("sub.safe.test").action == "UNKNOWN"
    store.remember("old.test", "ALLOW", 0.02, "ok", -1)
    assert store.decide("old.test").action == "UNKNOWN"


def test_builtin_bypass_and_dangerous_rules(store):
    assert store.decide("www.paypal.com").action == "BYPASS"
    for bad in ["com", "co.uk"]:
        with pytest.raises(ValueError):
            store.set_rule(bad, "BLOCK")


def test_second_process_sees_changes_and_state_persists(config, store):
    other = Store(config)
    store.set_rule("x.test", "BLOCK")
    store.set_mode("OFF")
    assert other.decide("x.test").action == "BLOCK"
    assert other.mode() == "OFF"
    other.close()
    reopened = Store(config)
    assert reopened.mode() == "OFF"
    reopened.close()


def test_pause_resumes_by_itself(store, monkeypatch):
    store.set_mode("PAUSED", minutes=1)
    assert store.mode() == "PAUSED"
    real = time.time()
    monkeypatch.setattr(time, "time", lambda: real + 61)
    assert store.mode() == "ON"


def test_setting_validation(store):
    for call in (lambda: store.set_threshold(0.2), lambda: store.set_backend("cloud"),
                 lambda: store.set_mode("MAYBE"), lambda: store.set_mode("OFF", 5)):
        with pytest.raises(ValueError):
            call()


def test_hosts_list_parsing():
    parsed = lists.parse(["# comment", "0.0.0.0 Bad.test # note", "127.0.0.1 localhost",
                          "0.0.0.0 0.0.0.0", "plain.test", "0.0.0.0 reddit.com", "junk line here"])
    assert parsed == {"bad.test", "plain.test"}


def test_suspicious_download_keeps_old_list(store, monkeypatch):
    store.replace_list("adult", ["keep.test"])
    monkeypatch.setattr(lists, "download", lambda url: {"only-one.test"})
    assert "failed" in lists.update(store, ["adult"])["adult"]
    assert store.decide("keep.test").action == "BLOCK"


def test_event_feed_is_bounded(store, monkeypatch):
    monkeypatch.setattr("xlocks.core.store.MAX_EVENTS", 5)
    for index in range(12):
        store.log_event("dns", f"{index}.test", "BLOCK")
    assert [e["domain"] for e in store.events()] == [f"{i}.test" for i in range(11, 6, -1)]


def test_config_env_and_validation(tmp_path, monkeypatch):
    monkeypatch.setenv("XLOCKS_HOME", str(tmp_path))
    monkeypatch.setenv("XLOCKS_DNS_PORT", "5399")
    assert load_config().dns_port == 5399
    (tmp_path / "config.toml").write_text('learn_scope = "everything"\n')
    with pytest.raises(ValueError):
        load_config()
