"""One test for each problem found during code review."""

import asyncio
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from xlocks.cli import runner
from xlocks.core.config import Config
from xlocks.dns import wire
from xlocks.dns.server import DNSService
from xlocks.proxy import guard
from xlocks.proxy.inspector import Inspector, identify

ROOT = Path(__file__).parents[1]
ADULT = (ROOT / "examples" / "adult-keywords.html").read_text()
LAN = ["192.168.0.0/16"]


@pytest.mark.parametrize("target", ["127.0.0.1", "127.1", "2130706433", "0x7f.0.0.1",
                                    "localhost", "::1", "0.0.0.0", "169.254.169.254"])
def test_lan_client_cannot_reach_local_services(target):
    assert guard.refusal("192.168.1.50", target, 80, LAN)


def test_name_resolving_to_loopback_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 80))])
    assert guard.refusal("192.168.1.50", "innocent.example", 80, LAN)


def test_normal_target_ok_and_outside_client_refused():
    assert guard.refusal("192.168.1.50", "93.184.216.34", 443, LAN) is None
    assert guard.refusal("8.8.8.8", "93.184.216.34", 443, LAN)
    assert guard.refusal("127.0.0.1", "127.0.0.1", 11434, LAN) is None


def test_spoofed_host_header_is_rejected():
    assert identify("http", "blocked.test", "other.test", None, False) is None
    assert identify("https", "evil.test", "victim.test", "evil.test", False) is None
    assert identify("http", "a.test", "A.test", None, False) == ("a.test", True)
    assert identify("https", "93.184.216.34", "a.test", "a.test", True) == ("a.test", True)
    assert identify("http", "93.184.216.34", "victim.test", None, True) == ("victim.test", False)
    assert identify("https", "other.test", "a.test", "a.test", False) == ("a.test", False)


def test_untrusted_identity_never_stores_a_verdict(config, store):
    block = asyncio.run(Inspector(config, store).inspect("victim.test", "/", ADULT, trusted=False))
    assert block and store.decide("victim.test").action == "UNKNOWN"
    safe = (ROOT / "examples" / "safe.html").read_text()
    asyncio.run(Inspector(config, store).inspect("victim.test", "/", safe, trusted=False))
    assert store.decide("victim.test").action == "UNKNOWN"


def test_late_safe_result_cannot_overwrite_block(store):
    store.remember("bad.test", "BLOCK", 0.9, "x", 0)
    store.remember("bad.test", "ALLOW", 0.0, "slow", 60)
    assert store.decide("bad.test").action == "BLOCK"
    store.remember("temp.test", "BLOCK", 0.9, "x", -1)  # expired
    store.remember("temp.test", "ALLOW", 0.0, "ok", 60)
    assert store.decide("temp.test").action == "ALLOW"


def test_locked_database_still_blocks(config, store):
    store.set_rule("rule.test", "BLOCK")
    inspector = Inspector(config, store)
    locker = sqlite3.connect(config.db_path)
    locker.execute("BEGIN IMMEDIATE")
    try:
        assert inspector.check_request("rule.test")
        assert asyncio.run(inspector.inspect("new.test", "/", ADULT))
    finally:
        locker.rollback()
        locker.close()


def test_unusual_label_does_not_dodge_block(config, store):
    store.set_rule("bad.test", "BLOCK")
    service = DNSService(config, store, forwarder=object())
    reply = asyncio.run(service.handle(wire.build_query("a-.bad.test"), "127.0.0.1"))
    assert reply[-4:] == bytes(4)


def test_own_pid_in_stale_file_is_ignored(tmp_path):
    config = Config(home=tmp_path)
    config.pid_path.write_text(str(os.getpid()))
    assert runner.running_pid(config) is None


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
def test_shutdown_stops_proxy_child_and_removes_pid_file(tmp_path, signum):
    """Real process, with a sleeping stand-in for mitmdump."""
    child_file = tmp_path / "child.pid"
    script = f"""
import asyncio, sys
from xlocks.cli import runner
from xlocks.core.config import Config
fake = "import os,time;open({str(child_file)!r},'w').write(str(os.getpid()));time.sleep(60)"
runner.proxy_available = lambda: True
runner.proxy_command = lambda c: [sys.executable, "-c", fake]
asyncio.run(runner.serve(Config(home=__import__('pathlib').Path({str(tmp_path / 'h')!r}),
                                dns_port=0, web_port=0)))
"""
    process = subprocess.Popen([sys.executable, "-c", script], cwd=ROOT,
                               env=dict(os.environ, PYTHONPATH=str(ROOT)))
    try:
        for _ in range(100):
            if child_file.exists() and child_file.read_text():
                break
            time.sleep(0.1)
        child = int(child_file.read_text())
        time.sleep(0.5)
        process.send_signal(signum)
        assert process.wait(15) == 0
        assert not (tmp_path / "h" / "xlocks.pid").exists()
        with pytest.raises(ProcessLookupError):
            os.kill(child, 0)
    finally:
        if process.poll() is None:
            process.kill()
