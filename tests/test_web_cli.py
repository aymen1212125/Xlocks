import json
import socket
import stat
import threading
import time
import urllib.error
import urllib.request

import pytest
import uvicorn

from xlocks.cli import ca
from xlocks.cli.main import main
from xlocks.web.app import create_app, load_token

TOKEN = "test-token-not-a-real-secret"


@pytest.fixture
def server(config, store):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    instance = uvicorn.Server(uvicorn.Config(
        create_app(config, store, TOKEN), host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=instance.run, daemon=True)
    thread.start()
    for _ in range(100):
        if instance.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    instance.should_exit = True
    thread.join(5)


def call(base, path, method="GET", data=None, token=TOKEN, host=None, raw=None):
    headers = {"Authorization": f"Bearer {token}"}
    if host:
        headers["Host"] = host
    body = raw if raw is not None else (json.dumps(data).encode() if data is not None else None)
    request = urllib.request.Request(base + path, body, headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def test_auth_and_dns_rebinding_protection(server, store):
    assert call(server, "/api/status", token="wrong")[0] == 401
    assert call(server, "/api/mode", "POST", {"mode": "OFF"}, token="")[0] == 401
    assert call(server, "/api/status", host="evil.example")[0] == 400
    assert store.mode() == "ON"
    assert call(server, "/")[0] == 200
    assert call(server, "/static/app.js")[0] == 200


def test_toggle_settings_and_rules(server, store):
    assert call(server, "/api/mode", "POST", {"mode": "OFF"})[0] == 200
    assert store.mode() == "OFF"
    store.remember("c.test", "ALLOW", 0.0, "x", 60)
    assert call(server, "/api/settings", "POST", {"threshold": 0.9})[0] == 200
    assert store.threshold() == 0.9 and store.decide("c.test").action == "UNKNOWN"
    call(server, "/api/rules", "POST", {"domain": "https://Bad.test/x", "action": "BLOCK"})
    assert store.decide("bad.test").action == "BLOCK"
    assert b"bad.test" in call(server, "/api/rules")[1]
    call(server, "/api/rules/bad.test", "DELETE")
    assert store.decide("bad.test").action == "UNKNOWN"
    store.remember("ai.test", "BLOCK", 0.9, "x", 0)
    call(server, "/api/learned/ai.test", "DELETE")
    assert store.decide("ai.test").action == "UNKNOWN"


@pytest.mark.parametrize("path,raw", [
    ("/api/mode", b"nope"), ("/api/mode", b"[]"), ("/api/mode", b'{"mode": 3}'),
    ("/api/settings", b'{"threshold": "high"}'), ("/api/settings", b'{"threshold": null}'),
    ("/api/rules", b'{"domain": "com", "action": "BLOCK"}'),
    ("/api/rules", b"x" * 5000),
])
def test_bad_input_is_400(server, path, raw):
    assert call(server, path, "POST", raw=raw)[0] == 400


def test_token_is_random_and_private(config):
    token = load_token(config)
    assert len(token) > 30 and load_token(config) == token
    assert stat.S_IMODE(config.token_path.stat().st_mode) == 0o600


def test_cli_flow(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XLOCKS_HOME", str(tmp_path / "h"))
    assert main(["toggle"]) == 0 and "OFF" in capsys.readouterr().out
    assert main(["toggle", "on"]) == 0
    assert main(["block", "bad.test"]) == 0
    capsys.readouterr()
    assert main(["check", "x.bad.test"]) == 0 and capsys.readouterr().out.startswith("BLOCK")
    assert main(["scan", "examples/adult-keywords.html"]) == 0
    assert capsys.readouterr().out.startswith("BLOCK")
    assert main(["unrule", "bad.test"]) == 0
    assert main(["status"]) == 0
    assert main(["export-ca"]) == 1  # no certificate yet


def test_export_never_includes_private_key(config, tmp_path):
    config.ensure_dirs()
    fake = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
    source = config.cert_dir / ca.SOURCE_NAME
    source.write_text(fake)
    files = ca.export(config, tmp_path / "out")
    assert {f.name for f in files} == {"xlocks-ca.pem", "xlocks-ca.crt", "xlocks-ca.cer"}
    source.write_text(fake + "-----BEGIN PRIVATE KEY-----\n")
    with pytest.raises(ValueError):
        ca.export(config, tmp_path / "out2")
