"""Exercises the real addon against the real mitmproxy objects (skipped if not installed)."""

import asyncio

import pytest

pytest.importorskip("mitmproxy")

from mitmproxy.test import tflow  # noqa: E402

from xlocks.proxy.inspector import Inspector  # noqa: E402


def test_response_is_replaced_by_block_page(config, store, monkeypatch):
    monkeypatch.setenv("XLOCKS_HOME", str(config.home))
    from xlocks.proxy.addon import XlocksAddon

    flow = tflow.tflow(resp=True)
    flow.request.host = "bad.test"
    flow.request.headers["host"] = "bad.test"
    flow.response.headers["content-type"] = "text/html"
    flow.response.text = "<title>Free porn videos XXX</title><p>porn sex videos</p>"
    asyncio.run(XlocksAddon(Inspector(config, store)).response(flow))
    assert flow.response.status_code == 403
    assert b"Blocked by Xlocks" in flow.response.content


def test_spoofed_host_and_alt_svc(config, store):
    from xlocks.proxy.addon import XlocksAddon

    addon = XlocksAddon(Inspector(config, store))
    flow = tflow.tflow()
    flow.request.host = "real.test"
    flow.request.headers["host"] = "other.test"
    addon.request(flow)
    assert flow.response.status_code == 421
    flow = tflow.tflow(resp=True)
    flow.response.headers["alt-svc"] = 'h3=":443"'
    flow.response.headers["content-type"] = "image/png"
    addon.responseheaders(flow)
    assert "alt-svc" not in flow.response.headers and flow.response.stream
