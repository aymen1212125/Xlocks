"""mitmproxy addon. Loaded by `xlocks start` through mitmdump -s."""

from __future__ import annotations

import asyncio
import logging
import threading

from mitmproxy import http, tls

from xlocks.core.config import load_config
from xlocks.core.logs import setup_logging
from xlocks.core.store import Store
from xlocks.proxy import blockpage, guard
from xlocks.proxy.imagegate import PLACEHOLDER, ImageGate
from xlocks.proxy.inspector import Block, Inspector, identify
from xlocks.scanner.images import load_image_classifier

log = logging.getLogger("xlocks.proxy.addon")


def _client(flow) -> str:
    peer = flow.client_conn.peername
    return peer[0] if peer else ""


def _block_response(block: Block) -> http.Response:
    return http.Response.make(
        403, blockpage.render(block.domain, block.reason, block.confidence), blockpage.HEADERS)


class XlocksAddon:
    def __init__(self, inspector: Inspector, gate: ImageGate | None = None) -> None:
        self.inspector = inspector
        self.gate = gate
        self.config = inspector.config

    def _identify(self, flow: http.HTTPFlow) -> tuple[str, bool] | None:
        request = flow.request
        return identify(request.scheme, request.host, request.pretty_host,
                        flow.client_conn.sni, self.config.proxy_mode == "transparent")

    async def server_connect(self, data) -> None:
        """Runs before every outgoing connection, including raw CONNECT tunnels."""
        peer = data.client.peername
        host, port = data.server.address[:2]
        try:
            problem = await asyncio.to_thread(
                guard.refusal, peer[0] if peer else "", host, port, self.config.allowed_clients)
        except Exception:
            log.exception("connection check failed")
            problem = "connection check failed"
        if problem:
            data.server.error = f"Xlocks: {problem}"

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        try:
            if not self.inspector.should_intercept(data.client_hello.sni):
                data.ignore_connection = True
        except Exception:
            log.exception("TLS decision failed; passing through")
            data.ignore_connection = True

    def request(self, flow: http.HTTPFlow) -> None:
        if self.inspector.store.mode() != "ON":
            return
        identity = self._identify(flow)
        if identity is None:
            flow.response = http.Response.make(
                421, b"Xlocks: Host header does not match the destination",
                {"Content-Type": "text/plain"})
            return
        # Check the named site and the real destination.
        for name in dict.fromkeys((identity[0], flow.request.host)):
            if block := self.inspector.check_request(name, _client(flow)):
                flow.response = _block_response(block)
                return
        if block := self.inspector.check_url(identity[0], flow.request.path, _client(flow)):
            flow.response = _block_response(block)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        flow.response.headers.pop("alt-svc", None)  # do not advertise HTTP/3 (QUIC)
        if "html" in flow.response.headers.get("content-type", "").lower():
            return
        if self._image_page(flow) is None:
            flow.response.stream = True  # never buffer media or downloads in memory

    def _image_page(self, flow: http.HTTPFlow) -> str | None:
        if self.gate is None or flow.request.method != "GET" or flow.response.status_code != 200:
            return None
        length = flow.response.headers.get("content-length", "")
        return self.gate.wants(
            flow.request.pretty_host, flow.request.headers.get("referer", ""),
            flow.response.headers.get("content-type", ""),
            int(length) if length.isdigit() else None)

    async def response(self, flow: http.HTTPFlow) -> None:
        try:
            if (page := self._image_page(flow)) and not flow.response.stream:
                if await self.gate.inspect(page, flow.request.pretty_url,
                                           flow.response.content or b"", _client(flow)):
                    flow.response = http.Response.make(200, PLACEHOLDER, {
                        "Content-Type": "image/svg+xml", "Cache-Control": "no-store"})
                return
            request = flow.request
            identity = self._identify(flow)
            if identity is None:
                return
            host, trusted = identity
            if not self.inspector.wants_response(
                    host, request.method, flow.response.status_code,
                    flow.response.headers.get("content-type", ""),
                    request.headers.get("sec-fetch-dest", "")):
                return
            html = flow.response.get_text(strict=False)
            if not html:
                return
            block = await self.inspector.inspect(
                host, request.path, html, _client(flow), flow.response.status_code, trusted)
            if block:
                flow.response = _block_response(block)
        except Exception:
            log.exception("inspection failed; page passed through")


class _Unavailable:
    """Stands in for an image model that failed to load: nothing is scored."""

    name = "unavailable"

    def warm(self) -> None:
        pass

    def score(self, blobs: list[bytes]) -> list[float | None]:
        return [None] * len(blobs)


def _build() -> XlocksAddon:
    setup_logging()
    config = load_config()
    store = Store(config)
    gate = None
    if classifier := load_image_classifier(config):
        gate = ImageGate(config, store, classifier)

        def warm() -> None:  # download and load the model now, not on the first image
            try:
                classifier.warm()
                log.info("image model ready")
            except Exception as exc:
                log.warning("image model could not be loaded (%s); images are not checked", exc)
                gate.classifier = _Unavailable()

        threading.Thread(target=warm, daemon=True).start()
    return XlocksAddon(Inspector(config, store), gate)


addons = [_build()]
