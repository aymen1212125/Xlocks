"""Async glue: scan unknown sites on first lookup and record the verdict."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import threading
import time

from xlocks.classifier.engine import Engine
from xlocks.core import domains
from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.dns.upstream import Forwarder
from xlocks.scanner.fetcher import Fetcher
from xlocks.scanner.images import load_image_classifier
from xlocks.scanner.pipeline import ScanResult, SiteScanner

log = logging.getLogger("xlocks.scanner")
LOCAL_SUFFIXES = (".lan", ".local", ".home", ".internal", ".arpa", ".localdomain",
                  ".localhost", ".home.arpa", ".corp", ".intranet")
UNAVAILABLE_TTL = 900  # retry a site that could not be scanned after 15 minutes


def build_scanner(config: Config, store: Store, forwarder: Forwarder) -> SiteScanner:
    fetcher = Fetcher(forwarder, config.scan_timeout, config.scan_user_agent)
    return SiteScanner(config, store, fetcher, Engine(config), load_image_classifier(config))


class ScanService:
    def __init__(self, config: Config, store: Store, scanner: SiteScanner) -> None:
        self.config, self.store, self.scanner = config, store, scanner
        self._slots = asyncio.Semaphore(config.scan_concurrency)
        self._inflight: dict[str, asyncio.Task] = {}
        if scanner.images is not None:  # download and load the model now, not on the first visit
            threading.Thread(target=self._warm, daemon=True).start()

    def _warm(self) -> None:
        try:
            self.scanner.images.warm()
            log.info("image model ready")
        except Exception as exc:
            log.warning("image model could not be loaded (%s); scanning text only", exc)
            self.scanner.images = None

    @staticmethod
    def key_for(host: str) -> str | None:
        """The domain whose front page represents this host, or None if it cannot be judged."""
        if domains.is_ip(host) or "." not in host or host.endswith(LOCAL_SUFFIXES) \
                or any(label.startswith("_") for label in host.split(".")):
            return None
        if domains.is_shared_platform(host) or host in domains.PUBLIC_SUFFIXES:
            return None  # one page says nothing about the rest of a shared platform
        return domains.registrable(host)

    async def ensure(self, host: str, wait: float) -> None:
        """Make sure an unknown site has been (or is being) scanned; hold up to `wait` seconds."""
        key = self.key_for(host)
        if key is None or self.store.decide(key).action != "UNKNOWN":
            return
        task = self._inflight.get(key)
        if task is None:
            task = asyncio.create_task(self._run(key))
            self._inflight[key] = task
        if wait > 0:
            try:
                await asyncio.wait_for(asyncio.shield(task), wait)
            except TimeoutError:
                pass  # answer normally; the verdict applies to later lookups

    async def _run(self, key: str) -> None:
        started = time.perf_counter()
        try:
            async with self._slots:
                result = await asyncio.to_thread(self.scanner.scan_sync, key)
        except Exception as exc:
            log.exception("scan crashed")
            result = ScanResult(False, 0.0, f"scan unavailable: {exc}", usable=False)
        finally:
            self._inflight.pop(key, None)
        self._record(key, result, (time.perf_counter() - started) * 1000)

    def _record(self, key: str, result: ScanResult, latency: float) -> None:
        try:
            if result.block:
                self.store.remember(key, "BLOCK", result.confidence, result.reason,
                                    self.config.block_ttl)
            elif result.usable:
                self.store.remember(key, "ALLOW", result.confidence, result.reason,
                                    self.config.allow_ttl)
            else:
                self.store.remember(key, "ALLOW", 0.0, result.reason, UNAVAILABLE_TTL)
            self.store.log_event("scan", key, "BLOCK" if result.block else "ALLOW",
                                 reason=result.reason, confidence=result.confidence,
                                 latency_ms=latency)
        except sqlite3.Error:
            log.exception("could not store scan result")

    async def stop(self) -> None:
        for task in list(self._inflight.values()):
            task.cancel()
