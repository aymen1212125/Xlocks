"""Starlette (the ASGI toolkit underneath FastAPI) control-plane API."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from xlocks.core.config import Config
from xlocks.core.store import BACKENDS, Store

STATIC = Path(__file__).with_name("static")
MAX_BODY = 4096


def load_token(config: Config) -> str:
    """Create the random admin token on first use (owner-readable only)."""
    config.ensure_dirs()
    try:
        fd = os.open(config.token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        token = config.token_path.read_text().strip()
        if len(token) < 20:
            raise RuntimeError(f"invalid token file, delete it: {config.token_path}")
        return token
    token = secrets.token_urlsafe(32)
    with os.fdopen(fd, "w") as handle:
        handle.write(token)
    return token


class SecurityHeaders:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def wrapped(message):
            if message["type"] == "http.response.start":
                message["headers"] = list(message.get("headers", [])) + [
                    (b"content-security-policy", b"default-src 'self'; frame-ancestors 'none'"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ]
            await send(message)

        await self.app(scope, receive, wrapped if scope["type"] == "http" else send)


def create_app(config: Config, store: Store, token: str | None = None) -> Starlette:
    token = token or load_token(config)

    def guarded(handler):
        async def endpoint(request: Request):
            supplied = request.headers.get("authorization", "")
            if not secrets.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
                return JSONResponse({"error": "unauthorized"}, status_code=401)
            try:
                return await handler(request)
            except (ValueError, TypeError, KeyError) as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)

        return endpoint

    async def body(request: Request) -> dict:
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > MAX_BODY:
                raise ValueError("request too large")
        data = json.loads(raw or b"{}")
        if not isinstance(data, dict):
            raise ValueError("JSON object expected")
        return data

    def text(data: dict, key: str) -> str:
        if not isinstance(data.get(key), str):
            raise ValueError(f"'{key}' must be a string")
        return data[key]

    def snapshot() -> dict:
        return {
            "mode": store.mode(), "paused_until": store.paused_until(),
            "threshold": store.threshold(), "backend": store.backend(),
            "backends": list(BACKENDS), "ollama_model": config.ollama_model,
            "blocklists": store.list_counts(),
        }

    async def status(request):
        return JSONResponse(snapshot())

    async def set_mode(request):
        data = await body(request)
        store.set_mode(text(data, "mode"), data.get("minutes"))
        return JSONResponse(snapshot())

    async def set_settings(request):
        data = await body(request)
        if "threshold" in data:
            store.set_threshold(float(data["threshold"]))
        if "backend" in data:
            store.set_backend(text(data, "backend"))
        store.clear_allow_cache()  # re-check safe sites under the new settings
        return JSONResponse(snapshot())

    async def events(request):
        return JSONResponse(store.events(int(request.query_params.get("limit", "100")),
                                         request.query_params.get("exclude")))

    async def rules(request):
        if request.method == "GET":
            return JSONResponse({"manual": store.rules(),
                                 "learned": store.reputations("BLOCK")})
        data = await body(request)
        name = store.set_rule(text(data, "domain"), text(data, "action"))
        return JSONResponse({"domain": name})

    async def delete_rule(request):
        return JSONResponse({"removed": store.remove_rule(request.path_params["domain"])})

    async def delete_learned(request):
        return JSONResponse({"removed": store.forget(request.path_params["domain"])})

    async def index(request):
        return FileResponse(STATIC / "index.html")

    return Starlette(
        routes=[
            Route("/", index),
            Route("/api/status", guarded(status)),
            Route("/api/mode", guarded(set_mode), methods=["POST"]),
            Route("/api/settings", guarded(set_settings), methods=["POST"]),
            Route("/api/events", guarded(events)),
            Route("/api/rules", guarded(rules), methods=["GET", "POST"]),
            Route("/api/rules/{domain}", guarded(delete_rule), methods=["DELETE"]),
            Route("/api/learned/{domain}", guarded(delete_learned), methods=["DELETE"]),
            Mount("/static", StaticFiles(directory=STATIC)),
        ],
        middleware=[
            Middleware(TrustedHostMiddleware, allowed_hosts=config.web_allowed_hosts),
            Middleware(SecurityHeaders),
        ],
    )
