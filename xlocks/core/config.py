"""Static configuration: defaults, then TOML file, then XLOCKS_* environment variables."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path


def _default_home() -> Path:
    return Path(os.environ.get("XLOCKS_HOME", "~/.xlocks")).expanduser()


@dataclass
class Config:
    home: Path = field(default_factory=_default_home)

    dns_host: str = "127.0.0.1"
    dns_port: int = 5300
    upstreams: list[str] = field(default_factory=lambda: [
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/dns-query",
        "udp://9.9.9.9:53",  # Quad9 DoH needs HTTP/2, so it is used over UDP
        "udp://1.1.1.1:53",
    ])
    upstream_timeout: float = 3.0
    block_mode: str = "zero_ip"  # or "nxdomain"
    allowed_clients: list[str] = field(default_factory=lambda: [
        "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10",
    ])

    web_host: str = "127.0.0.1"
    web_port: int = 8787
    web_allowed_hosts: list[str] = field(default_factory=lambda: ["127.0.0.1", "localhost"])

    proxy_enabled: bool = True
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    proxy_mode: str = "regular"  # or "transparent"

    learn_scope: str = "host"  # "host" or "root" (registrable domain)
    allow_ttl: int = 86400
    block_ttl: int = 0  # 0 = permanent

    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:1.5b"
    ollama_timeout: float = 20.0

    refresh_interval: float = 0.5
    dns_cache_max: int = 4096

    # llama.cpp server (OpenAI-compatible API); 8081 because the proxy uses 8080
    llamacpp_url: str = "http://127.0.0.1:8081"
    llamacpp_model: str = "local"
    llamacpp_timeout: float = 20.0

    # Server-side scanning of unknown sites at DNS time (works for every device, no certificates)
    dns_scan: bool = False  # opt-in: not part of the manual per-device design
    dns_scan_wait: float = 6.0  # seconds a first lookup is held for a verdict; 0 = never wait
    scan_timeout: float = 6.0
    scan_concurrency: int = 4
    scan_max_images: int = 8
    scan_max_page_bytes: int = 1_000_000
    scan_max_image_bytes: int = 3_000_000
    scan_user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) Xlocks-scanner"
    image_backend: str = "auto"  # "auto", "timm" or "none"
    image_model: str = "Marqo/nsfw-image-detection-384"

    @property
    def db_path(self) -> Path:
        return self.home / "xlocks.db"

    @property
    def cert_dir(self) -> Path:
        return self.home / "certs"

    @property
    def token_path(self) -> Path:
        return self.home / "admin_token"

    @property
    def pid_path(self) -> Path:
        return self.home / "xlocks.pid"

    @property
    def log_path(self) -> Path:
        return self.home / "xlocks.log"

    def ensure_dirs(self) -> None:
        for directory in (self.home, self.cert_dir):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                directory.chmod(0o700)  # holds the CA private key and admin token
            except OSError:
                pass


def _coerce(current: object, raw: str) -> object:
    if isinstance(current, bool):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(current, int):
        return int(raw)
    if isinstance(current, float):
        return float(raw)
    if isinstance(current, list):
        return [item.strip() for item in raw.split(",") if item.strip()]
    if isinstance(current, Path):
        return Path(raw).expanduser()
    return raw


def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    config = Config()
    explicit = path or os.environ.get("XLOCKS_CONFIG")
    candidate = Path(explicit).expanduser() if explicit else config.home / "config.toml"
    if explicit and not candidate.is_file():
        raise FileNotFoundError(f"config file not found: {candidate}")
    names = {item.name for item in fields(Config)}
    if candidate.is_file():
        with candidate.open("rb") as handle:
            data = tomllib.load(handle)
        for key, value in data.items():
            if key not in names:
                raise ValueError(f"unknown config key: {key}")
            setattr(config, key, Path(value).expanduser() if key == "home" else value)
    for name in names:
        raw = os.environ.get(f"XLOCKS_{name.upper()}")
        if raw is not None:
            setattr(config, name, _coerce(getattr(config, name), raw))
    if config.block_mode not in {"zero_ip", "nxdomain"}:
        raise ValueError("block_mode must be zero_ip or nxdomain")
    if config.learn_scope not in {"host", "root"}:
        raise ValueError("learn_scope must be host or root")
    if config.image_backend not in {"auto", "timm", "none"}:
        raise ValueError("image_backend must be auto, timm or none")
    if config.proxy_mode not in {"regular", "transparent"}:
        raise ValueError("proxy_mode must be regular or transparent")
    return config
