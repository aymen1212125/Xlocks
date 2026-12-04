"""Export the PUBLIC root certificate. The private key never leaves the cert directory."""

from __future__ import annotations

import ssl
from pathlib import Path

from xlocks.core.config import Config

SOURCE_NAME = "mitmproxy-ca-cert.pem"


def generate(config: Config) -> Path:
    """Create the root CA (private key + certificate) in the cert directory if missing."""
    try:
        from mitmproxy.certs import CertStore
    except ImportError as exc:
        raise RuntimeError("mitmproxy is not installed (pip install -e '.[proxy]')") from exc
    config.ensure_dirs()
    CertStore.from_store(config.cert_dir, "mitmproxy", 2048)
    return config.cert_dir / SOURCE_NAME


def export(config: Config, out: Path) -> list[Path]:
    source = config.cert_dir / SOURCE_NAME
    if not source.is_file():
        raise FileNotFoundError(
            f"{source} does not exist yet. Run `xlocks start` once with mitmproxy installed.")
    text = source.read_text(encoding="ascii")
    if "PRIVATE KEY" in text:
        raise ValueError("refusing to export a file containing a private key")
    der = ssl.PEM_cert_to_DER_cert(text[text.index("-----BEGIN CERTIFICATE-----"):].strip())
    out.mkdir(parents=True, exist_ok=True)
    files = {"xlocks-ca.pem": text.encode(), "xlocks-ca.crt": text.encode(),
             "xlocks-ca.cer": der}
    written = []
    for name, data in files.items():
        (out / name).write_bytes(data)
        written.append(out / name)
    return written
