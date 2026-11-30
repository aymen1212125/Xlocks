"""Domain name normalisation and suffix handling."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")

# Small built-in subset of the Public Suffix List: nobody may block these as a whole.
PUBLIC_SUFFIXES = frozenset("""
co.uk org.uk ac.uk gov.uk com.au net.au org.au co.jp co.in co.za co.nz com.br com.cn
com.tr com.mx com.ar com.sa com.eg com.dz edu.dz gov.dz org.dz net.dz asso.dz art.dz
co.ma ac.ma com.tn github.io gitlab.io pages.dev workers.dev blogspot.com web.app
firebaseapp.com netlify.app vercel.app herokuapp.com s3.amazonaws.com cloudfront.net
azurewebsites.net
""".split())

# Sites with user-generated content: one bad page must not block (or whitelist) the whole site.
SHARED_PLATFORMS = frozenset("""
reddit.com twitter.com x.com facebook.com instagram.com youtube.com tiktok.com
google.com google.dz google.fr bing.com duckduckgo.com yahoo.com yandex.com
wikipedia.org wikimedia.org github.com medium.com tumblr.com pinterest.com
discord.com telegram.org t.me linkedin.com quora.com stackoverflow.com
stackexchange.com wordpress.com amazon.com ebay.com aliexpress.com imgur.com
archive.org vimeo.com dailymotion.com twitch.tv flickr.com ouedkniss.com
""".split())


def normalize(value: str) -> str:
    """Return a lower-case ASCII host name from a domain or URL. Raises ValueError."""
    text = value.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = re.split(r"[/?#]", text, maxsplit=1)[0].rsplit("@", 1)[-1]
    if text.startswith("["):  # [IPv6]:port
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if is_ip(text):
        return text
    if not text.isascii():
        try:
            text = text.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"invalid domain: {value!r}") from exc
    if not text or len(text) > 253 or not all(_LABEL.match(p) for p in text.split(".")):
        raise ValueError(f"invalid domain: {value!r}")
    return text


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def suffixes(host: str) -> Iterator[str]:
    """Yield host and each parent, most specific first, never a bare TLD."""
    if is_ip(host):
        yield host
        return
    labels = host.split(".")
    for index in range(max(1, len(labels) - 1)):
        yield ".".join(labels[index:])


def registrable(host: str) -> str:
    if is_ip(host):
        return host
    labels = host.split(".")
    for index in range(1, len(labels)):
        if ".".join(labels[index:]) in PUBLIC_SUFFIXES:
            return ".".join(labels[index - 1:])
    return ".".join(labels[-2:])


def is_shared_platform(host: str) -> bool:
    return any(s in SHARED_PLATFORMS for s in suffixes(host))


def learnable_domain(host: str, scope: str) -> str | None:
    """The domain that may be auto-blocked for this host, or None (block the page only)."""
    if is_ip(host) or "." not in host or host in PUBLIC_SUFFIXES or is_shared_platform(host):
        return None
    if scope == "root":
        return registrable(host)
    return host[4:] if host.startswith("www.") and host[4:] not in PUBLIC_SUFFIXES else host
