from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from xlocks.core import domains
from xlocks.core.config import Config, load_config
from xlocks.core.logs import setup_logging
from xlocks.core.store import Store


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xlocks", description="Local DNS + HTTPS content filter")
    parser.add_argument("--config", help="path to a TOML config file")
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("start", help="run DNS, proxy and dashboard")
    start.add_argument("-d", "--daemon", action="store_true", help="run in the background")
    sub.add_parser("stop", help="stop the background process")
    sub.add_parser("status", help="show state")
    toggle = sub.add_parser("toggle", help="switch protection (no argument: flip ON/OFF)")
    toggle.add_argument("mode", nargs="?", choices=["on", "off", "paused"])
    toggle.add_argument("--minutes", type=float, help="auto-resume for 'paused'")
    for name, text in (("allow", "always allow"), ("block", "always block"),
                       ("bypass", "never decrypt"), ("unrule", "remove rule and AI verdict"),
                       ("check", "explain the decision for")):
        sub.add_parser(name, help=f"{text} a domain").add_argument("domain")
    scan = sub.add_parser("scan", help="classify a saved HTML file (no network needed)")
    scan.add_argument("file", type=Path)
    scan.add_argument("--url", default="https://example.test/")
    image = sub.add_parser("scan-image", help="score one image file with the local image model")
    image.add_argument("file", type=Path)
    site = sub.add_parser("scan-site", help="fetch and judge a live site (stores nothing)")
    site.add_argument("domain")
    update = sub.add_parser("update-lists", help="download blocklists")
    update.add_argument("--file", type=Path, help="import a local hosts/domain file instead")
    update.add_argument("--name", default="custom", help="list name for --file")
    export = sub.add_parser("export-ca", help="export the public root certificate")
    export.add_argument("--out", type=Path, default=Path("ca-export"))
    sub.add_parser("init-ca", help="generate the root CA without starting the proxy")
    classifier = sub.add_parser("classifier", help="choose the classifier and threshold")
    classifier.add_argument("backend", nargs="?", choices=["heuristic", "ollama", "llamacpp"])
    classifier.add_argument("--threshold", type=float)
    sub.add_parser("dashboard-url", help="print the dashboard sign-in link (keep it private)")
    return parser


def _status(config: Config, store: Store) -> None:
    from xlocks.cli import runner

    pid = runner.running_pid(config)
    print(f"service    : {'running (pid %d)' % pid if pid else 'not running'}")
    print(f"protection : {store.mode()}")
    print(f"classifier : {store.backend()} (threshold {store.threshold():.2f})")
    from xlocks.scanner.images import load_image_classifier

    print(f"images     : {'on (model loads at start)' if load_image_classifier(config) else 'OFF, text only (./setup.sh --with-images)'}")
    print(f"site scan  : {'on' if config.dns_scan else 'off'}")
    print(f"mitmproxy  : {'installed' if runner.proxy_available() else 'NOT installed'}")
    counts = store.list_counts()
    print("blocklists : " + (", ".join(f"{k}={v}" for k, v in counts.items())
                             or "none (run: xlocks update-lists)"))
    print(f"data       : {config.home}")


def run(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.command == "start":
        from xlocks.cli import runner

        if runner.running_pid(config):
            print("Xlocks is already running.", file=sys.stderr)
            return 1
        if args.daemon:
            pid = runner.start_background(config, args.config)
            print(f"Started (pid {pid}). Log: {config.log_path}")
        else:
            setup_logging()
            asyncio.run(runner.serve(config, args.config))
        return 0
    if args.command == "stop":
        from xlocks.cli import runner

        print("Stopped." if runner.stop(config) else "Not running.")
        print("Devices still pointing at this DNS or proxy will lose connectivity; "
              "to disable filtering without that, use `xlocks toggle off`.")
        return 0
    if args.command == "dashboard-url":
        from xlocks.cli import runner

        print(runner.dashboard_url(config))
        return 0
    if args.command == "init-ca":
        from xlocks.cli import ca

        print(ca.generate(config))
        return 0
    if args.command == "export-ca":
        from xlocks.cli import ca

        for path in ca.export(config, args.out):
            print(path)
        return 0

    store = Store(config)
    try:
        if args.command == "status":
            _status(config, store)
        elif args.command == "toggle":
            mode = args.mode or ("off" if store.mode() == "ON" else "on")
            store.set_mode(mode, args.minutes)
            print(f"protection: {store.mode()}")
        elif args.command == "classifier":
            if args.backend:
                store.set_backend(args.backend)
            if args.threshold is not None:
                store.set_threshold(args.threshold)
            print(f"classifier: {store.backend()} (threshold {store.threshold():.2f})")
        elif args.command in {"allow", "block", "bypass"}:
            name = store.set_rule(args.domain, args.command)
            print(f"{args.command.upper()} {name}")
        elif args.command == "unrule":
            removed = [store.remove_rule(args.domain), store.forget(args.domain)]
            print("Removed." if any(removed) else "Nothing stored for that exact domain.")
        elif args.command == "check":
            decision = store.decide(domains.normalize(args.domain))
            print(f"{decision.action} (source: {decision.source}"
                  f"{', matched ' + decision.match if decision.match else ''}) {decision.reason}")
        elif args.command == "scan":
            from xlocks.classifier.engine import Engine
            from xlocks.proxy.extractor import extract

            with args.file.open(encoding="utf-8", errors="replace") as handle:
                html = handle.read(600_000)
            path = "/" + args.url.split("://", 1)[-1].partition("/")[2]
            page = extract(html, domains.normalize(args.url), path)
            verdict = Engine(config).classify(page, store.backend(), store.threshold())
            would_block = verdict.is_nsfw and verdict.confidence >= store.threshold()
            print(f"{'BLOCK' if would_block else 'ALLOW'}  score={verdict.confidence:.2f}  "
                  f"category={verdict.category}  backend={verdict.backend}"
                  f"{' (fallback)' if verdict.degraded else ''}\n{verdict.reason}")
        elif args.command == "scan-image":
            from xlocks.scanner.images import load_image_classifier

            model = load_image_classifier(config)
            if model is None:
                raise RuntimeError("image packages missing: run ./setup.sh --with-images")
            print("loading image model (first run downloads about 25 MB)...")
            score = model.score([args.file.read_bytes()])[0]
            if score is None:
                raise ValueError("could not read that file as an image")
            verdict = "HIDE" if score >= store.threshold() else "SHOW"
            print(f"{verdict}  NSFW score={score:.3f}  (threshold {store.threshold():.2f})")
        elif args.command == "scan-site":
            from xlocks.dns.upstream import Forwarder
            from xlocks.scanner.service import build_scanner

            scanner = build_scanner(config, store, Forwarder(config.upstreams,
                                                             config.upstream_timeout))
            if scanner.images:
                print("loading image model (first run downloads it)...")
                scanner.images.warm()
            result = scanner.scan_sync(domains.normalize(args.domain))
            print(f"{'BLOCK' if result.block else 'ALLOW'}  score={result.confidence:.2f}  "
                  f"images={'on' if scanner.images else 'off'}\n{result.reason}")
        elif args.command == "update-lists":
            from xlocks.cli import lists

            if args.file:
                items = lists.parse(args.file.read_text("utf-8", "replace").splitlines())
                if not items:
                    raise ValueError("no domains found in that file")
                print(f"{args.name}: {store.replace_list(args.name, items)} domains")
            else:
                results = lists.update(store)
                for name, result in results.items():
                    print(f"{name}: {result}")
                if any(isinstance(r, str) for r in results.values()):
                    return 1
        return 0
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
