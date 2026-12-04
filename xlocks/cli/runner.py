"""Run all services, and manage the background process."""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import uvicorn

from xlocks.core.config import Config
from xlocks.core.store import Store
from xlocks.dns.server import DNSService
from xlocks.web.app import create_app, load_token

log = logging.getLogger("xlocks")
PACKAGE_ROOT = Path(__file__).resolve().parents[2]


def proxy_available() -> bool:
    return importlib.util.find_spec("mitmproxy") is not None


def proxy_command(config: Config) -> list[str]:
    addon = Path(__file__).resolve().parents[1] / "proxy" / "addon.py"
    command = [
        sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()",
        "-s", str(addon), "--listen-host", config.proxy_host,
        "-p", str(config.proxy_port), "--set", f"confdir={config.cert_dir}",
        "--set", "block_global=true", "--set", "stream_large_bodies=10m",
        # lazy: do not contact a server before we have decided whether to block it
        "--set", "connection_strategy=lazy",
        "--set", "flow_detail=0", "--set", "termlog_verbosity=warn",
    ]
    if config.proxy_mode == "transparent":
        command += ["--mode", "transparent", "--showhost"]
    return command


def dashboard_url(config: Config) -> str:
    host = "127.0.0.1" if config.web_host in {"0.0.0.0", "::"} else config.web_host
    return f"http://{host}:{config.web_port}/#token={load_token(config)}"


def running_pid(config: Config) -> int | None:
    try:
        pid = int(config.pid_path.read_text())
        if pid == os.getpid():
            return None  # left over from a crash (in Docker we are always PID 1)
        os.kill(pid, 0)
    except (OSError, ValueError):
        return None
    cmdline = Path(f"/proc/{pid}/cmdline")
    if cmdline.exists() and b"xlocks" not in cmdline.read_bytes():
        return None  # stale file: the PID now belongs to another program
    return pid


class _WebServer(uvicorn.Server):
    """uvicorn re-raises captured signals on exit, which would skip our cleanup."""

    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def serve(config: Config, config_path: str | None = None) -> None:
    store = Store(config)
    dns = DNSService(config, store)
    web = _WebServer(uvicorn.Config(
        create_app(config, store), host=config.web_host, port=config.web_port,
        log_level="warning", access_log=False))
    scan_service = None
    if config.dns_scan:
        from xlocks.scanner.service import ScanService, build_scanner

        scan_service = dns.scanner = ScanService(
            config, store, build_scanner(config, store, dns.forwarder))
    await dns.start()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, setattr, web, "should_exit", True)
    proxy = None
    watcher = None
    config.pid_path.write_text(str(os.getpid()))
    try:
        if config.proxy_enabled and proxy_available():
            environment = dict(os.environ)
            environment["PYTHONPATH"] = os.pathsep.join(
                filter(None, [str(PACKAGE_ROOT), environment.get("PYTHONPATH")]))
            environment["XLOCKS_HOME"] = str(config.home.resolve())
            if config_path:  # the proxy must read the same settings
                environment["XLOCKS_CONFIG"] = str(Path(config_path).resolve())
            proxy = await asyncio.create_subprocess_exec(
                *proxy_command(config), env=environment, cwd=config.home)
            log.info("proxy starting on %s:%d (%s mode)",
                     config.proxy_host, config.proxy_port, config.proxy_mode)

            async def watch():
                code = await proxy.wait()
                log.error("proxy exited with code %s; DNS and dashboard keep running", code)

            watcher = asyncio.create_task(watch())
        elif config.proxy_enabled:
            log.warning("mitmproxy is not installed: running DNS and dashboard only")
        log.info("dashboard on http://%s:%d (sign-in link: xlocks dashboard-url)",
                 config.web_host, config.web_port)
        await web.serve()  # returns after SIGINT / SIGTERM
    finally:
        if watcher:
            watcher.cancel()
        if proxy and proxy.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proxy.terminate()
            try:
                await asyncio.wait_for(proxy.wait(), 5)
            except TimeoutError:
                proxy.kill()
        if scan_service:
            await scan_service.stop()
        await dns.stop()
        config.pid_path.unlink(missing_ok=True)
        store.close()


def start_background(config: Config, config_path: str | None) -> int:
    config.ensure_dirs()
    command = [sys.executable, "-m", "xlocks"]
    if config_path:
        command += ["--config", str(Path(config_path).resolve())]
    command.append("start")
    environment = dict(os.environ, XLOCKS_HOME=str(config.home))
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(PACKAGE_ROOT), environment.get("PYTHONPATH")]))
    with open(config.log_path, "ab") as log_file:
        child = subprocess.Popen(command, stdout=log_file, stderr=log_file,
                                 stdin=subprocess.DEVNULL, start_new_session=True,
                                 env=environment)
    for _ in range(50):
        time.sleep(0.1)
        if child.poll() is not None:
            raise RuntimeError(f"Xlocks exited during startup. See {config.log_path}")
        if running_pid(config) == child.pid:
            time.sleep(1.0)
            if child.poll() is not None:
                raise RuntimeError(f"Xlocks exited during startup. See {config.log_path}")
            return child.pid
    raise RuntimeError(f"Xlocks did not start in time. See {config.log_path}")


def stop(config: Config) -> bool:
    pid = running_pid(config)
    if pid is None:
        return False
    os.kill(pid, signal.SIGTERM)
    for _ in range(100):
        if running_pid(config) is None:
            return True
        time.sleep(0.1)
    raise RuntimeError(f"process {pid} did not stop")
