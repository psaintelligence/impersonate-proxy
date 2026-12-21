#!/usr/bin/env python3
"""HTTP/HTTPS proxy that impersonates browser TLS fingerprints.

Uses curl_cffi to re-issue every request with a browser TLS fingerprint
(JA3/JA4), defeating CDN fingerprint-based blocking of non-browser clients.

Supports both plain HTTP proxy requests and HTTPS CONNECT tunnels via
MITM with an auto-generated CA certificate stored in --ca-dir
(default: ~/.config/impersonate-proxy).

Usage:
    impersonate-proxy [--port PORT] [--host HOST] [--impersonate BROWSER]

    # As an HTTP proxy for curl:
    curl -x http://127.0.0.1:8899 https://example.com

    # As an HTTP proxy for ffmpeg:
    ffmpeg -http_proxy http://127.0.0.1:8899 -i https://stream.example.com/live.m3u8 output.mp4

Environment variables:
    All CLI options support IMPERSONATE_PROXY_* environment variables
    (e.g. IMPERSONATE_PROXY_PORT, IMPERSONATE_PROXY_HOST,
    IMPERSONATE_PROXY_IMPERSONATE). Run ``impersonate-proxy --help`` for the
    complete list.
"""

import argparse
import datetime
import importlib.metadata
import json
import logging
import math
import os
import queue
import signal
import sys
import threading
import time
from collections.abc import Callable

from impersonate_proxy import __version__, cert_manager
from impersonate_proxy.context import ProxyConfig, ProxyContext, find_invalid_allow_from
from impersonate_proxy.server import ThreadingHTTPServer, create_handler_class

logger: logging.Logger = logging.getLogger("impersonate-proxy")


class _JsonLogFormatter(logging.Formatter):
    """Emit each log record as a single JSON line for container log pipelines."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.datetime.fromtimestamp(record.created, tz=datetime.UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


def configure_logging(*, debug: bool = False, log_format: str = "text") -> None:
    """Configure root stdout logging in ``text`` or ``json`` format."""
    handler = logging.StreamHandler(sys.stdout)
    if log_format == "json":
        handler.setFormatter(_JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        handlers=[handler],
        force=True,
    )


def parse_entry_spec(spec: str, *, lowercase: bool = False) -> tuple[str, ...]:
    """Parse a comma-separated list spec, expanding any ``@/path/to/file`` entries.

    Files referenced with ``@`` are read line-by-line (blank lines and ``#``
    comments are ignored, and inline commas are also split).
    """
    items: list[str] = []
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        if token.startswith("@"):
            file_path = token[1:].strip()
            with open(file_path, encoding="utf-8") as f:
                for raw_line in f:
                    line = raw_line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    for part in line.split(","):
                        part = part.strip()
                        if part:
                            items.append(part.lower() if lowercase else part)
        else:
            items.append(token.lower() if lowercase else token)
    return tuple(items)


def parse_auth_file(
    file_path: str,
    *,
    warn: Callable[[str], None] | None = None,
) -> tuple[str, ...]:
    """Read ``user:password`` credential lines from a secret file.

    Blank lines and lines whose first non-whitespace character is ``#`` are
    ignored. Content lines are preserved verbatim (only CR/LF stripped) so
    passwords containing ``#`` or ``,`` work intact. Emits a warning on POSIX
    when the file is group/world-readable.
    """
    _warn = warn or logger.warning
    if os.name == "posix":
        try:
            mode = os.stat(file_path).st_mode
            if mode & 0o077:
                _warn(f"proxy-auth-file {file_path!r} has overly permissive mode; recommend chmod 0600")
        except OSError:
            pass
    entries: list[str] = []
    with open(file_path, encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if ":" not in line:
                _warn("Ignoring malformed line in proxy-auth-file (expected 'user:password').")
                continue
            entries.append(line)
    return tuple(entries)


def reload_access_lists(
    ctx: ProxyContext,
    *,
    block_host_spec: str | None = None,
    allow_from_spec: str | None = None,
    raw_tunnel_host_spec: str | None = None,
    proxy_auth_file: str | None = None,
    pending_logs: list[tuple[int, str]] | None = None,
) -> bool:
    """Reload access, routing, and optional auth lists from their specs.

    Atomic per-list update: if reading any file fails, the previous list
    remains intact and ``False`` is returned. When ``pending_logs`` is supplied
    (e.g. from a POSIX signal handler), log messages are appended there instead
    of invoking ``logger`` directly so logging locks cannot deadlock.
    """

    def _emit(level: int, msg: str) -> None:
        if pending_logs is not None:
            pending_logs.append((level, msg))
        else:
            logger.log(level, msg)

    ok = True
    if block_host_spec is not None:
        try:
            ctx.config.block_hosts = parse_entry_spec(block_host_spec, lowercase=True)
        except OSError as e:
            _emit(logging.ERROR, f"SIGHUP reload failed for --block-host: {e}")
            ok = False
    if allow_from_spec is not None:
        try:
            new_allow = parse_entry_spec(allow_from_spec, lowercase=False)
            ctx.config.allow_from = new_allow
            for bad in find_invalid_allow_from(new_allow):
                _emit(logging.WARNING, f"Ignoring malformed allow_from entry: {bad!r}")
        except OSError as e:
            _emit(logging.ERROR, f"SIGHUP reload failed for --allow-from: {e}")
            ok = False
    if raw_tunnel_host_spec is not None:
        try:
            ctx.config.raw_tunnel_hosts = parse_entry_spec(raw_tunnel_host_spec, lowercase=True)
        except OSError as e:
            _emit(logging.ERROR, f"SIGHUP reload failed for --raw-tunnel-host: {e}")
            ok = False
    if proxy_auth_file is not None:
        try:
            ctx.config.proxy_auth_users = parse_auth_file(
                proxy_auth_file,
                warn=lambda msg: _emit(logging.WARNING, msg),
            )
        except OSError as e:
            _emit(logging.ERROR, f"SIGHUP reload failed for --proxy-auth-file: {e}")
            ok = False
    if ok:
        _emit(
            logging.INFO,
            f"Reloaded access/routing lists (block_hosts={len(ctx.config.block_hosts)}, "
            f"allow_from={len(ctx.config.allow_from)}, raw_tunnel_hosts={len(ctx.config.raw_tunnel_hosts)}, "
            f"proxy_auth_users={len(ctx.config.proxy_auth_users)})",
        )
    return ok


def _impersonate_error_message(target: str) -> str | None:
    """Return an actionable error message when target is not a valid curl_cffi target, else None.

    curl_cffi only raises ImpersonateError lazily on the first request, so an
    invalid target would otherwise turn every request into a 502 with no hint
    about the cause.
    """
    from typing import get_args

    from curl_cffi.requests.impersonate import BrowserTypeLiteral

    targets: tuple[str, ...] = get_args(BrowserTypeLiteral)
    if target in targets:
        return None
    by_family: dict[str, list[str]] = {}
    for t in targets:
        by_family.setdefault(t.rstrip("0123456789"), []).append(t)
    listing = "\n".join(f"  {family}: {', '.join(sorted(names))}" for family, names in sorted(by_family.items()))
    return f"--impersonate {target!r} is not a valid curl_cffi target. Valid targets:\n{listing}"


def _resolve_env_int(parser: argparse.ArgumentParser, cli_value: int | None, env_var: str, default: int) -> int:
    """Resolve an integer CLI/env option, failing cleanly via ``parser.error()`` on invalid env values."""
    if cli_value is not None:
        return cli_value
    raw = os.environ.get(env_var)
    if raw is None:
        return default
    try:
        return int(raw.strip())
    except ValueError:
        parser.error(f"Invalid integer value for {env_var}: {raw!r}")


def _resolve_env_optional_int(parser: argparse.ArgumentParser, cli_value: int | None, env_var: str) -> int | None:
    """Resolve an optional integer CLI/env option (empty string resolves to None)."""
    if cli_value is not None:
        return cli_value
    raw = os.environ.get(env_var)
    if raw is None or not raw.strip():
        return None
    try:
        return int(raw.strip())
    except ValueError:
        parser.error(f"Invalid integer value for {env_var}: {raw!r}")


def _resolve_env_float(parser: argparse.ArgumentParser, cli_value: float | None, env_var: str, default: float) -> float:
    """Resolve a float CLI/env option, failing cleanly via ``parser.error()`` on invalid env values."""
    if cli_value is not None:
        return cli_value
    raw = os.environ.get(env_var)
    if raw is None:
        return default
    try:
        return float(raw.strip())
    except ValueError:
        parser.error(f"Invalid numeric value for {env_var}: {raw!r}")


def run(
    host: str = "127.0.0.1",
    port: int = 8899,
    impersonate: str = "chrome",
    ca_dir: str | None = None,
    header_mode: str = "cffi-defaults",
    strip_client_leak_headers: bool = False,
    debug: bool = False,
    quiet: bool = False,
    upstream_proxy: str | None = None,
    session_pool_max: int = 32,
    connect_timeout: float = 10.0,
    read_timeout: float = 300.0,
    fingerprint_real: bool = True,
    max_body_size: int = 512 * 1024 * 1024,
    tunnel_idle_timeout: float = 30.0,
    block_hosts: tuple[str, ...] = (),
    raw_tunnel_hosts: tuple[str, ...] = (),
    block_private_ips: bool = False,
    dns: str | None = None,
    log_format: str = "text",
    proxy_auth: str | None = None,
    proxy_auth_users: tuple[str, ...] = (),
    allow_from: tuple[str, ...] = (),
    stats_port: int | None = None,
    stats_host: str = "127.0.0.1",
    max_threads: int = 0,
    reload_sources: dict[str, str] | None = None,
    shutdown_grace_seconds: float = 5.0,
    ctx: ProxyContext | None = None,
) -> None:
    """Run the proxy server with the given configuration until interrupted."""
    config = ProxyConfig(
        host=host,
        port=port,
        impersonate=impersonate,
        ca_dir=ca_dir,
        header_mode=header_mode,
        strip_client_leak_headers=strip_client_leak_headers,
        debug=debug,
        quiet=quiet,
        upstream_proxy=upstream_proxy,
        session_pool_max=session_pool_max,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        fingerprint_real=fingerprint_real,
        max_body_size=max_body_size,
        tunnel_idle_timeout=tunnel_idle_timeout,
        block_hosts=block_hosts,
        raw_tunnel_hosts=raw_tunnel_hosts,
        block_private_ips=block_private_ips,
        dns=dns,
        log_format=log_format,
        proxy_auth=proxy_auth,
        proxy_auth_users=proxy_auth_users,
        allow_from=allow_from,
        max_threads=max_threads,
    )
    if ctx is None:
        target_ctx = ProxyContext(config=config)
    else:
        target_ctx = ctx
        target_ctx.clear_session_pool()
        target_ctx.config = config
        target_ctx.session_pool_max = session_pool_max
        target_ctx.session_pool = queue.Queue(maxsize=session_pool_max)

    cert_manager.init_ca(target_ctx, ca_dir)

    handler_cls = create_handler_class(target_ctx)
    server = ThreadingHTTPServer((host, port), handler_cls, target_ctx)
    stats_server = None
    if stats_port:
        from impersonate_proxy.stats import start_stats_server

        stats_server = start_stats_server(target_ctx, stats_host, stats_port)

    prev_sighup = None
    prev_sigterm = None
    is_main_thread = threading.current_thread() is threading.main_thread()
    has_sighup = hasattr(signal, "SIGHUP") and is_main_thread
    has_sigterm = hasattr(signal, "SIGTERM") and is_main_thread
    if has_sighup:
        sources = reload_sources or {}

        def _do_reload() -> None:
            reload_access_lists(
                target_ctx,
                block_host_spec=sources.get("block_host"),
                allow_from_spec=sources.get("allow_from"),
                raw_tunnel_host_spec=sources.get("raw_tunnel_host"),
                proxy_auth_file=sources.get("proxy_auth_file"),
            )

        server.on_reload = _do_reload

        def _sighup_handler(signum: int, frame: object) -> None:
            del signum, frame
            server.request_reload()

        prev_sighup = signal.signal(signal.SIGHUP, _sighup_handler)
    if has_sigterm:

        def _sigterm_graceful(signum: int, frame: object) -> None:
            del signum, frame
            server.request_shutdown()

        prev_sigterm = signal.signal(signal.SIGTERM, _sigterm_graceful)

    try:
        curl_cffi_version = importlib.metadata.version("curl_cffi")
    except importlib.metadata.PackageNotFoundError:
        curl_cffi_version = "unknown"

    logger.info(
        f"impersonate-proxy listening on {host}:{port} "
        f"(impersonating {impersonate}, header_mode={config.header_mode}, "
        f"strip_client_leak_headers={strip_client_leak_headers}, debug={debug}, "
        f"curl_cffi={curl_cffi_version})"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Keyboard interrupt received, shutting down...")
    finally:
        logger.info("Shutting down proxy server and draining active connections...")
        if has_sighup and prev_sighup is not None:
            signal.signal(signal.SIGHUP, prev_sighup)
        if has_sigterm and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        server.server_close()
        deadline = time.monotonic() + max(0.0, shutdown_grace_seconds)
        while target_ctx.stats.active_threads() > 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        remaining = target_ctx.stats.active_threads()
        if remaining > 0:
            logger.warning(f"Shutdown grace period elapsed with {remaining} active handler thread(s) remaining.")
        if stats_server is not None:
            stats_server.shutdown()
            stats_server.server_close()
        target_ctx.clear_session_pool()


def main() -> None:
    parser = argparse.ArgumentParser(description="HTTP/HTTPS proxy that impersonates browser TLS fingerprints")
    parser.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--port",
        "-p",
        type=int,
        default=None,
        help="Port to listen on (default: 8899 or IMPERSONATE_PROXY_PORT)",
    )
    parser.add_argument(
        "--host",
        "-H",
        default=os.environ.get("IMPERSONATE_PROXY_HOST", "127.0.0.1"),
        help="Host to bind to (default: 127.0.0.1 or IMPERSONATE_PROXY_HOST)",
    )
    parser.add_argument(
        "--impersonate",
        "-i",
        default=os.environ.get("IMPERSONATE_PROXY_IMPERSONATE", "chrome"),
        help="Browser to impersonate (chrome, firefox, etc. Default: chrome or IMPERSONATE_PROXY_IMPERSONATE)",
    )
    header_mode_group = parser.add_mutually_exclusive_group()
    header_mode_group.add_argument(
        "--cffi-defaults",
        action="store_const",
        dest="header_mode",
        const="cffi-defaults",
        default=os.environ.get("IMPERSONATE_PROXY_HEADER_MODE", "").strip().lower() or "cffi-defaults",
        help="Strip browser-shape headers (User-Agent, Sec-Ch-Ua-*, Accept-Encoding, "
        "Priority, TE, Upgrade-Insecure-Requests, Sec-Fetch-User) from the client and "
        "drop bot-tell headers (Cache-Control, DNT, Connection) so curl_cffi injects "
        "the correct current browser values from its impersonation profile. [DEFAULT]",
    )
    header_mode_group.add_argument(
        "--passthrough-headers",
        action="store_const",
        dest="header_mode",
        const="passthrough",
        help="Forward client headers untouched; curl_cffi only sets TLS-impersonation headers. For advanced users.",
    )
    parser.add_argument(
        "--strip-client-leak-headers",
        action="store_true",
        default=os.environ.get("IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS", "false").lower() in ("true", "1", "yes"),
        help="Drop middlebox-chain / tracing leak headers (X-Forwarded-*, "
        "Forwarded, Via, X-Request-ID, X-Correlation-ID). CDN-ingress headers "
        "(X-Real-IP, True-Client-IP, etc.) are forwarded with a warning when "
        "present. Combinable with any header mode. Or "
        "IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS=true",
    )
    parser.add_argument(
        "--upstream-proxy",
        default=os.environ.get("IMPERSONATE_PROXY_UPSTREAM_PROXY"),
        help="Upstream egress proxy URL (e.g. http://127.0.0.1:8080 or IMPERSONATE_PROXY_UPSTREAM_PROXY)",
    )
    parser.add_argument(
        "--dns",
        default=os.environ.get("IMPERSONATE_PROXY_DNS", "").strip() or None,
        help="Custom upstream DNS server IP(s) (comma-separated, e.g. 1.1.1.1,8.8.8.8) "
        "or DNS-over-HTTPS URL (e.g. https://1.1.1.1/dns-query). Or IMPERSONATE_PROXY_DNS",
    )
    parser.add_argument(
        "--no-fingerprint-real",
        action="store_false",
        dest="fingerprint_real",
        default=os.environ.get("IMPERSONATE_PROXY_FINGERPRINT_REAL", "true").lower() in ("true", "1", "yes"),
        help="Disable injection of platform-coherent full-build UA + complete Sec-CH-UA "
        "family on top of curl_cffi's TLS impersonation. On by default in cffi-defaults "
        "mode. Or IMPERSONATE_PROXY_FINGERPRINT_REAL=false",
    )
    parser.add_argument(
        "--session-pool-max",
        type=int,
        default=None,
        help="Maximum reusable curl_cffi sessions in pool (default: 32 or IMPERSONATE_PROXY_SESSION_POOL_MAX)",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=None,
        help="Upstream TCP/TLS connect timeout in seconds (default: 10.0 or IMPERSONATE_PROXY_CONNECT_TIMEOUT)",
    )
    parser.add_argument(
        "--read-timeout",
        type=float,
        default=None,
        help="Upstream HTTP read timeout in seconds (default: 300.0 or IMPERSONATE_PROXY_READ_TIMEOUT)",
    )
    parser.add_argument(
        "--max-body-size",
        type=int,
        default=None,
        help="Maximum client request body accepted per request, in bytes "
        "(default: 536870912 = 512 MiB or IMPERSONATE_PROXY_MAX_BODY_SIZE). "
        "Larger bodies are rejected with 413",
    )
    parser.add_argument(
        "--tunnel-idle-timeout",
        type=float,
        default=None,
        help="Idle seconds allowed on tunnel sockets before closing: the raw-tunnel "
        "select loop and the MITM keep-alive loop between requests "
        "(default: 30.0 or IMPERSONATE_PROXY_TUNNEL_IDLE_TIMEOUT)",
    )
    parser.add_argument(
        "--block-host",
        default=os.environ.get("IMPERSONATE_PROXY_BLOCK_HOST", ""),
        help="Comma-separated target hostnames to refuse with 403 (exact or suffix "
        "match: example.com also blocks *.example.com; prefix @/path/to/file for "
        "SIGHUP-reloadable lists). Or IMPERSONATE_PROXY_BLOCK_HOST",
    )
    parser.add_argument(
        "--raw-tunnel-host",
        default=os.environ.get("IMPERSONATE_PROXY_RAW_TUNNEL_HOST", ""),
        help="Comma-separated target hostnames to bypass MITM and relay via raw TCP "
        "tunnel on CONNECT (exact or suffix match; supports @/path/to/file and SIGHUP "
        "reload). Or IMPERSONATE_PROXY_RAW_TUNNEL_HOST",
    )
    parser.add_argument(
        "--block-private-ips",
        action="store_true",
        default=os.environ.get("IMPERSONATE_PROXY_BLOCK_PRIVATE_IPS", "false").lower() in ("true", "1", "yes"),
        help="Refuse requests targeting private, loopback, link-local (cloud metadata), "
        "CGNAT, ULA, or multicast IP addresses with 403 (SSRF protection). "
        "Or IMPERSONATE_PROXY_BLOCK_PRIVATE_IPS=true",
    )
    parser.add_argument(
        "--proxy-auth",
        default=os.environ.get("IMPERSONATE_PROXY_PROXY_AUTH"),
        help="Require Proxy-Authorization: Basic auth with these user:password "
        "credentials on every request; reply 407 otherwise "
        "(e.g. --proxy-auth alice:s3cret or IMPERSONATE_PROXY_PROXY_AUTH)",
    )
    parser.add_argument(
        "--proxy-auth-file",
        default=os.environ.get("IMPERSONATE_PROXY_PROXY_AUTH_FILE", "").strip() or None,
        help="Path to a file containing user:password credential lines (blank lines and # comments ignored); "
        "reloads atomically on SIGHUP. Or IMPERSONATE_PROXY_PROXY_AUTH_FILE",
    )
    parser.add_argument(
        "--allow-from",
        default=os.environ.get("IMPERSONATE_PROXY_ALLOW_FROM", ""),
        help="Comma-separated client allowlist: bare IPs (matched via the /24 or /64 "
        "auto-netblock, e.g. 192.168.1.7; use /32 or /128 for a single host) or explicit "
        "CIDRs (e.g. 10.0.0.0/8; supports @/path/to/file and SIGHUP reload); other clients "
        "are refused with 403. Or IMPERSONATE_PROXY_ALLOW_FROM",
    )
    parser.add_argument(
        "--stats-port",
        type=int,
        default=None,
        help="Serve Prometheus metrics at /metrics on this port (off by default, or IMPERSONATE_PROXY_STATS_PORT)",
    )
    parser.add_argument(
        "--stats-host",
        default=os.environ.get("IMPERSONATE_PROXY_STATS_HOST", "127.0.0.1").strip() or "127.0.0.1",
        help="Host interface to bind the optional --stats-port metrics server to "
        "(default: 127.0.0.1 loopback-only, or IMPERSONATE_PROXY_STATS_HOST)",
    )
    parser.add_argument(
        "--max-threads",
        type=int,
        default=None,
        help="Maximum concurrent handler threads; excess connections wait in the "
        "listen backlog (default: 0 = unlimited, or IMPERSONATE_PROXY_MAX_THREADS)",
    )
    parser.add_argument(
        "--log-format",
        choices=("text", "json"),
        default=os.environ.get("IMPERSONATE_PROXY_LOG_FORMAT", "text").strip().lower() or "text",
        help="Log output format: 'text' (default) or 'json'. Or IMPERSONATE_PROXY_LOG_FORMAT",
    )
    parser.add_argument(
        "--ca-dir",
        "-c",
        default=os.environ.get("IMPERSONATE_PROXY_CA_DIR"),
        help="Directory to store/load CA certificate and key (default: ~/.config/impersonate-proxy or IMPERSONATE_PROXY_CA_DIR)",
    )
    parser.add_argument(
        "--debug",
        "-d",
        action="store_true",
        default=os.environ.get("IMPERSONATE_PROXY_DEBUG", "").lower() in ("true", "1", "yes"),
        help="Enable verbose debug logging (unredacts URLs/hosts in logs) or IMPERSONATE_PROXY_DEBUG=true",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        default=os.environ.get("IMPERSONATE_PROXY_QUIET", "false").lower() in ("true", "1", "yes"),
        help="Disable logging of request traffic or IMPERSONATE_PROXY_QUIET=true",
    )
    args = parser.parse_args()
    port = _resolve_env_int(parser, args.port, "IMPERSONATE_PROXY_PORT", 8899)
    session_pool_max = _resolve_env_int(parser, args.session_pool_max, "IMPERSONATE_PROXY_SESSION_POOL_MAX", 32)
    connect_timeout = _resolve_env_float(parser, args.connect_timeout, "IMPERSONATE_PROXY_CONNECT_TIMEOUT", 10.0)
    read_timeout = _resolve_env_float(parser, args.read_timeout, "IMPERSONATE_PROXY_READ_TIMEOUT", 300.0)
    max_body_size = _resolve_env_int(parser, args.max_body_size, "IMPERSONATE_PROXY_MAX_BODY_SIZE", 512 * 1024 * 1024)
    tunnel_idle_timeout = _resolve_env_float(
        parser, args.tunnel_idle_timeout, "IMPERSONATE_PROXY_TUNNEL_IDLE_TIMEOUT", 30.0
    )
    stats_port = _resolve_env_optional_int(parser, args.stats_port, "IMPERSONATE_PROXY_STATS_PORT")
    max_threads = _resolve_env_int(parser, args.max_threads, "IMPERSONATE_PROXY_MAX_THREADS", 0)
    if not (0 <= port <= 65535):
        parser.error(f"Invalid port {port}: must be between 0 and 65535")
    if stats_port is not None and not (1 <= stats_port <= 65535):
        parser.error(f"Invalid --stats-port {stats_port}: must be between 1 and 65535")
    if session_pool_max < 1:
        parser.error(f"Invalid --session-pool-max {session_pool_max}: must be >= 1")
    if not math.isfinite(connect_timeout) or connect_timeout <= 0:
        parser.error(f"Invalid --connect-timeout {connect_timeout}: must be a finite number > 0")
    if not math.isfinite(read_timeout) or read_timeout <= 0:
        parser.error(f"Invalid --read-timeout {read_timeout}: must be a finite number > 0")
    if not math.isfinite(tunnel_idle_timeout) or tunnel_idle_timeout <= 0:
        parser.error(f"Invalid --tunnel-idle-timeout {tunnel_idle_timeout}: must be a finite number > 0")
    if max_body_size < 0:
        parser.error(f"Invalid --max-body-size {max_body_size}: must be >= 0")
    if max_threads < 0:
        parser.error(f"Invalid --max-threads {max_threads}: must be >= 0")
    header_mode = args.header_mode
    error_message = _impersonate_error_message(args.impersonate)
    if error_message:
        parser.error(error_message)
    try:
        block_hosts = parse_entry_spec(args.block_host, lowercase=True)
        raw_tunnel_hosts = parse_entry_spec(args.raw_tunnel_host, lowercase=True)
        allow_from = parse_entry_spec(args.allow_from, lowercase=False)
        proxy_auth_users = parse_auth_file(args.proxy_auth_file) if args.proxy_auth_file else ()
    except OSError as e:
        parser.error(f"Could not read list/auth file: {e}")

    reload_sources: dict[str, str] | None = None
    if args.proxy_auth_file or any("@" in s for s in (args.block_host, args.allow_from, args.raw_tunnel_host)):
        reload_sources = {
            "block_host": args.block_host,
            "allow_from": args.allow_from,
            "raw_tunnel_host": args.raw_tunnel_host,
        }
        if args.proxy_auth_file:
            reload_sources["proxy_auth_file"] = args.proxy_auth_file

    configure_logging(debug=args.debug, log_format=args.log_format)

    try:
        run(
            host=args.host,
            port=port,
            impersonate=args.impersonate,
            ca_dir=args.ca_dir,
            header_mode=header_mode,
            strip_client_leak_headers=args.strip_client_leak_headers,
            debug=args.debug,
            quiet=args.quiet,
            upstream_proxy=args.upstream_proxy,
            session_pool_max=session_pool_max,
            connect_timeout=connect_timeout,
            read_timeout=read_timeout,
            fingerprint_real=args.fingerprint_real,
            max_body_size=max_body_size,
            tunnel_idle_timeout=tunnel_idle_timeout,
            block_hosts=block_hosts,
            raw_tunnel_hosts=raw_tunnel_hosts,
            block_private_ips=args.block_private_ips,
            dns=args.dns,
            log_format=args.log_format,
            proxy_auth=args.proxy_auth,
            proxy_auth_users=proxy_auth_users,
            allow_from=allow_from,
            stats_port=stats_port,
            stats_host=args.stats_host,
            max_threads=max_threads,
            reload_sources=reload_sources,
        )
    except cert_manager.CAInitError:
        sys.exit(1)


if __name__ == "__main__":
    main()
