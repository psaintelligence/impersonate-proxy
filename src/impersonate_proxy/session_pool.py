"""Session pool management for upstream curl_cffi requests."""

import contextlib
import ipaddress
import logging
import queue
import urllib.parse
import warnings
from typing import Any

from curl_cffi import CurlOpt
from curl_cffi import requests as cffi_requests
from curl_cffi.utils import CurlCffiWarning

from impersonate_proxy.context import ProxyContext
from impersonate_proxy.fingerprint import fingerprint_for
from impersonate_proxy.header_filter import (
    cffi_defaults_headers,
    sanitize_headers,
    strip_leak_headers,
)

logger: logging.Logger = logging.getLogger("impersonate-proxy")

# Safe methods retried once on a fresh session after transport-level failures:
# no bytes reached the application layer, and repeated execution is harmless.
_RETRYABLE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# fingerprint-real deliberately overrides the HTTP/2 header order on top of an
# impersonation profile (extra_fp={"header_order": ...}), so curl_cffi's
# "Extra fingerprints were altered after impersonated version was set" notice
# is expected on every such request. curl_cffi ignores its own warnings at
# runtime (config_warnings(on=False) in its __init__); this filter keeps that
# suppression stable if that default ever changes or a -W override re-enables
# them. Under pytest the filter stack is reset, so pyproject.toml carries the
# equivalent filterwarnings entry. Registered once at import: filter state is
# process-global, and per-call catch_warnings() blocks are not thread-safe.
warnings.filterwarnings("ignore", category=CurlCffiWarning, message="Extra fingerprints were altered")


def _parse_dns_option(dns: str | None) -> tuple[list[str] | None, str | None]:
    """Split ProxyConfig.dns into ``(dns_servers, doh_url)`` for curl_cffi.Session.

    URLs starting with ``http://`` or ``https://`` are routed to ``doh_url``
    (DNS-over-HTTPS); comma-separated IP/IP:port values are passed as ``dns``.
    """
    if not dns:
        return None, None
    cleaned = dns.strip()
    if not cleaned:
        return None, None
    if cleaned.lower().startswith(("https://", "http://")):
        return None, cleaned
    servers = [s.strip() for s in cleaned.split(",") if s.strip()]
    return (servers or None), None


def get_session(ctx: ProxyContext) -> cffi_requests.Session[Any]:
    """Get a reused curl_cffi session from the pool or create a new one.

    ``discard_cookies=True`` keeps the shared pool stateless with respect to
    cookies so ``Set-Cookie`` responses for one client can never bleed into or
    clobber another client's ``Cookie`` header. ``trust_env=False`` prevents
    the proxy from accidentally looping through ambient ``HTTP_PROXY`` /
    ``HTTPS_PROXY`` variables; egress proxying is configured explicitly via
    ``--upstream-proxy``. ``curl_share`` shares only DNS and TLS session caches
    across pooled threads (never cookies or connections).
    """
    ctx.stats.record_session_leased()
    try:
        return ctx.session_pool.get_nowait()
    except queue.Empty:
        dns_servers, doh_url = _parse_dns_option(ctx.config.dns)
        return cffi_requests.Session(
            impersonate=ctx.config.impersonate,
            discard_cookies=True,
            trust_env=False,
            curl_share=ctx.get_curl_share(),
            dns=dns_servers,
            doh_url=doh_url,
        )


def release_session(ctx: ProxyContext, session: cffi_requests.Session[Any], *, healthy: bool = True) -> None:
    """Release a session back to the pool if healthy; otherwise close and discard."""
    ctx.stats.record_session_released()
    if healthy:
        try:
            ctx.session_pool.put_nowait(session)
            return
        except queue.Full:
            pass
    with contextlib.suppress(Exception):
        session.close()


def _build_resolve_entries(url: str, resolve_ips: list[str]) -> list[str] | None:
    """Build libcurl ``CURLOPT_RESOLVE`` entries pinning a URL's hostname to validated IPs.

    Returns ``None`` for IP-literal URLs (no DNS lookup occurs) or empty inputs.
    Removes any prior cache entry (``-host:port``) before adding the validated
    entry (``+host:port:ip[,ip...]``) so stale DNS cache entries cannot bypass
    ``--block-private-ips``.
    """
    if not resolve_ips:
        return None
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    scheme = (parsed.scheme or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    formatted_ips = ",".join(f"[{ip}]" if ":" in ip else ip for ip in resolve_ips)
    return [f"-{host}:{port}", f"+{host}:{port}:{formatted_ips}"]


def _issue_request(
    ctx: ProxyContext,
    session: cffi_requests.Session[Any],
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    allow_redirects: bool,
    resolve_ips: list[str] | None = None,
) -> cffi_requests.Response:
    """Issue one request on the given session and wire its close() to the pool."""
    if ctx.config.header_mode == "passthrough":
        fp = None
        out_headers = dict(headers)
    else:
        fp = fingerprint_for(ctx.config.impersonate) if ctx.config.fingerprint_real else None
        out_headers = cffi_defaults_headers(headers)
        if fp is not None:
            out_headers.update(fp.to_headers())
    extra_fp = {"header_order": fp.header_order} if fp is not None and fp.header_order else None
    if ctx.config.strip_client_leak_headers:
        out_headers = strip_leak_headers(out_headers)
    logger.debug(
        f"Issuing request: {method} {ctx.show_identifying(url)} "
        f"(header_mode={ctx.config.header_mode}, strip_leak={ctx.config.strip_client_leak_headers}, "
        f"headers={sanitize_headers(out_headers)})"
    )
    request_headers: dict[str, str | None] = dict(out_headers)
    if ctx.config.header_mode != "passthrough":
        # Explicitly suppress any profile-default Cache-Control (e.g. curl_cffi
        # 0.17.x's chrome152/chrome154 ship a reload capture artifact `cache-control:
        # max-age=0` at the end of its default header list). Setting None tells
        # curl_cffi/libcurl to omit the header rather than emitting a default.
        request_headers["Cache-Control"] = None
    proxies = (
        {"http": ctx.config.upstream_proxy, "https": ctx.config.upstream_proxy} if ctx.config.upstream_proxy else None
    )
    timeout = (ctx.config.connect_timeout, ctx.config.read_timeout)
    resolve_entries = (
        _build_resolve_entries(url, resolve_ips) if resolve_ips and not ctx.config.upstream_proxy else None
    )
    prev_curl_options: dict[CurlOpt, Any] = dict(session.curl_options or {})
    if resolve_entries:
        merged_options: dict[CurlOpt, Any] = dict(prev_curl_options)
        merged_options[CurlOpt.RESOLVE] = resolve_entries
        session.curl_options = merged_options
    try:
        # curl_cffi's stubs leave Session.request's return type unannotated; pin it
        # so the rest of this module is fully typed.
        resp: cffi_requests.Response = session.request(  # pyright: ignore[reportUnknownMemberType]
            method=method,  # pyright: ignore[reportArgumentType]  # curl_cffi's HttpMethod literal is narrower than the HTTP method grammar it accepts at runtime
            url=url,
            headers=request_headers,
            data=body,
            timeout=timeout,
            proxies=proxies,  # pyright: ignore[reportArgumentType]  # curl_cffi's ProxySpec TypedDict stub rejects the runtime-accepted scheme-keyed dict
            allow_redirects=allow_redirects,
            stream=True,
            extra_fp=extra_fp,  # pyright: ignore[reportArgumentType]  # curl_cffi's ExtraFpDict stub keys are stricter than the documented runtime dict
        )
    finally:
        if resolve_entries:
            session.curl_options = prev_curl_options
    orig_close = resp.close
    session_released = False

    def custom_close() -> None:
        nonlocal session_released
        healthy = True
        try:
            orig_close()
        except Exception:
            healthy = False
            raise
        finally:
            if not session_released:
                release_session(ctx, session, healthy=healthy)
                session_released = True

    resp.close = custom_close
    return resp


def do_request(
    ctx: ProxyContext,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    allow_redirects: bool = False,
    resolve_ips: list[str] | None = None,
) -> cffi_requests.Response | None:
    """Issue a request via curl_cffi with TLS impersonation using ProxyContext.

    Transport-level failures are retried once on a fresh session for safe
    methods (GET/HEAD/OPTIONS): a pooled session can be left unusable by a
    raced prior close inside curl_cffi (libcurl error 43 under concurrent
    load), and the failed attempt never produced a response.
    """
    attempts = 2 if method.upper() in _RETRYABLE_METHODS else 1
    for attempt in range(attempts):
        session = get_session(ctx)
        try:
            return _issue_request(ctx, session, method, url, headers, body, allow_redirects, resolve_ips=resolve_ips)
        except Exception as e:
            logger.error(f"Upstream request failed for {ctx.show_identifying(url)}: {ctx.format_error(e)}")
            release_session(ctx, session, healthy=False)
            if attempt + 1 < attempts:
                logger.debug(f"Retrying {method} {ctx.show_identifying(url)} on a fresh session")
    return None
