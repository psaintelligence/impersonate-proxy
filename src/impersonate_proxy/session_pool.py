"""Upstream curl_cffi session management with AsyncSession (curl_multi) pooling."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import ipaddress
import logging
import queue
import threading
import urllib.parse
import warnings
from collections.abc import AsyncIterator, Iterator
from typing import Any, Protocol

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

# Safe methods retried once on transport-level failures: no bytes reached the
# application layer, and repeated execution is harmless.
_RETRYABLE_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# Per-task CURLOPT_RESOLVE override used during --block-private-ips requests so
# concurrent coroutines sharing one AsyncSession never clobber each other.
_RESOLVE_OPTIONS: contextvars.ContextVar[dict[CurlOpt, Any] | None] = contextvars.ContextVar(
    "impersonate_proxy_resolve_options", default=None
)

# Client Hints that curl_cffi injects by default; explicitly suppressed on plain
# http:// requests so high-entropy/CH headers stay HTTPS-only (matching real browsers).
_INSECURE_HTTP_SUPPRESS_HEADERS: tuple[str, ...] = (
    "Sec-CH-UA",
    "Sec-CH-UA-Mobile",
    "Sec-CH-UA-Platform",
)

# fingerprint-real deliberately overrides the HTTP/2 header order on top of an
# impersonation profile (extra_fp={"header_order": ...}), so curl_cffi's
# "Extra fingerprints were altered after impersonated version was set" notice
# is expected on every such request. Registered once at import: filter state is
# process-global, and per-call catch_warnings() blocks are not thread-safe.
warnings.filterwarnings("ignore", category=CurlCffiWarning, message="Extra fingerprints were altered")


class UpstreamResponse(Protocol):
    """Minimal synchronous response interface consumed by ``server.py``."""

    status_code: int
    headers: Any

    def iter_content(self) -> Iterator[bytes]: ...

    def close(self) -> None: ...


class _ImpersonateAsyncSession(cffi_requests.AsyncSession[Any]):
    """AsyncSession whose ``curl_options`` honors per-task ``_RESOLVE_OPTIONS`` overrides."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._base_curl_options: dict[CurlOpt, Any] = {}
        super().__init__(*args, **kwargs)

    @property
    def curl_options(self) -> dict[CurlOpt, Any]:
        override = _RESOLVE_OPTIONS.get()
        return override if override is not None else self._base_curl_options

    @curl_options.setter
    def curl_options(self, value: dict[CurlOpt, Any] | None) -> None:
        self._base_curl_options = dict(value or {})


async def _anext_chunk(ait: AsyncIterator[bytes]) -> bytes | None:
    """Return the next chunk from an async byte iterator, or ``None`` at EOF."""
    try:
        return await anext(ait)
    except StopAsyncIteration:
        return None


class _AsyncStreamResponse:
    """Adapts a streaming ``curl_cffi`` async response to ``UpstreamResponse``."""

    def __init__(self, ctx: ProxyContext, loop: asyncio.AbstractEventLoop, raw_resp: Any) -> None:
        self._ctx = ctx
        self._loop = loop
        self._raw_resp = raw_resp
        self._closed = False
        self._close_lock = threading.Lock()
        self.status_code: int = int(raw_resp.status_code)
        self.headers: Any = raw_resp.headers

    def iter_content(self) -> Iterator[bytes]:
        ait: AsyncIterator[bytes] = self._raw_resp.aiter_content()
        while True:
            chunk = asyncio.run_coroutine_threadsafe(_anext_chunk(ait), self._loop).result()
            if chunk is None:
                return
            yield chunk

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        try:
            if not self._loop.is_closed():
                asyncio.run_coroutine_threadsafe(self._raw_resp.aclose(), self._loop).result(timeout=10.0)
        finally:
            self._ctx.stats.record_session_released()


def _parse_dns_option(dns: str | None) -> tuple[list[str] | None, str | None]:
    """Split ProxyConfig.dns into ``(dns_servers, doh_url)`` for curl_cffi.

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


def _prepare_request_kwargs(
    ctx: ProxyContext,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    allow_redirects: bool,
    resolve_ips: list[str] | None = None,
) -> tuple[dict[str, Any], list[str] | None]:
    """Prepare ``AsyncSession.request`` keyword arguments and optional ``CURLOPT_RESOLVE`` pins."""
    is_https = url.lower().startswith("https://")
    if ctx.config.header_mode == "passthrough":
        fp = None
        out_headers = dict(headers)
    else:
        fp = fingerprint_for(ctx.config.impersonate) if ctx.config.fingerprint_real else None
        out_headers = cffi_defaults_headers(headers)
        if fp is not None:
            out_headers.update(fp.to_headers(secure_context=is_https))
    extra_fp = {"header_order": fp.header_order} if (is_https and fp is not None and fp.header_order) else None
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
        if not is_https:
            # Withhold Client Hints on insecure http:// requests to match browsers.
            for ch_name in _INSECURE_HTTP_SUPPRESS_HEADERS:
                request_headers[ch_name] = None
    proxies = (
        {"http": ctx.config.upstream_proxy, "https": ctx.config.upstream_proxy} if ctx.config.upstream_proxy else None
    )
    timeout = (ctx.config.connect_timeout, ctx.config.read_timeout)
    resolve_entries = (
        _build_resolve_entries(url, resolve_ips) if resolve_ips and not ctx.config.upstream_proxy else None
    )
    req_kwargs: dict[str, Any] = {
        "method": method,
        "url": url,
        "headers": request_headers,
        "data": body,
        "timeout": timeout,
        "proxies": proxies,
        "allow_redirects": allow_redirects,
        "stream": True,
        "extra_fp": extra_fp,
    }
    return req_kwargs, resolve_entries


class AsyncUpstreamPool:
    """Background ``asyncio`` loop hosting a shared ``curl_cffi.AsyncSession`` (``curl_multi``).

    Unlike synchronous ``Session.request(stream=True)`` — which duplicates the
    easy handle per request and prevents connection pooling — ``AsyncSession``
    reuses upstream TCP connections and HTTP/2 streams across concurrent
    requests while keeping cookies strictly isolated (``discard_cookies=True``).
    """

    def __init__(self, ctx: ProxyContext) -> None:
        self._ctx = ctx
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._closed = False
        self._close_lock = threading.Lock()
        self._session: _ImpersonateAsyncSession | None = None
        self._thread = threading.Thread(
            target=self._run_loop,
            name="impersonate-upstream-loop",
            daemon=True,
        )
        self._thread.start()
        self._ready.wait()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                with contextlib.suppress(Exception):
                    self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.close()

    async def _ensure_session(self) -> _ImpersonateAsyncSession:
        if self._session is None:
            dns_servers, doh_url = _parse_dns_option(self._ctx.config.dns)
            self._session = _ImpersonateAsyncSession(
                impersonate=self._ctx.config.impersonate,
                discard_cookies=True,
                trust_env=False,
                max_clients=max(1, self._ctx.session_pool_max),
                curl_share=self._ctx.get_curl_share(),
                dns=dns_servers,
                doh_url=doh_url,
            )
        return self._session

    async def _do_async_request(
        self,
        req_kwargs: dict[str, Any],
        resolve_entries: list[str] | None,
    ) -> Any:
        session = await self._ensure_session()
        if resolve_entries:
            token = _RESOLVE_OPTIONS.set({CurlOpt.RESOLVE: resolve_entries})
            try:
                return await session.request(**req_kwargs)
            finally:
                _RESOLVE_OPTIONS.reset(token)
        return await session.request(**req_kwargs)

    def request(
        self,
        req_kwargs: dict[str, Any],
        resolve_entries: list[str] | None = None,
    ) -> _AsyncStreamResponse:
        """Issue one streaming upstream request on the background event loop."""
        fut = asyncio.run_coroutine_threadsafe(
            self._do_async_request(req_kwargs, resolve_entries),
            self._loop,
        )
        raw_resp = fut.result()
        return _AsyncStreamResponse(self._ctx, self._loop, raw_resp)

    async def _close_session(self) -> None:
        if self._session is not None:
            session = self._session
            self._session = None
            await session.close()

    def close(self) -> None:
        """Close the underlying ``AsyncSession``, stop the event loop, and join its thread."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        if not self._loop.is_closed():
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(self._close_session(), self._loop).result(timeout=5.0)
            self._loop.call_soon_threadsafe(self._loop.stop)
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=3.0)


def get_async_pool(ctx: ProxyContext) -> AsyncUpstreamPool:
    """Return the context's lazily initialized ``AsyncUpstreamPool``."""
    with ctx._async_pool_lock:  # pyright: ignore[reportPrivateUsage]
        pool: AsyncUpstreamPool | None = ctx._async_pool  # pyright: ignore[reportPrivateUsage]
        if pool is None:
            pool = AsyncUpstreamPool(ctx)
            ctx._async_pool = pool  # pyright: ignore[reportPrivateUsage]
        return pool


def get_session(ctx: ProxyContext) -> cffi_requests.Session[Any]:
    """Legacy sync helper: get a reused curl_cffi session from ``ctx.session_pool``.

    Retained for backwards compatibility with direct callers; proxy request
    forwarding uses :class:`AsyncUpstreamPool` for true upstream keep-alive.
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
    """Legacy sync helper: return a session to ``ctx.session_pool`` or close it."""
    ctx.stats.record_session_released()
    if healthy:
        try:
            ctx.session_pool.put_nowait(session)
            return
        except queue.Full:
            pass
    with contextlib.suppress(Exception):
        session.close()


def _issue_request(
    ctx: ProxyContext,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    allow_redirects: bool,
    resolve_ips: list[str] | None = None,
) -> UpstreamResponse:
    """Issue one streaming request through the shared ``AsyncUpstreamPool``."""
    req_kwargs, resolve_entries = _prepare_request_kwargs(
        ctx,
        method,
        url,
        headers,
        body,
        allow_redirects,
        resolve_ips=resolve_ips,
    )
    ctx.stats.record_session_leased()
    try:
        return get_async_pool(ctx).request(req_kwargs, resolve_entries=resolve_entries)
    except Exception:
        ctx.stats.record_session_released()
        raise


def do_request(
    ctx: ProxyContext,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    allow_redirects: bool = False,
    resolve_ips: list[str] | None = None,
) -> UpstreamResponse | None:
    """Issue a request via curl_cffi with TLS impersonation and upstream keep-alive.

    Transport-level failures are retried once for safe methods
    (``GET``/``HEAD``/``OPTIONS``) when the failed attempt never produced a
    response.
    """
    attempts = 2 if method.upper() in _RETRYABLE_METHODS else 1
    for attempt in range(attempts):
        try:
            return _issue_request(ctx, method, url, headers, body, allow_redirects, resolve_ips=resolve_ips)
        except Exception as e:
            logger.error(f"Upstream request failed for {ctx.show_identifying(url)}: {ctx.format_error(e)}")
            if attempt + 1 < attempts:
                logger.debug(f"Retrying {method} {ctx.show_identifying(url)} on upstream pool")
    return None
