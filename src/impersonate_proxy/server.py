"""Proxy request handler and multithreaded HTTP server."""

import base64
import contextlib
import hmac
import http.client
import io
import ipaddress
import logging
import re
import select
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterable, Iterator, Mapping
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import IO, Any

from curl_cffi import CurlError

from impersonate_proxy.cert_manager import get_cert_for_host
from impersonate_proxy.context import ProxyContext
from impersonate_proxy.header_filter import sanitize_headers
from impersonate_proxy.session_pool import UpstreamResponse, do_request

CHUNK_SIZE: int = 65536
# Safety cap on requests served per CONNECT tunnel (not a browser-relevant limit;
# browsers reuse tunnels for tens of requests at most).
MAX_TUNNEL_REQUESTS: int = 1000
_MAX_HEADER_LINE_LENGTH: int = 8192
_MAX_HEADERS: int = 128
_MAX_TRAILERS: int = 64
_HTTP_TOKEN_RE: re.Pattern[str] = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_VERSION_RE: re.Pattern[str] = re.compile(r"^HTTP/[0-9]+\.[0-9]+$", re.IGNORECASE)
_CHUNK_SIZE_RE: re.Pattern[bytes] = re.compile(rb"^[0-9A-Fa-f]+$")
_HOSTNAME_LABEL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FORBIDDEN_CONNECT_HOST_CHARS: frozenset[str] = frozenset(" \t\r\n@/?#\\[]%;,")
# Hop-by-hop headers are consumed by the connection itself and must never be
# forwarded upstream (shared by the MITM and plain-HTTP paths).
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "host",
        "proxy-connection",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "proxy-authorization",
        "proxy-authenticate",
    }
)
# Response headers owned by the proxy's own HTTP framing (shared by MITM and plain-HTTP).
_SKIP_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {"transfer-encoding", "content-encoding", "content-length", "connection", "keep-alive"}
)
logger: logging.Logger = logging.getLogger("impersonate-proxy")


class _BodyTooLargeError(Exception):
    """Raised when a client request body exceeds ProxyConfig.max_body_size."""


def _host_matches_list(host: str, entries: tuple[str, ...]) -> bool:
    """Return True when host matches an entry by exact match or ``.suffix``."""
    host = host.lower().rstrip(".")
    for entry in entries:
        entry = entry.lower().rstrip(".")
        if entry and (host == entry or host.endswith(f".{entry}")):
            return True
    return False


def is_host_blocked(ctx: ProxyContext, host: str) -> bool:
    """Return True when host matches a ProxyConfig.block_hosts entry.

    Matching is case-insensitive and supports exact entries plus suffix
    matching: an entry ``example.com`` blocks both ``example.com`` and any
    ``*.example.com`` subdomain, but not ``notexample.com``.
    """
    return _host_matches_list(host, ctx.config.block_hosts)


def is_host_raw_tunnel(ctx: ProxyContext, host: str) -> bool:
    """Return True when host matches a ProxyConfig.raw_tunnel_hosts entry."""
    return _host_matches_list(host, ctx.config.raw_tunnel_hosts)


def _is_valid_connect_host(host: str, *, bracketed: bool) -> bool:
    """Strictly validate a CONNECT authority host (RFC 9110 §9.3.6).

    Rejects userinfo (``@``), path/query/fragment delimiters (``/``, ``?``, ``#``),
    whitespace, control characters, IPv6 zone IDs, malformed IP literals, and
    shorthand/octal/decimal numeric hostnames so crafted authorities such as
    ``x@internal.corp`` can never bypass ``--block-host``, ``--raw-tunnel-host``,
    or ``--block-private-ips``.
    """
    if not host or len(host) > 253:
        return False
    for ch in host:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F or ch in _FORBIDDEN_CONNECT_HOST_CHARS:
            return False
    if bracketed:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return isinstance(addr, ipaddress.IPv6Address)
    if ":" in host:
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        pass
    fqdn = host[:-1] if host.endswith(".") else host
    if not fqdn or fqdn.endswith(".") or len(fqdn) > 253:
        return False
    labels = fqdn.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False
    # Reject all-numeric final labels (blocks shorthand/decimal/octal IPv4 forms like 127.1 or 2130706433).
    return not labels[-1].isdigit()


def _is_private_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True when addr is non-global (loopback, RFC1918, link-local, CGNAT, ULA, multicast)."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (not addr.is_global) or addr.is_multicast


def resolve_and_validate_target(ctx: ProxyContext, host: str) -> list[str] | None:
    """Resolve ``host`` once and verify every returned IP is globally routable.

    Returns the deduplicated list of validated public IP strings on success, or
    ``None`` when any address is private/non-global or resolution fails
    (fail-closed). Callers must pin the returned IPs on the outgoing connection
    (``CURLOPT_RESOLVE`` or direct socket connect) to prevent DNS rebinding
    TOCTOU and custom ``--dns`` / DoH split-horizon bypasses.
    """
    del ctx
    clean = host.strip("[]").rstrip(".")
    if not clean:
        return None
    try:
        addr = ipaddress.ip_address(clean)
        return None if _is_private_ip(addr) else [str(addr)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    except OSError:
        # Fail closed when --block-private-ips is enabled and DNS resolution fails
        # (prevents split-horizon / custom --dns bypasses when the OS resolver fails).
        return None
    validated: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        try:
            addr = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            continue
        if _is_private_ip(addr):
            return None
        ip_str = str(addr)
        if ip_str not in seen:
            seen.add(ip_str)
            validated.append(ip_str)
    return validated or None


def is_target_private(ctx: ProxyContext, host: str) -> bool:
    """Return True when ``--block-private-ips`` is active and host is/resolves to a private IP."""
    if not ctx.config.block_private_ips:
        return False
    return resolve_and_validate_target(ctx, host) is None


def is_client_allowed(ctx: ProxyContext, client_ip: str) -> bool:
    """Return True when client_ip passes ProxyConfig.allow_from (empty allows all).

    Entries may be a bare IP — matched via the same /24 (IPv4) or /64 (IPv6)
    auto-netblock used for logging — or an explicit CIDR netblock matched via
    :mod:`ipaddress`. An unverifiable client IP is denied while an allowlist is
    active.
    """
    allow_from = ctx.config.allow_from
    if not allow_from:
        return True
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    for entry in allow_from:
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif get_client_netblock(str(addr)) == get_client_netblock(entry):
                return True
        except ValueError:
            continue
    return False


def proxy_auth_ok(ctx: ProxyContext, auth_header: str | None) -> bool:
    """Return True when the client's Proxy-Authorization header is acceptable.

    Accepts credentials from ``ProxyConfig.proxy_auth`` and/or
    ``ProxyConfig.proxy_auth_users`` (loaded from ``--proxy-auth-file``). Every
    configured ``Basic`` token is compared in constant time without short-circuit
    early returns. When no credentials are configured, every request passes.
    """
    candidates: list[str] = []
    if ctx.config.proxy_auth:
        candidates.append(ctx.config.proxy_auth)
    candidates.extend(entry for entry in ctx.config.proxy_auth_users if entry)
    if not candidates:
        return True
    scheme, _, token = (auth_header or "").partition(" ")
    if scheme.strip().lower() != "basic":
        return False
    presented = token.strip()
    matched = False
    for creds in candidates:
        expected = base64.b64encode(creds.encode()).decode()
        if hmac.compare_digest(presented, expected):
            matched = True
    return matched


def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive lookup on a raw-cased header dict."""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return None


def _collect_headers(pairs: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Fold ``(name, value)`` header pairs into a dict, combining duplicates case-insensitively.

    Preserves the first-seen casing of each header name. Repeated ``Cookie``
    headers are joined with ``; `` (RFC 6265); all other repeated headers are
    joined with ``, `` (RFC 9110).
    """
    out: dict[str, str] = {}
    canonical: dict[str, str] = {}
    for raw_k, raw_v in pairs:
        k = raw_k.strip()
        v = raw_v.strip()
        kl = k.lower()
        if kl in canonical:
            key = canonical[kl]
            sep = "; " if kl == "cookie" else ", "
            out[key] = f"{out[key]}{sep}{v}"
        else:
            canonical[kl] = k
            out[k] = v
    return out


def _strip_hop_by_hop_headers(headers: Mapping[str, str], *, strip_expect_100: bool = False) -> dict[str, str]:
    """Strip static hop-by-hop headers plus any header names listed in ``Connection`` (RFC 9110 §7.6.1)."""
    drop = set(_HOP_BY_HOP_HEADERS)
    conn_val = _get_header_ci(headers, "connection")
    if conn_val:
        for tok in conn_val.split(","):
            name = tok.strip().lower()
            if name:
                drop.add(name)
    out: dict[str, str] = {}
    for k, v in headers.items():
        kl = k.lower()
        if kl in drop:
            continue
        if strip_expect_100 and kl == "expect" and v.strip().lower() == "100-continue":
            continue
        out[k] = v
    return out


def _response_skip_headers(raw_resp_headers: list[tuple[str, str | None]]) -> set[str]:
    """Return lowercase header names to skip when forwarding an upstream response."""
    skip = set(_SKIP_RESPONSE_HEADERS)
    for k, v in raw_resp_headers:
        if k.lower() == "connection" and v:
            for tok in v.split(","):
                name = tok.strip().lower()
                if name:
                    skip.add(name)
    return skip


def _sanitize_response_header(key: str, val: str | None) -> tuple[str, str] | None:
    """Validate an upstream response header key/value against CRLF/control-char injection.

    Returns ``(key, value)`` when safe to write on an HTTP/1.1 wire stream, or
    ``None`` if the header name or value contains CR/LF/NUL or invalid token
    characters (preventing HTTP response splitting on persistent tunnels).
    """
    if not key or ":" in key or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in key):
        logger.warning("Dropping malformed upstream response header name")
        return None
    v = val or ""
    if "\r" in v or "\n" in v or "\x00" in v:
        logger.warning("Dropping upstream response header %r containing CR/LF/NUL", key)
        return None
    return key, v


def _expects_100_continue(headers: Mapping[str, str], version: str) -> bool:
    """Return True when an HTTP/1.1+ client sent ``Expect: 100-continue``."""
    if version.upper() < "HTTP/1.1":
        return False
    expect = _get_header_ci(headers, "expect")
    return bool(expect and "100-continue" in expect.lower())


def _is_bodyless_response(method: str, status_code: int) -> bool:
    """Return True when RFC 9112 forbids a message body on this response."""
    return method.upper() == "HEAD" or (100 <= status_code < 200) or status_code in (204, 304)


def _read_request_body(
    rfile: IO[bytes] | io.BufferedIOBase,
    headers: Mapping[str, str],
    max_size: int,
    *,
    on_continue: Callable[[], None] | None = None,
) -> bytes | None:
    """Read a client request body honoring ``max_size`` (chunked or Content-Length).

    Rejects simultaneous ``Transfer-Encoding`` and ``Content-Length`` with
    ``ValueError`` (RFC 9112 §6.3 anti-smuggling), invalid/negative
    ``Content-Length`` with ``ValueError``, and bodies above ``max_size`` with
    ``_BodyTooLargeError``. When ``on_continue`` is provided and framing checks
    pass for a request with a body, ``on_continue`` is invoked immediately
    before reading from ``rfile`` (used to emit ``100 Continue``).
    """
    te = _get_header_ci(headers, "transfer-encoding")
    cl = _get_header_ci(headers, "content-length")
    if te and cl:
        raise ValueError("conflicting Transfer-Encoding and Content-Length headers")
    if te:
        te_tokens = [t.strip().lower() for t in te.split(",") if t.strip()]
        if te_tokens != ["chunked"]:
            raise ValueError(f"unsupported Transfer-Encoding: {te[:64]}")
        if on_continue is not None:
            on_continue()
        chunks: list[bytes] = []
        total = 0
        while True:
            size_line = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)
            if not size_line:
                raise ConnectionError("client closed during chunked body")
            if len(size_line) > _MAX_HEADER_LINE_LENGTH and not size_line.endswith(b"\n"):
                raise ValueError("chunk size line too long")
            raw_size = size_line.split(b";", 1)[0].strip()
            if not _CHUNK_SIZE_RE.match(raw_size):
                raise ValueError("malformed chunked body")
            size = int(raw_size, 16)
            if size == 0:
                trailer_count = 0
                while True:  # consume optional trailers up to the blank line
                    trailer = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)
                    if trailer in (b"\r\n", b"\n", b""):
                        break
                    if len(trailer) > _MAX_HEADER_LINE_LENGTH and not trailer.endswith(b"\n"):
                        raise ValueError("chunked trailer line too long")
                    trailer_count += 1
                    if trailer_count > _MAX_TRAILERS:
                        raise ValueError("too many chunked trailers")
                return b"".join(chunks)
            total += size
            if total > max_size:
                raise _BodyTooLargeError
            data = rfile.read(size)
            if len(data) < size:
                raise ConnectionError("client closed during chunked body")
            chunks.append(data)
            term = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)  # CRLF after each chunk's data
            if not term:
                raise ConnectionError("client closed during chunked body")
            if term not in (b"\r\n", b"\n"):
                raise ValueError("malformed chunk terminator")

    if not cl:
        return None
    cl_stripped = cl.strip()
    if not (cl_stripped.isascii() and cl_stripped.isdigit()):
        raise ValueError(f"invalid Content-Length: {cl[:64]}")
    length = int(cl_stripped)
    if length > max_size:
        raise _BodyTooLargeError
    if length > 0 and on_continue is not None:
        on_continue()
    body = rfile.read(length)
    if len(body) < length:
        raise ConnectionError("client closed during body read")
    return body


def _wants_keep_alive(headers: dict[str, str], version: str) -> bool:
    """Return whether the client expects the connection to persist after this request.

    HTTP/1.1 is persistent by default unless ``Connection: close`` is sent;
    HTTP/1.0 requires an explicit keep-alive token on ``Connection`` or
    ``Proxy-Connection``.
    """
    tokens: set[str] = set()
    for name in ("connection", "proxy-connection"):
        val = _get_header_ci(headers, name) or ""
        tokens.update(t.strip().lower() for t in val.split(",") if t.strip())
    if version.upper() >= "HTTP/1.1":
        return "close" not in tokens
    return "keep-alive" in tokens


def _iter_content_bytes(resp: UpstreamResponse) -> Iterator[bytes]:
    """Return an upstream response's body as an iterator of byte chunks."""
    return resp.iter_content()


def _iter_response_headers(resp: UpstreamResponse) -> list[tuple[str, str | None]]:
    """Return all upstream response headers, preserving repeated keys like Set-Cookie.

    ``curl_cffi``'s ``Headers.items()`` comma-joins repeated headers (which
    corrupts multiple ``Set-Cookie`` headers per RFC 6265), whereas
    ``multi_items()`` preserves every wire header individually. Falls back to
    ``items()`` for dict-backed test doubles.
    """
    headers = resp.headers
    if hasattr(headers, "multi_items"):
        return headers.multi_items()
    return list(headers.items())


def _is_loopback_client(client_ip: str) -> bool:
    """Return True when client_ip is a loopback address (IPv4, IPv6, or IPv4-mapped)."""
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def get_client_netblock(ip_str: str) -> str:
    """Return the /24 netblock for IPv4 or /64 netblock for IPv6."""
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.version == 4:
            return str(ipaddress.ip_network(f"{ip_str}/24", strict=False))
        else:
            return str(ipaddress.ip_network(f"{ip_str}/64", strict=False))
    except Exception:
        return ip_str


def _open_raw_tunnel_upstream(
    ctx: ProxyContext,
    host: str,
    port: int,
    *,
    resolved_ips: list[str] | None = None,
) -> socket.socket:
    """Open the upstream TCP socket for a raw tunnel, honoring ``upstream_proxy``.

    When ``upstream_proxy`` is configured, tunnels via HTTP ``CONNECT`` through
    that proxy (``http://`` or ``https://``). Unsupported schemes (e.g. SOCKS)
    raise ``ValueError`` rather than falling back to a direct connection.
    When ``resolved_ips`` is supplied (e.g. from ``--block-private-ips``),
    direct connections connect to a validated IP directly rather than
    re-resolving ``host`` (preventing DNS rebinding TOCTOU).
    """
    upstream_proxy = ctx.config.upstream_proxy
    if not upstream_proxy:
        if resolved_ips:
            last_err: OSError | None = None
            for ip in resolved_ips:
                try:
                    return socket.create_connection((ip, port), timeout=ctx.config.connect_timeout)
                except OSError as e:
                    last_err = e
            assert last_err is not None
            raise last_err
        return socket.create_connection((host, port), timeout=ctx.config.connect_timeout)

    parsed = urllib.parse.urlparse(upstream_proxy)
    scheme = (parsed.scheme or "").lower()
    proxy_host = parsed.hostname
    if scheme not in ("http", "https") or not proxy_host:
        raise ValueError(
            f"Unsupported upstream proxy scheme {scheme!r} for raw tunnel "
            "(only http:// and https:// CONNECT proxies are supported; refusing direct connection)"
        )
    proxy_port = parsed.port or (443 if scheme == "https" else 80)

    sock: socket.socket = socket.create_connection((proxy_host, proxy_port), timeout=ctx.config.connect_timeout)
    try:
        if scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=proxy_host)
        authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        lines = [f"CONNECT {authority} HTTP/1.1", f"Host: {authority}"]
        if parsed.username is not None:
            user = urllib.parse.unquote(parsed.username)
            password = urllib.parse.unquote(parsed.password or "")
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            lines.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))

        # buffering=0 avoids reading past the CONNECT response headers into tunnel payload bytes.
        with sock.makefile("rb", buffering=0) as rfile:
            status_line = rfile.readline(8193)
            if not status_line:
                raise OSError("Upstream proxy closed connection during CONNECT")
            parts = status_line.decode("latin-1").strip().split(" ", 2)
            if len(parts) < 2 or parts[1] != "200":
                detail = status_line.decode("latin-1", errors="replace").strip()
                raise OSError(f"Upstream proxy rejected CONNECT: {detail}")
            header_count = 0
            while True:
                hline = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)
                if hline in (b"\r\n", b"\n", b""):
                    break
                if len(hline) > _MAX_HEADER_LINE_LENGTH and not hline.endswith(b"\n"):
                    raise OSError("Upstream proxy CONNECT response header line too long")
                header_count += 1
                if header_count > _MAX_HEADERS:
                    raise OSError("Upstream proxy returned too many CONNECT response headers")
        return sock
    except Exception:
        with contextlib.suppress(Exception):
            sock.close()
        raise


def raw_tunnel(
    ctx: ProxyContext,
    client_sock: socket.socket,
    host: str,
    port: int,
    upstream: socket.socket | None = None,
) -> None:
    """Relay bytes between client and upstream without inspection."""
    if upstream is None:
        logger.info(f"Establishing raw tunnel to: {ctx.show_identifying(f'{host}:{port}')}")
        try:
            upstream = _open_raw_tunnel_upstream(ctx, host, port)
        except Exception as e:
            logger.error(
                f"Raw tunnel connect failed for {ctx.show_identifying(f'{host}:{port}')}: {ctx.format_error(e)}"
            )
            return
    ctx.stats.record_request("raw_tunnel")
    active_readers: list[socket.socket] = [client_sock, upstream]
    try:
        while active_readers:
            if upstream in active_readers and isinstance(upstream, ssl.SSLSocket) and upstream.pending() > 0:
                readable: list[socket.socket] = [upstream]
            else:
                readable, _, _ = select.select(active_readers, [], [], ctx.config.tunnel_idle_timeout)
            if not readable:
                logger.debug("Raw tunnel idle timeout reached; closing tunnel")
                break
            for sock in readable:
                peer = upstream if sock is client_sock else client_sock
                data = sock.recv(CHUNK_SIZE)
                if not data:
                    active_readers.remove(sock)
                    # Propagate TCP half-close so the peer can finish sending its response.
                    with contextlib.suppress(OSError):
                        peer.shutdown(socket.SHUT_WR)
                    continue
                peer.sendall(data)
    except Exception as e:
        logger.debug(f"Raw tunnel ended: {type(e).__name__}: {e}")
    finally:
        with contextlib.suppress(Exception):
            upstream.shutdown(socket.SHUT_RDWR)
        upstream.close()


class ProxyRequestHandler(BaseHTTPRequestHandler):
    """HTTP/HTTPS proxy request handler using a ProxyContext."""

    protocol_version = "HTTP/1.1"
    ctx: ProxyContext

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.ctx.config.tunnel_idle_timeout)

    def log_message(self, format: str, *args: object) -> None:
        pass

    def handle_expect_100(self) -> bool:
        """Defer ``100 Continue`` to ``_proxy()`` so auth, allowlist, and body-size checks run first."""
        return True

    def _reject_client(self, code: int, reason: str) -> None:
        """Send an error response to the client, close the connection, and record it."""
        self.ctx.stats.record_status(code)
        if code == 407:
            self.send_response(code, reason)
            self.send_header("Proxy-Authenticate", 'Basic realm="impersonate-proxy"')
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_error(code, reason)
        self.close_connection = True

    def do_CONNECT(self) -> None:
        client_ip = self.client_address[0]

        if not is_client_allowed(self.ctx, client_ip):
            logger.warning(f"CONNECT from disallowed client: {get_client_netblock(client_ip)}")
            self._reject_client(403, "Forbidden client")
            return
        if not proxy_auth_ok(self.ctx, self.headers.get("Proxy-Authorization")):
            logger.warning(f"CONNECT with missing/invalid proxy auth from {get_client_netblock(client_ip)}")
            self._reject_client(407, "Proxy Authentication Required")
            return

        raw_target = self.path
        bracketed = raw_target.startswith("[")
        if bracketed:
            host_part, sep, rest = raw_target[1:].partition("]")
            if not sep or not host_part or (rest and not rest.startswith(":")):
                logger.warning(f"CONNECT bad host:port: {self.ctx.show_identifying(raw_target[:120])}")
                self._reject_client(400, "Bad host:port")
                return
            host = host_part
            port_str = rest[1:] if rest.startswith(":") else ""
        else:
            host, sep, port_str = raw_target.rpartition(":")
            if not sep or not host or ":" in host:
                logger.warning(f"CONNECT bad host:port: {self.ctx.show_identifying(raw_target[:120])}")
                self._reject_client(400, "Bad host:port")
                return
        if not _is_valid_connect_host(host, bracketed=bracketed):
            logger.warning(f"CONNECT invalid authority host: {self.ctx.show_identifying(raw_target[:120])}")
            self._reject_client(400, "Bad host:port")
            return
        try:
            port = int(port_str) if port_str else 443
        except ValueError:
            logger.warning(f"CONNECT bad host:port: {self.ctx.show_identifying(raw_target[:120])}")
            self._reject_client(400, "Bad host:port")
            return
        if not (1 <= port <= 65535):
            logger.warning(f"CONNECT out-of-range port: {self.ctx.show_identifying(raw_target[:120])}")
            self._reject_client(400, "Bad host:port")
            return

        if is_host_blocked(self.ctx, host):
            logger.warning(f"CONNECT to blocked host: {self.ctx.show_identifying(host)}")
            self._reject_client(403, "Forbidden host")
            return
        resolved_ips: list[str] | None = None
        if self.ctx.config.block_private_ips:
            resolved_ips = resolve_and_validate_target(self.ctx, host)
            if resolved_ips is None:
                logger.warning(f"CONNECT to private target blocked: {self.ctx.show_identifying(host)}")
                self._reject_client(403, "Forbidden private target")
                return

        netblock = get_client_netblock(client_ip)
        if not self.ctx.config.quiet:
            logger.info(f"CONNECT request from {netblock} to {self.ctx.show_identifying(host)}")

        if is_host_raw_tunnel(self.ctx, host):
            if not self.ctx.config.quiet:
                logger.info(f"CONNECT {self.ctx.show_identifying(f'{host}:{port}')} (raw tunnel, raw-tunnel-host)")
            try:
                upstream = _open_raw_tunnel_upstream(self.ctx, host, port, resolved_ips=resolved_ips)
            except Exception as e:
                logger.error(
                    f"Raw tunnel connect failed for {self.ctx.show_identifying(f'{host}:{port}')}: {self.ctx.format_error(e)}"
                )
                self.ctx.stats.record_upstream_failure()
                self._reject_client(502, "Bad Gateway")
                return
            self.send_response(200, "Connection established")
            self.end_headers()
            raw_tunnel(self.ctx, self.connection, host, port, upstream=upstream)
            self.close_connection = True
            return

        if self.ctx.ca_key is None:
            logger.error(f"CONNECT refused for {self.ctx.show_identifying(f'{host}:{port}')}: MITM CA not initialized")
            self._reject_client(503, "MITM CA not initialized")
            return

        self.send_response(200, "Connection established")
        self.end_headers()

        try:
            ssl_ctx = get_cert_for_host(self.ctx, host)
            client_tls = ssl_ctx.wrap_socket(self.connection, server_side=True)
        except Exception as e:
            logger.error(f"MITM TLS wrap error for {self.ctx.show_identifying(host)}: {self.ctx.format_error(e)}")
            self.close_connection = True
            return

        rfile = wfile = None
        try:
            rfile = client_tls.makefile("rb")
            wfile = client_tls.makefile("wb")
            # Keep-alive idle cap: a persistent client may idle between requests;
            # drop the tunnel when the next request does not arrive in time.
            client_tls.settimeout(self.ctx.config.tunnel_idle_timeout)

            for requests_left in range(MAX_TUNNEL_REQUESTS, 0, -1):
                try:
                    parsed = self._parse_mitm_request(rfile, wfile)
                except _BodyTooLargeError:
                    logger.warning("CONNECT-MITM: request body exceeds max_body_size; sending 413")
                    self._write_mitm_error(wfile, 413, "Payload Too Large")
                    break
                except ValueError as e:
                    logger.warning(f"CONNECT-MITM: malformed request ({e}); sending 400")
                    self._write_mitm_error(wfile, 400, "Bad Request")
                    break
                if parsed is None:
                    break
                method, path, version, headers, body = parsed

                authority = f"[{host}]" if ":" in host else host
                url = f"https://{authority}{path}" if port == 443 else f"https://{authority}:{port}{path}"
                fwd_headers = _strip_hop_by_hop_headers(headers, strip_expect_100=True)
                keep_alive = _wants_keep_alive(headers, version) and requests_left > 1

                status = self._forward_mitm_request(
                    method, url, fwd_headers, body, wfile, keep_alive, resolved_ips=resolved_ips
                )
                if status is None or not keep_alive:
                    break

        except Exception as e:
            err_msg = str(e)
            # curl 56/18 mid-stream = the upstream reset or closed the transfer
            # after response headers were already forwarded; unreplayable here.
            # Log as a clear warning rather than a handler-crash error.
            if isinstance(e, CurlError) and e.code in (56, 18):
                logger.warning(f"MITM upstream reset mid-response: {self.ctx.format_error(e)}")
            elif isinstance(e, (TimeoutError, BrokenPipeError, ConnectionResetError)) or "curl: (23)" in err_msg:
                logger.debug(f"MITM tunnel closed: {self.ctx.format_error(e)}")
            else:
                logger.error(f"MITM handler error: {self.ctx.format_error(e)}")
        finally:
            if rfile:
                with contextlib.suppress(Exception):
                    rfile.close()
            if wfile:
                with contextlib.suppress(Exception):
                    wfile.close()
            with contextlib.suppress(Exception):
                client_tls.shutdown(socket.SHUT_RDWR)
            client_tls.close()

        self.close_connection = True

    def _parse_mitm_request(
        self, rfile: IO[bytes], wfile: IO[bytes] | None = None
    ) -> tuple[str, str, str, dict[str, str], bytes | None] | None:
        """Read one request from the decrypted client stream.

        Returns ``(method, path, version, headers, body)`` or ``None`` when the
        client closed the connection or sent an empty line. Raises
        ``_BodyTooLargeError`` when the body exceeds ``max_body_size`` and
        ``ValueError`` for malformed framing (invalid/negative Content-Length,
        malformed chunked encoding); the caller must answer inside the tunnel
        before closing it.
        """
        req_line = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)
        if not req_line or req_line.strip() == b"":
            return None
        if len(req_line) > _MAX_HEADER_LINE_LENGTH and not req_line.endswith(b"\n"):
            raise ValueError("request line too long")

        parts = req_line.decode("latin-1").strip().split(" ", 2)
        if len(parts) < 2:
            raise ValueError("malformed request line")
        method = parts[0]
        path = parts[1]
        version = parts[2] if len(parts) > 2 else "HTTP/1.0"
        if not _HTTP_TOKEN_RE.match(method):
            raise ValueError("invalid HTTP method")
        if not _HTTP_VERSION_RE.match(version):
            raise ValueError("invalid HTTP version")
        if not (path.startswith("/") or (path == "*" and method.upper() == "OPTIONS")):
            raise ValueError(f"invalid request target: {path[:64]}")

        raw_pairs: list[tuple[str, str]] = []
        while True:
            hline = rfile.readline(_MAX_HEADER_LINE_LENGTH + 1)
            if hline in (b"\r\n", b"\n", b""):
                break
            if len(hline) > _MAX_HEADER_LINE_LENGTH and not hline.endswith(b"\n"):
                raise ValueError("header line too long")
            if b":" not in hline:
                raise ValueError("malformed header line")
            if len(raw_pairs) >= _MAX_HEADERS:
                raise ValueError("too many headers")
            k, v = hline.decode("latin-1").split(":", 1)
            if not _HTTP_TOKEN_RE.match(k):
                raise ValueError("malformed header name")
            raw_pairs.append((k, v))

        headers = _collect_headers(raw_pairs)
        on_continue: Callable[[], None] | None = None
        if wfile is not None and _expects_100_continue(headers, version):

            def _send_100() -> None:
                wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                wfile.flush()

            on_continue = _send_100
        body = _read_request_body(rfile, headers, self.ctx.config.max_body_size, on_continue=on_continue)
        return method, path, version, headers, body

    def _write_mitm_error(self, wfile: IO[bytes], code: int, reason: str) -> None:
        """Write a minimal error response inside the decrypted tunnel (closes the tunnel)."""
        self.ctx.stats.record_status(code)
        wfile.write(f"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())
        wfile.flush()

    def _write_mitm_response(self, wfile: IO[bytes], method: str, resp: UpstreamResponse, keep_alive: bool) -> None:
        """Write an upstream response to the MITM client (bodyless or chunked HTTP/1.1)."""
        status_code = resp.status_code
        reason = http.client.responses.get(status_code, "Unknown")
        wfile.write(f"HTTP/1.1 {status_code} {reason}\r\n".encode())
        raw_resp_headers = _iter_response_headers(resp)
        skip_headers = _response_skip_headers(raw_resp_headers)
        for k, v in raw_resp_headers:
            if k.lower() in skip_headers:
                continue
            sanitized = _sanitize_response_header(k, v)
            if sanitized is None:
                continue
            sk, sv = sanitized
            wfile.write(f"{sk}: {sv}\r\n".encode("latin-1", errors="replace"))
        if _is_bodyless_response(method, status_code):
            if method.upper() == "HEAD" or status_code == 304:
                has_content_encoding = any(k.lower() == "content-encoding" and v for k, v in raw_resp_headers)
                if not has_content_encoding:
                    cl = next((v for k, v in raw_resp_headers if k.lower() == "content-length" and v), None)
                    if cl:
                        cl_clean = cl.strip()
                        if cl_clean.isascii() and cl_clean.isdigit():
                            wfile.write(f"Content-Length: {cl_clean}\r\n".encode())
            wfile.write(b"Connection: keep-alive\r\n" if keep_alive else b"Connection: close\r\n")
            wfile.write(b"\r\n")
            wfile.flush()
            return
        wfile.write(b"Transfer-Encoding: chunked\r\n")
        wfile.write(b"Connection: keep-alive\r\n" if keep_alive else b"Connection: close\r\n")
        wfile.write(b"\r\n")
        for chunk in _iter_content_bytes(resp):
            if chunk:
                wfile.write(f"{len(chunk):x}\r\n".encode())
                wfile.write(chunk)
                wfile.write(b"\r\n")
        wfile.write(b"0\r\n\r\n")
        wfile.flush()

    def _forward_mitm_request(
        self,
        method: str,
        url: str,
        fwd_headers: dict[str, str],
        body: bytes | None,
        wfile: IO[bytes],
        keep_alive: bool,
        *,
        resolved_ips: list[str] | None = None,
    ) -> int | None:
        """Forward one decrypted request upstream and stream the response back.

        Returns the upstream status code, or ``None`` when the upstream request
        failed (a 502 has already been written to the client).
        """
        logger.debug(
            f"CONNECT-MITM proxying request: {method} {self.ctx.show_identifying(url)} "
            f"(headers={sanitize_headers(fwd_headers)})"
        )
        self.ctx.stats.record_request("mitm")
        started = time.monotonic()
        r = (
            do_request(self.ctx, method, url, fwd_headers, body, allow_redirects=False, resolve_ips=resolved_ips)
            if resolved_ips is not None
            else do_request(self.ctx, method, url, fwd_headers, body, allow_redirects=False)
        )
        if r is None:
            self.ctx.stats.record_request_duration(time.monotonic() - started)
            self.ctx.stats.record_upstream_failure()
            self.ctx.stats.record_status(502)
            wfile.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            wfile.flush()
            return None
        try:
            self.ctx.stats.record_status(r.status_code)
            self._write_mitm_response(wfile, method, r, keep_alive)
            if (r.status_code >= 400 or self.ctx.config.debug) and not self.ctx.config.quiet:
                logger.info(f"CONNECT-MITM {method} {self.ctx.show_identifying(url)} -> {r.status_code}")
            return r.status_code
        finally:
            self.ctx.stats.record_request_duration(time.monotonic() - started)
            r.close()

    def _is_local_healthcheck_client(self, client_ip: str) -> bool:
        """Return True when client_ip is local to this host (loopback or the bound interface IP)."""
        if _is_loopback_client(client_ip):
            return True
        if isinstance(self.server, ThreadingHTTPServer):
            bind_host = self.server.bind_host
            return bind_host not in ("", "0.0.0.0", "::") and client_ip == bind_host
        return False

    def _proxy(self) -> None:
        client_ip = self.client_address[0]
        if self.path == "/healthz" and self.command in ("GET", "HEAD") and self._is_local_healthcheck_client(client_ip):
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command == "GET":
                self.wfile.write(body)
            self.wfile.flush()
            self.close_connection = True
            return

        netblock = get_client_netblock(client_ip)
        if not is_client_allowed(self.ctx, client_ip):
            logger.warning(f"HTTP Proxy request from disallowed client: {netblock}")
            self._reject_client(403, "Forbidden client")
            return
        if not proxy_auth_ok(self.ctx, self.headers.get("Proxy-Authorization")):
            logger.warning(f"HTTP Proxy request with missing/invalid proxy auth from {netblock}")
            self._reject_client(407, "Proxy Authentication Required")
            return

        url = self.path
        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or url[: len(scheme) + 3].lower() != f"{scheme}://" or not parsed.hostname:
            logger.warning(f"HTTP Proxy bad request: {self.ctx.show_identifying(url)}")
            self._reject_client(400, "Absolute URL required")
            return
        if not url.startswith(f"{scheme}://"):
            url = f"{scheme}{url[len(scheme) :]}"

        host = parsed.hostname
        if any(ord(c) < 0x20 or ord(c) >= 0x7F or c == "\\" for c in parsed.netloc):
            logger.warning(f"HTTP Proxy invalid authority: {self.ctx.show_identifying(url)}")
            self._reject_client(400, "Bad Request")
            return
        try:
            port = parsed.port
        except ValueError:
            logger.warning(f"HTTP Proxy invalid port: {self.ctx.show_identifying(url)}")
            self._reject_client(400, "Bad Request")
            return
        if port is not None and not (1 <= port <= 65535):
            logger.warning(f"HTTP Proxy out-of-range port: {self.ctx.show_identifying(url)}")
            self._reject_client(400, "Bad Request")
            return
        host_port_part = parsed.netloc.rpartition("@")[2]
        bracketed = host_port_part.startswith("[")
        if not _is_valid_connect_host(host, bracketed=bracketed):
            logger.warning(f"HTTP Proxy invalid host: {self.ctx.show_identifying(url)}")
            self._reject_client(400, "Bad Request")
            return
        if is_host_blocked(self.ctx, host):
            logger.warning(f"HTTP Proxy request to blocked host: {self.ctx.show_identifying(host)}")
            self._reject_client(403, "Forbidden host")
            return
        resolved_ips: list[str] | None = None
        if self.ctx.config.block_private_ips:
            resolved_ips = resolve_and_validate_target(self.ctx, host)
            if resolved_ips is None:
                logger.warning(f"HTTP Proxy request to private target blocked: {self.ctx.show_identifying(host)}")
                self._reject_client(403, "Forbidden private target")
                return
        if not self.ctx.config.quiet:
            logger.info(f"{self.command} request from {netblock} to {self.ctx.show_identifying(host)}")

        raw_headers = _collect_headers(self.headers.items())
        on_continue: Callable[[], None] | None = None
        if _expects_100_continue(raw_headers, self.request_version):

            def _send_http_100() -> None:
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                self.wfile.flush()

            on_continue = _send_http_100
        try:
            body = _read_request_body(self.rfile, raw_headers, self.ctx.config.max_body_size, on_continue=on_continue)
        except _BodyTooLargeError:
            logger.warning("HTTP Proxy: request body exceeds max_body_size; sending 413")
            self._reject_client(413, "Payload Too Large")
            return
        except ValueError as e:
            logger.warning(f"HTTP Proxy: malformed request body framing ({e}); sending 400")
            self._reject_client(400, "Bad Request")
            return
        except ConnectionError as e:
            logger.debug(f"HTTP Proxy client disconnected while sending body: {e}")
            self.close_connection = True
            return

        headers = _strip_hop_by_hop_headers(raw_headers, strip_expect_100=True)

        logger.debug(
            f"HTTP Proxy proxying request: {self.command} {self.ctx.show_identifying(url)} (headers={sanitize_headers(headers)})"
        )

        self.ctx.stats.record_request("plain_http")
        started = time.monotonic()
        resp = (
            do_request(self.ctx, self.command, url, headers, body, resolve_ips=resolved_ips)
            if resolved_ips is not None
            else do_request(self.ctx, self.command, url, headers, body)
        )
        if resp is None:
            self.ctx.stats.record_request_duration(time.monotonic() - started)
            logger.error(f"HTTP Proxy upstream request failed for: {self.ctx.show_identifying(url)}")
            self.ctx.stats.record_upstream_failure()
            self.ctx.stats.record_status(502)
            self.send_error(502, "Upstream request failed")
            self.close_connection = True
            return
        self.ctx.stats.record_status(resp.status_code)

        try:
            raw_resp_headers = _iter_response_headers(resp)
            skip_headers = _response_skip_headers(raw_resp_headers)
            resp_headers: list[tuple[str, str]] = []
            for k, v in raw_resp_headers:
                if k.lower() in skip_headers:
                    continue
                sanitized = _sanitize_response_header(k, v)
                if sanitized is not None:
                    resp_headers.append(sanitized)
            if _is_bodyless_response(self.command, resp.status_code):
                self.send_response(resp.status_code)
                for key, val in resp_headers:
                    self.send_header(key, val)
                if self.command.upper() == "HEAD" or resp.status_code == 304:
                    has_content_encoding = any(k.lower() == "content-encoding" and v for k, v in raw_resp_headers)
                    if not has_content_encoding:
                        cl = next((v for k, v in raw_resp_headers if k.lower() == "content-length" and v), None)
                        if cl:
                            cl_clean = cl.strip()
                            if cl_clean.isascii() and cl_clean.isdigit():
                                self.send_header("Content-Length", cl_clean)
                self.send_header("Connection", "close")
                self.end_headers()
            else:
                self.send_response(resp.status_code)
                for key, val in resp_headers:
                    self.send_header(key, val)
                self.send_header("Transfer-Encoding", "chunked")
                self.send_header("Connection", "close")
                self.end_headers()
                for chunk in _iter_content_bytes(resp):
                    if chunk:
                        self.wfile.write(f"{len(chunk):x}\r\n".encode())
                        self.wfile.write(chunk)
                        self.wfile.write(b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
            if not self.ctx.config.quiet:
                logger.info(f"HTTP Proxy {self.command} {self.ctx.show_identifying(url)} -> {resp.status_code}")
        except Exception as e:
            self.close_connection = True
            err_msg = str(e)
            if isinstance(e, (BrokenPipeError, ConnectionResetError)) or "curl: (23)" in err_msg:
                logger.debug(f"HTTP Proxy client disconnected mid-stream: {self.ctx.format_error(e)}")
            else:
                logger.error(
                    f"HTTP Proxy handler error for {self.ctx.show_identifying(url)}: {self.ctx.format_error(e)}"
                )
        finally:
            self.ctx.stats.record_request_duration(time.monotonic() - started)
            resp.close()

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_PATCH = _proxy
    do_DELETE = _proxy
    do_HEAD = _proxy
    do_OPTIONS = _proxy


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """Multithreaded HTTP server bound to a ProxyContext.

    Optionally caps concurrent handler threads with a bounded semaphore
    (``ProxyConfig.max_threads``); the accept loop blocks at the cap so excess
    connections wait in the TCP listen backlog.
    """

    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self, server_address: tuple[str, int], RequestHandlerClass: type[BaseHTTPRequestHandler], ctx: ProxyContext
    ):
        self.ctx = ctx
        self.bind_host: str = server_address[0]
        self.pending_logs: list[tuple[int, str]] = []
        self._reload_requested: bool = False
        self._shutdown_requested: bool = False
        self.on_reload: Callable[[], None] | None = None
        self._thread_slots: threading.BoundedSemaphore | None = (
            threading.BoundedSemaphore(ctx.config.max_threads) if ctx.config.max_threads > 0 else None
        )
        try:
            if ipaddress.ip_address(server_address[0].strip("[]")).version == 6:
                self.address_family = socket.AF_INET6
        except ValueError:
            pass
        super().__init__(server_address, RequestHandlerClass)

    def request_reload(self) -> None:
        """Mark a deferred access-list reload to run in ``service_actions()`` (signal-safe)."""
        self._reload_requested = True

    def request_shutdown(self) -> None:
        """Schedule a graceful ``shutdown()`` from ``service_actions()`` (signal-safe)."""
        self._shutdown_requested = True

    def service_actions(self) -> None:
        """Run deferred reloads, graceful shutdown, and queued signal-handler logs."""
        if self._shutdown_requested:
            self._shutdown_requested = False
            threading.Thread(target=self.shutdown, daemon=True).start()
        if self._reload_requested:
            self._reload_requested = False
            if self.on_reload is not None:
                self.on_reload()
        while self.pending_logs:
            level, msg = self.pending_logs.pop(0)
            logger.log(level, msg)

    def process_request(self, request: Any, client_address: Any) -> None:
        """Acquire a thread slot before spawning the handler thread."""
        if self._thread_slots is None:
            super().process_request(request, client_address)
            return
        self._thread_slots.acquire()
        try:
            super().process_request(request, client_address)
        except Exception:
            self._thread_slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """Run the handler, track active threads, and release the thread slot afterwards."""
        self.ctx.stats.record_thread_started()
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.ctx.stats.record_thread_finished()
            if self._thread_slots is not None:
                self._thread_slots.release()


def create_handler_class(ctx: ProxyContext) -> type[ProxyRequestHandler]:
    """Return a ProxyRequestHandler subclass bound to the given ProxyContext."""

    class BoundProxyHandler(ProxyRequestHandler):
        pass

    BoundProxyHandler.ctx = ctx
    return BoundProxyHandler
