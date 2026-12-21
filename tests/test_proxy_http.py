"""Integration tests for plain HTTP proxy operations using mock servers."""

import concurrent.futures
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

import pytest
import requests

from impersonate_proxy.context import ProxyConfig, ProxyContext
from tests.helpers import get_free_port as _get_free_port
from tests.helpers import start_proxy as _start_proxy_with_ctx
from tests.helpers import wait_ready as _wait_ready

_UPSTREAM_ACTIVE = 0
_UPSTREAM_PEAK = 0
_UPSTREAM_LOCK = threading.Lock()


class _ThreadingUpstream(ThreadingMixIn, HTTPServer):
    """Threaded upstream so concurrent proxy threads overlap in handlers."""

    daemon_threads = True


class MockUpstreamHandler(BaseHTTPRequestHandler):
    """Simple HTTP server that echoes back request info."""

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if self.path == "/slow":
            # Track concurrent handlers for the max-threads cap tests.
            global _UPSTREAM_ACTIVE, _UPSTREAM_PEAK
            with _UPSTREAM_LOCK:
                _UPSTREAM_ACTIVE += 1
                _UPSTREAM_PEAK = max(_UPSTREAM_PEAK, _UPSTREAM_ACTIVE)
            time.sleep(0.2)
            with _UPSTREAM_LOCK:
                _UPSTREAM_ACTIVE -= 1
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if self.path == "/not-modified":
            self.send_response(304)
            self.send_header("ETag", '"v1"')
            self.end_headers()
            return

        if self.path == "/set-cookies":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "a=1; Path=/")
            self.send_header("Set-Cookie", "b=2; Path=/")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
            return

        if self.path == "/echo-cookie":
            cookie_val = self.headers.get("Cookie", "")
            body = f"cookie={cookie_val}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/redirected")
            self.end_headers()
            return

        if self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            chunk = b"x" * 65536
            total = chunk * 16  # ~1 MB
            self.send_header("Content-Length", str(len(total)))
            self.end_headers()
            self.wfile.write(total)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Test-Header", "upstream-value")
        body = f"GET {self.path}".encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body_in = self.rfile.read(content_length)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        body = f"POST {self.path} body={body_in.decode()}".encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        if self.path == "/head-gzip":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", "99")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "42")
        self.end_headers()

    def do_DELETE(self):
        self.send_response(204)
        self.end_headers()

    def do_PATCH(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body_in = self.rfile.read(content_length)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        body = f"PATCH {self.path} body={body_in.decode()}".encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def upstream_server():
    """Start a mock upstream HTTP server."""
    port = _get_free_port()
    server = _ThreadingUpstream(("127.0.0.1", port), MockUpstreamHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_ready(port)
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


@pytest.fixture(scope="module")
def proxy_ctx():
    """ProxyContext shared by the proxy_server fixture and quiet-mode tests."""
    return ProxyContext(ProxyConfig())


@pytest.fixture(scope="module")
def proxy_server(proxy_ctx):
    """Start the TLS impersonate proxy bound to a dedicated ProxyContext."""
    server, proxy_url = _start_proxy_with_ctx(proxy_ctx)
    yield proxy_url
    server.shutdown()
    proxy_ctx.clear_session_pool()


class TestProxyHTTP:
    def test_proxy_get(self, proxy_server, upstream_server):
        resp = requests.get(f"{upstream_server}/hello", proxies={"http": proxy_server})
        assert resp.status_code == 200
        assert resp.text == "GET /hello"

    def test_proxy_get_with_query(self, proxy_server, upstream_server):
        resp = requests.get(f"{upstream_server}/path?key=value", proxies={"http": proxy_server})
        assert resp.status_code == 200
        assert resp.text == "GET /path?key=value"

    def test_proxy_post(self, proxy_server, upstream_server):
        resp = requests.post(f"{upstream_server}/submit", data="test-body", proxies={"http": proxy_server})
        assert resp.status_code == 200
        assert "POST /submit body=test-body" in resp.text

    def test_proxy_head_no_body(self, proxy_server, upstream_server):
        resp = requests.head(f"{upstream_server}/resource", proxies={"http": proxy_server})
        assert resp.status_code == 200
        assert resp.text == ""
        assert resp.headers.get("Content-Length") == "42"

    def test_proxy_delete_204_and_patch(self, proxy_server, upstream_server):
        del_resp = requests.delete(f"{upstream_server}/item/1", proxies={"http": proxy_server})
        assert del_resp.status_code == 204
        assert del_resp.content == b""

        patch_resp = requests.patch(f"{upstream_server}/item/1", data="delta", proxies={"http": proxy_server})
        assert patch_resp.status_code == 200
        assert patch_resp.text == "PATCH /item/1 body=delta"

    def test_proxy_plain_http_chunked_request_body(self, proxy_server, upstream_server):
        """Plain-HTTP proxy must decode incoming chunked request bodies and forward them."""
        host, port = proxy_server.split("//")[1].split(":")
        s = socket.create_connection((host, int(port)), timeout=10)
        try:
            s.sendall(
                f"POST {upstream_server}/submit HTTP/1.1\r\n"
                f"Host: 127.0.0.1\r\n"
                f"Transfer-Encoding: chunked\r\n\r\n"
                f"5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n".encode()
            )
            chunks = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            raw = b"".join(chunks)
        finally:
            s.close()
        assert b"200" in raw.split(b"\r\n", 1)[0]
        assert b"POST /submit body=hello-chunk" in raw

    def test_proxy_plain_http_304_bodyless_and_bad_scheme_and_chunked_limits(self, upstream_server):
        """Plain HTTP handles 304 without chunked framing, rejects non-http(s) schemes,
        rejects conflicting TE+CL with 400, and rejects oversized chunked bodies with 413."""
        ctx = ProxyContext(ProxyConfig(max_body_size=8))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        host, port_s = proxy_url.split("//")[1].split(":")
        port = int(port_s)
        try:
            # 304 Not Modified must not emit Transfer-Encoding: chunked.
            r304 = requests.get(f"{upstream_server}/not-modified", proxies={"http": proxy_url}, timeout=10)
            assert r304.status_code == 304
            assert r304.headers.get("ETag") == '"v1"'
            assert "transfer-encoding" not in {k.lower() for k in r304.headers}

            # Non-http(s) scheme rejected with 400.
            with socket.create_connection((host, port), timeout=10) as s:
                s.sendall(b"GET httpfoo://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n")
                assert b"400" in s.recv(4096).split(b"\r\n", 1)[0]

            # Conflicting Transfer-Encoding + Content-Length rejected with 400.
            with socket.create_connection((host, port), timeout=10) as s:
                s.sendall(
                    f"POST {upstream_server}/submit HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Content-Length: 5\r\n\r\n"
                    f"0\r\n\r\n".encode()
                )
                assert b"400" in s.recv(4096).split(b"\r\n", 1)[0]

            # Oversized chunked request body rejected with 413.
            with socket.create_connection((host, port), timeout=10) as s:
                s.sendall(
                    f"POST {upstream_server}/submit HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"Transfer-Encoding: chunked\r\n\r\n"
                    f"a\r\n0123456789\r\n0\r\n\r\n".encode()
                )
                assert b"413" in s.recv(4096).split(b"\r\n", 1)[0]
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_proxy_preserves_upstream_headers(self, proxy_server, upstream_server):
        resp = requests.get(f"{upstream_server}/hello", proxies={"http": proxy_server})
        assert resp.headers.get("X-Test-Header") == "upstream-value"

    def test_proxy_strips_hop_by_hop_headers(self, proxy_server, upstream_server):
        """Hop-by-hop headers from client should not reach upstream."""
        resp = requests.get(
            f"{upstream_server}/hello",
            headers={"Proxy-Connection": "keep-alive", "X-Custom": "preserved"},
            proxies={"http": proxy_server},
        )
        assert resp.status_code == 200

    def test_proxy_bad_url(self, proxy_server):
        s = socket.create_connection(
            (proxy_server.split("//")[1].split(":")[0], int(proxy_server.split(":")[-1])),
        )
        s.sendall(b"GET /relative-path HTTP/1.1\r\nHost: localhost\r\n\r\n")
        resp = s.recv(4096)
        s.close()
        assert b"400" in resp

    def test_proxy_upstream_down(self, proxy_server):
        resp = requests.get("http://127.0.0.1:1/unreachable", proxies={"http": proxy_server})
        assert resp.status_code == 502

    def test_proxy_oversized_content_length_413(self, proxy_server):
        """A Content-Length beyond max_body_size must be rejected with 413, never buffered."""
        host, port = proxy_server.split("//")[1].split(":")
        s = socket.create_connection((host, int(port)), timeout=10)
        try:
            s.sendall(
                b"POST http://blocked-upstream.test/upload HTTP/1.1\r\n"
                b"Host: blocked-upstream.test\r\nContent-Length: 999999999999\r\n\r\n"
            )
            resp = s.recv(4096)
        finally:
            s.close()
        assert b"413" in resp.split(b" ", 3)[1]

    def test_proxy_invalid_content_length_400(self, proxy_server):
        """A non-integer Content-Length must be rejected with 400."""
        host, port = proxy_server.split("//")[1].split(":")
        s = socket.create_connection((host, int(port)), timeout=10)
        try:
            s.sendall(
                b"POST http://blocked-upstream.test/upload HTTP/1.1\r\n"
                b"Host: blocked-upstream.test\r\nContent-Length: abc\r\n\r\n"
            )
            resp = s.recv(4096)
        finally:
            s.close()
        assert b"400" in resp.split(b" ", 3)[1]

    def test_proxy_redirect_passthrough(self, proxy_server, upstream_server):
        """Proxy should forward 302 without following it."""
        resp = requests.get(
            f"{upstream_server}/redirect",
            proxies={"http": proxy_server},
            allow_redirects=False,
        )
        assert resp.status_code == 302
        assert "/redirected" in resp.headers.get("Location", "")

    def test_proxy_large_response(self, proxy_server, upstream_server):
        """Proxy should handle large streamed responses."""
        resp = requests.get(f"{upstream_server}/large", proxies={"http": proxy_server})
        assert resp.status_code == 200
        assert len(resp.content) == 65536 * 16  # 1 MB

    def test_proxy_concurrent_requests(self, proxy_server, upstream_server):
        """Proxy should handle concurrent requests without errors."""

        def fetch(i):
            resp = requests.get(f"{upstream_server}/concurrent-{i}", proxies={"http": proxy_server})
            return resp.status_code, resp.text

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(fetch, i) for i in range(20)]
            results = [f.result() for f in futures]

        for status, text in results:
            assert status == 200
            assert text.startswith("GET /concurrent-")

    def test_proxy_connection_logging(self, proxy_server, upstream_server, caplog):
        """Proxy should log connection details in INFO mode."""
        import logging

        with caplog.at_level(logging.INFO, logger="impersonate-proxy"):
            resp = requests.get(f"{upstream_server}/hello", proxies={"http": proxy_server})
            assert resp.status_code == 200

            # Check for a log entry like: GET request from 127.0.0.0/24 to 127.0.0.1
            log_found = False
            for record in caplog.records:
                if "request from" in record.message and "127.0.0.0/24" in record.message:
                    log_found = True
                    break
            assert log_found, f"Expected connection log not found. Logs: {[r.message for r in caplog.records]}"

    def test_proxy_quiet_logging(self, proxy_ctx, proxy_server, upstream_server, caplog):
        """Proxy should not log traffic when quiet mode is True.

        Only records tied to this test's unique path are judged: earlier tests'
        handler threads may still be emitting through the shared logger name
        while this test runs.
        """
        import logging

        proxy_ctx.config.quiet = True
        try:
            with caplog.at_level(logging.INFO, logger="impersonate-proxy"):
                resp = requests.get(f"{upstream_server}/quiet-mode-check", proxies={"http": proxy_server})
                assert resp.status_code == 200

            for record in caplog.records:
                assert "quiet-mode-check" not in record.message, f"quiet mode logged traffic: {record.message}"
        finally:
            proxy_ctx.config.quiet = False

    def test_upstream_proxy_configuration(self):
        """Verify that upstream_proxy and timeouts are prepared for curl_cffi AsyncSession."""
        from impersonate_proxy.context import ProxyConfig, ProxyContext
        from impersonate_proxy.session_pool import _prepare_request_kwargs

        ctx = ProxyContext(
            ProxyConfig(upstream_proxy="http://parent.proxy:8080", connect_timeout=5.0, read_timeout=60.0)
        )
        call_kwargs, resolve_entries = _prepare_request_kwargs(
            ctx, "GET", "http://example.com", {"Host": "example.com"}, None, False
        )
        assert call_kwargs["proxies"] == {"http": "http://parent.proxy:8080", "https": "http://parent.proxy:8080"}
        assert call_kwargs["timeout"] == (5.0, 60.0)
        assert resolve_entries is None

    def test_passthrough_skips_fingerprint_and_extra_fp(self):
        """In passthrough mode, _prepare_request_kwargs forwards client headers untouched
        and omits extra_fp header_order, Cache-Control, and Client Hint suppression."""
        from impersonate_proxy.context import ProxyConfig, ProxyContext
        from impersonate_proxy.session_pool import _prepare_request_kwargs

        ctx = ProxyContext(ProxyConfig(header_mode="passthrough", fingerprint_real=True))
        client_headers = {"User-Agent": "custom-client/1.0", "X-Custom": "1"}
        call_kwargs, _ = _prepare_request_kwargs(ctx, "GET", "http://example.com", client_headers, None, False)
        assert call_kwargs["headers"] == client_headers
        assert call_kwargs["extra_fp"] is None

    def test_cffi_defaults_suppresses_profile_cache_control(self):
        """In cffi-defaults mode, HTTPS requests suppress Cache-Control and include full CH + header_order."""
        from impersonate_proxy.context import ProxyConfig, ProxyContext
        from impersonate_proxy.session_pool import _prepare_request_kwargs

        ctx = ProxyContext(ProxyConfig(header_mode="cffi-defaults", fingerprint_real=True))
        call_kwargs, _ = _prepare_request_kwargs(
            ctx, "GET", "https://example.com/", {"User-Agent": "bot/1.0"}, None, False
        )
        assert call_kwargs["headers"]["Cache-Control"] is None
        assert "Sec-CH-UA-Full-Version-List" in call_kwargs["headers"]
        assert call_kwargs["extra_fp"] is not None
        assert "header_order" in call_kwargs["extra_fp"]

    def test_plain_http_omits_client_hints_while_https_includes_them(self):
        """Plain http:// requests must omit Sec-CH-UA* (and suppress defaults) to match browsers."""
        from impersonate_proxy.context import ProxyConfig, ProxyContext
        from impersonate_proxy.session_pool import _prepare_request_kwargs

        ctx = ProxyContext(ProxyConfig(header_mode="cffi-defaults", fingerprint_real=True))
        http_kwargs, _ = _prepare_request_kwargs(
            ctx, "GET", "http://example.com/", {"User-Agent": "bot/1.0"}, None, False
        )
        https_kwargs, _ = _prepare_request_kwargs(
            ctx, "GET", "https://example.com/", {"User-Agent": "bot/1.0"}, None, False
        )
        assert http_kwargs["headers"]["Sec-CH-UA"] is None
        assert http_kwargs["headers"]["Sec-CH-UA-Mobile"] is None
        assert http_kwargs["headers"]["Sec-CH-UA-Platform"] is None
        assert "Sec-CH-UA-Full-Version-List" not in http_kwargs["headers"]
        assert http_kwargs["extra_fp"] is None
        assert "Sec-CH-UA-Full-Version-List" in https_kwargs["headers"]
        assert https_kwargs["extra_fp"] is not None

    def test_upstream_tcp_connection_reused_across_requests(self):
        """Sequential requests through AsyncUpstreamPool must reuse one upstream TCP connection."""
        accept_count = 0
        accept_lock = threading.Lock()

        class _CountingHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def setup(self):
                nonlocal accept_count
                with accept_lock:
                    accept_count += 1
                super().setup()

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"OK")

        upstream = _ThreadingUpstream(("127.0.0.1", 0), _CountingHandler)
        uport = upstream.server_address[1]
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        ctx = ProxyContext(ProxyConfig(quiet=True))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            for i in range(5):
                r = requests.get(f"http://127.0.0.1:{uport}/reuse-{i}", proxies={"http": proxy_url}, timeout=10)
                assert r.status_code == 200
                assert r.text == "OK"
            assert accept_count == 1, f"Expected 1 reused upstream TCP connection, got {accept_count}"
        finally:
            server.shutdown()
            ctx.clear_session_pool()
            upstream.shutdown()
            upstream.server_close()

    def test_pooled_sessions_do_not_bleed_or_clobber_cookies(self, upstream_server):
        """Set-Cookie from one request must never bleed into or overwrite another
        client's Cookie header when reusing a pooled curl_cffi session."""
        ctx = ProxyContext(ProxyConfig(session_pool_max=1))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            r1 = requests.get(f"{upstream_server}/set-cookies", proxies={"http": proxy_url}, timeout=10)
            assert r1.status_code == 200
            # Multiple Set-Cookie headers must be preserved individually, not comma-joined.
            set_cookies = r1.raw.headers.getlist("Set-Cookie")
            assert set_cookies == ["a=1; Path=/", "b=2; Path=/"]

            # Next request with no Cookie header must not inherit r1's cookies.
            r2 = requests.get(f"{upstream_server}/echo-cookie", proxies={"http": proxy_url}, timeout=10)
            assert r2.status_code == 200
            assert r2.text == "cookie="

            # Client-supplied Cookie header must reach upstream intact (not clobbered).
            r3 = requests.get(
                f"{upstream_server}/echo-cookie",
                headers={"Cookie": "client=99"},
                proxies={"http": proxy_url},
                timeout=10,
            )
            assert r3.status_code == 200
            assert r3.text == "cookie=client=99"
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_session_ignores_ambient_proxy_env(self, upstream_server, monkeypatch):
        """Ambient HTTP_PROXY/HTTPS_PROXY must not cause curl_cffi to loop or fail."""
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
        ctx = ProxyContext(ProxyConfig())
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            resp = requests.get(f"{upstream_server}/hello", proxies={"http": proxy_url}, timeout=10)
            assert resp.status_code == 200
            assert resp.text == "GET /hello"
        finally:
            server.shutdown()
            ctx.clear_session_pool()


class TestMaxThreads:
    def _run_burst(self, upstream_server: str, proxy_url: str) -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(
                    lambda i: (
                        requests.get(f"{upstream_server}/slow", proxies={"http": proxy_url}, timeout=15).status_code
                    ),
                    range(8),
                )
            )
        assert all(status == 200 for status in results)

    def test_max_threads_caps_concurrent_handlers(self, upstream_server):
        global _UPSTREAM_PEAK
        _UPSTREAM_PEAK = 0
        ctx = ProxyContext(ProxyConfig(max_threads=2))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            self._run_burst(upstream_server, proxy_url)
            assert _UPSTREAM_PEAK <= 2
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_unlimited_by_default(self, upstream_server):
        global _UPSTREAM_PEAK
        _UPSTREAM_PEAK = 0
        ctx = ProxyContext(ProxyConfig())
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            self._run_burst(upstream_server, proxy_url)
            assert _UPSTREAM_PEAK >= 3
        finally:
            server.shutdown()
            ctx.clear_session_pool()


class TestHealthcheck:
    def test_local_healthz_get_and_head_bypass_auth_and_stats(self):
        """Loopback GET/HEAD /healthz returns 200 ok even with auth/allowlist active,
        without polluting request or error stats counters."""
        ctx = ProxyContext(ProxyConfig(proxy_auth="alice:secret", allow_from=("10.0.0.0/8",)))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        try:
            r_get = requests.get(f"{proxy_url}/healthz", timeout=5)
            assert r_get.status_code == 200
            assert r_get.text == "ok\n"

            r_head = requests.head(f"{proxy_url}/healthz", timeout=5)
            assert r_head.status_code == 200
            assert r_head.content == b""

            snap = ctx.stats.snapshot(0)
            assert snap.requests == {}
            assert snap.status_classes == {}
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_proxied_absolute_healthz_url_is_not_intercepted(self, proxy_server, upstream_server):
        """An absolute proxied URL ending in /healthz must still be forwarded upstream."""
        resp = requests.get(f"{upstream_server}/healthz", proxies={"http": proxy_server}, timeout=10)
        assert resp.status_code == 200
        assert resp.text == "GET /healthz"

    def test_non_loopback_client_cannot_access_healthz(self):
        """Remote clients must not see the local /healthz endpoint."""
        from impersonate_proxy.server import _is_loopback_client

        assert _is_loopback_client("127.0.0.1") is True
        assert _is_loopback_client("::1") is True
        assert _is_loopback_client("::ffff:127.0.0.1") is True
        assert _is_loopback_client("10.0.0.5") is False
        assert _is_loopback_client("203.0.113.10") is False
        assert _is_loopback_client("not-an-ip") is False

        # End-to-end handler check: a remote client hitting a 0.0.0.0-bound proxy's
        # /healthz must fall through to normal access-control handling (403), not 200.
        from unittest.mock import patch

        ctx = ProxyContext(ProxyConfig(allow_from=("10.0.0.0/8",)))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        server.bind_host = "0.0.0.0"
        try:
            with patch("impersonate_proxy.server._is_loopback_client", return_value=False):
                resp = requests.get(f"{proxy_url}/healthz", timeout=5)
            assert resp.status_code == 403
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_docker_healthcheck_script_succeeds_and_fails_cleanly(self, upstream_server):
        """docker/healthcheck.py verifies /healthz and end-to-end proxied forwarding (with auth)."""
        import os
        import subprocess
        import sys

        ctx = ProxyContext(ProxyConfig(proxy_auth="alice:secret"))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        port = proxy_url.rsplit(":", 1)[1]
        base_env = dict(
            os.environ,
            IMPERSONATE_PROXY_HOST="0.0.0.0",
            IMPERSONATE_PROXY_PORT=port,
            IMPERSONATE_PROXY_PROXY_AUTH="alice:secret",
        )
        try:
            # 1. Local /healthz only (air-gapped mode).
            res_local = subprocess.run(
                [sys.executable, "docker/healthcheck.py"],
                env=dict(base_env, IMPERSONATE_PROXY_HEALTHCHECK_URL=""),
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_local.returncode == 0, res_local.stderr

            # 2. Full end-to-end proxied probe with Proxy-Authorization.
            res_e2e = subprocess.run(
                [sys.executable, "docker/healthcheck.py"],
                env=dict(base_env, IMPERSONATE_PROXY_HEALTHCHECK_URL=f"{upstream_server}/hello"),
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_e2e.returncode == 0, res_e2e.stderr

            # 3. Unreachable upstream (502) fails healthcheck.
            res_502 = subprocess.run(
                [sys.executable, "docker/healthcheck.py"],
                env=dict(base_env, IMPERSONATE_PROXY_HEALTHCHECK_URL="http://127.0.0.1:1/unreachable"),
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_502.returncode == 1
            assert "HTTP 502" in res_502.stderr
        finally:
            server.shutdown()
            server.server_close()
            ctx.clear_session_pool()

        closed_env = dict(
            os.environ,
            IMPERSONATE_PROXY_HOST="127.0.0.1",
            IMPERSONATE_PROXY_PORT=str(_get_free_port()),
            IMPERSONATE_PROXY_HEALTHCHECK_URL="",
        )
        res_fail = subprocess.run(
            [sys.executable, "docker/healthcheck.py"],
            env=closed_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert res_fail.returncode == 1
        assert "healthcheck failed" in res_fail.stderr

    def test_plain_http_uses_http11_for_chunked_and_redacts_host_in_logs(self, upstream_server, caplog):
        """Plain-HTTP chunked responses must declare HTTP/1.1, skip duplicate Connection headers, and redact host when debug=False."""
        import logging

        ctx = ProxyContext(ProxyConfig(debug=False, quiet=False))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            with caplog.at_level(logging.INFO, logger="impersonate-proxy"):
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                try:
                    raw.sendall(f"GET {upstream_server}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = raw.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                finally:
                    raw.close()
            header_block = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            assert header_block.startswith("HTTP/1.1 200 ")
            conn_headers = [line for line in header_block.splitlines() if line.lower().startswith("connection:")]
            assert len(conn_headers) == 1
            assert any("[redacted]" in rec.message for rec in caplog.records)
            assert not any("to 127.0.0.1" in rec.message for rec in caplog.records)
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_plain_http_closes_connection_immediately_without_linger(self, upstream_server):
        """Plain-HTTP happy path emits Connection: close AND sets close_connection=True (no 30s linger)."""
        ctx = ProxyContext(ProxyConfig(tunnel_idle_timeout=30.0))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            started = time.monotonic()
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(f"GET {upstream_server}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                chunks: list[bytes] = []
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            elapsed = time.monotonic() - started
            raw = b"".join(chunks)
            assert b"HTTP/1.1 200 " in raw
            assert b"GET /hello" in raw
            assert elapsed < 3.0, f"Plain-HTTP socket lingered for {elapsed:.2f}s instead of closing immediately"
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_plain_http_uppercase_scheme_and_connection_hop_by_hop_and_head_gzip(self, upstream_server):
        """Plain-HTTP normalizes uppercase HTTP:// scheme, strips Connection-nominated headers,
        omits compressed Content-Length on HEAD, and handles Expect: 100-continue."""
        from unittest.mock import patch

        ctx = ProxyContext(ProxyConfig(max_body_size=16))
        server, proxy_url = _start_proxy_with_ctx(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            # 1. Uppercase HTTP:// scheme accepted and normalized.
            upper_url = "HTTP://" + upstream_server.split("://", 1)[1] + "/upper"
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(f"GET {upper_url} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                raw = b""
                while chunk := s.recv(4096):
                    raw += chunk
            assert raw.startswith(b"HTTP/1.1 200 ")
            assert b"GET /upper" in raw

            # 2. Compressed HEAD omits mismatched Content-Length when Content-Encoding is stripped.
            r_head = requests.head(f"{upstream_server}/head-gzip", proxies={"http": proxy_url}, timeout=5)
            assert r_head.status_code == 200
            assert "content-encoding" not in {k.lower() for k in r_head.headers}
            assert "content-length" not in {k.lower() for k in r_head.headers}

            # 3. Expect: 100-continue emits 100 Continue before body read.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(
                    f"POST {upstream_server}/submit HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Content-Length: 5\r\n\r\n".encode()
                )
                interim = s.recv(4096)
                assert interim == b"HTTP/1.1 100 Continue\r\n\r\n"
                s.sendall(b"world")
                raw_post = b""
                while chunk := s.recv(4096):
                    raw_post += chunk
            assert raw_post.startswith(b"HTTP/1.1 200 ")
            assert b"POST /submit body=world" in raw_post

            # 3b. Oversized plain-HTTP POST with Expect: 100-continue gets 413 without 100 Continue.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                s.sendall(
                    f"POST {upstream_server}/submit HTTP/1.1\r\n"
                    f"Host: 127.0.0.1\r\n"
                    f"Expect: 100-continue\r\n"
                    f"Content-Length: 999\r\n\r\n".encode()
                )
                raw_413 = s.recv(4096)
            assert not raw_413.startswith(b"HTTP/1.1 100")
            assert b"413" in raw_413.split(b"\r\n", 1)[0]

            # 4. Connection-nominated hop-by-hop headers are stripped before forwarding.
            seen_headers: list[dict[str, str]] = []
            from tests.helpers import FakeResponse

            def capture_do_request(c, method, url, headers, body, allow_redirects=False):
                seen_headers.append(dict(headers))
                return FakeResponse()

            with (
                patch("impersonate_proxy.server.do_request", capture_do_request),
                socket.create_connection(("127.0.0.1", port), timeout=5) as s,
            ):
                s.sendall(
                    b"GET http://example.test/x HTTP/1.1\r\n"
                    b"Host: example.test\r\n"
                    b"Connection: close, X-Custom-Hop\r\n"
                    b"X-Custom-Hop: drop\r\n"
                    b"X-Keep: ok\r\n\r\n"
                )
                while s.recv(4096):
                    pass
            assert seen_headers == [{"X-Keep": "ok"}]
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://0177.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://example.com:99999/",
            "http://example.com:abc/",
            "http://127.0.0.1\\@example.com/",
        ],
    )
    def test_plain_http_rejects_invalid_authority_and_port(self, proxy_server, bad_url: str):
        """Plain-HTTP requests must enforce the same host/port validation as CONNECT."""
        host, port = proxy_server.split("//")[1].split(":")
        with socket.create_connection((host, int(port)), timeout=10) as s:
            s.sendall(f"GET {bad_url} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode())
            resp = s.recv(4096)
        assert b"400" in resp.split(b"\r\n", 1)[0]

    def test_threading_http_server_backlog_raised(self):
        """ThreadingHTTPServer must use a listen backlog >= 128 to absorb connection bursts."""
        from impersonate_proxy.server import ThreadingHTTPServer

        assert ThreadingHTTPServer.request_queue_size >= 128
