"""Unit tests for HTTPS CONNECT tunnel handling: MITM keep-alive, body limits, host blocking."""

import os
import socket
import ssl
import tempfile
from unittest.mock import patch

import pytest

from impersonate_proxy.cert_manager import init_ca
from impersonate_proxy.context import ProxyConfig, ProxyContext
from tests.helpers import FakeResponse as _FakeResponse
from tests.helpers import read_http_response as _read_response
from tests.helpers import start_proxy


@pytest.fixture()
def mitm_proxy():
    """Start a real proxy with CA + MITM enabled; upstream requests are faked."""
    with tempfile.TemporaryDirectory() as ca_dir:
        ctx = ProxyContext(ProxyConfig(ca_dir=ca_dir))
        init_ca(ctx, ca_dir)
        server, proxy_url = start_proxy(ctx)
        yield ctx, proxy_url, ca_dir
        server.shutdown()
        ctx.clear_session_pool()


def _open_tunnel(proxy_url: str, host: str, ca_dir: str) -> ssl.SSLSocket:
    """Issue CONNECT and perform the client-side TLS handshake against the MITM cert."""
    proxy_host, proxy_port = proxy_url.split("//")[1].split(":")
    raw = socket.create_connection((proxy_host, int(proxy_port)), timeout=10)
    raw.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = raw.recv(4096)
        if not chunk:
            raise ConnectionError("closed before CONNECT response")
        buf += chunk
    status = int(buf.split(b" ", 2)[1])
    assert status == 200, f"CONNECT failed: {buf[:120]!r}"
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_ctx.load_verify_locations(cafile=os.path.join(ca_dir, "ca.crt"))
    return tls_ctx.wrap_socket(raw, server_hostname=host)


class TestConnectKeepAlive:
    def test_two_requests_on_one_tunnel(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        calls: list[tuple[str, bytes | None]] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            calls.append((url, body))
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "keepalive.test", ca_dir)
            try:
                tls.sendall(b"GET /one HTTP/1.1\r\nHost: keepalive.test\r\n\r\n")
                s1, b1 = _read_response(tls)
                tls.sendall(b"GET /two HTTP/1.1\r\nHost: keepalive.test\r\n\r\n")
                s2, b2 = _read_response(tls)
            finally:
                tls.close()

        assert (s1, b1) == (200, b"resp-body")
        assert (s2, b2) == (200, b"resp-body")
        assert calls == [("https://keepalive.test/one", None), ("https://keepalive.test/two", None)]

    def test_keep_alive_response_lacks_close(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "keepalive.test", ca_dir)
            try:
                tls.sendall(b"GET /one HTTP/1.1\r\nHost: keepalive.test\r\n\r\n")
                buf = tls.recv(4096)
            finally:
                tls.close()
        assert b"200" in buf
        assert b"Connection: keep-alive" in buf
        assert b"Connection: close" not in buf

    def test_connection_close_ends_tunnel(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "keepalive.test", ca_dir)
            try:
                tls.sendall(b"GET /one HTTP/1.1\r\nHost: keepalive.test\r\nConnection: close\r\n\r\n")
                s1, _ = _read_response(tls)
                assert s1 == 200
                tls.sendall(b"GET /two HTTP/1.1\r\nHost: keepalive.test\r\n\r\n")
                eof = b"open"
                try:
                    eof = tls.recv(4096)
                except OSError:
                    eof = b""
            finally:
                tls.close()
        assert eof == b""

    def test_502_upstream_failure_ends_tunnel(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy

        def failing_do_request(c, method, url, headers, body, allow_redirects=False):
            return None

        with patch("impersonate_proxy.server.do_request", failing_do_request):
            tls = _open_tunnel(proxy_url, "keepalive.test", ca_dir)
            try:
                tls.sendall(b"GET /one HTTP/1.1\r\nHost: keepalive.test\r\n\r\n")
                s1, _ = _read_response(tls)
            finally:
                tls.close()
        assert s1 == 502

    def test_mitm_preserves_multiple_set_cookie_headers(self, mitm_proxy):
        """Multiple Set-Cookie headers from curl_cffi must be emitted separately on the tunnel."""
        from curl_cffi.requests.headers import Headers

        ctx, proxy_url, ca_dir = mitm_proxy
        resp = _FakeResponse()
        resp.headers = Headers(
            [
                ("Content-Type", "text/plain"),
                ("Set-Cookie", "a=1; Path=/"),
                ("Set-Cookie", "b=2; Path=/; HttpOnly"),
            ]
        )

        with patch("impersonate_proxy.server.do_request", lambda *a, **k: resp):
            tls = _open_tunnel(proxy_url, "cookies.test", ca_dir)
            try:
                tls.sendall(b"GET /login HTTP/1.1\r\nHost: cookies.test\r\nConnection: close\r\n\r\n")
                raw = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            finally:
                tls.close()
        head = raw.partition(b"\r\n\r\n")[0].decode("latin-1")
        set_cookie_lines = [line for line in head.split("\r\n") if line.lower().startswith("set-cookie:")]
        assert set_cookie_lines == [
            "Set-Cookie: a=1; Path=/",
            "Set-Cookie: b=2; Path=/; HttpOnly",
        ]

    def test_lowercase_headers_and_duplicate_cookies_in_mitm(self, mitm_proxy):
        """Lowercase content-length/connection/transfer-encoding and duplicate Cookie
        headers must be parsed case-insensitively inside the MITM tunnel."""
        ctx, proxy_url, ca_dir = mitm_proxy
        seen: list[tuple[dict[str, str], bytes | None]] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append((headers, body))
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "lower.test", ca_dir)
            try:
                tls.sendall(
                    b"POST /one HTTP/1.1\r\n"
                    b"host: lower.test\r\n"
                    b"cookie: a=1\r\n"
                    b"cookie: b=2\r\n"
                    b"content-length: 5\r\n"
                    b"connection: close\r\n\r\n"
                    b"hello"
                )
                status, _ = _read_response(tls)
                eof = tls.recv(4096)
            finally:
                tls.close()
        assert status == 200
        assert eof == b""
        assert seen == [({"cookie": "a=1; b=2", "content-length": "5"}, b"hello")]

    def test_lowercase_chunked_and_conflicting_te_cl_rejected(self, mitm_proxy):
        """Lowercase transfer-encoding: chunked is decoded; simultaneous TE+CL gets 400."""
        ctx, proxy_url, ca_dir = mitm_proxy
        seen: list[bytes | None] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append(body)
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "chunked.test", ca_dir)
            try:
                tls.sendall(
                    b"POST /chunk HTTP/1.1\r\n"
                    b"host: chunked.test\r\n"
                    b"transfer-encoding: chunked\r\n\r\n"
                    b"3\r\nabc\r\n0\r\n\r\n"
                )
                s1, _ = _read_response(tls)
                tls.sendall(
                    b"POST /smuggle HTTP/1.1\r\n"
                    b"host: chunked.test\r\n"
                    b"transfer-encoding: chunked\r\n"
                    b"content-length: 5\r\n\r\n"
                    b"0\r\n\r\n"
                )
                s2, _ = _read_response(tls)
            finally:
                tls.close()
        assert s1 == 200
        assert seen == [b"abc"]
        assert s2 == 400

    def test_bodyless_responses_keep_alive_without_desync(self, mitm_proxy):
        """HEAD, 204, and 304 responses must omit Transfer-Encoding: chunked and
        the 0-chunk terminator so subsequent keep-alive requests do not desync."""
        ctx, proxy_url, ca_dir = mitm_proxy
        responses = [
            _FakeResponse(status_code=200, body=b""),
            _FakeResponse(status_code=204, body=b""),
            _FakeResponse(status_code=304, body=b""),
            _FakeResponse(status_code=200, body=b"after-bodyless"),
        ]
        responses[0].headers["Content-Length"] = "123"
        it = iter(responses)

        with patch("impersonate_proxy.server.do_request", lambda *a, **k: next(it)):
            tls = _open_tunnel(proxy_url, "bodyless.test", ca_dir)
            try:
                tls.sendall(b"HEAD /h HTTP/1.1\r\nHost: bodyless.test\r\n\r\n")
                head_raw = tls.recv(4096)
                assert b"HTTP/1.1 200" in head_raw
                assert b"Transfer-Encoding: chunked" not in head_raw
                assert b"Content-Length: 123" in head_raw
                assert head_raw.endswith(b"\r\n\r\n")

                tls.sendall(b"DELETE /d HTTP/1.1\r\nHost: bodyless.test\r\n\r\n")
                r204 = tls.recv(4096)
                assert b"HTTP/1.1 204" in r204
                assert b"Transfer-Encoding: chunked" not in r204
                assert r204.endswith(b"\r\n\r\n")

                tls.sendall(b"GET /cached HTTP/1.1\r\nHost: bodyless.test\r\n\r\n")
                r304 = tls.recv(4096)
                assert b"HTTP/1.1 304" in r304
                assert b"Transfer-Encoding: chunked" not in r304
                assert r304.endswith(b"\r\n\r\n")

                # Subsequent normal GET on the same tunnel must parse cleanly (no desync).
                tls.sendall(b"GET /final HTTP/1.1\r\nHost: bodyless.test\r\n\r\n")
                status, body = _read_response(tls)
            finally:
                tls.close()
        assert (status, body) == (200, b"after-bodyless")


class TestMaxBodySize:
    def test_mitm_oversized_content_length_413(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        ctx.config.max_body_size = 1024
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "body.test", ca_dir)
            try:
                tls.sendall(b"POST /upload HTTP/1.1\r\nHost: body.test\r\nContent-Length: 9999999\r\n\r\n")
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 413

    def test_mitm_normal_body_passes(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        ctx.config.max_body_size = 1024
        seen: list[bytes | None] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append(body)
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "body.test", ca_dir)
            try:
                tls.sendall(b"POST /upload HTTP/1.1\r\nHost: body.test\r\nContent-Length: 11\r\n\r\nhello-world")
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 200
        assert seen == [b"hello-world"]

    def test_mitm_chunked_body_forwarded(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        seen: list[bytes | None] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append(body)
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "body.test", ca_dir)
            try:
                tls.sendall(
                    b"POST /upload HTTP/1.1\r\nHost: body.test\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                    b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                )
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 200
        assert seen == [b"hello world"]

    def test_mitm_invalid_content_length_400(self, mitm_proxy):
        ctx, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "body.test", ca_dir)
            try:
                tls.sendall(b"POST /upload HTTP/1.1\r\nHost: body.test\r\nContent-Length: abc\r\n\r\n")
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 400


class TestHostBlocking:
    def test_connect_blocked_host_403(self):
        ctx = ProxyContext(ProxyConfig(block_hosts=("blocked.test",)))
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            raw.sendall(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
            status, _ = _read_response(raw)
            raw.close()
            assert status == 403
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_plain_http_blocked_host_403_and_allowed_200(self):
        ctx = ProxyContext(ProxyConfig(block_hosts=("blocked.test",)))
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                raw.sendall(b"GET http://blocked.test/x HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
                status, _ = _read_response(raw)
                raw.close()
                assert status == 403

                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                raw.sendall(b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
                status, _ = _read_response(raw)
                raw.close()
                assert status == 200
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_subdomain_of_blocked_host_rejected(self):
        ctx = ProxyContext(ProxyConfig(block_hosts=("blocked.test",)))
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            raw.sendall(b"CONNECT sub.blocked.test:443 HTTP/1.1\r\nHost: sub.blocked.test\r\n\r\n")
            status, _ = _read_response(raw)
            raw.close()
            assert status == 403
        finally:
            server.shutdown()
            ctx.clear_session_pool()


class TestRawTunnel:
    def test_connect_without_ca_fails_closed_with_503(self):
        """Without an initialized CA, CONNECT must fail closed (503) rather than raw-tunneling."""
        ctx = ProxyContext(ProxyConfig(ca_dir=None))
        ctx.ca_key = None

        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            with patch("socket.create_connection", wraps=socket.create_connection) as mock_conn:
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                mock_conn.reset_mock()
                raw.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
                status, _ = _read_response(raw)
                raw.close()
                assert status == 503
                mock_conn.assert_not_called()
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_raw_tunnel_chains_through_http_upstream_proxy(self):
        """When upstream_proxy is set, raw_tunnel_hosts must CONNECT through it rather than directly."""
        import base64
        import threading

        received_connect: list[bytes] = []
        upstream_proxy_sock = socket.socket()
        upstream_proxy_sock.bind(("127.0.0.1", 0))
        upstream_proxy_sock.listen(1)
        upstream_proxy_port = upstream_proxy_sock.getsockname()[1]

        def _fake_upstream_proxy() -> None:
            conn, _ = upstream_proxy_sock.accept()
            try:
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                received_connect.append(buf)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                payload = conn.recv(4096)
                conn.sendall(b"via-upstream:" + payload)
            finally:
                conn.close()
                upstream_proxy_sock.close()

        t = threading.Thread(target=_fake_upstream_proxy, daemon=True)
        t.start()

        ctx = ProxyContext(
            ProxyConfig(
                upstream_proxy=f"http://alice:s3cret@127.0.0.1:{upstream_proxy_port}",
                raw_tunnel_hosts=("pinned.example.com",),
            )
        )
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            raw.sendall(b"CONNECT pinned.example.com:443 HTTP/1.1\r\nHost: pinned.example.com\r\n\r\n")
            status, _ = _read_response(raw)
            assert status == 200
            raw.sendall(b"hello-tunnel")
            reply = raw.recv(4096)
            raw.close()
            t.join(timeout=5)
            assert reply == b"via-upstream:hello-tunnel"
            assert received_connect
            req_text = received_connect[0].decode("latin-1")
            assert req_text.startswith("CONNECT pinned.example.com:443 HTTP/1.1\r\n")
            expected_token = base64.b64encode(b"alice:s3cret").decode()
            assert f"Proxy-Authorization: Basic {expected_token}" in req_text
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_raw_tunnel_rejects_unsupported_upstream_proxy_scheme(self):
        """Unsupported upstream_proxy schemes (e.g. socks5://) must fail closed with 502, never direct."""
        ctx = ProxyContext(
            ProxyConfig(
                upstream_proxy="socks5://127.0.0.1:1080",
                raw_tunnel_hosts=("pinned.example.com",),
            )
        )
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            with patch("socket.create_connection", wraps=socket.create_connection) as mock_conn:
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                mock_conn.reset_mock()
                raw.sendall(b"CONNECT pinned.example.com:443 HTTP/1.1\r\nHost: pinned.example.com\r\n\r\n")
                status, _ = _read_response(raw)
                raw.close()
                assert status == 502
                mock_conn.assert_not_called()
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_raw_tunnel_host_bypasses_mitm_even_with_ca(self):
        """A host listed in --raw-tunnel-host relays raw bytes instead of MITM decryption."""
        with tempfile.TemporaryDirectory() as ca_dir:
            ctx = ProxyContext(ProxyConfig(ca_dir=ca_dir, raw_tunnel_hosts=("127.0.0.1",)))
            init_ca(ctx, ca_dir)
            assert ctx.ca_key is not None

            upstream = socket.socket()
            upstream.bind(("127.0.0.1", 0))
            upstream.listen(1)
            upstream_port = upstream.getsockname()[1]

            server, proxy_url = start_proxy(ctx)
            port = int(proxy_url.rsplit(":", 1)[1])
            try:
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                raw.sendall(f"CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                _read_response(raw)
                raw.sendall(b"raw-pinned-bytes")
                conn, _ = upstream.accept()
                received = conn.recv(4096)
                conn.sendall(b"raw-reply")
                conn.close()
                upstream.close()
                echoed = raw.recv(4096)
                raw.close()
                assert received == b"raw-pinned-bytes"
                assert echoed == b"raw-reply"
                assert ctx.stats.snapshot(0).requests.get("raw_tunnel") == 1
            finally:
                server.shutdown()
                ctx.clear_session_pool()

    def test_raw_tunnel_host_suffix_matching_and_guardrail_precedence(self):
        """raw_tunnel_hosts supports exact/suffix matching, and block_hosts /
        block_private_ips still take precedence before opening any raw tunnel."""
        from impersonate_proxy.server import is_host_raw_tunnel, raw_tunnel

        ctx = ProxyContext(ProxyConfig(raw_tunnel_hosts=("pinned.example.com",)))
        assert is_host_raw_tunnel(ctx, "pinned.example.com") is True
        assert is_host_raw_tunnel(ctx, "API.PINNED.EXAMPLE.COM.") is True
        assert is_host_raw_tunnel(ctx, "notpinned.example.com") is False

        # raw_tunnel must honor ctx.config.connect_timeout.
        ctx_t = ProxyContext(ProxyConfig(connect_timeout=4.25))
        with socket.socket() as dummy_sock, patch("socket.create_connection", side_effect=OSError("boom")) as mock_conn:
            raw_tunnel(ctx_t, dummy_sock, "example.com", 443)
            mock_conn.assert_called_once_with(("example.com", 443), timeout=4.25)

        # block_hosts and block_private_ips must reject CONNECT with 403 even if listed in raw_tunnel_hosts.
        ctx_guard = ProxyContext(
            ProxyConfig(
                block_hosts=("blocked.test",),
                raw_tunnel_hosts=("blocked.test", "127.0.0.1"),
                block_private_ips=True,
            )
        )
        server, proxy_url = start_proxy(ctx_guard)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            for target in ("blocked.test:443", "127.0.0.1:443"):
                raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                raw.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                status, _ = _read_response(raw)
                raw.close()
                assert status == 403

            # Bad host:port gets 400 and records a 4xx status in stats.
            raw = socket.create_connection(("127.0.0.1", port), timeout=10)
            raw.sendall(b"CONNECT example.com:notaport HTTP/1.1\r\nHost: example.com\r\n\r\n")
            status, _ = _read_response(raw)
            raw.close()
            assert status == 400
            assert ctx_guard.stats.snapshot(0).status_classes.get("4xx") == 3
        finally:
            server.shutdown()
            ctx_guard.clear_session_pool()

    def test_raw_tunnel_half_close_preserves_server_response(self):
        """Client SHUT_WR half-close must propagate upstream without truncating the server's reply."""
        import threading

        upstream = socket.socket()
        upstream.bind(("127.0.0.1", 0))
        upstream.listen(1)
        upstream_port = upstream.getsockname()[1]

        def _server_wait_eof_then_reply() -> None:
            conn, _ = upstream.accept()
            try:
                received = b""
                while chunk := conn.recv(4096):
                    received += chunk
                conn.sendall(b"echo:" + received)
            finally:
                conn.close()
                upstream.close()

        t = threading.Thread(target=_server_wait_eof_then_reply, daemon=True)
        t.start()

        ctx = ProxyContext(ProxyConfig(raw_tunnel_hosts=("127.0.0.1",)))
        server, proxy_url = start_proxy(ctx)
        port = int(proxy_url.rsplit(":", 1)[1])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                raw.sendall(f"CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                status, _ = _read_response(raw)
                assert status == 200
                raw.sendall(b"half-close-payload")
                raw.shutdown(socket.SHUT_WR)
                reply = b""
                while chunk := raw.recv(4096):
                    reply += chunk
            t.join(timeout=5)
            assert reply == b"echo:half-close-payload"
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_open_raw_tunnel_upstream_caps_connect_response_headers(self):
        """_open_raw_tunnel_upstream rejects excessive headers and overlong header lines with OSError."""
        import threading

        from impersonate_proxy.server import _MAX_HEADER_LINE_LENGTH, _MAX_HEADERS, _open_raw_tunnel_upstream

        def _run_fake_proxy(response_bytes: bytes) -> int:
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            def _serve() -> None:
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    conn.sendall(response_bytes)
                finally:
                    conn.close()
                    srv.close()

            threading.Thread(target=_serve, daemon=True).start()
            return port

        too_many = (
            b"HTTP/1.1 200 Connection Established\r\n"
            + b"".join(f"X-H-{i}: v\r\n".encode() for i in range(_MAX_HEADERS + 5))
            + b"\r\n"
        )
        port_many = _run_fake_proxy(too_many)
        ctx_many = ProxyContext(ProxyConfig(upstream_proxy=f"http://127.0.0.1:{port_many}"))
        with pytest.raises(OSError, match="too many CONNECT response headers"):
            _open_raw_tunnel_upstream(ctx_many, "example.com", 443)

        overlong = (
            b"HTTP/1.1 200 Connection Established\r\nX-Long: " + b"a" * (_MAX_HEADER_LINE_LENGTH + 100) + b"\r\n\r\n"
        )
        port_long = _run_fake_proxy(overlong)
        ctx_long = ProxyContext(ProxyConfig(upstream_proxy=f"http://127.0.0.1:{port_long}"))
        with pytest.raises(OSError, match="header line too long"):
            _open_raw_tunnel_upstream(ctx_long, "example.com", 443)


class TestConnectSecurityHardening:
    @pytest.mark.parametrize(
        "smuggled_target",
        [
            "@169.254.169.254/latest/meta-data/",
            "@blocked.example/secret",
            ":8443/admin",
            ".blocked.example/",
            "https://blocked.example/path",
        ],
    )
    def test_mitm_rejects_non_origin_form_request_target(self, mitm_proxy, smuggled_target: str):
        """Non-origin-form request targets inside MITM must be rejected with 400 so they cannot smuggle URL host/port."""
        _, proxy_url, ca_dir = mitm_proxy
        called = False

        def should_not_be_called(*args, **kwargs):
            nonlocal called
            called = True
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", should_not_be_called):
            tls = _open_tunnel(proxy_url, "allowed.test", ca_dir)
            try:
                tls.sendall(f"GET {smuggled_target} HTTP/1.1\r\nHost: allowed.test\r\n\r\n".encode())
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 400
        assert not called

    def test_mitm_allows_options_asterisk(self, mitm_proxy):
        """OPTIONS * is valid per RFC 9110 and must remain accepted."""
        _, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "allowed.test", ca_dir)
            try:
                tls.sendall(b"OPTIONS * HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 200

    def test_mitm_rejects_excessive_headers_and_unsupported_te(self, mitm_proxy):
        """Excessive headers, malformed headers, and unsupported Transfer-Encoding must return 400."""
        _, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            # Too many headers (> 128)
            tls = _open_tunnel(proxy_url, "allowed.test", ca_dir)
            try:
                many_headers = "".join(f"X-H-{i}: val\r\n" for i in range(140))
                tls.sendall(f"GET / HTTP/1.1\r\nHost: allowed.test\r\n{many_headers}\r\n".encode())
                status, _ = _read_response(tls)
            finally:
                tls.close()
            assert status == 400

            # Unsupported non-chunked Transfer-Encoding
            tls = _open_tunnel(proxy_url, "allowed.test", ca_dir)
            try:
                tls.sendall(b"POST / HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: gzip\r\n\r\n")
                status, _ = _read_response(tls)
            finally:
                tls.close()
            assert status == 400

            # Signed Content-Length (+5) rejected
            tls = _open_tunnel(proxy_url, "allowed.test", ca_dir)
            try:
                tls.sendall(b"POST / HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: +5\r\n\r\nhello")
                status, _ = _read_response(tls)
            finally:
                tls.close()
            assert status == 400

    @pytest.mark.parametrize(
        "bad_target",
        [
            ":443",
            "example.com:0",
            "example.com:70000",
            "::1",
            "x@internal.corp:443",
            "user:pass@internal.corp:443",
            "example.com/path:443",
            "example.com?q=1:443",
            "example.com#frag:443",
            "bad host.test:443",
            "a..b.test:443",
            "-leading.test:443",
            "127.1:443",
            "2130706433:443",
            "0177.0.0.1:443",
            "[not-ipv6]:443",
            "[fe80::1%eth0]:443",
        ],
    )
    def test_connect_rejects_invalid_authority_and_port(self, mitm_proxy, bad_target: str):
        _, proxy_url, _ = mitm_proxy
        port = int(proxy_url.rsplit(":", 1)[1])
        raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            raw.sendall(f"CONNECT {bad_target} HTTP/1.1\r\nHost: {bad_target}\r\n\r\n".encode())
            status, _ = _read_response(raw)
        finally:
            raw.close()
        assert status == 400

    def test_connect_rejects_userinfo_bypass_before_block_host_or_cert(self):
        """CONNECT x@internal.corp:443 must fail 400 before block-host/raw-tunnel/cert generation."""
        with tempfile.TemporaryDirectory() as ca_dir:
            ctx = ProxyContext(
                ProxyConfig(
                    ca_dir=ca_dir,
                    block_hosts=("internal.corp",),
                    raw_tunnel_hosts=("internal.corp",),
                )
            )
            init_ca(ctx, ca_dir)
            server, proxy_url = start_proxy(ctx)
            port = int(proxy_url.rsplit(":", 1)[1])
            try:
                with patch("impersonate_proxy.server.get_cert_for_host") as mock_cert:
                    raw = socket.create_connection(("127.0.0.1", port), timeout=10)
                    try:
                        raw.sendall(b"CONNECT x@internal.corp:443 HTTP/1.1\r\nHost: internal.corp\r\n\r\n")
                        status, _ = _read_response(raw)
                    finally:
                        raw.close()
                    assert status == 400
                    mock_cert.assert_not_called()
            finally:
                server.shutdown()
                ctx.clear_session_pool()

    def test_mitm_sanitizes_upstream_response_crlf_headers(self, mitm_proxy):
        """Upstream response headers containing CR/LF must be dropped so they cannot split MITM responses."""
        from curl_cffi.requests.headers import Headers

        _, proxy_url, ca_dir = mitm_proxy
        resp = _FakeResponse(status_code=200, body=b"safe-body")
        resp.headers = Headers(
            [
                ("Content-Type", "text/plain"),
                ("X-Evil", "ok\r\nHTTP/1.1 200 OK\r\nX-Injected: pwn"),
                ("X-Good", "clean"),
            ]
        )
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: resp):
            tls = _open_tunnel(proxy_url, "crlf.test", ca_dir)
            try:
                tls.sendall(b"GET /1 HTTP/1.1\r\nHost: crlf.test\r\n\r\n")
                s1, b1 = _read_response(tls)
                tls.sendall(b"GET /2 HTTP/1.1\r\nHost: crlf.test\r\nConnection: close\r\n\r\n")
                raw2 = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    raw2 += chunk
            finally:
                tls.close()
        assert (s1, b1) == (200, b"safe-body")
        assert b"X-Injected" not in raw2
        assert b"X-Evil" not in raw2
        assert b"X-Good: clean\r\n" in raw2

    def test_mitm_head_omits_compressed_content_length_when_encoding_stripped(self, mitm_proxy):
        """HEAD with Content-Encoding: gzip must not forward mismatched compressed Content-Length."""
        _, proxy_url, ca_dir = mitm_proxy
        resp = _FakeResponse(status_code=200, body=b"")
        resp.headers["Content-Encoding"] = "gzip"
        resp.headers["Content-Length"] = "123"
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: resp):
            tls = _open_tunnel(proxy_url, "head-gzip.test", ca_dir)
            try:
                tls.sendall(b"HEAD /compressed HTTP/1.1\r\nHost: head-gzip.test\r\nConnection: close\r\n\r\n")
                raw = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            finally:
                tls.close()
        head = raw.partition(b"\r\n\r\n")[0].decode("latin-1")
        assert head.startswith("HTTP/1.1 200 ")
        assert "content-encoding:" not in head.lower()
        assert "content-length:" not in head.lower()

    def test_mitm_strips_connection_nominated_hop_by_hop_headers(self, mitm_proxy):
        """Headers listed in incoming Connection header must be stripped (RFC 9110 §7.6.1)."""
        _, proxy_url, ca_dir = mitm_proxy
        seen: list[dict[str, str]] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append(dict(headers))
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "hop.test", ca_dir)
            try:
                tls.sendall(
                    b"GET /x HTTP/1.1\r\n"
                    b"Host: hop.test\r\n"
                    b"Connection: close, X-Hop-Secret, X-Temp\r\n"
                    b"X-Hop-Secret: secret\r\n"
                    b"X-Temp: dropme\r\n"
                    b"X-Keep: yes\r\n\r\n"
                )
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 200
        assert seen == [{"X-Keep": "yes"}]

    def test_mitm_expect_100_continue_and_413_without_100(self, mitm_proxy):
        """Expect: 100-continue emits 100 Continue before reading body, but omits it on 413."""
        ctx, proxy_url, ca_dir = mitm_proxy
        ctx.config.max_body_size = 16
        seen: list[tuple[dict[str, str], bytes | None]] = []

        def fake_do_request(c, method, url, headers, body, allow_redirects=False):
            seen.append((dict(headers), body))
            return _FakeResponse()

        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "expect.test", ca_dir)
            try:
                tls.sendall(
                    b"POST /upload HTTP/1.1\r\n"
                    b"Host: expect.test\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Length: 5\r\n"
                    b"Connection: close\r\n\r\n"
                )
                interim = tls.recv(4096)
                assert interim == b"HTTP/1.1 100 Continue\r\n\r\n"
                tls.sendall(b"hello")
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 200
        assert seen == [({"Content-Length": "5"}, b"hello")]

        # Oversized body must get 413 immediately without 100 Continue.
        with patch("impersonate_proxy.server.do_request", fake_do_request):
            tls = _open_tunnel(proxy_url, "expect.test", ca_dir)
            try:
                tls.sendall(
                    b"POST /big HTTP/1.1\r\nHost: expect.test\r\nExpect: 100-continue\r\nContent-Length: 999\r\n\r\n"
                )
                resp_raw = tls.recv(4096)
            finally:
                tls.close()
        assert not resp_raw.startswith(b"HTTP/1.1 100")
        assert b"413" in resp_raw.split(b"\r\n", 1)[0]

    def test_curl_error_redacted_in_logs_when_debug_false(self, mitm_proxy, caplog):
        """CurlError messages leaking hostnames/proxy details must be redacted when debug=False."""
        import logging

        from curl_cffi import CurlError

        from impersonate_proxy.session_pool import do_request

        ctx, proxy_url, ca_dir = mitm_proxy
        ctx.config.debug = False
        secret_err = CurlError(
            "Failed to perform, curl: (6) Could not resolve host: secret.internal.corp via http://user:pw@10.0.0.9:8080",
            code=6,
        )

        # 1. session_pool.do_request redacts CurlError when debug=False.
        with (
            caplog.at_level(logging.ERROR, logger="impersonate-proxy"),
            patch("impersonate_proxy.session_pool._issue_request", side_effect=secret_err),
        ):
            assert do_request(ctx, "GET", "https://secret.internal.corp/api", {}, None) is None
        error_msgs = [r.message for r in caplog.records if r.levelno >= logging.ERROR]
        assert any("CurlError(code=6)" in m for m in error_msgs)
        assert not any("secret.internal.corp" in m or "10.0.0.9" in m or "user:pw" in m for m in error_msgs)

        # 2. MITM mid-stream CurlError(code=56) redacts details when debug=False.
        caplog.clear()

        class _ResettingResponse(_FakeResponse):
            def iter_content(self):
                raise CurlError("Recv failure: Connection reset by peer 10.20.30.40", code=56)

        with (
            caplog.at_level(logging.WARNING, logger="impersonate-proxy"),
            patch("impersonate_proxy.server.do_request", lambda *a, **k: _ResettingResponse()),
        ):
            tls = _open_tunnel(proxy_url, "reset.test", ca_dir)
            try:
                tls.sendall(b"GET /stream HTTP/1.1\r\nHost: reset.test\r\nConnection: close\r\n\r\n")
                tls.recv(4096)
            finally:
                tls.close()
        warn_msgs = [r.message for r in caplog.records if r.levelno >= logging.WARNING]
        assert any("CurlError(code=56)" in m for m in warn_msgs)
        assert not any("10.20.30.40" in m for m in warn_msgs)

        # 3. debug=True retains full error text for diagnostics.
        ctx.config.debug = True
        assert "secret.internal.corp" in ctx.format_error(secret_err)

    @pytest.mark.parametrize(
        "bad_request",
        [
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: chunked\r\n\r\n5_0\r\n"
            + b"a" * 80
            + b"\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloBAD\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nContent-Length : 5\r\n\r\nhello",
            b"POST / HTTP/1.1\r\nHost: smuggle.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            b"BAD METHOD / HTTP/1.1\r\nHost: smuggle.test\r\n\r\n",
            b"GET / JUNK\r\nHost: smuggle.test\r\n\r\n",
        ],
    )
    def test_mitm_rejects_smuggled_chunked_and_malformed_request_lines(self, mitm_proxy, bad_request: bytes):
        """Strict RFC 9112 framing must reject ambiguous TE, non-hex chunk sizes, bad terminators,
        header-name whitespace before colon, and invalid method/version tokens."""
        _, proxy_url, ca_dir = mitm_proxy
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            tls = _open_tunnel(proxy_url, "smuggle.test", ca_dir)
            try:
                tls.sendall(bad_request)
                status, _ = _read_response(tls)
            finally:
                tls.close()
        assert status == 400
