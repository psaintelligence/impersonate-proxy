"""Offline RPS and throughput regression tests.

These tests run entirely against local loopback mocks (no external network)
with conservative floor thresholds designed to catch severe throughput
regressions (e.g. broken session pooling, accidental lock serialization, or
per-request keygen regressions) without flaking on shared CI runners.

Override thresholds in slow environments via environment variables:
  * ``IMPERSONATE_PROXY_MIN_HTTP_RPS`` (default: 20.0)
  * ``IMPERSONATE_PROXY_MIN_MITM_RPS`` (default: 300.0)
  * ``IMPERSONATE_PROXY_MIN_CERT_PER_SEC`` (default: 20.0)
"""

import concurrent.futures
import os
import socket
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer as StdlibThreadingHTTPServer
from unittest.mock import patch

import requests

from impersonate_proxy.cert_manager import get_cert_for_host, init_ca
from impersonate_proxy.context import ProxyConfig, ProxyContext
from tests.helpers import FakeResponse, read_http_response, start_proxy

MIN_HTTP_RPS = float(os.environ.get("IMPERSONATE_PROXY_MIN_HTTP_RPS", "20.0"))
MIN_MITM_RPS = float(os.environ.get("IMPERSONATE_PROXY_MIN_MITM_RPS", "300.0"))
MIN_CERT_PER_SEC = float(os.environ.get("IMPERSONATE_PROXY_MIN_CERT_PER_SEC", "20.0"))


class _FastUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")


class TestRPSPerformance:
    def test_plain_http_concurrent_rps(self) -> None:
        """Concurrent plain-HTTP proxying through the curl_cffi session pool must sustain >= MIN_HTTP_RPS."""
        upstream = StdlibThreadingHTTPServer(("127.0.0.1", 0), _FastUpstreamHandler)
        upstream.daemon_threads = True
        uport = upstream.server_address[1]
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        target_url = f"http://127.0.0.1:{uport}/ping"

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                ctx = ProxyContext(ProxyConfig(ca_dir=tmpdir, quiet=True))
                init_ca(ctx, tmpdir)
                server, proxy_url = start_proxy(ctx)
                try:
                    # Warm up the session pool before timing.
                    warm = requests.get(target_url, proxies={"http": proxy_url}, timeout=10)
                    assert warm.status_code == 200

                    num_requests = 100
                    started = time.perf_counter()

                    def _one(_: int) -> bool:
                        resp = requests.get(target_url, proxies={"http": proxy_url}, timeout=10)
                        return resp.status_code == 200 and resp.content == b"OK"

                    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
                        ok = sum(executor.map(_one, range(num_requests)))

                    elapsed = time.perf_counter() - started
                    rps = num_requests / elapsed
                    assert ok == num_requests, f"Only {ok}/{num_requests} requests succeeded"
                    assert rps >= MIN_HTTP_RPS, (
                        f"Plain-HTTP RPS regressed: {rps:.1f} RPS < floor {MIN_HTTP_RPS:.1f} RPS "
                        f"({num_requests} reqs in {elapsed:.3f}s)"
                    )
                finally:
                    server.shutdown()
                    ctx.clear_session_pool()
        finally:
            upstream.shutdown()
            upstream.server_close()

    def test_mitm_keepalive_tunnel_rps(self) -> None:
        """MITM TLS keep-alive framing and chunked streaming must sustain >= MIN_MITM_RPS."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ctx = ProxyContext(ProxyConfig(ca_dir=tmpdir, quiet=True))
            init_ca(ctx, tmpdir)
            server, proxy_url = start_proxy(ctx)
            proxy_host, proxy_port = proxy_url.split("//")[1].split(":")
            try:
                with patch("impersonate_proxy.server.do_request", lambda *a, **k: FakeResponse(body=b"ok")):
                    raw = socket.create_connection((proxy_host, int(proxy_port)), timeout=10)
                    raw.sendall(b"CONNECT perf.test:443 HTTP/1.1\r\nHost: perf.test\r\n\r\n")
                    buf = b""
                    while b"\r\n\r\n" not in buf:
                        chunk = raw.recv(4096)
                        assert chunk, "Proxy closed before CONNECT response"
                        buf += chunk
                    assert buf.startswith(b"HTTP/1.1 200 ")

                    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    tls_ctx.load_verify_locations(cafile=os.path.join(tmpdir, "ca.crt"))
                    tls = tls_ctx.wrap_socket(raw, server_hostname="perf.test")
                    try:
                        num_requests = 200
                        started = time.perf_counter()
                        for _ in range(num_requests):
                            tls.sendall(b"GET /ping HTTP/1.1\r\nHost: perf.test\r\n\r\n")
                            status, body = read_http_response(tls)
                            assert status == 200 and body == b"ok"
                        elapsed = time.perf_counter() - started
                    finally:
                        tls.close()

                rps = num_requests / elapsed
                assert rps >= MIN_MITM_RPS, (
                    f"MITM keep-alive RPS regressed: {rps:.1f} RPS < floor {MIN_MITM_RPS:.1f} RPS "
                    f"({num_requests} reqs in {elapsed:.3f}s)"
                )
            finally:
                server.shutdown()
                ctx.clear_session_pool()

    def test_dynamic_leaf_cert_generation_rate(self) -> None:
        """Uncached ECDSA P-256 leaf cert issuance with static leaf-key reuse must sustain >= MIN_CERT_PER_SEC."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ctx = ProxyContext(ProxyConfig(ca_dir=tmpdir, quiet=True))
            init_ca(ctx, tmpdir)
            # Warm static leaf key once.
            get_cert_for_host(ctx, "warmup.perf.test")

            num_hosts = 20
            started = time.perf_counter()
            for i in range(num_hosts):
                get_cert_for_host(ctx, f"host-{i}.perf.test")
            elapsed = time.perf_counter() - started

            rate = num_hosts / elapsed
            assert rate >= MIN_CERT_PER_SEC, (
                f"Leaf cert generation regressed: {rate:.1f} certs/s < floor {MIN_CERT_PER_SEC:.1f} certs/s "
                f"({num_hosts} certs in {elapsed:.3f}s)"
            )
