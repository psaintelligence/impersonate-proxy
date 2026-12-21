"""Unit tests for open-proxy guardrails: proxy authentication and client allowlist."""

import base64
import socket
from unittest.mock import patch

import pytest

from impersonate_proxy.cert_manager import init_ca
from impersonate_proxy.context import ProxyConfig, ProxyContext
from impersonate_proxy.server import is_client_allowed, is_target_private, proxy_auth_ok
from tests.helpers import FakeResponse as _FakeResponse
from tests.helpers import read_http_response as _read_response
from tests.helpers import start_proxy as _start_server

_AUTH_TOKEN = base64.b64encode(b"user:secret").decode()


def _raw_request(proxy_url: str, payload: bytes) -> tuple[int, bytes]:
    host, port = proxy_url.split("//")[1].split(":")
    s = socket.create_connection((host, int(port)), timeout=10)
    try:
        s.sendall(payload)
        return _read_response(s)
    finally:
        s.close()


class TestProxyAuthUnit:
    def test_no_config_allows_all(self):
        ctx = ProxyContext(ProxyConfig())
        assert proxy_auth_ok(ctx, None) is True
        assert proxy_auth_ok(ctx, "Basic whatever") is True

    def test_correct_credentials_accepted(self):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret"))
        assert proxy_auth_ok(ctx, f"Basic {_AUTH_TOKEN}") is True
        assert proxy_auth_ok(ctx, f"basic {_AUTH_TOKEN}") is True

    def test_wrong_or_missing_credentials_rejected(self):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret"))
        assert proxy_auth_ok(ctx, None) is False
        assert proxy_auth_ok(ctx, "Basic wrongtoken") is False
        assert proxy_auth_ok(ctx, "Bearer x") is False
        assert proxy_auth_ok(ctx, "") is False

    def test_multi_user_proxy_auth_users_and_auth_file(self, tmp_path, caplog):
        """proxy_auth_users accepts multiple credentials, preserves '#' and ',' in passwords,
        warns on permissive POSIX modes, and reloads atomically on SIGHUP."""
        import logging
        import os

        from impersonate_proxy.main import parse_auth_file, reload_access_lists

        auth_file = tmp_path / "users.txt"
        auth_file.write_text("# comment\n\nalice:p@ss#1,2\nbob:hunter2\nmalformed_no_colon\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(auth_file, 0o644)

        with caplog.at_level(logging.WARNING, logger="impersonate-proxy"):
            users = parse_auth_file(str(auth_file))
        assert users == ("alice:p@ss#1,2", "bob:hunter2")
        assert any("malformed line" in r.message for r in caplog.records)
        if os.name == "posix":
            assert any("overly permissive mode" in r.message for r in caplog.records)

        ctx = ProxyContext(ProxyConfig(proxy_auth_users=users))
        tok_alice = base64.b64encode(b"alice:p@ss#1,2").decode()
        tok_bob = base64.b64encode(b"bob:hunter2").decode()
        tok_other = base64.b64encode(b"eve:nope").decode()
        assert proxy_auth_ok(ctx, f"Basic {tok_alice}") is True
        assert proxy_auth_ok(ctx, f"Basic {tok_bob}") is True
        assert proxy_auth_ok(ctx, f"Basic {tok_other}") is False

        # Live reload rotates credentials; missing file keeps existing users intact.
        auth_file.write_text("carol:newpass\n", encoding="utf-8")
        assert reload_access_lists(ctx, proxy_auth_file=str(auth_file)) is True
        tok_carol = base64.b64encode(b"carol:newpass").decode()
        assert proxy_auth_ok(ctx, f"Basic {tok_carol}") is True
        assert proxy_auth_ok(ctx, f"Basic {tok_alice}") is False
        assert reload_access_lists(ctx, proxy_auth_file=str(tmp_path / "missing.txt")) is False
        assert proxy_auth_ok(ctx, f"Basic {tok_carol}") is True


class TestProxyAuthPlainHTTP:
    @pytest.fixture()
    def auth_server(self):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret"))
        server, proxy_url = _start_server(ctx)
        yield ctx, proxy_url
        server.shutdown()
        ctx.clear_session_pool()

    def test_missing_credentials_407(self, auth_server):
        _, proxy_url = auth_server
        status, _ = _raw_request(proxy_url, b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
        assert status == 407

    def test_missing_credentials_407_before_url_syntax_error(self, auth_server):
        """Unauthenticated plain-HTTP requests with bad URLs must get 407, not 400 (consistent with CONNECT)."""
        _, proxy_url = auth_server
        status, _ = _raw_request(proxy_url, b"GET /relative-bad-url HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
        assert status == 407

    def test_wrong_credentials_407(self, auth_server):
        _, proxy_url = auth_server
        status, _ = _raw_request(
            proxy_url,
            b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n"
            b"Proxy-Authorization: Basic d3Jvbmc6d3Jvbmc=\r\n\r\n",
        )
        assert status == 407

    def test_correct_credentials_pass(self, auth_server):
        _, proxy_url = auth_server
        with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
            status, _ = _raw_request(
                proxy_url,
                f"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n"
                f"Proxy-Authorization: Basic {_AUTH_TOKEN}\r\n\r\n".encode(),
            )
        assert status == 200


class TestProxyAuthConnect:
    def test_missing_credentials_407_before_tunnel(self):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret"))
        server, proxy_url = _start_server(ctx)
        try:
            status, _ = _raw_request(proxy_url, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            assert status == 407
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_missing_credentials_407_before_bad_connect_authority(self):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret"))
        server, proxy_url = _start_server(ctx)
        try:
            status, _ = _raw_request(proxy_url, b"CONNECT not-a-valid-authority HTTP/1.1\r\nHost: bad\r\n\r\n")
            assert status == 407
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_correct_credentials_get_200(self, tmp_path):
        ctx = ProxyContext(ProxyConfig(proxy_auth="user:secret", ca_dir=str(tmp_path)))
        init_ca(ctx, str(tmp_path))
        server, proxy_url = _start_server(ctx)
        try:
            with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
                host, port = proxy_url.split("//")[1].split(":")
                s = socket.create_connection((host, int(port)), timeout=10)
                try:
                    s.sendall(
                        f"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n"
                        f"Proxy-Authorization: Basic {_AUTH_TOKEN}\r\n\r\n".encode()
                    )
                    status, _ = _read_response(s)
                finally:
                    s.close()
            assert status == 200
        finally:
            server.shutdown()
            ctx.clear_session_pool()


class TestAllowFromUnit:
    def test_empty_allows_all(self):
        ctx = ProxyContext(ProxyConfig())
        assert is_client_allowed(ctx, "203.0.113.7") is True

    def test_bare_ip_matches_auto_netblock(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("192.168.1.7",)))
        assert is_client_allowed(ctx, "192.168.1.55") is True
        assert is_client_allowed(ctx, "10.0.0.1") is False

    def test_explicit_cidr_membership(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("10.0.0.0/8",)))
        assert is_client_allowed(ctx, "10.200.1.2") is True
        assert is_client_allowed(ctx, "11.0.0.1") is False

    def test_ipv6_and_mixed_entries(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("2001:db8::/32", "192.168.1.7")))
        assert is_client_allowed(ctx, "2001:db8::1") is True
        assert is_client_allowed(ctx, "2001:db9::1") is False
        assert is_client_allowed(ctx, "192.168.1.9") is True
        assert is_client_allowed(ctx, "::ffff:192.168.1.9") is True

    def test_unverifiable_ip_denied_when_list_active(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("10.0.0.0/8",)))
        assert is_client_allowed(ctx, "not-an-ip") is False

    def test_invalid_entries_skipped(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("garbage", "127.0.0.1")))
        assert is_client_allowed(ctx, "127.0.0.1") is True


class TestAllowFromIntegration:
    def test_foreign_client_ip_403(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("10.0.0.0/8",)))
        server, proxy_url = _start_server(ctx)
        try:
            status, _ = _raw_request(proxy_url, b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
            assert status == 403
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_loopback_allowed_when_listed(self):
        ctx = ProxyContext(ProxyConfig(allow_from=("127.0.0.1",)))
        server, proxy_url = _start_server(ctx)
        try:
            with patch("impersonate_proxy.server.do_request", lambda *a, **k: _FakeResponse()):
                status, _ = _raw_request(proxy_url, b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
            assert status == 200
        finally:
            server.shutdown()
            ctx.clear_session_pool()


class TestBlockPrivateIPs:
    @pytest.mark.parametrize(
        "target",
        [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ],
    )
    def test_private_ip_literals_blocked_when_enabled(self, target: str):
        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        assert is_target_private(ctx, target) is True
        ctx_off = ProxyContext(ProxyConfig(block_private_ips=False))
        assert is_target_private(ctx_off, target) is False

    @pytest.mark.parametrize("target", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
    def test_public_ip_literals_allowed(self, target: str):
        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        assert is_target_private(ctx, target) is False

    def test_hostname_resolving_to_private_ip_blocked(self):
        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        with patch("socket.getaddrinfo", return_value=fake_addrinfo):
            assert is_target_private(ctx, "metadata.internal.example") is True

        public_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        with patch("socket.getaddrinfo", return_value=public_addrinfo):
            assert is_target_private(ctx, "example.com") is False

        # DNS resolution failure must fail closed when --block-private-ips is active.
        with patch("socket.getaddrinfo", side_effect=OSError("DNS failure")):
            assert is_target_private(ctx, "unresolvable.internal.example") is True

    def test_block_private_ips_rejects_connect_and_plain_http_with_403(self):
        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        server, proxy_url = _start_server(ctx)
        try:
            s1, _ = _raw_request(proxy_url, b"CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
            assert s1 == 403
            s2, _ = _raw_request(proxy_url, b"GET http://127.0.0.1:8080/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert s2 == 403
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_resolve_and_validate_pins_ip_and_rejects_mixed_results(self):
        """Mixed public+private DNS answers must be rejected; public answers return pinned IPs."""
        from impersonate_proxy.server import resolve_and_validate_target

        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        mixed = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        with patch("socket.getaddrinfo", return_value=mixed):
            assert resolve_and_validate_target(ctx, "rebind.example") is None

        public_multi = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]
        with patch("socket.getaddrinfo", return_value=public_multi):
            ips = resolve_and_validate_target(ctx, "example.com")
            assert ips == ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]

    def test_block_private_ips_pins_curl_opt_resolve_and_restores_session(self):
        """AsyncUpstreamPool pins CurlOpt.RESOLVE via ContextVar during the call and resets afterwards."""
        import asyncio

        from curl_cffi import CurlOpt

        from impersonate_proxy.session_pool import (
            AsyncUpstreamPool,
            _build_resolve_entries,
            _ImpersonateAsyncSession,
        )

        assert _build_resolve_entries("https://example.com/p", ["93.184.216.34"]) == [
            "-example.com:443",
            "+example.com:443:93.184.216.34",
        ]
        assert _build_resolve_entries("http://example.com:8080/p", ["93.184.216.34", "2606:4700::1"]) == [
            "-example.com:8080",
            "+example.com:8080:93.184.216.34,[2606:4700::1]",
        ]
        # IP literals need no CURLOPT_RESOLVE override.
        assert _build_resolve_entries("https://93.184.216.34/p", ["93.184.216.34"]) is None

        ctx = ProxyContext(ProxyConfig(block_private_ips=True))
        seen_resolve: list[dict[object, object]] = []

        class _FakeSession:
            def __init__(self) -> None:
                self._base_curl_options: dict[object, object] = {}

            curl_options = _ImpersonateAsyncSession.curl_options

            async def request(self, **kwargs):
                del kwargs
                seen_resolve.append(dict(self.curl_options))
                return _FakeResponse()

            async def close(self) -> None:
                pass

        pool = AsyncUpstreamPool(ctx)
        fake_sess = _FakeSession()
        try:
            with patch.object(pool, "_ensure_session", return_value=fake_sess):
                entries = _build_resolve_entries("https://example.com/a", ["93.184.216.34"])
                asyncio.run_coroutine_threadsafe(
                    pool._do_async_request({"method": "GET", "url": "https://example.com/a"}, entries),
                    pool._loop,
                ).result(timeout=5)
                assert seen_resolve == [{CurlOpt.RESOLVE: ["-example.com:443", "+example.com:443:93.184.216.34"]}]
                # Subsequent unpinned call sees empty curl_options (ContextVar reset).
                asyncio.run_coroutine_threadsafe(
                    pool._do_async_request({"method": "GET", "url": "https://example.com/b"}, None),
                    pool._loop,
                ).result(timeout=5)
                assert seen_resolve[-1] == {}
        finally:
            pool.close()
            ctx.clear_session_pool()

    def test_block_private_ips_raw_tunnel_connects_directly_to_pinned_ip(self):
        """Raw tunnel with --block-private-ips must connect to the validated IP, not re-resolve host."""
        from unittest.mock import MagicMock

        ctx = ProxyContext(ProxyConfig(block_private_ips=True, raw_tunnel_hosts=("pinned.example",)))
        server, proxy_url = _start_server(ctx)
        public_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        fake_upstream = MagicMock(spec=socket.socket)
        connect_targets: list[tuple[str, int]] = []

        real_create_connection = socket.create_connection
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, port, *args, **kwargs):
            if host == "127.0.0.1":
                return real_getaddrinfo(host, port, *args, **kwargs)
            return public_addrinfo

        def fake_create_connection(addr, timeout=None):
            if addr[0] == "127.0.0.1":
                return real_create_connection(addr, timeout=timeout)
            connect_targets.append(addr)
            return fake_upstream

        try:
            with (
                patch("socket.getaddrinfo", side_effect=fake_getaddrinfo),
                patch("socket.create_connection", side_effect=fake_create_connection),
                patch("impersonate_proxy.server.raw_tunnel"),
            ):
                status, _ = _raw_request(
                    proxy_url, b"CONNECT pinned.example:443 HTTP/1.1\r\nHost: pinned.example\r\n\r\n"
                )
            assert status == 200
            assert connect_targets == [("93.184.216.34", 443)]
        finally:
            server.shutdown()
            ctx.clear_session_pool()

    def test_block_private_ips_with_custom_dns_logs_warning(self, caplog):
        """Combining --block-private-ips with --dns / DoH must emit a clear warning."""
        import logging

        with caplog.at_level(logging.WARNING, logger="impersonate-proxy"):
            ProxyConfig(block_private_ips=True, dns="https://1.1.1.1/dns-query")
        assert any("block-private-ips" in rec.message and "--dns" in rec.message for rec in caplog.records)
