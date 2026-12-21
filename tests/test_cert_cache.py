"""Unit tests for CA initialization and host certificate caching."""

import os
import tempfile
from unittest.mock import patch

import pytest

from impersonate_proxy.cert_manager import CAInitError, _load_ca_files, get_cert_for_host, init_ca
from impersonate_proxy.context import ProxyConfig, ProxyContext


@pytest.fixture()
def ctx() -> ProxyContext:
    return ProxyContext(ProxyConfig())


class TestCertCache:
    @pytest.fixture(autouse=True)
    def setup_ca(self, ctx: ProxyContext):
        with tempfile.TemporaryDirectory() as tmpdir:
            init_ca(ctx, tmpdir)
            yield

    def test_init_ca(self, ctx: ProxyContext):
        from cryptography import x509

        assert ctx.ca_key is not None
        assert ctx.ca_cert is not None
        bc = ctx.ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
        assert bc.critical is True
        assert bc.value == x509.BasicConstraints(ca=True, path_length=0)

    def test_init_ca_saves_and_loads(self):
        fresh_ctx = ProxyContext(ProxyConfig())
        with tempfile.TemporaryDirectory() as tmpdir:
            init_ca(fresh_ctx, tmpdir)
            key_path = os.path.join(tmpdir, "ca.key")
            cert_path = os.path.join(tmpdir, "ca.crt")
            assert os.path.exists(key_path)
            assert os.path.exists(cert_path)

            with open(cert_path, "rb") as f:
                cert1_pem = f.read()

            # Second call should load existing key/cert
            init_ca(fresh_ctx, tmpdir)
            with open(cert_path, "rb") as f:
                cert2_pem = f.read()
            assert cert1_pem == cert2_pem

    def test_get_cert_for_host_caches(self, ctx: ProxyContext):
        ctx.host_cert_cache.clear()
        ssl_ctx1 = get_cert_for_host(ctx, "test.example.com")
        ssl_ctx2 = get_cert_for_host(ctx, "test.example.com")
        assert ssl_ctx1 is ssl_ctx2

    def test_get_cert_for_host_different_hosts(self, ctx: ProxyContext):
        ctx.host_cert_cache.clear()
        ssl_ctx1 = get_cert_for_host(ctx, "host1.example.com")
        ssl_ctx2 = get_cert_for_host(ctx, "host2.example.com")
        assert ssl_ctx1 is not ssl_ctx2

    def test_get_cert_for_ip_address(self, ctx: ProxyContext):
        ctx.host_cert_cache.clear()
        ssl_ctx = get_cert_for_host(ctx, "1.2.3.4")
        assert ssl_ctx is not None

    def test_cache_eviction(self, ctx: ProxyContext):
        ctx.host_cert_cache.clear()
        old_max = ctx.host_cert_max
        ctx.host_cert_max = 3
        try:
            for i in range(5):
                get_cert_for_host(ctx, f"host{i}.example.com")
            assert len(ctx.host_cert_cache) == 3
            assert "host0.example.com" not in ctx.host_cert_cache
            assert "host4.example.com" in ctx.host_cert_cache
        finally:
            ctx.host_cert_max = old_max

    def test_cache_eviction_is_lru(self, ctx: ProxyContext):
        """Touching a cached host promotes it so the least-recently-used host is evicted."""
        ctx.host_cert_cache.clear()
        old_max = ctx.host_cert_max
        ctx.host_cert_max = 3
        try:
            get_cert_for_host(ctx, "hot.example.com")
            get_cert_for_host(ctx, "cold.example.com")
            get_cert_for_host(ctx, "warm.example.com")
            # Touch hot.example.com so cold.example.com becomes the LRU entry.
            get_cert_for_host(ctx, "hot.example.com")
            get_cert_for_host(ctx, "new.example.com")
            assert "hot.example.com" in ctx.host_cert_cache
            assert "cold.example.com" not in ctx.host_cert_cache
        finally:
            ctx.host_cert_max = old_max

    def test_expired_cert_entry_is_regenerated(self, ctx: ProxyContext):
        """An expired cache entry must be replaced with a fresh SSLContext."""
        ctx.host_cert_cache.clear()
        ssl_ctx1 = get_cert_for_host(ctx, "expire.example.com")
        # Backdate the entry's monotonic expiry so it is treated as expired.
        ctx.host_cert_cache["expire.example.com"] = (ssl_ctx1, 0.0)
        ssl_ctx2 = get_cert_for_host(ctx, "expire.example.com")
        assert ssl_ctx2 is not ssl_ctx1


class TestInitCaConcurrency:
    def test_concurrent_first_starts_yield_consistent_pair(self):
        """Simulated concurrent first starts on one ca_dir must agree on one
        key/cert pair — never torn or mismatched files."""
        import threading

        with tempfile.TemporaryDirectory() as tmpdir:
            contexts = [ProxyContext(ProxyConfig()) for _ in range(8)]
            threads = [threading.Thread(target=init_ca, args=(c, tmpdir)) for c in contexts]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)

            # Every context must have loaded the same, consistent pair.
            assert all(c.ca_key is not None and c.ca_cert is not None for c in contexts)
            first_pub = contexts[0].ca_key.public_key().public_numbers()
            for c in contexts:
                assert c.ca_key.public_key().public_numbers() == first_pub
                assert c.ca_cert.public_key().public_numbers() == first_pub

            # The files on disk must form the same consistent pair.
            final_ctx = ProxyContext(ProxyConfig())
            assert _load_ca_files(final_ctx, os.path.join(tmpdir, "ca.key"), os.path.join(tmpdir, "ca.crt"))
            assert final_ctx.ca_key.public_key().public_numbers() == first_pub

            # The claim file must be cleaned up.
            assert not os.path.exists(os.path.join(tmpdir, ".generate-claim"))

    def test_reclaims_stale_generate_claim_after_crash(self):
        """A stale .generate-claim file left by a killed process must be reclaimed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            claim_path = os.path.join(tmpdir, ".generate-claim")
            with open(claim_path, "wb"):
                pass
            # Backdate mtime well past _CA_CLAIM_STALE_SECONDS.
            stale_ts = os.path.getmtime(claim_path) - 120.0
            os.utime(claim_path, (stale_ts, stale_ts))

            ctx = ProxyContext(ProxyConfig())
            init_ca(ctx, tmpdir)
            assert ctx.ca_key is not None
            assert ctx.ca_cert is not None
            assert not os.path.exists(claim_path)


class TestInitCaFailClosed:
    def test_permission_denied_reading_existing_ca_raises_without_creating_claim(self):
        """PermissionError on existing ca.key must raise CAInitError directly, not try to regenerate."""
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = os.path.join(tmpdir, "ca.key")
            cert_path = os.path.join(tmpdir, "ca.crt")
            with open(key_path, "wb") as f:
                f.write(b"dummy")
            with open(cert_path, "wb") as f:
                f.write(b"dummy")

            ctx = ProxyContext(ProxyConfig())
            with (
                patch("builtins.open", side_effect=PermissionError(13, "Permission denied", key_path)),
                patch("os.open") as mock_os_open,
                pytest.raises(CAInitError, match="readable/writable by this user"),
            ):
                init_ca(ctx, tmpdir)

            mock_os_open.assert_not_called()
            assert ctx.ca_key is None
            assert ctx.ca_cert is None

    def test_permission_denied_creating_claim_raises_ca_init_error(self):
        """PermissionError creating .generate-claim must fail closed with CAInitError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            claim_path = os.path.join(tmpdir, ".generate-claim")
            ctx = ProxyContext(ProxyConfig())
            with (
                patch("os.open", side_effect=PermissionError(13, "Permission denied", claim_path)),
                pytest.raises(CAInitError, match="Permission denied"),
            ):
                init_ca(ctx, tmpdir)
            assert ctx.ca_key is None

    def test_main_exits_nonzero_on_ca_init_error(self):
        """CLI entrypoint must exit non-zero when CA initialization fails."""
        from impersonate_proxy.main import main

        with (
            patch("sys.argv", ["impersonate-proxy"]),
            patch("impersonate_proxy.cert_manager.init_ca", side_effect=CAInitError("no perms")),
            pytest.raises(SystemExit) as exc_info,
        ):
            main()
        assert exc_info.value.code == 1

    def test_expired_ca_on_disk_is_regenerated(self):
        """An expired CA certificate on disk must be rejected by _load_ca_files and regenerated by init_ca."""
        import datetime

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        with tempfile.TemporaryDirectory() as tmpdir:
            key = ec.generate_private_key(ec.SECP256R1())
            subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expired CA")])
            past = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=10)
            expired_cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(past - datetime.timedelta(days=365))
                .not_valid_after(past)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256())
            )
            key_path = os.path.join(tmpdir, "ca.key")
            cert_path = os.path.join(tmpdir, "ca.crt")
            with open(key_path, "wb") as f:
                f.write(
                    key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption(),
                    )
                )
            with open(cert_path, "wb") as f:
                f.write(expired_cert.public_bytes(serialization.Encoding.PEM))

            ctx = ProxyContext(ProxyConfig())
            assert _load_ca_files(ctx, key_path, cert_path) is False
            init_ca(ctx, tmpdir)
            assert ctx.ca_cert is not None
            assert ctx.ca_cert.not_valid_after_utc > datetime.datetime.now(datetime.UTC)
            assert ctx.ca_cert.not_valid_before_utc < datetime.datetime.now(datetime.UTC)

    def test_host_cert_cache_normalizes_case_and_trailing_dot(self, ctx: ProxyContext):
        """Mixed-case and trailing-dot hostnames must share one cached TLSv1.2+ SSLContext."""
        import ssl

        from impersonate_proxy.cert_manager import get_cert_for_host, init_ca

        with tempfile.TemporaryDirectory() as tmpdir:
            init_ca(ctx, tmpdir)
            s1 = get_cert_for_host(ctx, "Example.COM.")
            s2 = get_cert_for_host(ctx, "example.com")
            assert s1 is s2
            assert s1.minimum_version == ssl.TLSVersion.TLSv1_2
            assert list(ctx.host_cert_cache.keys()) == ["example.com"]

    def test_load_ca_warns_on_permissive_key_and_expiring_cert(self, caplog):
        """_load_ca_files warns on world/group-readable ca.key (POSIX) and soon-to-expire CA certs."""
        import datetime
        import logging

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        with tempfile.TemporaryDirectory() as tmpdir:
            key = ec.generate_private_key(ec.SECP256R1())
            subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expiring CA")])
            now = datetime.datetime.now(datetime.UTC)
            expiring_cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=10))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(key, hashes.SHA256())
            )
            key_path = os.path.join(tmpdir, "ca.key")
            cert_path = os.path.join(tmpdir, "ca.crt")
            with open(key_path, "wb") as f:
                f.write(
                    key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption(),
                    )
                )
            with open(cert_path, "wb") as f:
                f.write(expiring_cert.public_bytes(serialization.Encoding.PEM))
            if os.name == "posix":
                os.chmod(key_path, 0o644)

            ctx = ProxyContext(ProxyConfig())
            with caplog.at_level(logging.WARNING, logger="impersonate-proxy"):
                assert _load_ca_files(ctx, key_path, cert_path) is True
            messages = [r.message for r in caplog.records]
            assert any("expires soon" in m for m in messages)
            if os.name == "posix":
                assert any("overly permissive mode" in m for m in messages)
