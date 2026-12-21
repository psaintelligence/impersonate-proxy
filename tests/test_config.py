"""Unit tests for command line arguments and environment variables configuration parsing."""

import os
from unittest.mock import patch

import pytest

from impersonate_proxy import main as impersonate_proxy

_DEFAULT_RUN_CALL: dict[str, object] = {
    "host": "127.0.0.1",
    "port": 8899,
    "impersonate": "chrome",
    "ca_dir": None,
    "header_mode": "cffi-defaults",
    "strip_client_leak_headers": False,
    "debug": False,
    "quiet": False,
    "upstream_proxy": None,
    "session_pool_max": 32,
    "connect_timeout": 10.0,
    "read_timeout": 300.0,
    "fingerprint_real": True,
    "max_body_size": 512 * 1024 * 1024,
    "tunnel_idle_timeout": 30.0,
    "block_hosts": (),
    "raw_tunnel_hosts": (),
    "block_private_ips": False,
    "dns": None,
    "log_format": "text",
    "proxy_auth": None,
    "proxy_auth_users": (),
    "allow_from": (),
    "stats_port": None,
    "stats_host": "127.0.0.1",
    "max_threads": 0,
    "reload_sources": None,
}


def test_config_defaults():
    """Test defaults when no CLI args or env vars are set."""
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once_with(**_DEFAULT_RUN_CALL)


def test_config_env_vars():
    """Test that environment variables are correctly parsed when no CLI args are present."""
    env = {
        "IMPERSONATE_PROXY_PORT": "9999",
        "IMPERSONATE_PROXY_HOST": "10.0.0.2",
        "IMPERSONATE_PROXY_IMPERSONATE": "firefox",
        "IMPERSONATE_PROXY_CA_DIR": "/env/ca",
        "IMPERSONATE_PROXY_HEADER_MODE": "cffi-defaults",
        "IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS": "true",
        "IMPERSONATE_PROXY_DEBUG": "true",
    }
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once_with(
            host="10.0.0.2",
            port=9999,
            impersonate="firefox",
            ca_dir="/env/ca",
            header_mode="cffi-defaults",
            strip_client_leak_headers=True,
            debug=True,
            quiet=False,
            upstream_proxy=None,
            session_pool_max=32,
            connect_timeout=10.0,
            read_timeout=300.0,
            fingerprint_real=True,
            max_body_size=512 * 1024 * 1024,
            tunnel_idle_timeout=30.0,
            block_hosts=(),
            raw_tunnel_hosts=(),
            block_private_ips=False,
            dns=None,
            log_format="text",
            proxy_auth=None,
            proxy_auth_users=(),
            allow_from=(),
            stats_port=None,
            stats_host="127.0.0.1",
            max_threads=0,
            reload_sources=None,
        )


def test_config_cli_args():
    """Test that CLI arguments are correctly parsed when no env vars are present."""
    argv = [
        "impersonate-proxy",
        "--host",
        "192.168.1.50",
        "--port",
        "7777",
        "--impersonate",
        "safari",
        "--ca-dir",
        "/cli/ca",
        "--passthrough-headers",
        "--strip-client-leak-headers",
        "--debug",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once_with(
            host="192.168.1.50",
            port=7777,
            impersonate="safari",
            ca_dir="/cli/ca",
            header_mode="passthrough",
            strip_client_leak_headers=True,
            debug=True,
            quiet=False,
            upstream_proxy=None,
            session_pool_max=32,
            connect_timeout=10.0,
            read_timeout=300.0,
            fingerprint_real=True,
            max_body_size=512 * 1024 * 1024,
            tunnel_idle_timeout=30.0,
            block_hosts=(),
            raw_tunnel_hosts=(),
            block_private_ips=False,
            dns=None,
            log_format="text",
            proxy_auth=None,
            proxy_auth_users=(),
            allow_from=(),
            stats_port=None,
            stats_host="127.0.0.1",
            max_threads=0,
            reload_sources=None,
        )


def test_config_cli_overrides_env():
    """Test that CLI arguments take precedence over environment variables."""
    env = {
        "IMPERSONATE_PROXY_PORT": "9999",
        "IMPERSONATE_PROXY_HOST": "10.0.0.2",
        "IMPERSONATE_PROXY_IMPERSONATE": "firefox",
        "IMPERSONATE_PROXY_CA_DIR": "/env/ca",
        "IMPERSONATE_PROXY_HEADER_MODE": "cffi-defaults",
        "IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS": "false",
        "IMPERSONATE_PROXY_DEBUG": "false",
    }
    argv = [
        "impersonate-proxy",
        "--host",
        "192.168.1.50",
        "--port",
        "7777",
        "--impersonate",
        "safari",
        "--ca-dir",
        "/cli/ca",
        "--passthrough-headers",
        "--strip-client-leak-headers",
        "--debug",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once_with(
            host="192.168.1.50",
            port=7777,
            impersonate="safari",
            ca_dir="/cli/ca",
            header_mode="passthrough",
            strip_client_leak_headers=True,
            debug=True,
            quiet=False,
            upstream_proxy=None,
            session_pool_max=32,
            connect_timeout=10.0,
            read_timeout=300.0,
            fingerprint_real=True,
            max_body_size=512 * 1024 * 1024,
            tunnel_idle_timeout=30.0,
            block_hosts=(),
            raw_tunnel_hosts=(),
            block_private_ips=False,
            dns=None,
            log_format="text",
            proxy_auth=None,
            proxy_auth_users=(),
            allow_from=(),
            stats_port=None,
            stats_host="127.0.0.1",
            max_threads=0,
            reload_sources=None,
        )


@pytest.mark.parametrize(
    "env_val,expected_mode",
    [
        ("passthrough", "passthrough"),
        ("cffi-defaults", "cffi-defaults"),
        ("", "cffi-defaults"),
        ("invalid", "invalid"),
        ("PASSTHROUGH", "passthrough"),
        ("CFFI-DEFAULTS", "cffi-defaults"),
        ("Cffi-Defaults", "cffi-defaults"),
    ],
)
def test_config_header_mode_env_variants(env_val, expected_mode):
    """Test IMPERSONATE_PROXY_HEADER_MODE parsing (invalid values pass through to ProxyConfig for warning)."""
    env = {"IMPERSONATE_PROXY_HEADER_MODE": env_val} if env_val else {}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["header_mode"] == expected_mode


def test_invalid_header_mode_env_logs_warning_and_falls_back(caplog):
    """An invalid IMPERSONATE_PROXY_HEADER_MODE must log a warning via ProxyConfig.__post_init__ and fall back."""
    import logging

    from impersonate_proxy.context import ProxyContext

    ctx = ProxyContext()
    with (
        caplog.at_level(logging.WARNING, logger="impersonate-proxy"),
        patch("socketserver.BaseServer.serve_forever", side_effect=KeyboardInterrupt),
        patch("impersonate_proxy.cert_manager.init_ca"),
    ):
        impersonate_proxy.run(port=0, header_mode="bogus-mode", ctx=ctx)
    assert ctx.config.header_mode == "cffi-defaults"
    assert any("Unknown header_mode='bogus-mode'" in r.message for r in caplog.records)


@pytest.mark.parametrize(
    "env_var,bad_value",
    [
        ("IMPERSONATE_PROXY_PORT", "notaport"),
        ("IMPERSONATE_PROXY_PORT", ""),
        ("IMPERSONATE_PROXY_SESSION_POOL_MAX", "abc"),
        ("IMPERSONATE_PROXY_SESSION_POOL_MAX", ""),
        ("IMPERSONATE_PROXY_CONNECT_TIMEOUT", "fast"),
        ("IMPERSONATE_PROXY_CONNECT_TIMEOUT", ""),
        ("IMPERSONATE_PROXY_READ_TIMEOUT", "slow"),
        ("IMPERSONATE_PROXY_MAX_BODY_SIZE", "huge"),
        ("IMPERSONATE_PROXY_TUNNEL_IDLE_TIMEOUT", "forever"),
        ("IMPERSONATE_PROXY_STATS_PORT", "metrics"),
        ("IMPERSONATE_PROXY_MAX_THREADS", "many"),
        ("IMPERSONATE_PROXY_MAX_THREADS", ""),
    ],
)
def test_invalid_numeric_env_vars_exit_via_parser_error(env_var, bad_value, capsys):
    """Invalid or empty numeric env vars must fail cleanly with exit 2 via parser.error(), not raw ValueError."""
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, {env_var: bad_value}, clear=True),
        pytest.raises(SystemExit) as exc,
    ):
        impersonate_proxy.main()
    assert exc.value.code == 2
    assert env_var in capsys.readouterr().err


@pytest.mark.parametrize(
    "env_val,expected_strip",
    [
        ("true", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("0", False),
        ("no", False),
    ],
)
def test_config_strip_leak_env_variants(env_val, expected_strip):
    """Test IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS boolean parsing."""
    env = {"IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS": env_val}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["strip_client_leak_headers"] is expected_strip


@pytest.mark.parametrize(
    "env_val,expected_debug",
    [
        ("true", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("0", False),
        ("no", False),
        ("", False),
    ],
)
def test_config_debug_env_variants(env_val, expected_debug):
    """Test different boolean-like environment variable values for debug mode."""
    env = {"IMPERSONATE_PROXY_DEBUG": env_val}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["debug"] is expected_debug


def test_run_keyboard_interrupt():
    """Test that run() catches KeyboardInterrupt, logs it, and closes the server."""
    from unittest.mock import patch

    with (
        patch("socketserver.BaseServer.serve_forever", side_effect=KeyboardInterrupt),
        patch("socketserver.TCPServer.server_close") as mock_close,
        patch("impersonate_proxy.cert_manager.init_ca"),
        patch.dict(os.environ, {}, clear=True),
        patch.object(impersonate_proxy.logger, "info") as mock_info,
    ):
        impersonate_proxy.run(port=0)

    # Verify server_close was called in finally block
    mock_close.assert_called_once()
    # Verify expected log message was recorded
    log_messages = [call.args[0] for call in mock_info.call_args_list]
    log_found = any("Keyboard interrupt received, shutting down..." in msg for msg in log_messages)
    assert log_found, f"Expected KeyboardInterrupt log not found. Logs: {log_messages}"


def test_config_quiet_via_env():
    """Test that quiet mode is enabled when IMPERSONATE_PROXY_QUIET env var is true."""
    env = {"IMPERSONATE_PROXY_QUIET": "true"}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        expected = dict(_DEFAULT_RUN_CALL)
        expected["quiet"] = True
        mock_run.assert_called_once_with(**expected)


def test_config_quiet_via_cli():
    """Test that quiet mode is enabled when --quiet is passed via CLI."""
    with (
        patch("sys.argv", ["impersonate-proxy", "--quiet"]),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        expected = dict(_DEFAULT_RUN_CALL)
        expected["quiet"] = True
        mock_run.assert_called_once_with(**expected)


def test_config_quiet_cli_overrides_env():
    """Test that CLI --quiet overrides IMPERSONATE_PROXY_QUIET=false env var."""
    env = {"IMPERSONATE_PROXY_QUIET": "false"}
    with (
        patch("sys.argv", ["impersonate-proxy", "-q"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        expected = dict(_DEFAULT_RUN_CALL)
        expected["quiet"] = True
        mock_run.assert_called_once_with(**expected)


@pytest.mark.parametrize(
    "env_val,expected_quiet",
    [
        ("true", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("0", False),
        ("no", False),
    ],
)
def test_config_quiet_env_variants(env_val, expected_quiet):
    """Test different boolean-like environment variable values for quiet mode."""
    env = {"IMPERSONATE_PROXY_QUIET": env_val}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["quiet"] is expected_quiet


def test_config_header_modes_mutually_exclusive():
    """Test that passing two header-mode flags triggers argparse error."""
    argv = ["impersonate-proxy", "--passthrough-headers", "--cffi-defaults"]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("argparse.ArgumentParser.error", side_effect=SystemExit(2)) as mock_error,
    ):
        with pytest.raises(SystemExit):
            impersonate_proxy.main()
        mock_error.assert_called_once()


def test_config_new_features_cli():
    """Test parsing of upstream proxy, pool max, and timeout CLI arguments."""
    argv = [
        "impersonate-proxy",
        "--upstream-proxy",
        "http://127.0.0.1:8080",
        "--session-pool-max",
        "64",
        "--connect-timeout",
        "5.0",
        "--read-timeout",
        "120.0",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["upstream_proxy"] == "http://127.0.0.1:8080"
        assert kwargs["session_pool_max"] == 64
        assert kwargs["connect_timeout"] == 5.0
        assert kwargs["read_timeout"] == 120.0


def test_config_new_features_env():
    """Test parsing of upstream proxy, pool max, and timeout environment variables."""
    env = {
        "IMPERSONATE_PROXY_UPSTREAM_PROXY": "http://proxy.internal:3128",
        "IMPERSONATE_PROXY_SESSION_POOL_MAX": "128",
        "IMPERSONATE_PROXY_CONNECT_TIMEOUT": "2.5",
        "IMPERSONATE_PROXY_READ_TIMEOUT": "60.0",
    }
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["upstream_proxy"] == "http://proxy.internal:3128"
        assert kwargs["session_pool_max"] == 128
        assert kwargs["connect_timeout"] == 2.5
        assert kwargs["read_timeout"] == 60.0


def test_config_new_hardening_flags_cli():
    """Test parsing of max-body-size, tunnel-idle-timeout, and block-host CLI arguments."""
    argv = [
        "impersonate-proxy",
        "--max-body-size",
        "1024",
        "--tunnel-idle-timeout",
        "5.5",
        "--block-host",
        "evil.com, ads.example.net",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["max_body_size"] == 1024
        assert kwargs["tunnel_idle_timeout"] == 5.5
        assert kwargs["block_hosts"] == ("evil.com", "ads.example.net")


def test_config_new_hardening_flags_env():
    """Test parsing of max-body-size, tunnel-idle-timeout, and block-host environment variables."""
    env = {
        "IMPERSONATE_PROXY_MAX_BODY_SIZE": "2048",
        "IMPERSONATE_PROXY_TUNNEL_IDLE_TIMEOUT": "12.5",
        "IMPERSONATE_PROXY_BLOCK_HOST": "evil.com",
    }
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["max_body_size"] == 2048
        assert kwargs["tunnel_idle_timeout"] == 12.5
        assert kwargs["block_hosts"] == ("evil.com",)


def test_config_access_control_and_stats_flags():
    """Test parsing of proxy-auth, allow-from, and stats-port CLI arguments and env vars."""
    argv = [
        "impersonate-proxy",
        "--proxy-auth",
        "alice:s3cret",
        "--allow-from",
        "10.0.0.0/8, 192.168.1.7",
        "--stats-port",
        "9100",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["proxy_auth"] == "alice:s3cret"
        assert kwargs["allow_from"] == ("10.0.0.0/8", "192.168.1.7")
        assert kwargs["stats_port"] == 9100

    env = {
        "IMPERSONATE_PROXY_PROXY_AUTH": "bob:hunter2",
        "IMPERSONATE_PROXY_ALLOW_FROM": "172.16.0.0/12",
        "IMPERSONATE_PROXY_STATS_PORT": "9200",
    }
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["proxy_auth"] == "bob:hunter2"
        assert kwargs["allow_from"] == ("172.16.0.0/12",)
        assert kwargs["stats_port"] == 9200

    # Empty IMPERSONATE_PROXY_STATS_PORT env var must resolve cleanly to None.
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, {"IMPERSONATE_PROXY_STATS_PORT": ""}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["stats_port"] is None
        assert mock_run.call_args[1]["stats_host"] == "127.0.0.1"

    # --stats-host and IMPERSONATE_PROXY_STATS_HOST override the loopback default.
    with (
        patch("sys.argv", ["impersonate-proxy", "--stats-port", "9100", "--stats-host", "0.0.0.0"]),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        assert mock_run.call_args[1]["stats_host"] == "0.0.0.0"

    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, {"IMPERSONATE_PROXY_STATS_HOST": "::1"}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        assert mock_run.call_args[1]["stats_host"] == "::1"


def test_config_max_threads():
    """Test --max-threads parsing (0 = unlimited) via CLI and env var."""
    argv = ["impersonate-proxy", "--max-threads", "16"]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["max_threads"] == 16

    env = {"IMPERSONATE_PROXY_MAX_THREADS": "8"}
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        assert mock_run.call_args[1]["max_threads"] == 8


def test_config_phase_d_flags_cli_and_env():
    """Test parsing of --raw-tunnel-host, --block-private-ips, --dns, and --log-format."""
    argv = [
        "impersonate-proxy",
        "--raw-tunnel-host",
        "pinned.example.com, ws.example.net",
        "--block-private-ips",
        "--dns",
        "https://1.1.1.1/dns-query",
        "--log-format",
        "json",
    ]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["raw_tunnel_hosts"] == ("pinned.example.com", "ws.example.net")
        assert kwargs["block_private_ips"] is True
        assert kwargs["dns"] == "https://1.1.1.1/dns-query"
        assert kwargs["log_format"] == "json"

    env = {
        "IMPERSONATE_PROXY_RAW_TUNNEL_HOST": "pin.test",
        "IMPERSONATE_PROXY_BLOCK_PRIVATE_IPS": "true",
        "IMPERSONATE_PROXY_DNS": "1.1.1.1,8.8.8.8",
        "IMPERSONATE_PROXY_LOG_FORMAT": "json",
    }
    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, env, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        mock_run.assert_called_once()
        kwargs = mock_run.call_args[1]
        assert kwargs["raw_tunnel_hosts"] == ("pin.test",)
        assert kwargs["block_private_ips"] is True
        assert kwargs["dns"] == "1.1.1.1,8.8.8.8"
        assert kwargs["log_format"] == "json"


def test_parse_entry_spec_and_sighup_reload(tmp_path):
    """@file specs expand comments/lines and reload_access_lists updates ProxyContext atomically."""
    from impersonate_proxy.context import ProxyConfig, ProxyContext

    block_file = tmp_path / "block.txt"
    allow_file = tmp_path / "allow.txt"
    raw_file = tmp_path / "raw.txt"
    block_file.write_text("# comment\nEvil.COM\n\nads.example, tracker.test # inline\n", encoding="utf-8")
    allow_file.write_text("10.0.0.0/8\n127.0.0.1\n", encoding="utf-8")
    raw_file.write_text("Pinned.Example\n", encoding="utf-8")

    ctx = ProxyContext(ProxyConfig())
    ok = impersonate_proxy.reload_access_lists(
        ctx,
        block_host_spec=f"inline.test, @{block_file}",
        allow_from_spec=f"@{allow_file}",
        raw_tunnel_host_spec=f"@{raw_file}",
    )
    assert ok is True
    assert ctx.config.block_hosts == ("inline.test", "evil.com", "ads.example", "tracker.test")
    assert ctx.config.allow_from == ("10.0.0.0/8", "127.0.0.1")
    assert ctx.config.raw_tunnel_hosts == ("pinned.example",)

    # Update file and reload again.
    block_file.write_text("new-bad.test\n", encoding="utf-8")
    assert impersonate_proxy.reload_access_lists(ctx, block_host_spec=f"@{block_file}") is True
    assert ctx.config.block_hosts == ("new-bad.test",)

    # Missing file keeps prior list intact (fail-safe).
    assert impersonate_proxy.reload_access_lists(ctx, block_host_spec=f"@{tmp_path / 'missing.txt'}") is False
    assert ctx.config.block_hosts == ("new-bad.test",)


def test_json_log_formatter():
    """_JsonLogFormatter emits valid single-line JSON (including exc_info) and configure_logging wires it."""
    import json
    import logging
    import sys

    formatter = impersonate_proxy._JsonLogFormatter()
    record = logging.LogRecord("impersonate-proxy", logging.INFO, __file__, 1, "hello %s", ("world",), None)
    rendered = formatter.format(record)
    assert "\n" not in rendered
    parsed = json.loads(rendered)
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "impersonate-proxy"
    assert parsed["message"] == "hello world"
    assert "timestamp" in parsed

    try:
        raise ValueError("bad input")
    except ValueError:
        exc_record = logging.LogRecord("impersonate-proxy", logging.ERROR, __file__, 2, "failed", (), sys.exc_info())
    exc_parsed = json.loads(formatter.format(exc_record))
    assert "ValueError: bad input" in exc_parsed["exc_info"]

    impersonate_proxy.configure_logging(debug=True, log_format="json")
    assert any(isinstance(h.formatter, impersonate_proxy._JsonLogFormatter) for h in logging.getLogger().handlers)
    impersonate_proxy.configure_logging(debug=False, log_format="text")


def test_main_passes_reload_sources_and_errors_on_missing_list_file(tmp_path):
    """CLI @file specs populate reload_sources; missing @file fails fast with exit 2."""
    block_file = tmp_path / "block.txt"
    block_file.write_text("bad.example\n", encoding="utf-8")

    with (
        patch("sys.argv", ["impersonate-proxy", "--block-host", f"@{block_file}"]),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        kwargs = mock_run.call_args[1]
        assert kwargs["block_hosts"] == ("bad.example",)
        assert kwargs["reload_sources"]["block_host"] == f"@{block_file}"

    with (
        patch("sys.argv", ["impersonate-proxy", "--block-host", f"@{tmp_path / 'does-not-exist.txt'}"]),
        patch.dict(os.environ, {}, clear=True),
        pytest.raises(SystemExit) as exc,
    ):
        impersonate_proxy.main()
    assert exc.value.code == 2


def test_run_registers_and_handles_sighup_reload(tmp_path):
    """Sending SIGHUP during run() reloads @file lists into the live ProxyContext."""
    import signal

    if not hasattr(signal, "SIGHUP"):
        pytest.skip("SIGHUP not available on this platform")

    block_file = tmp_path / "block.txt"
    block_file.write_text("first.example\n", encoding="utf-8")

    from impersonate_proxy.context import ProxyContext

    ctx = ProxyContext()

    def _trigger_sighup_then_stop(self):
        assert ctx.config.block_hosts == ("first.example",)
        block_file.write_text("second.example\n", encoding="utf-8")
        os.kill(os.getpid(), signal.SIGHUP)
        # SIGHUP handler must only set the reload flag (no blocking file I/O in signal context).
        assert ctx.config.block_hosts == ("first.example",)
        self.service_actions()
        assert ctx.config.block_hosts == ("second.example",)
        raise KeyboardInterrupt

    with (
        patch("socketserver.BaseServer.serve_forever", _trigger_sighup_then_stop),
        patch("impersonate_proxy.cert_manager.init_ca"),
    ):
        impersonate_proxy.run(
            port=0,
            block_hosts=("first.example",),
            reload_sources={"block_host": f"@{block_file}"},
            ctx=ctx,
        )


def test_config_invalid_impersonate_target():
    """An unknown --impersonate target must fail fast at startup with exit code 2."""
    argv = ["impersonate-proxy", "--impersonate", "bogus"]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        pytest.raises(SystemExit) as exc,
    ):
        impersonate_proxy.main()
    assert exc.value.code == 2


def test_config_invalid_impersonate_target_lists_alternatives(capsys):
    """The error message must list the valid curl_cffi targets."""
    argv = ["impersonate-proxy", "--impersonate", "bogus"]
    with (
        patch("sys.argv", argv),
        patch.dict(os.environ, {}, clear=True),
        pytest.raises(SystemExit),
    ):
        impersonate_proxy.main()
    err = capsys.readouterr().err
    assert "bogus" in err
    assert "chrome" in err
    assert "firefox" in err


@pytest.mark.parametrize(
    "browser_profile",
    [
        "chrome",
        "firefox",
        "safari",
        "edge",
        "chrome120",
        "chrome146",
        "chrome150",
        "chrome151",
        "chrome152",
        "chrome154",
        "firefox147",
        "firefox153",
        "firefox154",
        "firefox155",
        "firefox160",
    ],
)
def test_impersonate_profiles_valid_in_curl_cffi(browser_profile: str):
    """Ensure standard browser profiles are supported by curl_cffi without runtime latency."""
    from curl_cffi import requests as cffi_requests

    sess = cffi_requests.Session(impersonate=browser_profile)
    try:
        assert sess is not None
    finally:
        sess.close()


def test_run_applies_session_pool_max_to_queue():
    """run() must size target_ctx.session_pool.maxsize to session_pool_max (not stay stuck at 32)."""
    from impersonate_proxy.context import ProxyContext

    ctx = ProxyContext()
    assert ctx.session_pool.maxsize == 32
    with (
        patch("socketserver.BaseServer.serve_forever", side_effect=KeyboardInterrupt),
        patch("impersonate_proxy.cert_manager.init_ca"),
    ):
        impersonate_proxy.run(port=0, session_pool_max=7, ctx=ctx)
    assert ctx.session_pool_max == 7
    assert ctx.session_pool.maxsize == 7


def test_release_session_handles_full_pool_race():
    """release_session() must close excess sessions cleanly when the pool is full instead of raising queue.Full."""
    from unittest.mock import MagicMock

    from impersonate_proxy.context import ProxyConfig, ProxyContext
    from impersonate_proxy.session_pool import release_session

    ctx = ProxyContext(ProxyConfig(session_pool_max=1))
    s1 = MagicMock()
    s2 = MagicMock()
    release_session(ctx, s1, healthy=True)
    release_session(ctx, s2, healthy=True)
    s1.close.assert_not_called()
    s2.close.assert_called_once()


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_cli_version_flag(flag: str, capsys):
    """CLI --version / -V prints the package version and exits 0."""
    from impersonate_proxy import __version__

    with (
        patch("sys.argv", ["impersonate-proxy", flag]),
        pytest.raises(SystemExit) as exc,
    ):
        impersonate_proxy.main()
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--port", "70000"],
        ["--stats-port", "0"],
        ["--session-pool-max", "0"],
        ["--connect-timeout", "0"],
        ["--read-timeout", "-1"],
        ["--tunnel-idle-timeout", "0"],
        ["--max-body-size", "-1"],
        ["--max-threads", "-1"],
    ],
)
def test_invalid_numeric_cli_ranges_exit_2(extra_args: list[str], capsys):
    """Out-of-range numeric CLI options must fail fast via parser.error() (exit 2)."""
    with (
        patch("sys.argv", ["impersonate-proxy", *extra_args]),
        patch.dict(os.environ, {}, clear=True),
        pytest.raises(SystemExit) as exc,
    ):
        impersonate_proxy.main()
    assert exc.value.code == 2
    assert "Invalid" in capsys.readouterr().err


def test_config_warns_on_colonless_proxy_auth_and_malformed_allow_from(caplog):
    """ProxyConfig warns on proxy_auth missing ':' and malformed allow_from entries."""
    import logging

    from impersonate_proxy.context import ProxyConfig

    with caplog.at_level(logging.WARNING, logger="impersonate-proxy"):
        ProxyConfig(proxy_auth="secretwithoutcolon", allow_from=("not-an-ip", "10.0.0.0/8"))
    messages = [r.message for r in caplog.records]
    assert any("proxy_auth does not contain ':'" in m for m in messages)
    assert any("Ignoring malformed allow_from entry: 'not-an-ip'" in m for m in messages)


def test_config_proxy_auth_file_cli_and_env(tmp_path):
    """--proxy-auth-file and IMPERSONATE_PROXY_PROXY_AUTH_FILE load credentials and wire reload_sources."""
    auth_file = tmp_path / "auth.txt"
    auth_file.write_text("alice:s3cret\n", encoding="utf-8")

    with (
        patch("sys.argv", ["impersonate-proxy", "--proxy-auth-file", str(auth_file)]),
        patch.dict(os.environ, {}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        kwargs = mock_run.call_args[1]
        assert kwargs["proxy_auth_users"] == ("alice:s3cret",)
        assert kwargs["reload_sources"]["proxy_auth_file"] == str(auth_file)

    with (
        patch("sys.argv", ["impersonate-proxy"]),
        patch.dict(os.environ, {"IMPERSONATE_PROXY_PROXY_AUTH_FILE": str(auth_file)}, clear=True),
        patch("impersonate_proxy.main.run") as mock_run,
    ):
        impersonate_proxy.main()
        assert mock_run.call_args[1]["proxy_auth_users"] == ("alice:s3cret",)


def test_run_graceful_sigterm_drains_before_clearing_pool():
    """SIGTERM calls server.request_shutdown() and run() waits for active_threads before clearing pool."""
    import signal

    if not hasattr(signal, "SIGTERM"):
        pytest.skip("SIGTERM not available on this platform")

    from impersonate_proxy.context import ProxyContext

    ctx = ProxyContext()
    events: list[str] = []

    def _serve_with_sigterm(self):
        os.kill(os.getpid(), signal.SIGTERM)
        assert self._shutdown_requested is True
        ctx.stats.record_thread_started()
        events.append("sigterm_scheduled")
        # Release active thread on a timer so drain finishes before grace expires.
        import threading

        threading.Timer(0.1, lambda: (events.append("thread_drained"), ctx.stats.record_thread_finished())).start()
        self.service_actions()
        # Let serve_forever return normally once shutdown completes.

    orig_clear = ctx.clear_session_pool

    def _tracked_clear():
        events.append("pool_cleared")
        orig_clear()

    with (
        patch("socketserver.BaseServer.serve_forever", _serve_with_sigterm),
        patch("impersonate_proxy.cert_manager.init_ca"),
        patch.object(ctx, "clear_session_pool", _tracked_clear),
    ):
        impersonate_proxy.run(port=0, shutdown_grace_seconds=2.0, ctx=ctx)

    # First clear happens at run() entry; final clear must follow thread_drained.
    assert events.index("thread_drained") < len(events) - 1
    assert events[-1] == "pool_cleared"
