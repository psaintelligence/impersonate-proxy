# Changelog

All notable changes to `impersonate-proxy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.1] - 2026-12-21

### Fixed
- Fixed ShellCheck `SC2329` failure in `docker/test.sh` by replacing `cleanup()` with an inline `trap`.
- Fixed CycloneDX SBOM output path in `.github/workflows/publish.yml` (`impersonate-proxy.cdx.json` at workspace root instead of nonexistent `sbom/` directory) and used explicit `dist/*.whl` and `dist/*.tar.gz` globs for provenance attestation and GitHub Release assets (excluding `dist/.gitignore`).

## [0.8.0] - 2026-12-21

### Added
- `AsyncSession` (`curl_multi`) upstream engine (`AsyncUpstreamPool`) enabling true upstream TCP keep-alive and HTTP/2 multiplexing across concurrent streaming requests while preserving cookie isolation (`discard_cookies=True`) and per-task `CURLOPT_RESOLVE` SSRF pinning via `ContextVar`.
- `--proxy-auth-file` / `IMPERSONATE_PROXY_PROXY_AUTH_FILE` for multi-user Basic auth credentials loaded from a secret file with `SIGHUP` live reload and POSIX permission warning.
- `-V` / `--version` CLI flag and `make smoke-wheel` disposable wheel smoke test (also enforced in CI).
- TCP half-close (`SHUT_WR`) propagation in `raw_tunnel()` so peers can finish sending responses after client EOF.
- Prometheus gauges `impersonate_proxy_sessions_leased` and `impersonate_proxy_ca_not_after_timestamp_seconds`.
- `.github/workflows/security.yml` running OSV-Scanner, CodeQL (Python), and OSSF Scorecard.
- `docker/test.sh` container smoke test script; migrated `docker-build.yml` to shared `psaintelligence/github-workflows-public` `container-publish.yml` with multi-arch (`linux/amd64,linux/arm64`), Hadolint, Trivy `CRITICAL` gate, CycloneDX SBOM, and Sigstore Cosign keyless signing.
- CycloneDX SBOM generation and SLSA build provenance attestations on PyPI/GitHub releases in `publish.yml`.
- Python (`requests` and `httpx`) quick-start examples in `README.md`.

### Changed
- Graceful `SIGTERM` shutdown now triggers `server.shutdown()` and drains active handler threads before closing `CurlShare` and the upstream pool.
- High-entropy `Sec-CH-UA-*` Client Hints (and Chrome default `Sec-CH-UA*`) are withheld on plain `http://` requests to match browser secure-context behavior.
- Raised TCP listen backlog (`ThreadingHTTPServer.request_queue_size = 128`, `_ThreadingMetricsServer.request_queue_size = 64`).
- Migrated `[project.optional-dependencies] dev` to PEP 735 `[dependency-groups] dev` and added `pytest-cov` reporting in CI.
- Hardened `docker-compose.yml` with `read_only: true`, `/tmp` `tmpfs`, `cap_drop: [ALL]`, and `no-new-privileges:true`; split `Dockerfile` builder `uv sync` into cached layers and added `org.opencontainers.image.vendor`.
- Tightened top-level `permissions: {}` across CI workflows and aligned `make lint` to run both `ruff check` and `ruff format --check`.

### Security
- Hardened RFC 9112 request framing: exact single-coding `Transfer-Encoding: chunked`, strict `1*HEXDIG` chunk sizes, validated chunk terminators, strict HTTP method/version tokens, and header-name validation before whitespace stripping.
- Aligned plain-HTTP `_proxy()` host/port/backslash validation with `CONNECT` (blocking octal/decimal/shorthand IPv4 and backslash netloc differentials).
- Pinned `ssl.TLSVersion.TLSv1_2` minimum on MITM leaf `SSLContext`s; added warnings for permissive `ca.key` permissions (`mode & 0o077`) and CA certs expiring within 30 days.
- Normalized cert-cache keys (`hostname.lower().rstrip(".")`) to prevent duplicate issuance and cache thrashing.
- Capped upstream proxy `CONNECT` response header count and line length in `_open_raw_tunnel_upstream()`.
- Expanded `_SENSITIVE_HEADERS` log redaction (`api-key`, `x-auth-token`, `x-csrf-token`, `x-xsrf-token`, `x-access-token`, `x-session-token`, `x-secret-key`).
- Added CLI/env numeric range validation (preventing `--session-pool-max 0` unbounded queues) and warnings for colonless `proxy_auth` and malformed `allow_from` entries.

### Fixed
- Fixed race condition where `stats.record_status()` ran after flushing client error/response headers.

## [0.7.5] - 2026-12-20
- Hardened security and request framing; migrated documentation from MkDocs-Material to Zensical.
- Added 14-day Dependabot `cooldown` and aligned `>=14d` GitHub Actions SHA pins.
- Added PyPI link to top navigation menu and standardized PSA Intelligence Pte Ltd attribution.

## [0.7.4] - 2026-12-11
- Hardened proxy security and HTTP framing, upgraded to `curl_cffi>=0.17.1` (`chrome154` / `firefox160`), and added diagnostic and offline RPS regression tests.

## [0.7.3] - 2026-12-04
- Failed closed on CA initialization failure (`CAInitError`, exit 1; `CONNECT` returns `503` if CA unset).
- Honored `--upstream-proxy` in `raw_tunnel()` via HTTP/HTTPS `CONNECT` (rejecting unsupported schemes with `502`).
- Reorganized `Makefile` targets and help sections.

## [0.7.2] - 2026-11-26
- Fixed GHCR semver minor tag pattern (`{{major}}.{{minor}}`).

## [0.7.1] - 2026-11-26
- Fixed concurrency group deadlock between `docker-build` and reusable `project-tests` workflow.

## [0.7.0] - 2026-11-26
- Added `CurlShare` DNS/TLS-session sharing, `--block-private-ips` SSRF protection, `--raw-tunnel-host`, `--dns`/DoH, `--log-format json`, `SIGHUP` list reloading, latency histogram, and active-thread metrics.
- Double-checked existing CA files after acquiring `.generate-claim` lock.
- Hardened GitHub workflows and added Microsoft connectivity probe to Docker healthcheck.

## [0.6.2] - 2026-10-04
- Pinned `astral-sh/setup-uv` to full tag `v10.2.0`.
- Hardened live fingerprint tests against endpoint resets and added JA4/Akamai checks.
- Suppressed expected `curl_cffi` `extra_fp` header-order warning.

## [0.5.1] - 2026-08-12
- Synced Chrome fingerprint builds with real stable releases and refreshed docs/workflows.

## [0.5.0] - 2026-08-12
- Injected realistic full-build User-Agent + complete `Sec-CH-UA` family and enforced canonical HTTP/2 header order via `extra_fp={"header_order": ...}`.
- Migrated build backend to `hatchling` and upgraded `curl_cffi` for `chrome150`.

## [0.4.1] - 2026-07-22
- Downgraded client mid-stream disconnect log noise to `DEBUG`.

## [0.4.0] - 2026-07-22
- Modernized browser header defaults to `chrome146` / `firefox147`.

## [0.3.0] - 2026-07-21
- Added header modes (`passthrough` / `cffi-defaults`) and `--strip-client-leak-headers`.

## [0.2.4] - 2026-07-18
- Emitted `curl_cffi` version on startup and upgraded to `v0.15.0`.

## [0.2.3] - 2026-07-18
- Configured PyPI package metadata.

## [0.2.2] - 2026-07-18
- Added request connection logging, `--quiet` mode, and shutdown handling.

## [0.2.1] - 2026-07-16
- Excluded `docs/site` in `.gitignore`.

## [0.2.0] - 2026-07-16
- Initial packaged release and CI setup.
