# How It Works (Architecture & Workflow)

`impersonate-proxy` acts as a transparent intermediary that sits between client applications (like `curl`, `ffmpeg`, or Python HTTP clients) and the destination servers. It prevents fingerprint blocking by aligning the client's TLS handshake fingerprint with its HTTP headers.

---

## 1. Request Interception Workflow

Below is a diagram illustrating how the proxy handles client requests:

```mermaid
sequenceDiagram
    participant Client as Client (e.g. curl)
    participant Proxy as Impersonate Proxy
    participant Target as Target Server (CDN/WAF)

    Client->>Proxy: HTTP request or HTTPS CONNECT
    alt Plain HTTP Request
        Proxy->>Proxy: Lease session from Pool
        Proxy->>Proxy: Adapt headers (Strip non-browser client overrides)
        Proxy->>Target: Issue request (via curl_cffi with TLS Impersonation)
        Target-->>Proxy: Response
        Proxy-->>Client: Stream response chunk-by-chunk
        Proxy->>Proxy: Return session to Pool
    else HTTPS CONNECT Request (MITM)
        Proxy-->>Client: HTTP/1.1 200 Connection Established
        Proxy->>Proxy: Generate or lookup dynamic Leaf Cert
        Proxy->>Client: Perform local TLS Handshake (MITM)
        loop Keep-alive tunnel (until client closes or idle timeout)
            Client->>Proxy: Encrypted HTTP request
            Proxy->>Proxy: Lease session from Pool
            Proxy->>Proxy: Adapt headers (Strip non-browser client overrides)
            Proxy->>Target: Issue request (via curl_cffi with TLS Impersonation)
            Target-->>Proxy: Response
            Proxy-->>Client: Stream response chunk-by-chunk
            Proxy->>Proxy: Return session to Pool
        end
    end
```

---

## 2. Dynamic Certificate Generation (MITM)

For HTTPS requests, the proxy establishes a Man-in-the-Middle (MITM) state to inspect headers and decrypt the client payload.

1. **Root CA Generation**: At startup, if no CA files are found in `--ca-dir`, the proxy creates a root CA private key and self-signed certificate using fast **ECDSA SECP256R1 (P-256)** keys. Generation is concurrency-safe via an exclusive `.generate-claim` lock file and atomic `os.replace` swaps, so parallel containers sharing a CA volume never corrupt `ca.crt`/`ca.key`. If CA initialization fails, startup **fails closed** (exits with status 1) and `CONNECT` refuses with `503` if the CA key is unavailable — the proxy never silently falls back to an un-impersonated raw tunnel.
2. **Leaf Certificate Issuance**:
    - For each requested domain, the proxy generates a leaf certificate signed by the root CA.
    - **Optimization**: To avoid CPU bottleneck during RSA key creation, the proxy generates an ECDSA P-256 leaf certificate and reuses a single static leaf key (`ctx.leaf_key`) per proxy context across all generated certs. This reduces leaf cert generation times to `<1ms`.
3. **Certificate Caching**: Generated `ssl.SSLContext` structures are stored in a thread-safe LRU cache (`ctx.host_cert_cache`) with pre-expiry refresh (29-day TTL for 30-day leaf certs). If the cache grows beyond 256 hosts, the least recently used (LRU) context is evicted automatically.

---

## 3. Keep-Alive Connection & Session Pooling

Under load (such as bursts of ~100 concurrent requests), initiating new `curl_cffi` sessions is resource-intensive due to easy handle allocation and TLS handshakes.

- **Async `curl_multi` Upstream Pool**: Each `ProxyContext` lazily initializes a single background `asyncio` event loop hosting a shared `curl_cffi.AsyncSession` (`AsyncUpstreamPool`, sized to `--session-pool-max`, default 32). The session is created with `discard_cookies=True`, `trust_env=False`, and a shared `CurlShare(connect=False, dns=True, ssl_session=True)` for DNS and TLS session-ticket caching. Custom DNS servers or DNS-over-HTTPS (`--dns`) can be configured per instance.
- **Upstream Keep-Alive & Multiplexing**: Unlike synchronous `Session.request(stream=True)` (which duplicates easy handles per request), `AsyncSession` uses `curl_multi` so upstream TCP connections and HTTP/2 streams are reused across concurrent streaming requests without leaking cookies or proxy environment settings. Per-request `CURLOPT_RESOLVE` SSRF pinning (`--block-private-ips`) is scoped via a `ContextVar` so concurrent requests never interfere.
- **Resource Leasing**: When a request starts, `sessions_leased` is incremented and the streaming response is bridged to the handler thread via `_AsyncStreamResponse`. Its idempotent `close()` awaits `aclose()` on the background loop and decrements `sessions_leased` even on error.
- **Graceful Shutdown**: On `SIGTERM` / `SIGINT`, the server stops accepting new connections and waits briefly for active handler threads to drain before closing the metrics server, `AsyncUpstreamPool`, and `CurlShare`.
- **Handler Thread Cap**: `--max-threads N` (env `IMPERSONATE_PROXY_MAX_THREADS`, default 0 = unlimited) bounds the concurrent handler threads with a semaphore; when the cap is reached the accept loop blocks and excess connections wait in the TCP listen backlog until a slot frees.

### Keep-alive CONNECT tunnels (client side)

Inside a decrypted CONNECT tunnel, the proxy honors client-driven keep-alive: after each response it loops to read the next request on the **same TLS session** instead of tearing the tunnel down, so browsers pay one TLS handshake per tunnel rather than one per request.

- **Client-driven persistence**: HTTP/1.1 requests keep the tunnel open unless the client sends `Connection: close`; HTTP/1.0 requests require an explicit `Connection`/`Proxy-Connection: keep-alive` token. The response mirrors the decision (`Connection: keep-alive` or `Connection: close`).
- **Idle cap**: a tunnel is dropped when the next request does not arrive within `--tunnel-idle-timeout` seconds (default 30.0, env `IMPERSONATE_PROXY_TUNNEL_IDLE_TIMEOUT`). The same knob bounds the raw-tunnel select loop.
- **Iteration cap**: a hard cap (1000 requests) per tunnel guards against pathological clients.
- **Error handling inside the tunnel**: an oversized request body (see below) is answered with `413`, malformed framing with `400`, and both end the tunnel; an upstream failure is answered with `502` and also ends the tunnel.

### Request body limit

The proxy caps the client request body it will buffer, per request: `--max-body-size` bytes (default 536870912 = 512 MiB, env `IMPERSONATE_PROXY_MAX_BODY_SIZE`). This applies to both `Content-Length` bodies and de-chunked `Transfer-Encoding: chunked` bodies on both the plain-HTTP and MITM paths. Requests exceeding the cap are rejected with `413 Payload Too Large` without buffering the body, and invalid/negative `Content-Length` values are rejected with `400`.

### Target host controls & SSRF protection

- `--block-host example.com,ads.example.net` (env `IMPERSONATE_PROXY_BLOCK_HOST`) refuses requests to listed hostnames with `403 Forbidden` — before any tunnel is established (CONNECT) or upstream request is issued (plain HTTP). Matching is case-insensitive and suffix-aware: an entry `example.com` blocks `example.com` itself and every `*.example.com` subdomain, but not `notexample.com`.
- `--raw-tunnel-host pinned.example.com` (env `IMPERSONATE_PROXY_RAW_TUNNEL_HOST`) bypasses MITM decryption on `CONNECT` and relays raw TCP bytes instead (useful for certificate-pinned apps or WebSocket endpoints), while still honoring `--allow-from`, `--proxy-auth`, `--block-host`, `--block-private-ips`, and `--upstream-proxy` (tunneling through HTTP/HTTPS upstream proxies via `CONNECT`, or refusing unsupported upstream proxy schemes with `502`).
- `--block-private-ips` (env `IMPERSONATE_PROXY_BLOCK_PRIVATE_IPS=true`) resolves each target once, refuses private, loopback, link-local (`169.254.169.254` cloud metadata), CGNAT, ULA, or multicast IP addresses with `403`, and pins the validated IP(s) on the outgoing connection (`CURLOPT_RESOLVE` for MITM/plain-HTTP, direct connect for raw tunnels) to prevent DNS rebinding TOCTOU and custom `--dns`/DoH split-horizon bypasses.
- `--block-host`, `--allow-from`, and `--raw-tunnel-host` accept `@/path/to/file` entries and reload live on `SIGHUP`.

---

## 3b. Open-Proxy Guardrails

By default the proxy binds to `127.0.0.1` and requires neither authentication
nor client access control. When exposing it on a broader interface
(`--host 0.0.0.0`, Docker), two orthogonal flags keep it from acting as an
unauthenticated open relay:

- **`--proxy-auth user:password`** (env `IMPERSONATE_PROXY_PROXY_AUTH`) and **`--proxy-auth-file PATH`** (env `IMPERSONATE_PROXY_PROXY_AUTH_FILE`): every
  CONNECT and plain-HTTP request must carry
  `Proxy-Authorization: Basic <token>` matching any configured credential
  (verified in constant time via `hmac.compare_digest` without short-circuiting).
  `--proxy-auth-file` supports multiple `user:password` lines (blank lines and
  `#` comments ignored; passwords may contain `#` or `,`) and reloads atomically
  on `SIGHUP`. Unauthorized clients receive `407 Proxy Authentication Required`
  with a `Proxy-Authenticate` challenge — for CONNECT this happens *before*
  `200 Connection established`, so no tunnel is ever opened for unauthenticated
  clients.
- **`--allow-from`** (env `IMPERSONATE_PROXY_ALLOW_FROM`): a comma-separated
  client allowlist. Entries are either bare IPs — matched via the same
  `/24` (IPv4) or `/64` (IPv6) auto-netblock used in logging — or explicit CIDR
  netblocks (`10.0.0.0/8`, `192.168.1.7/32`). Clients outside the list receive `403`; an
  unverifiable client address is denied while an allowlist is active.

  !!! warning "Bare IP entries match a full `/24` or `/64`"
      Passing a bare IP like `--allow-from 192.168.1.7` authorizes every host in `192.168.1.0/24` (or the `/64` prefix for IPv6). Always use `/32` (IPv4) or `/128` (IPv6) when restricting access to a single host.

Both are off by default: local usage and existing Docker flows are unchanged.

---

## 3c. Optional Stats Endpoint (Prometheus)

`--stats-port PORT` (env `IMPERSONATE_PROXY_STATS_PORT`, off by default) starts
a bounded HTTP server serving Prometheus text-format metrics at `/metrics`. It
binds to `127.0.0.1` (loopback-only) by default so exposing the proxy on
`--host 0.0.0.0` does not accidentally expose unauthenticated metrics; override
explicitly with `--stats-host` (`IMPERSONATE_PROXY_STATS_HOST`) when remote
scraping is required:

| Metric | Type | Meaning |
|--------|------|---------|
| `impersonate_proxy_requests_total{mode=...}` | counter | Client requests forwarded upstream, by mode (`plain_http`, `mitm`, `raw_tunnel`) |
| `impersonate_proxy_upstream_failures_total` | counter | Upstream requests that failed before producing a response (surfaced to the client as 502) |
| `impersonate_proxy_client_status_total{status_class=...}` | counter | Client-facing responses with status ≥ 400, by class (`4xx`/`5xx`) — includes early rejects (400/403/407/413) |
| `impersonate_proxy_sessions_leased` | gauge | Upstream requests currently leased from the `curl_cffi` pool |
| `impersonate_proxy_session_pool_high_water` | gauge | Maximum concurrently leased `curl_cffi` sessions |
| `impersonate_proxy_active_threads` | gauge | Handler threads currently serving client connections |
| `impersonate_proxy_request_duration_seconds` | histogram | Upstream request handling latency in seconds |
| `impersonate_proxy_cert_cache_size` | gauge | Host SSL contexts currently cached |
| `impersonate_proxy_ca_not_after_timestamp_seconds` | gauge | Unix expiry timestamp of the active MITM CA certificate (when initialized) |

Structured JSON logs can also be enabled with `--log-format json` (`IMPERSONATE_PROXY_LOG_FORMAT=json`).

Counters are always active (negligible overhead); only the HTTP endpoint is
gated behind the flag.

```bash
impersonate-proxy --stats-port 9100 &
curl -s http://127.0.0.1:9100/metrics
```

---

## 4. Header Modes

This is one of the most important — and often overlooked — mechanisms in the proxy. It is what makes the difference between bypassing a WAF and getting blocked.

### Why it matters

WAF/CDN systems such as Cloudflare, Akamai, and Imperva perform **two independent fingerprinting checks**:

1. **TLS fingerprint** (JA3/JA4): based on the SSL ClientHello — cipher suites, extensions, elliptic curves, etc.
2. **HTTP header fingerprint**: based on the presence and ordering of HTTP headers — `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-*`, and Chrome Client Hints (`Sec-Ch-Ua-*`).

`curl_cffi` handles the TLS side flawlessly by using libcurl patched with browser fingerprints. However, if you send a `curl/7.81.0` User-Agent or omit `Sec-Fetch-Dest` headers, the WAF sees a TLS handshake that says "Chrome 154" and headers that say "curl" — an immediate mismatch that triggers a block.

The proxy therefore exposes **two mutually-exclusive header modes** plus an orthogonal **client-leak stripping** flag. The key insight: **curl_cffi already injects the full current browser header set** when `default_headers=True` (the project's default). The proxy's job is to *get out of curl_cffi's way* — strip client-supplied browser-shape headers that would override curl_cffi's defaults, and let curl_cffi own the rest.

### The two header modes

| Mode | Flag | Env var | Behaviour |
|------|------|---------|-----------|
| **cffi-defaults** (default) | `--cffi-defaults` | `IMPERSONATE_PROXY_HEADER_MODE=cffi-defaults` | **Strip** browser-shape headers (`User-Agent`, `Sec-Ch-Ua-*`, `Accept-Encoding`, `Priority`, `TE`, `Upgrade-Insecure-Requests`, `Sec-Fetch-User`) from the client so curl_cffi injects the correct current browser values; **drop** bot-tell headers (`Cache-Control`, `DNT`, `Connection`); **preserve** request-specific headers (`Cookie`, `Authorization`, `Referer`, `Content-Type`, `If-*`, `Range`) and shape-dependent headers (`Accept`, `Sec-Fetch-Dest/Mode/Site`, real `Accept-Language`). (`Host` is stripped as hop-by-hop and derived from the target URL by `curl_cffi`.) |
| **passthrough** | `--passthrough-headers` | `IMPERSONATE_PROXY_HEADER_MODE=passthrough` | Forward client headers untouched (curl_cffi only manages TLS). You are fully responsible for header/TLS consistency. For advanced users. |

### `--strip-client-leak-headers` (orthogonal)

Drops middlebox-chain and tracing headers that a client may realistically forward and that betray the request as coming through a proxy or non-browser client. Combinable with any header mode:

- `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Server`
- `Forwarded` (RFC 7239)
- `Via`
- `X-Request-ID`, `X-Correlation-ID`

Env var: `IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS=true`.

**CDN-ingress headers are *not* stripped.** Headers such as `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP`, `X-Cluster-Client-IP`, and `Fastly-Client-IP` are normally added by a CDN/edge layer on ingress to the CDN — they should never appear in a client request. If one is present, it indicates a misconfiguration (or replay of captured traffic); the proxy **logs a warning and forwards it unchanged** so the misconfig is visible to the operator rather than silently swallowed.

### How cffi-defaults works

curl_cffi (with `default_headers=True`, the project's default) automatically injects the **complete current browser header set** from its impersonation profile — `User-Agent`, `Sec-Ch-Ua-*`, `Sec-Fetch-*`, `Accept`, `Accept-Encoding`, `Accept-Language`, `Priority`, `TE` — matching the [curl-impersonate captured signatures](https://github.com/lexiforest/curl-impersonate/tree/main/tests/signatures) for `chrome154` / `firefox160` exactly.

**Critical behaviour**: client-supplied headers OVERRIDE curl_cffi's defaults. So forwarding a client's `Accept: */*` or `Accept-Encoding: gzip, deflate` *silently breaks* impersonation — curl_cffi cannot fix it.

`cffi_defaults_headers()` therefore:

1. **Strips** browser-shape headers the client should not own (`User-Agent`, the full `Sec-Ch-Ua*` family, `Accept-Encoding`, `Upgrade-Insecure-Requests`, `Sec-Fetch-User`, `Priority`, `TE`) so curl_cffi's profile defaults and curated fingerprints shine through.
2. **Drops** bot-tell headers (`Cache-Control`, `DNT`, `Connection` — the last with a warning because curl_cffi manages HTTP/2 connection state itself).
3. **Strips** `Accept-Language` only when the client sent the literal `*` (a bot tell); real values like `en-US,en;q=0.9` are preserved.
4. **Preserves** everything else: request-specific headers (`Cookie`, `Authorization`, `Referer`, `Origin`, `Content-Type`, `Content-Length`, `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `Range`) and shape-dependent headers curl_cffi cannot infer — `Accept` (nav vs XHR), `Sec-Fetch-Dest/Mode/Site`. (`Host` is stripped as hop-by-hop by the proxy and derived from the request target URL by `curl_cffi`.) A non-browser XHR client (e.g. httpx) correctly sends `Sec-Fetch-Mode: cors` on its XHR requests; preserving it keeps the request XHR-shaped. Forcing curl_cffi's nav-style defaults onto an XHR request would itself be a bot tell.

The Chrome and Firefox header sets curl_cffi injects are sourced from the [curl-impersonate signature files](https://github.com/lexiforest/curl-impersonate/tree/main/tests/signatures) and track the latest default profiles (`chrome154`, `firefox160` as of curl_cffi >= 0.17.1). The proxy no longer hardcodes them.

### The realistic client-hint override (default on, `--no-fingerprint-real` to disable)

curl_cffi's impersonation profiles ship two residual tells that fingerprint services can detect:

1. **Scrubbed UA build** — `Chrome/154.0.0.0` instead of a real full build like `Chrome/154.0.8037.98`.
2. **Incomplete client-hint family** — only the basic `Sec-CH-UA` triplet, missing `Sec-CH-UA-Full-Version-List`, `Sec-CH-UA-Platform-Version`, `Sec-CH-UA-Arch`, `Sec-CH-UA-Bitness`.

On top of curl_cffi's TLS profile, the proxy injects a curated, *platform-coherent* header fingerprint (`fingerprint.py`) for recognized Chrome targets: a full-build User-Agent plus the complete `Sec-CH-UA-*` family, with the UA platform token, `Sec-CH-UA-Platform`, and `Sec-CH-UA-Platform-Version` kept mutually consistent (a Windows UA with `Sec-CH-UA-Platform: "macOS"` is an instant bot tell).

**Firefox targets** (`firefox160`, and the bare `firefox` alias) are curated **UA-only**: Firefox sends no client hints and its UA carries no scrubbed-build tell (`rv:` always matches `Firefox/`), so the proxy pins a full platform-coherent UA on the most common desktop shape (Windows / Win64 / x64, consistent with the Chrome family default) and leaves curl_cffi's authentic captured HTTP/2 header order untouched — no `header_order` override is sent for Firefox.

It also fixes **HTTP/2 header ordering**: curl_cffi's profile sends the injected client hints in non-canonical order, so the proxy passes `extra_fp={"header_order": ...}` with Chrome's canonical wire order (client-hint family grouped, `user-agent` before `accept`, then the `sec-fetch-*` cluster). Header order is enforced at the HTTP/2 frame level — the order fingerprint services actually inspect.

Disable with `--no-fingerprint-real` or `IMPERSONATE_PROXY_FINGERPRINT_REAL=false`. The override is active only in `cffi-defaults` mode and only when a curated fingerprint exists for the target; unknown targets fall back to curl_cffi's untouched profile headers. On insecure plain `http://` targets, high-entropy `Sec-CH-UA-*` Client Hints (and Chrome default `Sec-CH-UA*`) are withheld to match real browser secure-context behavior.

### Choosing a mode

**cffi-defaults (default)** — best for almost all clients, including **non-browser httpx-style clients**. Such a client sends `Accept-Encoding: gzip, deflate` (no `br`/`zstd`), `Cache-Control: no-cache`, `DNT: 1`, and a `python-httpx` User-Agent. cffi-defaults strips all of those and lets curl_cffi inject the correct Chrome/Firefox equivalents, while preserving the client's `Accept: */*` and `Sec-Fetch-Mode: cors` so the request keeps its XHR shape.

```bash
# Recommended configuration for non-browser clients
impersonate-proxy --cffi-defaults --strip-client-leak-headers
```

```bash
# Or via env vars (cffi-defaults is the default, shown for completeness)
IMPERSONATE_PROXY_HEADER_MODE=cffi-defaults \
IMPERSONATE_PROXY_STRIP_CLIENT_LEAK_HEADERS=true \
impersonate-proxy
```

**passthrough** — for users who want full manual control. The proxy only handles TLS; you must ensure your client's HTTP headers are consistent with the impersonated TLS profile.

!!! warning "passthrough trade-offs"
    With `--passthrough-headers`, no header sanitisation happens. If your client sends a `python-httpx` User-Agent or omits `Sec-Fetch-*`, WAFs will block the request despite the impersonated TLS handshake.

### Passing your own headers

Custom `X-*` headers, `Authorization`, `Cookie`, `Referer`, `Origin`, `Content-Type`, `If-*`, and `Range` are **preserved by both modes**. To set a custom `User-Agent` that survives the proxy, use `--passthrough-headers`:

```bash
impersonate-proxy --passthrough-headers
curl -x http://127.0.0.1:8899 -H "User-Agent: MyApp/2.0" https://example.com
```

With `--cffi-defaults` (default), the User-Agent is always stripped so curl_cffi injects the impersonated profile's browser UA.

---

## 5. Sensitive Header & Target Redaction in Logs

The proxy always redacts sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Token`, `X-Api-Key`) from log output — even when `--debug` is active.

When `--debug` is **off** (the default):

- Target hostnames, URLs, and CA directory paths are redacted to `[redacted]`.
- Upstream/transport exceptions (including `CurlError` messages that may embed target hostnames, IPs, URLs, or upstream proxy credentials) are logged as redacted exception class and numeric code only (e.g. `CurlError(code=6)`).
- Client IP addresses are logged as `/24` (IPv4) or `/64` (IPv6) netblocks rather than exact host IPs.

Enable `--debug` (`IMPERSONATE_PROXY_DEBUG=true`) only when troubleshooting — it unredacts target URLs, hostnames, paths, and raw transport error strings in logs (sensitive header values remain redacted).
