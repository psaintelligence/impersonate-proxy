# Impersonate Proxy

[![PyPI](https://img.shields.io/pypi/v/impersonate-proxy.svg)](https://pypi.org/project/impersonate-proxy/)
[![Python](https://img.shields.io/pypi/pyversions/impersonate-proxy.svg)](https://pypi.org/project/impersonate-proxy/)
[![Tests](https://github.com/psaintelligence/impersonate-proxy/actions/workflows/project-tests.yml/badge.svg?branch=main)](https://github.com/psaintelligence/impersonate-proxy/actions/workflows/project-tests.yml)
[![Docs](https://github.com/psaintelligence/impersonate-proxy/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/psaintelligence/impersonate-proxy/actions/workflows/docs.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/psaintelligence/impersonate-proxy/blob/main/LICENSE)
<img src="docs/docs/assets/img/logo.jpg" align="right" width="140" style="margin-left: 20px; margin-bottom: 20px;" alt="impersonate-proxy logo">

HTTP/HTTPS proxy that impersonates browser TLS fingerprints using [curl_cffi](https://github.com/lexiforest/curl_cffi) that can be effective in avoiding blocks against non-browser clients.

> [!NOTE]
> This project started as a fork of [hauxir/tls-impersonate-proxy](https://github.com/hauxir/tls-impersonate-proxy) and has now evolved beyond a pull request to merge.  This **impersonate-proxy** project is maintained by **[PSA Intelligence Pte Ltd](https://www.psaintelligence.com)** at [psaintelligence/impersonate-proxy](https://github.com/psaintelligence/impersonate-proxy).

### Design Philosophy

`impersonate-proxy` does **not** attempt to manually re-implement browser headers or replicate `curl-impersonate` in Python. Instead, it acts as a lightweight adapter:
- **Strips** conflicting non-browser client headers (e.g. `User-Agent: python-httpx`) so native `curl-impersonate` defaults shine through.
- **Preserves** request payload, auth, and shape semantics (`Cookie`, `Authorization`, `Sec-Fetch-*` for XHR; `Host` is stripped as hop-by-hop and derived from the target URL by `curl_cffi`).
- **Delegates** all browser TLS fingerprinting and header generation directly to `curl-impersonate` via `curl_cffi`.
- **Overrides** curl_cffi's residual tells with a curated, platform-coherent fingerprint — full-build User-Agent, complete `Sec-CH-UA` family, and canonical HTTP/2 header order for Chrome targets, UA-only for Firefox targets — enabled by default (`--no-fingerprint-real` to disable).

PyPI: [pypi.org/project/impersonate-proxy](https://pypi.org/project/impersonate-proxy/)

GHCR: [github.com/psaintelligence/impersonate-proxy/pkgs/container](https://github.com/psaintelligence/impersonate-proxy/pkgs/container/impersonate-proxy)

---

## Quick Start (Docker)

Spin up the proxy container (bound to loopback `127.0.0.1:8899` with a named Docker volume so the non-root container user can create and persist `ca.crt`/`ca.key` cleanly):

```bash
docker run -d --name impersonate-proxy -p 127.0.0.1:8899:8899 \
  -v impersonate-proxy-ca-certs:/home/impersonate/.config/impersonate-proxy \
  ghcr.io/psaintelligence/impersonate-proxy:latest
```

Once started, copy out the generated CA certificate and configure your client to trust it:

```bash
# Copy the generated CA cert from the running container
docker cp impersonate-proxy:/home/impersonate/.config/impersonate-proxy/ca.crt /tmp/impersonate-ca.crt
export SSL_CERT_FILE=/tmp/impersonate-ca.crt

# Issue request through the proxy
curl --silent -x http://127.0.0.1:8899 https://tls.browserleaks.com/json
```

---

## Quick Start (pip / uv)

Install and start the proxy locally:

```bash
# Install via pipx from pypi
pipx install impersonate-proxy

# Or install via uv from source
uv pip install git+https://github.com/psaintelligence/impersonate-proxy.git

# Start the proxy (default: 127.0.0.1:8899)
impersonate-proxy
```

### Using from Python (`requests` / `httpx`)

```python
import os
import requests

ca_bundle = os.path.expanduser("~/.config/impersonate-proxy/ca.crt")
proxies = {"http": "http://127.0.0.1:8899", "https": "http://127.0.0.1:8899"}
resp = requests.get("https://tls.browserleaks.com/json", proxies=proxies, verify=ca_bundle, timeout=15)
print(resp.status_code, resp.json()["ja4"])
```

```python
import os
import httpx

ca_bundle = os.path.expanduser("~/.config/impersonate-proxy/ca.crt")
with httpx.Client(proxy="http://127.0.0.1:8899", verify=ca_bundle, timeout=15.0) as client:
    resp = client.get("https://tls.browserleaks.com/json")
    print(resp.status_code, resp.json()["ja4"])
```

---

## Documentation

Full guides and configuration details are available at **[psaintelligence.github.io/impersonate-proxy](https://psaintelligence.github.io/impersonate-proxy/)**.

- **[Installation Guide](https://psaintelligence.github.io/impersonate-proxy/install/)**: Setup, CLI arguments, and Docker.
- **[How It Works](https://psaintelligence.github.io/impersonate-proxy/workflow/)**: Detailed information about TLS impersonation and HTTPS decryption.
- **[Development Guide](https://psaintelligence.github.io/impersonate-proxy/install/#development)**: Building, running benchmarks, and tests.
