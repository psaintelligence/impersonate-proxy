#!/usr/bin/env bash
set -euo pipefail

IMAGE="${TEST_IMAGE:?TEST_IMAGE must be set}"

echo "Checking CLI --version on ${IMAGE}"
docker run --rm --entrypoint impersonate-proxy "${IMAGE}" --version

echo "Starting container smoke test for ${IMAGE}"
CID="$(docker run -d --rm "${IMAGE}")"
cleanup() {
  docker stop "${CID}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

for _ in $(seq 1 20); do
  if docker exec "${CID}" python /app/healthcheck.py; then
    echo "Container healthcheck passed"
    exit 0
  fi
  sleep 0.5
done

docker logs "${CID}" || true
echo "::error::Container failed /app/healthcheck.py smoke test"
exit 1
