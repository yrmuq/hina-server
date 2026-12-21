#!/usr/bin/env bash
# A published Docker port can accept and reset TCP before Axum starts serving.
set -euo pipefail
ready=false
for attempt in {1..30}; do
    if [[ "$(curl --max-time 2 -fsS http://127.0.0.1:17840/health)" == ok ]]; then
        ready=true
        break
    fi
    sleep 1
done
if [[ "$ready" != true ]]; then
    docker compose ps
    echo "Hina health check failed after startup" >&2
    exit 1
fi
curl -fsS http://127.0.0.1:17841/ | grep -q Administration
test "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:17840/manage)" = 404
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' --data '{"changes":[]}' http://127.0.0.1:17840/api/v1/sync)" = 401
