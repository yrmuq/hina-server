#!/usr/bin/env bash
set -euo pipefail
IMAGE="${IMAGE:?IMAGE env var required}"
export APP_PASSWORD="$(openssl rand -hex 32)"
export APP_TAG="ci-local"
export DB_PASSWORD="$(openssl rand -hex 32)"
export HINA_KEY="$(openssl rand -hex 32)"
docker tag "$IMAGE" "ghcr.io/yrmuq/hina-server:${APP_TAG}"
trap 'docker compose down -v >/dev/null 2>&1 || true' EXIT
docker compose up -d --wait db
docker compose exec -T db psql -U hina -d hina -Atc "SELECT rolsuper FROM pg_roles WHERE rolname='hina_app'" | grep -qx f
export HINA_ADMIN=operator
export HINA_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export HINA_ADMIN_TOTP="$(openssl rand 20 | base32)"
docker compose run --rm --no-deps -e HINA_ADMIN -e HINA_ADMIN_PASSWORD -e HINA_ADMIN_TOTP server bootstrap
unset HINA_ADMIN HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP
docker compose up -d --no-build --pull never
bash tests/compose.sh
