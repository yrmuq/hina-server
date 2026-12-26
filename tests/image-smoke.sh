#!/usr/bin/env bash
set -euo pipefail
IMAGE="${IMAGE:?IMAGE env var required}"
APP_PASSWORD="$(openssl rand -hex 32)"
export APP_TAG="ci-local"
DB_PASSWORD="$(openssl rand -hex 32)"
HINA_KEY="$(openssl rand -hex 32)"
export APP_PASSWORD DB_PASSWORD HINA_KEY
docker tag "$IMAGE" "ghcr.io/yrmuq/hina-server:${APP_TAG}"
cleanup() {
    if [[ -n ${custom:-} ]]; then
        docker rm -f "$custom" >/dev/null 2>&1 || true
    fi
    docker compose down -v >/dev/null 2>&1 || true
}
custom=
trap cleanup EXIT
defaults=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE")
for setting in HINA_DATA_DIR=/data HINA_STORAGE_BACKEND=local HINA_PUBLISHED_BIND=127.0.0.1 \
    HINA_PUBLIC=0.0.0.0:17840 HINA_PANEL=0.0.0.0:17841; do
    grep -Fxq "$setting" <<<"$defaults"
done
docker compose up -d --wait db
docker compose exec -T db psql -U hina -d hina -Atc "SELECT rolsuper FROM pg_roles WHERE rolname='hina_app'" | grep -qx f
export HINA_ADMIN=operator
HINA_ADMIN_PASSWORD="$(openssl rand -hex 24)"
HINA_ADMIN_TOTP="$(openssl rand 20 | base32)"
export HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP
docker compose run --rm --no-deps -e HINA_ADMIN -e HINA_ADMIN_PASSWORD -e HINA_ADMIN_TOTP server bootstrap
unset HINA_ADMIN HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP
docker compose up -d --no-build --pull never
bash tests/compose.sh
docker compose stop server
custom=$(docker compose run --rm -d --no-deps \
    -e HINA_PUBLIC=0.0.0.0:18840 -e HINA_PANEL=0.0.0.0:18841 \
    -e HINA_DATA_DIR=/data/custom \
    -p 127.0.0.1:17840:18840 -p 127.0.0.1:17841:18841 server)
bash tests/compose.sh
docker exec "$custom" sh -c 'test -d /data/custom/attachments'
