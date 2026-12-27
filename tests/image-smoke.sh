#!/usr/bin/env bash
set -euo pipefail
IMAGE="${IMAGE:?IMAGE env var required}"
unset APP_PASSWORD HINA_KEY HINA_SETUP_CODE
export APP_TAG="ci-local"
DB_PASSWORD="$(openssl rand -hex 32)"
export DB_PASSWORD
docker tag "$IMAGE" "ghcr.io/yrmuq/hina-server:${APP_TAG}"
# Only the Compose file should be needed from the checkout.
checks=$PWD/tests
project=$(mktemp -d)
export COMPOSE_PROJECT_NAME="hina-smoke-$$"
cp compose.yaml "$project/"
cd "$project"
cleanup() {
    if [[ -n ${custom:-} ]]; then
        docker rm -f "$custom" >/dev/null 2>&1 || true
    fi
    docker compose down -v >/dev/null 2>&1 || true
    rm -f "$project/compose.yaml"
    rmdir "$project"
}
custom=
trap cleanup EXIT
defaults=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE")
for setting in HINA_DATA_DIR=/data HINA_STORAGE_BACKEND=local HINA_PUBLISHED_BIND=127.0.0.1 \
    HINA_PUBLIC=0.0.0.0:17840 HINA_PANEL=0.0.0.0:17841; do
    grep -Fxq "$setting" <<<"$defaults"
done
test "$(docker compose config --services | sort | xargs)" = "db server"
docker compose up -d --wait db
test ! -e db-init.sh
docker compose up -d --no-build --pull never server
bash "$checks/compose.sh"
docker compose exec -T db psql -U hina -d hina -Atc "SELECT rolsuper OR rolcreatedb OR rolcreaterole FROM pg_roles WHERE rolname='hina_app'" | grep -qx f
docker compose exec -T server sh -ec '
    test "$(id -u)" = 17840
    test -z "${HINA_DB_USER+x}${HINA_DB_PASSWORD+x}"
    test -r /run/hina/internal/app-password
    test ! -w /run/hina/internal/app-password
    test ! -w /run/hina/internal
'
curl -fsS http://127.0.0.1:17841/setup | grep -q '"required":true'
docker compose exec -T server sh -c 'test -s /data/hina.key && test -s /data/setup-code.txt'
curl -fsS -H 'Host: hina.lan' http://127.0.0.1:17841/setup | grep -q '"needsProof":true'
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'Host: hina.lan' --json '{}' http://127.0.0.1:17841/setup/start)" = 401
# Recreate both services against the same volumes. The password must still work.
docker compose down
docker compose up -d --no-build --pull never server
bash "$checks/compose.sh"
docker compose stop server
custom=$(docker compose run --rm -d --no-deps \
    -e HINA_PUBLIC=0.0.0.0:18840 -e HINA_PANEL=0.0.0.0:18841 \
    -e HINA_SETUP_CODE=false -e HINA_DATA_DIR=/data/custom -e HINA_KEY_FILE=/data/hina.key \
    -p 127.0.0.1:17840:18840 -p 127.0.0.1:17841:18841 server)
bash "$checks/compose.sh"
docker exec "$custom" sh -c 'test -d /data/custom/attachments && test ! -e /data/custom/setup-code.txt'
curl -fsS -H 'Host: hina.lan' http://127.0.0.1:17841/setup | grep -q '"needsProof":false'
curl -fsS -H 'Host: hina.lan' --json '{}' http://127.0.0.1:17841/setup/start -o /dev/null
