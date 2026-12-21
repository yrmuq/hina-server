#!/usr/bin/env bash
# First-time private installation only. Does not publish any ports beyond loopback.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
docker compose version >/dev/null
command -v openssl >/dev/null
command -v base32 >/dev/null
if [[ -e .env || -L .env ]]; then
    echo 'Existing configuration detected. Use docs/development.md to resume manually.' >&2
    exit 1
fi
read -r -p 'Admin login: ' HINA_ADMIN
[[ "$HINA_ADMIN" =~ ^[a-z0-9._-]{2,64}$ ]] || { echo 'Use 2–64 lowercase letters, digits, dot, underscore or hyphen.' >&2; exit 1; }
read -rs -p 'Admin password (12–256 bytes): ' HINA_ADMIN_PASSWORD
echo
read -rs -p 'Repeat password: ' confirmation
echo
LC_ALL=C
[[ "$HINA_ADMIN_PASSWORD" == "$confirmation" && ${#confirmation} -ge 12 && ${#confirmation} -le 256 ]] || exit 1
unset confirmation
HINA_ADMIN_TOTP=$(openssl rand 20 | base32)
export HINA_ADMIN HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP
trap 'unset HINA_ADMIN HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP' EXIT
[[ -t 1 ]] || { echo 'Use a private interactive terminal for enrollment.' >&2; exit 1; }
printf 'Enroll Hina admin in a TOTP authenticator (SHA1, 6 digits, 30 seconds).\nKey: %s\n' "$HINA_ADMIN_TOTP"
read -r -p 'Type yes once enrolled: ' confirm
[[ "$confirm" == yes ]] || exit 1
set -C
db=$(openssl rand -hex 32)
key=$(openssl rand -hex 32)
printf 'APP_TAG=local-dev\nDB_PASSWORD=%s\nHINA_KEY=%s\nAPP_PASSWORD=%s\n' "$db" "$key" "$(openssl rand -hex 32)" > .env
chmod 600 .env
unset db key
docker compose build server
docker compose up -d --wait db
docker compose run --rm --no-deps -e HINA_ADMIN -e HINA_ADMIN_PASSWORD -e HINA_ADMIN_TOTP server bootstrap
unset HINA_ADMIN HINA_ADMIN_PASSWORD HINA_ADMIN_TOTP
docker compose up -d --pull never
echo 'Local service on 17840, administration on 17841. Back up .env separately from PostgreSQL.'
