#!/usr/bin/env bash
# First-time private installation only. Existing settings are never replaced.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
docker compose version >/dev/null
if [[ -e .env || -L .env ]]; then
    echo 'Existing configuration detected. Use docs/development.md to resume manually.' >&2
    exit 1
fi
read -rs -p 'PostgreSQL owner password (Enter to generate and save in .env): ' password
echo
if [[ -z $password ]]; then
    password=$(openssl rand -hex 32)
fi
if [[ ${#password} -lt 12 || $password == *"'"* || $password == *\\* ]]; then
    echo 'Use at least 12 characters without single quotes or backslashes.' >&2
    exit 1
fi
set -C
printf "APP_TAG=dev\nDB_PASSWORD='%s'\n" "$password" > .env
unset password
docker compose pull
docker compose up -d
echo 'Open http://127.0.0.1:17841 to create the administrator. If prompted, read setup-code.txt in the data volume.'
