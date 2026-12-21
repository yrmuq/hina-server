#!/usr/bin/env bash
set -euo pipefail
export CARGO_PROFILE_DEV_DEBUG=0
cargo fmt --check
cargo test --locked --bins
cargo build --locked --bins
if ! command -v initdb >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends postgresql nginx
fi
if command -v pg_config >/dev/null 2>&1; then
  export PATH="$(pg_config --bindir):$PATH"
fi
dir=$(mktemp -d)
trap 'pg_ctl -D "$dir" stop -m fast >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
initdb -D "$dir" -A trust --no-locale -E UTF8 >/dev/null
pg_ctl -D "$dir" -o "-h '' -k $dir" -l "$dir/log" start >/dev/null
HINA_DISPOSABLE=yes DATABASE_URL="postgresql://$USER@localhost/postgres?host=$dir" \
  cargo test --locked --test contracts -- --ignored --nocapture
HINA_DISPOSABLE=yes PGHOST="$dir" \
  cargo test --locked --test proxy -- --ignored --nocapture
