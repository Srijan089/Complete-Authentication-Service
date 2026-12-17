#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ ! -e .env ]; then
    umask 077
    key="$(openssl rand -base64 32)"
    password="$(openssl rand -base64 32)"
    printf 'JWT_SECRET=%s\nDB_PASSWORD=%s\n' "$key" "$password" > .env
fi
exec docker compose up --build
