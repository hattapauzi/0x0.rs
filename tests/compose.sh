#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

project="zero-test-$$"
SECRETS_DIR=""

dc() {
    docker compose -p "$project" "$@"
}

cleanup() {
    dc down --volumes --remove-orphans >/dev/null 2>&1 || true
    if [[ -n "${SECRETS_DIR:-}" && -d "$SECRETS_DIR" ]]; then
        rm -rf "$SECRETS_DIR"
    fi
}
trap cleanup EXIT

read -r PUBLIC_PORT ADMIN_PORT < <(
    python3 -c '
import socket
s1 = socket.socket()
s2 = socket.socket()
s1.bind(("127.0.0.1", 0))
s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close()
s2.close()
'
)
export PUBLIC_PORT ADMIN_PORT

umask 077
SECRETS_DIR=$(mktemp -d)
export SECRETS_DIR
chmod 0700 "$SECRETS_DIR"
password=$(openssl rand -hex 32)
printf '%s\n' "$password" > "$SECRETS_DIR/db_password"
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > "$SECRETS_DIR/database_url"
db_password_sentinel="$password"
unset password
# Only these two individual files are mounted. The parent must stay private.
[[ $(stat -c %a "$SECRETS_DIR") == 700 ]]
chmod 0644 "$SECRETS_DIR/db_password" "$SECRETS_DIR/database_url"

dc build
# Verify no secret leaked into the built image history or invalid settings bind.
image_id=$(dc images -q app)
! docker history --no-trunc "$image_id" | grep -Fq "$db_password_sentinel"
rc=0
dc run --rm --no-deps -e PUBLIC_ORIGIN=ftp://invalid app serve || rc=$?
[[ $rc -eq 2 ]]
for service in migrate app; do
    dc run --rm --no-deps "$service" check
    dc run --rm --no-deps --entrypoint /bin/sh "$service" -ec \
        'test -r /run/secrets/database_url && test ! -e /run/secrets/db_password'
done
dc up -d --wait --wait-timeout 90
for service in migrate app; do
    cid=$(dc ps -aq "$service")
    [[ $(docker inspect -f '{{.Config.User}}' "$cid") == 10001:10001 ]]
    ! docker inspect -f '{{json .Config.Env}} {{json .Args}} {{json .Config.Cmd}}' "$cid" | grep -Fq "$db_password_sentinel"
done
unset db_password_sentinel
[[ $(dc exec -T app printenv PUBLIC_ORIGIN) == "http://127.0.0.1:$PUBLIC_PORT" ]]
[[ $(dc exec -T app stat -c '%u:%g:%a' /var/lib/0x0/data) == 10001:10001:700 ]]
[[ $(dc exec -T app stat -c '%u:%g:%a' /var/lib/0x0/scratch) == 10001:10001:700 ]]
# Exercise local data and separate bounded scratch writes as UID 10001.
dc exec -T app sh -ec '
    test "$(id -u):$(id -g)" = "10001:10001"
    test "$(stat -c %d /var/lib/0x0/data)" != "$(stat -c %d /var/lib/0x0/scratch)"
    test "$(stat -f -c %T /var/lib/0x0/scratch)" = "tmpfs"
    grep -qE " /var/lib/0x0/scratch .* - tmpfs .*size=" /proc/self/mountinfo
    printf "persist\n" > /var/lib/0x0/data/volume_marker
    printf "temp\n" > /var/lib/0x0/scratch/scratch_marker
    rm /var/lib/0x0/scratch/scratch_marker
'
[[ $(dc port app 8080) == "127.0.0.1:$PUBLIC_PORT" ]]
[[ $(dc port app 8082) == "127.0.0.1:$ADMIN_PORT" ]]
curl -fsS "http://127.0.0.1:$ADMIN_PORT/readyz"
[[ $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUBLIC_PORT/readyz") == 404 ]]
dc exec -T db psql -U fhost -d fhost -v ON_ERROR_STOP=1 -c 'CREATE TABLE fhost.restart_marker (id int)'
app_id=$(dc ps -q app)
dc stop -t 15 app
[[ $(docker inspect -f '{{.State.ExitCode}}' "$app_id") == 0 ]]
dc down
dc up -d --wait --wait-timeout 90
[[ $(dc exec -T db psql -U fhost -d fhost -Atc "SELECT to_regclass('fhost.restart_marker') IS NOT NULL") == t ]]
[[ $(dc exec -T app cat /var/lib/0x0/data/volume_marker) == persist ]]
dc exec -T app rm /var/lib/0x0/data/volume_marker
curl -fsS "http://127.0.0.1:$ADMIN_PORT/readyz"
