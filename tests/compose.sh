#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

project="zero-test-$$"
SECRETS_DIR=""
TMP_CHECK=""

dc() {
    docker compose -p "$project" "$@"
}

cleanup() {
    dc --profile maintenance down --volumes --remove-orphans >/dev/null 2>&1 || true
    if [[ -n "${TMP_CHECK:-}" && -f "$TMP_CHECK" ]]; then
        rm -f "$TMP_CHECK"
    fi
    if [[ -n "${SECRETS_DIR:-}" && -d "$SECRETS_DIR" ]]; then
        rm -rf "$SECRETS_DIR"
    fi
}
trap cleanup EXIT

assert_no_secret_in_file() {
    local label=$1 target=$2 rc=0
    grep -Fqf "$SECRETS_DIR/db_password" "$target" || rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "ERROR: database password leaked into $label" >&2
        exit 1
    elif [[ $rc -ne 1 ]]; then
        echo "ERROR: secret-leak check failed for $label (grep exit $rc)" >&2
        exit 1
    fi
}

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
TMP_CHECK=$(mktemp)
password=$(openssl rand -hex 32)
printf '%s\n' "$password" > "$SECRETS_DIR/db_password"
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > "$SECRETS_DIR/database_url"
unset password
# Only these two individual files are mounted. The parent must stay private.
[[ $(stat -c %a "$SECRETS_DIR") == 700 ]]
chmod 0644 "$SECRETS_DIR/db_password" "$SECRETS_DIR/database_url"

dc --profile maintenance build
# Verify no secret leaked into the built image history or invalid settings bind.
image_id=$(docker image inspect -f '{{.Id}}' "${project}-app")
[[ -n $image_id ]] || { echo "ERROR: could not resolve built image ID for ${project}-app" >&2; exit 1; }
docker history --no-trunc "$image_id" > "$TMP_CHECK"
assert_no_secret_in_file "image history" "$TMP_CHECK"
rc=0
dc run --rm --no-deps -e PUBLIC_ORIGIN=ftp://invalid app serve || rc=$?
[[ $rc -eq 2 ]]
for service in migrate app; do
    dc run --rm --no-deps "$service" check
    dc run --rm --no-deps --entrypoint /bin/sh "$service" -ec \
        'test -r /run/secrets/database_url && test ! -e /run/secrets/db_password'
done
# A limit set but empty is refused by name, never read as zero or silently replaced.
rc=0
ACCESS_LOGIN_ATTEMPTS='' dc run --rm --no-deps app check >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q login_attempts "$TMP_CHECK"
limits=(
    ACCESS_LOGIN_ATTEMPTS=37 ACCESS_ACCOUNT_LOGIN_ATTEMPTS=38 ACCESS_LOGIN_WINDOW_MINUTES=16
    ACCESS_UPLOAD_STARTS_PER_HOUR=61 ACCESS_UPLOAD_BYTES_PER_HOUR=3221225472
    ACCESS_UPLOADS_PER_CLIENT=5 ACCESS_UPLOADS_GLOBAL=65
    ACCESS_COSTLY_JOBS_PER_CLIENT=3 ACCESS_COSTLY_JOBS_GLOBAL=9
)
# Unset limits stay unset in the container, so the built-in defaults apply.
for limit in "${limits[@]}"; do
    unset "${limit%%=*}"
done
dc up -d --wait --wait-timeout 90
for limit in "${limits[@]}"; do
    rc=0
    dc exec -T app printenv "${limit%%=*}" >/dev/null || rc=$?
    [[ $rc -eq 1 ]]
done
# A changed limit reaches the running container.
export "${limits[@]}"
dc up -d --wait --wait-timeout 90
for limit in "${limits[@]}"; do
    [[ $(dc exec -T app printenv "${limit%%=*}") == "${limit#*=}" ]]
done
for service in migrate app; do
    cid=$(dc ps -aq "$service")
    [[ $(docker inspect -f '{{.Config.User}}' "$cid") == 10001:10001 ]]
    docker inspect -f '{{json .Config.Env}} {{json .Args}} {{json .Config.Cmd}}' "$cid" > "$TMP_CHECK"
    assert_no_secret_in_file "container inspect for $service" "$TMP_CHECK"
done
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
# Without a configured staff origin neither listener serves the staff API.
for port in "$PUBLIC_PORT" "$ADMIN_PORT"; do
    [[ $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/api/v1/me") == 404 ]]
done
# Bootstrap and attribution scrub need database credentials only.
openssl rand -hex 24 | dc run --rm --no-deps -T app staff bootstrap --name admin --password-stdin >/dev/null
[[ $(dc run --rm -T scrub-attribution) == "scrubbed 0" ]]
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
