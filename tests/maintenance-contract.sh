#!/usr/bin/env bash
# Maintenance contract: the shipped units and Compose services, then a server, two schedulers and
# two workers on one database, with local and private S3 storage. One worker is killed mid-run.
# Everything it creates is uniquely named and removed on exit.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
# shellcheck source=tests/s3-fixture.sh
source tests/s3-fixture.sh

: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL 16 URL}"
for tool in curl psql python3 openssl docker; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done

fail() { echo "FAIL: $*" >&2; exit 1; }

tmp=$(mktemp -d)
chmod 0700 "$tmp"
declare -A pids=()
dbs=()

cleanup() {
    local pid db
    for pid in "${pids[@]}"; do
        kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${pids[@]}"; do
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    for db in "${dbs[@]}"; do
        psql -q -d "$admin_db" -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" >/dev/null 2>&1 || true
    done
    s3_fixture_stop || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== shipped units and Compose services"
units=packaging/systemd
unit_files=(0x0-maintenance.service 0x0-maintenance.timer 0x0-nsfw.service 0x0-frames.service)
for unit in "${unit_files[@]}"; do
    [[ -f $units/$unit ]] || fail "missing $units/$unit"
done
services=$(docker compose config --services)
for service in worker scheduler; do
    grep -qx "$service" <<<"$services" || fail "compose.yaml has no $service service"
done
! grep -qx scrub-attribution <<<"$services" || fail "compose.yaml still has scrub-attribution"

if [[ -n ${ZERO_HOST_BIN:-} ]]; then
    bin=$ZERO_HOST_BIN
else
    cargo build --locked --bin 0x0
    bin=${CARGO_TARGET_DIR:-$repo_root/target}/debug/0x0
fi

if command -v systemd-analyze >/dev/null 2>&1; then
    # The installed binary path does not exist here: verify copies that point at this build.
    for unit in "${unit_files[@]}"; do
        sed "s|/usr/local/bin/0x0|$bin|g" "$units/$unit" >"$tmp/$unit"
    done
    verified=$(systemd-analyze verify --man=no "${unit_files[@]/#/$tmp/}" 2>&1) ||
        { echo "$verified" >&2; fail "systemd-analyze verify"; }
    # Unknown keys only warn and still exit 0.
    ! grep -E '0x0-(maintenance|nsfw|frames)' <<<"$verified" || fail "systemd-analyze warned about a unit"
else
    echo "SKIP: systemd-analyze is not available; units not verified"
fi

# libpq settings from DATABASE_URL, so no password is ever an argument.
mapfile -t pg < <(python3 -c '
import os
from urllib.parse import unquote, urlsplit
u = urlsplit(os.environ["DATABASE_URL"])
for value in (u.hostname, u.port or 5432, unquote(u.username or ""), unquote(u.password or ""),
              unquote(u.path.lstrip("/")) or "postgres"):
    print(value)
')
export PGHOST=${pg[0]} PGPORT=${pg[1]} PGUSER=${pg[2]} PGPASSWORD=${pg[3]}
admin_db=${pg[4]}
db_password=${pg[3]}

free_ports() {
    python3 -c '
import socket
sockets = [socket.socket() for _ in range(2)]
for s in sockets:
    s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in sockets))
'
}
sql() { psql -q -d "$db" -v ON_ERROR_STOP=1 -Atc "$1"; }
wait_for() { # description, then a command that must succeed within 60 s
    local what=$1
    shift
    for _ in $(seq 1 300); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    fail "timed out waiting: $what"
}
is() { [[ $(sql "$1") == "$2" ]]; } # query, expected

spawn() { # name, extra environment (from the `extra` array), then 0x0 arguments
    local name=$1
    shift
    env -i "PATH=$PATH" "DATABASE_URL_FILE=$tmp/$backend/url-$name" "${extra[@]}" "$bin" "$@" \
        >"$tmp/$backend/$name.log" 2>&1 &
    pids[$name]=$!
}
stop_clean() { # name: SIGTERM must end it with exit 0
    local rc=0
    kill -TERM "${pids[$1]}"
    wait "${pids[$1]}" || rc=$?
    unset "pids[$1]"
    [[ $rc -eq 0 ]] || fail "$1 exited $rc on SIGTERM"
}

client=203.0.113.77
# upload NAME CONTENT: sets `path`; the file name is a marker that no log may hold.
upload() {
    printf '%s\n' "$2" >"$tmp/$backend/body"
    local url
    url=$(curl -q -fsS --noproxy '*' -H "X-Forwarded-For: $client" \
        -F "file=@$tmp/$backend/body;filename=$marker-$1.txt" "$origin/")
    # The long link that it leads to.
    url=$(curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$url")
    path=${url#"$origin"}
}
id_of() { local id=${1#/}; echo "${id%.*}"; }

objects() {
    if [[ $backend == local ]]; then
        find "$tmp/$backend/data" -type f | wc -l
    else
        s3_fixture_signed --fail "$STORAGE_S3_ENDPOINT/$STORAGE_S3_BUCKET?list-type=2" >"$tmp/$backend/list"
        { grep -o '<Key>' "$tmp/$backend/list" || true; } | wc -l
    fi
}
live="state = 'active' AND (expires_at IS NULL OR expires_at > clock_timestamp())"
reclaims="SELECT count(*) FROM fhost.jobs WHERE kind = 'reclaim' AND state = 'succeeded'"

run_backend() {
    backend=$1
    echo "== $backend storage"
    local dir="$tmp/$backend" name pub adm path
    mkdir -m 0700 "$dir" "$dir/data" "$dir/scratch"
    marker="private-name-$(openssl rand -hex 6)"
    db="zero_maint_$(openssl rand -hex 8)"
    psql -q -d "$admin_db" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$db\""
    dbs+=("$db")
    # One URL per process, so PostgreSQL can tell which one is waiting.
    for name in migrate server scheduler-a scheduler-b worker-a worker-b status; do
        (umask 077 && python3 -c '
import os, sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["DATABASE_URL"])
query = "&".join(filter(None, [u.query, "application_name=" + sys.argv[2]]))
print(urlunsplit((u.scheme, u.netloc, "/" + sys.argv[1], query, "")))
' "$db" "$name" >"$dir/url-$name")
    done

    local storage=("STORAGE_BACKEND=$backend" "STORAGE_SCRATCH=$dir/scratch")
    if [[ $backend == local ]]; then
        storage+=("STORAGE_ROOT=$dir/data")
    else
        s3_fixture_start maintenance-contract
        (umask 077 && printf '%s\n' "$STORAGE_S3_ACCESS" >"$dir/access" &&
            printf '%s\n' "$STORAGE_S3_SECRET" >"$dir/secret")
        storage+=("STORAGE_BUCKET=$STORAGE_S3_BUCKET" "STORAGE_ENDPOINT=$STORAGE_S3_ENDPOINT"
            "STORAGE_REGION=us-east-1" "STORAGE_ACCESS_KEY_FILE=$dir/access"
            "STORAGE_SECRET_KEY_FILE=$dir/secret" "NO_PROXY=127.0.0.1")
    fi

    extra=()
    spawn migrate migrate
    wait "${pids[migrate]}" || fail "migrate"
    unset "pids[migrate]"

    read -r pub adm < <(free_ports)
    origin="http://127.0.0.1:$pub"
    extra=("${storage[@]}" "PUBLIC_BIND=127.0.0.1:$pub" "ADMIN_BIND=127.0.0.1:$adm"
        "PUBLIC_ORIGIN=$origin" "ACCESS_TRUSTED_PROXIES=127.0.0.1/32")
    spawn server serve
    wait_for "server ready" curl -q -fsS --noproxy '*' "http://127.0.0.1:$adm/readyz"
    # Workers delete nothing until the server has marked its storage.
    wait_for "the storage marker" is "SELECT count(*) FROM fhost.storage_marker" 1
    local storage_marker
    storage_marker=$(sql "SELECT marker FROM fhost.storage_marker")

    # Live links and their bytes, and links that will expire.
    declare -A bodies=()
    local expired=() a b
    upload one alpha; a=$path; bodies[$a]=alpha
    upload one alpha
    [[ $path == "$a" ]] || fail "a duplicate upload made a new link"
    upload two alpha; bodies[$path]=alpha
    upload three bravo; b=$path; bodies[$b]=bravo
    upload gone-shared alpha; expired+=("$path")
    upload gone-one charlie; expired+=("$path")
    local held=$path
    upload gone-two delta; expired+=("$path")
    for path in "${expired[@]}"; do
        # Move the deadline into the past instead of waiting for it.
        sql "UPDATE fhost.links SET expires_at = clock_timestamp() - interval '1 minute'
             WHERE id = '$(id_of "$path")'"
    done
    (($(objects) >= 5)) || fail "expired bytes are not stored before maintenance"

    # Hold the first worker inside its reclaim run: it needs this content's row lock.
    PGAPPNAME=holder psql -q -d "$db" -c "BEGIN;
        SELECT 1 FROM fhost.payloads WHERE digest =
            (SELECT digest FROM fhost.links WHERE id = '$(id_of "$held")') FOR UPDATE;
        SELECT pg_sleep(600)" >/dev/null 2>&1 &
    pids[holder]=$!
    local waiting="SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
    wait_for "the lock holder" is "$waiting AND application_name = 'holder' AND wait_event = 'PgSleep'" 1

    extra=() # A scheduler gets the database and nothing else.
    spawn scheduler-a scheduler
    spawn scheduler-b scheduler
    extra=("${storage[@]}")
    spawn worker-a worker
    wait_for "worker-a blocked" is "$waiting AND application_name = 'worker-a' AND wait_event_type = 'Lock'" 1
    local job token
    job=$(sql "SELECT id FROM fhost.jobs WHERE kind = 'reclaim' AND state = 'running'")
    [[ -n $job ]] || fail "reclaim is not running"
    token=$(sql "SELECT lease_token FROM fhost.jobs WHERE id = '$job'")

    spawn worker-b worker
    upload during-run echo-echo; bodies[$path]=echo-echo
    upload during-run-duplicate bravo; bodies[$path]=bravo
    wait_for "the other kinds" is \
        "SELECT count(DISTINCT kind) FROM fhost.jobs WHERE state = 'succeeded' AND kind <> 'reclaim'" 6

    is "SELECT state || lease_token FROM fhost.jobs WHERE id = '$job'" "running$token" ||
        fail "reclaim left worker-a before the kill"
    kill -KILL "${pids[worker-a]}"
    wait "${pids[worker-a]}" 2>/dev/null || true
    unset "pids[worker-a]"
    is "SELECT state || lease_token FROM fhost.jobs WHERE id = '$job'" "running$token" ||
        fail "the killed worker's job is no longer held"
    sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = 'holder'" >/dev/null
    wait "${pids[holder]}" 2>/dev/null || true
    unset "pids[holder]"
    wait_for "worker-a's session to end" is "$waiting AND application_name = 'worker-a'" 0
    # The dead worker's lease has up to 120 s left. Expire it here instead of waiting.
    sql "UPDATE fhost.jobs SET lease_until = clock_timestamp() - interval '1 second'
         WHERE id = '$job'"
    wait_for "worker-b to take the job over" is \
        "SELECT state || ' ' || attempts FROM fhost.jobs WHERE id = '$job'" "succeeded 2"

    upload after-kill foxtrot; bodies[$path]=foxtrot
    # Second sweep: move the leases of everything unfinished into the past, then reclaim again.
    sql "UPDATE fhost.generations SET lease_until = clock_timestamp() - interval '1 second'
         WHERE state <> 'present'"
    local before
    before=$(sql "$reclaims")
    extra=()
    spawn status prune --job reclaim
    wait "${pids[status]}" || fail "prune"
    unset "pids[status]"
    # The scheduler may queue one of its own as well.
    wait_for "the second sweep" is "SELECT ($reclaims) > $before" t

    local digests stored
    digests=$(sql "SELECT count(DISTINCT digest) FROM fhost.links WHERE $live")
    stored=$(objects)
    # One object for each live content, and the storage marker.
    [[ $digests == 4 && $stored -eq 5 ]] || fail "$stored objects for $digests live digests, expected 5"
    for path in "${!bodies[@]}"; do
        printf '%s\n' "${bodies[$path]}" >"$dir/body"
        curl -q -fsS --noproxy '*' -o "$dir/got" "$origin/download$path" || fail "a live link failed"
        cmp -s "$dir/body" "$dir/got" || fail "a live link returned other bytes"
    done
    for path in "${expired[@]}"; do
        [[ $(curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' "$origin/download$path") == 404 ]] ||
            fail "an expired link still answers"
    done

    spawn status maintenance status
    local rc=0
    wait "${pids[status]}" || rc=$?
    unset "pids[status]"
    [[ $rc -eq 0 ]] || { cat "$dir/status.log" >&2; fail "maintenance status exited $rc"; }

    for name in scheduler-a scheduler-b worker-b server; do
        stop_clean "$name"
    done

    echo "== $backend logs"
    grep -q 'job succeeded' "$dir/worker-b.log" || fail "worker logs are empty"
    local forbidden=("$marker" "$storage_marker" "$client" 'postgres://' 'postgresql://')
    [[ -z $db_password ]] || forbidden+=("$db_password")
    [[ $backend == local ]] || forbidden+=("$STORAGE_S3_ACCESS" "$STORAGE_S3_SECRET")
    printf '%s\n' "${forbidden[@]}" >"$dir/forbidden"
    ! grep -qFf "$dir/forbidden" "$dir"/*.log || fail "a log holds an address, file name or credential"
    # Workers and schedulers have no address of their own to report.
    ! grep -qE '127\.0\.0\.1|private/' "$dir"/{worker,scheduler}-*.log ||
        fail "a worker or scheduler logged an address or storage key"
    s3_fixture_stop
}

run_backend local
run_backend s3
echo "ALL MAINTENANCE CONTRACT CHECKS PASSED"
