#!/usr/bin/env bash
# Scan contract: the shipped Compose services, then two servers, one worker and a real clamd with
# current signatures, on local and private S3 storage.
# clamd needs about 1.1 GiB of memory.
# The signatures stay in the Docker volume zero-scan-signatures, or in the directory that
# SCAN_SIGNATURES names (CI caches it); everything else is removed.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
# shellcheck source=tests/s3-fixture.sh
source tests/s3-fixture.sh

: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL 16 URL}"
for tool in curl psql python3 openssl docker sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done

fail() { echo "FAIL: $*" >&2; exit 1; }

image='clamav/clamav-debian:1.5.5@sha256:cae7b04f62d66416f2355847b4b300df1d6c18244a15cc6ec1733665eafac9a4'
signatures=${SCAN_SIGNATURES:-zero-scan-signatures}
clamd="zero-scan-clamd-$$"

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
        for _ in $(seq 1 100); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    docker rm -fv "$clamd" "$clamd-fresh" >/dev/null 2>&1 || true
    for db in "${dbs[@]}"; do
        psql -q -d "$admin_db" -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" >/dev/null 2>&1 || true
    done
    s3_fixture_stop || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== shipped Compose services"
services=$(docker compose config --services)
for service in clamav policy; do
    grep -qx "$service" <<<"$services" || fail "compose.yaml has no $service service"
done
# No secret is read and no file is needed to print the model.
docker compose config --format json >"$tmp/compose.json"
python3 -I - "$tmp/compose.json" "$image" <<'PY' || fail "compose.yaml does not wire scanning as promised"
import json, sys

services = json.load(open(sys.argv[1]))["services"]
clamav, policy, app, worker = (services[name] for name in ("clamav", "policy", "app", "worker"))
# The same image as tests/clamd.sh, with nothing published and no way to the database or the app.
assert clamav["image"].split("@")[1] == sys.argv[2].split("@")[1]
assert not clamav.get("ports")
others = {net for name, s in services.items() if name != "clamav" for net in s.get("networks", {})}
assert clamav["networks"] and not set(clamav["networks"]) & others
assert clamav["cap_drop"] == ["ALL"] and clamav["user"] == "clamav"
assert policy["command"] == ["policy", "apply"]
assert policy["environment"]["SCAN_VIRUS"] == "required"
# No upload is accepted before the rule is stored, and downloads do not wait for the scanner's health
# (`app` depends on `clamav` service_started with required: false so shutdown drains uploads first).
assert app["depends_on"]["policy"]["condition"] == "service_completed_successfully"
assert app["depends_on"]["clamav"]["condition"] == "service_started"
assert app["depends_on"]["clamav"]["required"] is False
assert "clamav" not in worker["depends_on"]
for service in (app, worker):
    assert service["environment"]["SCAN_CLAMD_SOCKET"] == "/run/clamav/clamd.sock"
PY
grep -qF "$image" compose.yaml || fail "compose.yaml does not name the image of tests/clamd.sh"

echo "== signatures"
# Downloaded once, and again only when they are older than a day. The server refuses
# signatures older than 48 hours.
docker run --rm --name "$clamd-fresh" --volume "$signatures:/var/lib/clamav" --entrypoint sh "$image" -ec '
    # A restored cache belongs to the runner.
    chown -R clamav:clamav /var/lib/clamav
    built() {
        db=$(ls -t /var/lib/clamav/daily.c?d 2>/dev/null | head -n 1)
        [ -n "$db" ] || { echo 0; return; }
        date -d "$(sigtool --info="$db" | sed -n "s/^Build time: //p")" +%s
    }
    if [ $(($(date +%s) - $(built))) -gt 86400 ]; then
        # A refused download is not the end while the signatures on hand are young enough.
        freshclam --stdout || echo "freshclam failed"
    fi
    [ $(($(date +%s) - $(built))) -lt 172800 ]
' >"$tmp/freshclam.log" 2>&1 || {
    cat "$tmp/freshclam.log" >&2
    fail "could not get ClamAV signatures younger than 48 hours; check access to database.clamav.net"
}

if [[ -n ${ZERO_HOST_BIN:-} ]]; then
    bin=$ZERO_HOST_BIN
else
    cargo build --locked --bin 0x0
    bin=${CARGO_TARGET_DIR:-$repo_root/target}/debug/0x0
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

# The shipped settings, and a line in the daemon's log for every clean scan, to count them.
{ cat packaging/clamav/clamd.conf; echo 'LogClean yes'; } >"$tmp/clamd.conf"
chmod 755 "$tmp"
chmod 644 "$tmp/clamd.conf"

free_ports() {
    python3 -c '
import socket
sockets = [socket.socket() for _ in range(4)]
for s in sockets:
    s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in sockets))
'
}
sql() { psql -q -d "$db" -v ON_ERROR_STOP=1 -Atc "$1"; }
wait_for() { # description, then a command that must succeed within 10 minutes
    local what=$1
    shift
    for _ in $(seq 1 3000); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    fail "timed out waiting: $what"
}
spawn() { # name, extra environment (from the `extra` array), then 0x0 arguments
    local name=$1
    shift
    env -i "PATH=$PATH" "DATABASE_URL_FILE=$dir/url" "${extra[@]}" "$bin" "$@" \
        >>"$dir/$name.log" 2>&1 &
    pids[$name]=$!
}
stop_clean() { # name: SIGTERM must end it with exit 0
    local rc=0
    kill -TERM "${pids[$1]}"
    wait "${pids[$1]}" || rc=$?
    unset "pids[$1]"
    [[ $rc -eq 0 ]] || fail "$1 exited $rc on SIGTERM"
}
cli() { env -i "PATH=$PATH" "DATABASE_URL_FILE=$dir/url" "$@"; } # [NAME=VALUE...] "$bin" args

start_clamd() {
    rm -rf -- "$dir/run"
    # The daemon runs as its own user and creates the socket here.
    mkdir "$dir/run"
    chmod 777 "$dir/run"
    docker rm -fv "$clamd" >/dev/null 2>&1 || true
    docker run -d --name "$clamd" --network none --entrypoint clamd \
        --volume "$tmp/clamd.conf:/etc/clamav/clamd.conf:ro" \
        --volume "$signatures:/var/lib/clamav" \
        --volume "$dir/run:/run/clamav" \
        "$image" >/dev/null
    for _ in $(seq 1 3000); do
        [[ -S $dir/run/clamd.sock ]] && return 0
        [[ $(docker inspect -f '{{.State.Running}}' "$clamd") == true ]] || break
        sleep 0.2
    done
    docker logs "$clamd" >&2
    fail "clamd did not become ready"
}
scans() { docker logs "$clamd" 2>&1 | grep -c 'instream.*: OK' || true; }

client=203.0.113.77
# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }
# upload SERVER FILE NAME: sets `code` and `path`. The name is a marker that no log may hold.
upload() {
    code=$(curl -q -s --noproxy '*' -H "X-Forwarded-For: $client" -D "$dir/headers" -o "$dir/answer" \
        -w '%{http_code}' -F "file=@$2;filename=$marker-$3" "$1/")
    path=""
    [[ $code != 200 ]] || { path=$(long_of "$1/$(cut -d/ -f4- "$dir/answer")"); path=${path#"$1"}; }
    sha256sum "$2" | cut -d' ' -f1 >>"$dir/digests"
}
status_of() { curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' "$1"; }
both() { # expected status, path
    local server
    for server in "$a" "$b"; do
        [[ $(status_of "$server$2") == "$1" ]] || fail "$server did not answer $1"
    done
}
downloads() { # path, file
    local server
    for server in "$a" "$b"; do
        curl -q -fsS --noproxy '*' -o "$dir/got" "$server/download$1" || fail "download failed"
        cmp -s "$2" "$dir/got" || fail "download returned other bytes"
    done
}
objects() {
    if [[ $backend == local ]]; then
        find "$dir/data" -type f | wc -l
    else
        s3_fixture_signed --fail "$STORAGE_S3_ENDPOINT/$STORAGE_S3_BUCKET?list-type=2" >"$dir/list"
        { grep -o '<Key>' "$dir/list" || true; } | wc -l
    fi
}

run_backend() {
    backend=$1
    echo "== $backend storage"
    dir="$tmp/$backend"
    mkdir -m 0755 "$dir"
    mkdir -m 0700 "$dir/data" "$dir/scratch-a" "$dir/scratch-b" "$dir/scratch-w" "$dir/scratch-i"
    marker="private-name-$(openssl rand -hex 6)"
    db="zero_scan_$(openssl rand -hex 8)"
    psql -q -d "$admin_db" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$db\""
    dbs+=("$db")
    (umask 077 && python3 -c '
import os, sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["DATABASE_URL"])
print(urlunsplit((u.scheme, u.netloc, "/" + sys.argv[1], u.query, "")))
' "$db" >"$dir/url")
    cli "$bin" migrate

    local storage=("STORAGE_BACKEND=$backend")
    if [[ $backend == local ]]; then
        storage+=("STORAGE_ROOT=$dir/data")
    else
        s3_fixture_start scan-contract
        (umask 077 && printf '%s\n' "$STORAGE_S3_ACCESS" >"$dir/access" &&
            printf '%s\n' "$STORAGE_S3_SECRET" >"$dir/secret")
        storage+=("STORAGE_BUCKET=$STORAGE_S3_BUCKET" "STORAGE_ENDPOINT=$STORAGE_S3_ENDPOINT"
            "STORAGE_REGION=us-east-1" "STORAGE_ACCESS_KEY_FILE=$dir/access"
            "STORAGE_SECRET_KEY_FILE=$dir/secret" "NO_PROXY=127.0.0.1")
    fi
    local scan=("SCAN_CLAMD_SOCKET=$dir/run/clamd.sock")

    local pub_a adm_a pub_b adm_b
    read -r pub_a adm_a pub_b adm_b < <(free_ports)
    a="http://127.0.0.1:$pub_a" b="http://127.0.0.1:$pub_b"
    local name pub adm
    for name in a b; do
        pub=pub_$name adm=adm_$name
        extra=("${storage[@]}" "${scan[@]}" "STORAGE_SCRATCH=$dir/scratch-$name"
            "PUBLIC_BIND=127.0.0.1:${!pub}" "ADMIN_BIND=127.0.0.1:${!adm}" "PUBLIC_ORIGIN=$a"
            "ACCESS_TRUSTED_PROXIES=127.0.0.1/32")
        spawn "server-$name" serve
        wait_for "server $name ready" curl -q -fsS --noproxy '*' "http://127.0.0.1:${!adm}/readyz"
    done

    # Split so that virus scanners do not flag this script; no file here holds it in one piece.
    local eicar='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR''-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    printf '%s' "$eicar" >"$dir/eicar"
    # The same test signature in other bytes, so that it has a digest of its own.
    printf '%s' "$eicar" | python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("eicar.com", sys.stdin.read())
' "$dir/eicar.zip"
    printf 'published before scanning %s\n' "$marker" >"$dir/old"
    printf 'published under scanning %s\n' "$marker" >"$dir/clean"
    printf 'sent while the scanner is gone %s\n' "$marker" >"$dir/late"
    # Big enough that three uploads of it overlap one scan.
    head -c 67108864 /dev/urandom >"$dir/big"

    echo "== $backend: published before scanning was turned on"
    upload "$a" "$dir/eicar.zip" old.zip
    [[ $code == 200 ]] || fail "upload without a policy answered $code"
    local old_infected=$path
    upload "$b" "$dir/old" old.txt
    [[ $code == 200 ]] || fail "upload without a policy answered $code"
    local old_clean=$path
    both 200 "$old_infected"
    start_clamd

    echo "== $backend: activation and backfill"
    cli SCAN_VIRUS=required "$bin" policy apply >"$dir/apply.out"
    grep -q 'virus required' "$dir/apply.out" || fail "policy apply"
    extra=("${storage[@]}" "${scan[@]}" "STORAGE_SCRATCH=$dir/scratch-w")
    spawn worker worker
    backfilled() {
        cli "$bin" policy status >"$dir/status.out" &&
            grep -q ' never_scanned=0 .* infected=1$' "$dir/status.out"
    }
    wait_for "the backfill" backfilled
    both 451 "$old_infected"
    downloads "$old_clean" "$dir/old"

    echo "== $backend: uploads are scanned"
    local before
    before=$(objects)
    upload "$a" "$dir/eicar" eicar.txt
    [[ $code == 451 ]] || fail "the test signature answered $code"
    [[ $(objects) == "$before" ]] || fail "a refused upload left an object"
    [[ $(sql "SELECT count(*) FROM fhost.links") == 2 ]] || fail "a refused upload got a link"
    upload "$b" "$dir/clean" clean.txt
    [[ $code == 200 ]] || fail "a clean upload answered $code"
    local clean=$path
    downloads "$clean" "$dir/clean"

    local scanned server n=0 uploads=()
    scanned=$(scans)
    for server in "$a" "$b" "$a"; do
        n=$((n + 1))
        curl -q -s --noproxy '*' -H "X-Forwarded-For: $client" -o /dev/null -w '%{http_code}' \
            -F "file=@$dir/big;filename=$marker-big-$n.bin" "$server/" >"$dir/code-$n" &
        uploads+=($!)
    done
    wait "${uploads[@]}" || fail "a concurrent upload failed"
    [[ $(cat "$dir"/code-{1,2,3}) == 200200200 ]] || fail "identical uploads answered $(cat "$dir"/code-*)"
    sha256sum "$dir/big" | cut -d' ' -f1 >>"$dir/digests"
    counted() { (($(scans) > scanned)); }
    wait_for "the scan in the daemon's log" counted
    [[ $(scans) == "$((scanned + 1))" ]] || fail "three identical uploads made $(($(scans) - scanned)) scans"

    echo "== $backend: an import is scanned"
    mkdir -p "$dir/export/up"
    # The test signature once more, in bytes that the server has not seen.
    printf '%s' "$eicar" | python3 -I -c '
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("import.com", sys.stdin.read())
' "$dir/export/infected"
    printf 'imported under scanning %s\n' "$marker" >"$dir/export/clean"
    cp "$dir/export/clean" "$dir/imported"
    echo 'id,sha256,token,link,ext,removed,original_name,revision' >"$dir/export/files.csv"
    local file digest link_id row=0
    local -A links=()
    for file in infected:zip clean:txt; do
        local ext=${file#*:}
        file=${file%:*}
        digest=$(sha256sum "$dir/export/$file" | cut -d' ' -f1)
        link_id=$(printf 'import %s' "$file" | sha256sum | cut -d' ' -f1)
        row=$((row + 1))
        printf '%s,%s,\\N,%s,.%s,f,%s-%s.%s,b2c3d4e5f6a7\n' "$row" "$digest" "$link_id" "$ext" "$marker" "$file" "$ext" \
            >>"$dir/export/files.csv"
        links[$file]=$link_id.$ext
        echo "$digest" >>"$dir/digests"
        mv "$dir/export/$file" "$dir/export/up/$digest"
    done
    cli "${storage[@]}" "${scan[@]}" "STORAGE_SCRATCH=$dir/scratch-i" "PUBLIC_ORIGIN=$a" \
        "$bin" import --rows "$dir/export/files.csv" --files "$dir/export/up" --source-max-mib 512 --apply \
        >"$dir/import-report.log" 2>"$dir/import.log" || fail "import with an infected file"
    grep -qx 'imported: 1' "$dir/import-report.log" || fail "the clean file was not imported"
    grep -qx 'refused by checks: 1' "$dir/import-report.log" || fail "the infected file was not refused"
    [[ $(sed -n '/^refused links:$/{n;p}' "$dir/import-report.log") == "${links[infected]}" ]] ||
        fail "the report does not name the refused link"
    [[ $(sql "SELECT count(*) FROM fhost.links WHERE id = '${links[infected]%.zip}'") == 0 ]] ||
        fail "the infected file got a link"
    both 404 "/${links[infected]}"
    downloads "/${links[clean]}" "$dir/imported"

    echo "== $backend: the scanner is killed"
    docker kill "$clamd" >/dev/null
    for server in "$a" "$b"; do
        upload "$server" "$dir/late" late.txt
        [[ $code == 503 ]] || fail "an upload without a scanner answered $code"
        grep -qi '^retry-after:' "$dir/headers" || fail "503 without Retry-After"
    done
    downloads "$clean" "$dir/clean"
    downloads "$old_clean" "$dir/old"
    both 451 "$old_infected"

    for name in worker server-a server-b; do
        stop_clean "$name"
    done

    echo "== $backend: logs"
    grep -q 'job succeeded' "$dir/worker.log" || fail "worker logs are empty"
    local forbidden=("$marker" "$client" 'postgres://' 'postgresql://' "$eicar")
    [[ -z $db_password ]] || forbidden+=("$db_password")
    [[ $backend == local ]] || forbidden+=("$STORAGE_S3_ACCESS" "$STORAGE_S3_SECRET")
    printf '%s\n' "${forbidden[@]}" | cat - "$dir/digests" >"$dir/forbidden"
    ! grep -qFf "$dir/forbidden" "$dir"/*.log ||
        fail "a log holds an address, file name, digest or credential"
    ! grep -qE '127\.0\.0\.1|private/' "$dir/worker.log" || fail "the worker logged an address or storage key"
    docker rm -fv "$clamd" >/dev/null
    s3_fixture_stop
}

run_backend local
run_backend s3
echo "ALL SCAN CONTRACT CHECKS PASSED"
