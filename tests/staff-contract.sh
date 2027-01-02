#!/usr/bin/env bash
# Staff contract: the runtime image as two replicas behind a TLS-terminating proxy, operated only
# through the CLI. Everything it creates is uniquely named and removed on exit.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

for tool in docker openssl curl python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done

run="zero-staff-$$-$(openssl rand -hex 4)"
tmp=$(mktemp -d)
chmod 0700 "$tmp"
containers=()
network="" volume="" image=""

cleanup() {
    local name
    for name in "${containers[@]}"; do
        docker rm -f -v "$name" >/dev/null 2>&1 || true
    done
    [[ -z $network ]] || docker network rm "$network" >/dev/null 2>&1 || true
    [[ -z $volume ]] || docker volume rm "$volume" >/dev/null 2>&1 || true
    [[ -z $image ]] || docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "FAIL: $*" >&2; exit 1; }

if [[ -n ${ZERO_HOST_BIN:-} ]]; then
    bin=$ZERO_HOST_BIN
else
    cargo build --locked --bin 0x0
    bin=${CARGO_TARGET_DIR:-$repo_root/target}/debug/0x0
fi

echo "== build the runtime image"
docker build --quiet --target runtime -t "$run" . >/dev/null
image=$run

# A dedicated subnet, so the proxy has a fixed address that is the only trusted hop.
for _ in $(seq 1 20); do
    octets="10.$((RANDOM % 200 + 40)).$((RANDOM % 250))"
    if docker network create --subnet "$octets.0/24" --gateway "$octets.1" "$run" >/dev/null 2>&1; then
        network=$run
        break
    fi
done
[[ -n $network ]] || fail "could not create a network"
proxy_ip="$octets.10"
client_ip="$octets.1" # every request from this host reaches the proxy from the gateway
spoofed=203.0.113.99

read -r staff_port public_port < <(python3 -c '
import socket
sockets = [socket.socket() for _ in range(2)]
for s in sockets:
    s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in sockets))
')
staff_origin="https://localhost:$staff_port"
public="http://127.0.0.1:$public_port"

# Throwaway CA, proxy certificate and credentials. Secrets travel in files and pipes, never argv.
umask 077
ec=(-x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2)
openssl req "${ec[@]}" -subj /CN=test-ca -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req "${ec[@]}" -subj /CN=localhost -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
    -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
    -keyout "$tmp/leaf.key" -out "$tmp/leaf.pem" 2>/dev/null
db_password=$(openssl rand -hex 24)
admin_password=$(openssl rand -hex 16)
mod_password=$(openssl rand -hex 16)
printf 'POSTGRES_USER=fhost\nPOSTGRES_DB=fhost\nPOSTGRES_PASSWORD=%s\n' "$db_password" >"$tmp/db.env"
cat >"$tmp/app.env" <<ENV
DATABASE_URL=postgresql://fhost:$db_password@db:5432/fhost
PUBLIC_BIND=0.0.0.0:8080
ADMIN_BIND=0.0.0.0:8082
PUBLIC_ORIGIN=$public
STORAGE_BACKEND=local
STORAGE_ROOT=/var/lib/0x0/data
STORAGE_SCRATCH=/var/lib/0x0/scratch
ACCESS_STAFF_ORIGIN=$staff_origin
ACCESS_TRUSTED_PROXIES=$proxy_ip/32
ACCESS_UPLOAD_STARTS_PER_HOUR=12
ENV

docker volume create "$run" >/dev/null
volume=$run

start() { # name, then docker run arguments
    local name="$run-$1"
    shift
    containers+=("$name")
    docker run -d --name "$name" --network "$network" "$@" >/dev/null
}
one_shot() { # app command on the fixture database
    local name="$run-once"
    containers+=("$name")
    docker run --rm -i --name "$name" --network "$network" --env-file "$tmp/app.env" "$image" "$@"
}
sql() {
    docker exec "$run-db" psql -U fhost -d fhost -v ON_ERROR_STOP=1 -Atc "$1"
}
wait_for() {
    for _ in $(seq 1 120); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    fail "timed out waiting: $1"
}

echo "== start PostgreSQL, two replicas and the TLS proxy"
start db --network-alias db --env-file "$tmp/db.env" postgres:16-alpine
wait_for docker exec "$run-db" pg_isready -h 127.0.0.1 -U fhost -d fhost
one_shot migrate </dev/null
for app in app1 app2; do
    start "$app" --network-alias "$app" --env-file "$tmp/app.env" -v "$volume:/var/lib/0x0/data" \
        --tmpfs /var/lib/0x0/scratch:rw,mode=0700,uid=10001,gid=10001,size=256m \
        -p 127.0.0.1::8080 "$image" serve
    wait_for docker exec "$run-$app" curl -fsS http://127.0.0.1:8082/readyz
done
cat >"$tmp/nginx.conf" <<'CONF'
events {}
http {
    access_log off;
    upstream staff { server app1:8082; server app2:8082; }
    upstream public { server app1:8080; server app2:8080; }
    server {
        listen 8443 ssl;
        ssl_certificate /tls/leaf.pem;
        ssl_certificate_key /tls/leaf.key;
        location / {
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_pass http://staff;
        }
    }
    server {
        listen 8080;
        location / {
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_pass http://public;
        }
    }
}
CONF
start proxy --ip "$proxy_ip" \
    -p "127.0.0.1:$staff_port:8443" -p "127.0.0.1:$public_port:8080" \
    -v "$tmp/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$tmp/leaf.pem:/tls/leaf.pem:ro" -v "$tmp/leaf.key:/tls/leaf.key:ro" \
    nginx:stable-alpine
replica1=$(docker port "$run-app1" 8080/tcp)
replica2=$(docker port "$run-app2" 8080/tcp)
status() { curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' "$@"; }
wait_for curl -q -fsS --noproxy '*' "$public/"

# cli LOGIN PASSWORD ARGS...; further input lines come from the `answers` array.
answers=()
cli() {
    local login=$1 password=$2
    shift 2
    printf '%s\n' "$password" "${answers[@]}" |
        env -u DATABASE_URL -u DATABASE_URL_FILE STAFF_ENDPOINT="$staff_origin" \
            STAFF_CA_CERT="$tmp/ca.pem" "$bin" staff --login "$login" --password-stdin "$@" \
            >"$tmp/out" 2>"$tmp/err"
    local rc=$?
    cat "$tmp/out" "$tmp/err" >>"$tmp/captured"
    return "$rc"
}
admin() { cli admin "$admin_password" "$@" || { cat "$tmp/err" >&2; fail "admin $*"; }; }
mod() { cli mod "$mod_password" "$@" || { cat "$tmp/err" >&2; fail "mod $*"; }; }
denied() { # expected text, then a cli invocation that must fail with it
    local expected=$1
    shift
    if cli "$@"; then fail "unexpectedly allowed: ${*:3}"; fi
    grep -qF "$expected" "$tmp/err" || { cat "$tmp/err" >&2; fail "expected $expected: ${*:3}"; }
}
json() { python3 -I -c 'import json,sys; print(eval(sys.argv[1], {"d": json.load(open(sys.argv[2]))}))' "$1" "$tmp/out"; }

echo "== bootstrap one Admin and provision a Moderator"
printf '%s\n' "$admin_password" | one_shot staff bootstrap --name admin --password-stdin >/dev/null
if printf '%s\n' "$admin_password" | one_shot staff bootstrap --name second --password-stdin >/dev/null 2>&1; then
    fail "bootstrap succeeded twice"
fi
answers=("$mod_password")
admin account create mod --role moderator
answers=()

echo "== an untrusted certificate is refused"
if printf '%s\n' "$admin_password" |
    env -u DATABASE_URL -u DATABASE_URL_FILE -u STAFF_CA_CERT STAFF_ENDPOINT="$staff_origin" \
        "$bin" staff --login admin --password-stdin audit >"$tmp/out" 2>"$tmp/err"; then
    fail "the CLI accepted a certificate from an unknown authority"
fi
grep -qF "connection failed" "$tmp/err" || { cat "$tmp/err" >&2; fail "not a TLS refusal"; }

echo "== role denials"
denied 403 mod "$mod_password" account list
denied 403 mod "$mod_password" token list
denied 403 mod "$mod_password" token issue nope --output-file "$tmp/nope"
[[ ! -e $tmp/nope ]] || fail "refused token left a file"
denied 401 mod wrong-password audit

admin token issue ci --output-file "$tmp/token"
[[ $(stat -c %a "$tmp/token") == 600 ]] || fail "token file mode"
token=$(<"$tmp/token")
token_id=$(json 'd["id"]')
admin token revoke "$token_id"

echo "== uploads, proxy trust and attribution"
upload() { # content, name; prints the link path
    printf '%s\n' "$1" >"$tmp/$2.txt"
    local url
    # Found again by its short link below.
    url=$(curl -q -fsS --noproxy '*' -H "X-Forwarded-For: $spoofed" -F "file=@$tmp/$2.txt" "$public/")
    echo "$url" >"$tmp/$2.short"
    # The long link that it leads to.
    url=$(curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$url")
    echo "${url#"$public"}"
}
quarantined=$(upload "quarantine me" q)
banned=$(upload "ban me" b)
purged=$(upload "purge me" p)
link_subject() { # link path -> link subject, found from its public URL
    admin file find "$public$1"
    json 'd["subject"]'
}
q_subject=$(link_subject "$quarantined")
admin file find "$(<"$tmp/q.short")"
[[ $(json 'd["subject"]') == "$q_subject" ]] || fail "a short link did not find its file"
admin file inspect "$q_subject"
[[ $(json 'd["links"][0]["attribution"]["client_ip"]') == "$client_ip" ]] ||
    fail "attribution did not take the address the trusted proxy appended"
b_subject=$(link_subject "$banned")
p_subject=$(link_subject "$purged")

both() { # expected status, path
    local replica
    for replica in "$replica1" "$replica2"; do
        [[ $(status "http://$replica$2") == "$1" ]] || fail "replica did not answer $1"
    done
}

echo "== moderation is immediate on both replicas"
both 200 "$quarantined"
denied "not confirmed" mod "$mod_password" action apply quarantine --reason abuse --subject "$q_subject"
both 200 "$quarantined"
answers=(apply)
mod action apply quarantine --reason abuse --subject "$q_subject"
answers=()
both 451 "$quarantined"
admin file inspect "$q_subject"
restriction=$(json 'd["restrictions"][0]["id"]')
answers=(apply)
mod action apply restore --reason false_positive --restriction "$restriction"
both 200 "$quarantined"
mod action apply ban --reason abuse --subject "$b_subject"
answers=()
both 451 "$banned"
[[ $(status -F "file=@$tmp/b.txt" "$public/") == 451 ]] || fail "banned bytes were accepted again"

echo "== network bans"
mod network block "$client_ip/32" --duration-seconds 600
ban_id=$(json 'd["id"]')
[[ $(status -F "file=@$tmp/q.txt" "$public/") == 451 ]] || fail "network ban not enforced"
# A forged header cannot move the client out of the ban.
[[ $(status -H "X-Forwarded-For: $spoofed" -F "file=@$tmp/q.txt" "$public/") == 451 ]] ||
    fail "forged X-Forwarded-For escaped the ban"
mod network list
mod network links "$ban_id"
mod network unblock "$ban_id"
[[ $(status -F "file=@$tmp/q.txt" "$public/") == 200 ]] || fail "unblock not enforced"

echo "== purge"
denied 403 mod "$mod_password" action preview purge --reason abuse --subject "$p_subject"
answers=(apply)
admin action apply purge --reason abuse --subject "$p_subject"
answers=()
grep -q '"purge_status": "pending"' "$tmp/out" || fail "purge did not report pending"
both 451 "$purged"
denied 403 mod "$mod_password" purge status "$p_subject"
admin purge status "$p_subject"
[[ $(json 'd["status"]') == pending ]] || fail "purge completed early"
admin purge retry "$p_subject"
[[ $(json 'd["status"]') == pending ]] || fail "retry completed early"

echo "== public listeners expose nothing private"
for base in "$public" "http://$replica1" "http://$replica2"; do
    for path in /api/v1/me /api/v1/files /api/v1/audit /readyz /healthz; do
        [[ $(status "$base$path") == 404 ]] || fail "public $path is reachable"
    done
    code=$(status -X POST -H "Host: localhost:$staff_port" -H "Origin: $staff_origin" \
        -H 'Content-Type: application/json' --data '{}' "$base/api/v1/sessions")
    [[ $code == 404 || $code == 405 ]] || fail "public login answered $code"
done

echo "== shared upload throttling"
limited=""
for _ in $(seq 1 14); do
    if [[ $(status -F "file=@$tmp/q.txt" "$public/") == 429 ]]; then
        limited=yes
        break
    fi
done
[[ -n $limited ]] || fail "uploads were never throttled"
both 200 "$quarantined"

echo "== attribution scrub"
# Rows are immutable, so age them by replacing each with an older copy.
docker exec -i "$run-db" psql -q -U fhost -d fhost -v ON_ERROR_STOP=1 >/dev/null <<'SQL'
BEGIN;
CREATE TEMP TABLE aged ON COMMIT DROP AS SELECT * FROM fhost.link_attribution;
DELETE FROM fhost.link_attribution;
INSERT INTO fhost.link_attribution (link_id, client_ip, created_at, disclosure_until)
    SELECT link_id, client_ip, created_at - interval '8 days', disclosure_until - interval '8 days' FROM aged;
COMMIT;
SQL
rows=$(sql 'SELECT count(*) FROM fhost.link_attribution')
((rows > 0)) || fail "no attribution to scrub"
[[ $(one_shot maintenance scrub-attribution </dev/null) == "scrubbed $rows" ]] || fail "scrub count"
[[ $(sql 'SELECT count(*) FROM fhost.link_attribution') == 0 ]] || fail "attribution remains"

echo "== audit, login throttling and sessions"
mod audit --limit 100
admin audit
[[ $(json 'len(d["events"]) > 5') == True ]] || fail "audit is empty"
[[ $(sql 'SELECT count(*) FROM fhost.staff_sessions WHERE revoked_at IS NULL') == 0 ]] ||
    fail "a CLI invocation left a session"
limited=""
# Every command above signed in under the default limit of 10: only failures are counted.
for _ in $(seq 1 11); do
    if ! cli admin wrong-password audit && grep -q 429 "$tmp/err"; then
        limited=yes
        break
    fi
done
[[ -n $limited ]] || fail "logins were never throttled"
denied 429 admin "$admin_password" audit

echo "== captured diagnostics hold no credentials or addresses"
for name in app1 app2 proxy; do
    docker logs "$run-$name" >>"$tmp/logs" 2>&1
done
docker inspect -f '{{json .Args}}' "$run-app1" >>"$tmp/logs"
for secret in "$db_password" "$admin_password" "$mod_password" "$token"; do
    printf '%s\n' "$secret" >>"$tmp/secrets"
done
! grep -qFf "$tmp/secrets" "$tmp/logs" "$tmp/captured" || fail "a credential leaked"
# nginx names the upstream client in its error log; only the application logs must stay clean.
for name in app1 app2; do
    if docker logs "$run-$name" 2>&1 | grep -qE "$client_ip|$spoofed|$proxy_ip"; then
        fail "$name logged a client address"
    fi
done

echo "ALL STAFF CONTRACT CHECKS PASSED"
