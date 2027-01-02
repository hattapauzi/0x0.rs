#!/usr/bin/env bash
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

for tool in docker python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool missing: $tool" >&2
        exit 1
    fi
done

run_id="$$-$(date +%s)"
PRIV_NET="zero-fetch-priv-$run_id"
PUB_NET="zero-fetch-pub-$run_id"
PG_CTR="zero-fetch-pg-$run_id"
UP_CTR="zero-fetch-up-$run_id"
APP_CTR="zero-fetch-app-$run_id"
IMAGE_TAG="0x0-fetch-contract:$run_id"
TMP_ROOT=$(mktemp -d)
CREATED_IMAGE=0

cleanup() {
    local rc=$?
    docker rm -f "$APP_CTR" "$UP_CTR" "$PG_CTR" >/dev/null 2>&1 || true
    docker network rm "$PUB_NET" "$PRIV_NET" >/dev/null 2>&1 || true
    if [[ $CREATED_IMAGE -eq 1 ]]; then
        docker image rm -f "$IMAGE_TAG" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$TMP_ROOT"
    return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Building release runtime image ($IMAGE_TAG)..."
docker build --target runtime -t "$IMAGE_TAG" .
CREATED_IMAGE=1

# Two --internal networks (zero host/internet egress):
# 1) Private RFC1918 subnet for PostgreSQL + app DB link.
# 2) Public-range IPv4 subnet (203.0.114.0/24, outside IANA special-purpose blocks)
#    for the upstream HTTP fixture, the app container, and the curl test client.
priv_octet=$(( ($$ % 100) + 120 ))
docker network create --internal --subnet="172.29.${priv_octet}.0/24" "$PRIV_NET" >/dev/null
docker network create --internal --subnet="203.0.114.0/24" "$PUB_NET" >/dev/null

PG_IP="172.29.${priv_octet}.10"
APP_PRIV_IP="172.29.${priv_octet}.20"
APP_PUB_IP="203.0.114.10"
UP_PUB_IP="203.0.114.20"

METRICS_TOKEN="fetch-contract-metrics-token-0123456789abcdef"
PG_PASS="fetch_contract_pg_pass"
DB_URL="postgresql://fhost:${PG_PASS}@${PG_IP}:5432/fhost"

mkdir -p "$TMP_ROOT/www"
printf 'public-fetch-contract-payload\n' > "$TMP_ROOT/www/sample.txt"
chmod -R a+rX "$TMP_ROOT/www"

docker run -d --name "$PG_CTR" \
    --network "$PRIV_NET" --ip "$PG_IP" \
    -e POSTGRES_USER=fhost \
    -e POSTGRES_PASSWORD="$PG_PASS" \
    -e POSTGRES_DB=fhost \
    postgres:16 >/dev/null

pg_ready=0
for _ in $(seq 1 60); do
    if docker exec "$PG_CTR" pg_isready -U fhost -d fhost >/dev/null 2>&1; then
        pg_ready=1
        break
    fi
    sleep 0.5
done
[[ $pg_ready -eq 1 ]] || { echo "ERROR: postgres failed to become ready" >&2; exit 1; }

docker run -d --name "$UP_CTR" \
    --network "$PUB_NET" --ip "$UP_PUB_IP" \
    -v "$TMP_ROOT/www:/usr/share/nginx/html:ro" \
    nginx:stable-alpine >/dev/null

# Migrate and bootstrap admin in the release image.
docker run --rm --network "$PRIV_NET" \
    -e DATABASE_URL="$DB_URL" \
    "$IMAGE_TAG" migrate

printf 'admin-password-0123456789\n' | docker run --rm -i --network "$PRIV_NET" \
    -e DATABASE_URL="$DB_URL" \
    "$IMAGE_TAG" staff bootstrap --name admin --password-stdin >/dev/null

# Start the release app container attached to both --internal networks.
docker create --name "$APP_CTR" \
    --network "$PRIV_NET" --ip "$APP_PRIV_IP" \
    -e DATABASE_URL="$DB_URL" \
    -e PUBLIC_BIND="0.0.0.0:8080" \
    -e ADMIN_BIND="0.0.0.0:8082" \
    -e STORAGE_ROOT="/var/lib/0x0/data" \
    -e STORAGE_SCRATCH="/var/lib/0x0/scratch" \
    -e PUBLIC_ORIGIN="http://${APP_PUB_IP}:8080" \
    -e ACCESS_STAFF_ORIGIN="https://staff.contract.test" \
    -e ACCESS_TRUSTED_PROXIES="127.0.0.1/32,172.29.${priv_octet}.1/32,203.0.114.0/24" \
    -e FETCH_ENABLED="true" \
    -e FETCH_PORTS="80,443,5432,8080,8082" \
    -e METRICS_TOKEN="$METRICS_TOKEN" \
    "$IMAGE_TAG" serve >/dev/null
docker network connect --ip "$APP_PUB_IP" "$PUB_NET" "$APP_CTR"
docker start "$APP_CTR" >/dev/null

pub_curl() {
    docker run --rm --network "$PUB_NET" --entrypoint /usr/bin/curl "$IMAGE_TAG" "$@"
}

app_ready=0
for _ in $(seq 1 60); do
    if pub_curl --silent --noproxy '*' --fail --max-time 2 "http://${APP_PUB_IP}:8082/readyz" >/dev/null 2>&1; then
        app_ready=1
        break
    fi
    sleep 0.5
done
[[ $app_ready -eq 1 ]] || { docker logs "$APP_CTR" >&2; echo "ERROR: app /readyz failed" >&2; exit 1; }

# Issue a scoped fetch token through the staff API from within the internal network.
LOGIN_RAW=$(pub_curl --silent --show-error --fail -i --noproxy '*' --max-time 10 \
    -H "Host: staff.contract.test" \
    -H "Origin: https://staff.contract.test" \
    -H "Content-Type: application/json" \
    -H "X-Forwarded-For: 198.51.100.5" \
    -d '{"name":"admin","password":"admin-password-0123456789"}' \
    "http://${APP_PUB_IP}:8082/api/v1/sessions")

read -r SESSION_COOKIE CSRF_TOKEN < <(
    python3 -c '
import json, sys
raw = sys.stdin.read()
head, body = raw.split("\r\n\r\n", 1)
cookie = ""
for line in head.splitlines():
    if line.lower().startswith("set-cookie:"):
        cookie = line.split(":", 1)[1].strip().split(";", 1)[0]
d = json.loads(body)
print(cookie, d["csrf_token"])
' <<<"$LOGIN_RAW"
)

TOKEN_JSON=$(pub_curl --silent --show-error --fail --noproxy '*' --max-time 10 \
    -H "Host: staff.contract.test" \
    -H "Origin: https://staff.contract.test" \
    -H "Content-Type: application/json" \
    -H "X-Forwarded-For: 198.51.100.5" \
    -H "Cookie: $SESSION_COOKIE" \
    -H "X-Csrf-Token: $CSRF_TOKEN" \
    -d '{"name":"docker-fetch","scope":"fetch"}' \
    "http://${APP_PUB_IP}:8082/api/v1/tokens")

FETCH_TOKEN=$(
    python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["token"])' <<<"$TOKEN_JSON"
)

http_post_url() {
    local target=$1
    local raw
    raw=$(pub_curl --silent --show-error --noproxy '*' --max-time 15 \
        -w $'\n%{http_code}' \
        -H "Authorization: Bearer $FETCH_TOKEN" \
        -F "url=$target" \
        "http://${APP_PUB_IP}:8080/")
    REPLY_CODE=${raw##*$'\n'}
    REPLY_BODY=${raw%$'\n'*}
}

# 1. Public-range upstream succeeds (200) and downloaded bytes match sample.txt.
http_post_url "http://${UP_PUB_IP}/sample.txt"
[[ $REPLY_CODE == "200" ]] || { echo "ERROR: expected 200 for public-range fetch, got $REPLY_CODE: $REPLY_BODY" >&2; exit 1; }
short_link=$(printf '%s' "$REPLY_BODY" | tr -d '\r\n')
link_file=$(pub_curl --silent --show-error --fail --noproxy '*' --max-time 10 -o /dev/null \
    -w '%{redirect_url}' "$short_link")
link_file=${link_file##*/}
downloaded=$(pub_curl --silent --show-error --fail --noproxy '*' --max-time 10 \
    "http://${APP_PUB_IP}:8080/download/${link_file}")
[[ $downloaded == "public-fetch-contract-payload" ]] || {
    echo "ERROR: downloaded payload mismatch: $downloaded" >&2
    exit 1
}

# 2. Internal/own/metadata destinations refused with 422 "URL not allowed".
for blocked in \
    "http://${PG_IP}:5432/" \
    "http://${APP_PUB_IP}:8080/" \
    "http://${APP_PUB_IP}:8082/readyz" \
    "http://${APP_CTR}:8080/" \
    "http://${APP_CTR}:8082/readyz" \
    "http://169.254.169.254/latest/meta-data/"; do
    http_post_url "$blocked"
    [[ $REPLY_CODE == "422" ]] || {
        echo "ERROR: expected 422 for $blocked, got $REPLY_CODE: $REPLY_BODY" >&2
        exit 1
    }
    [[ $REPLY_BODY == *"URL not allowed"* ]] || {
        echo "ERROR: unexpected refusal body for $blocked: $REPLY_BODY" >&2
        exit 1
    }
done

# 3. /metrics works only on admin port with METRICS_TOKEN.
code_pub=$(pub_curl --silent --noproxy '*' -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer $METRICS_TOKEN" "http://${APP_PUB_IP}:8080/metrics")
[[ $code_pub == "404" ]] || { echo "ERROR: expected 404 on public /metrics, got $code_pub" >&2; exit 1; }

code_unauth=$(pub_curl --silent --noproxy '*' -o /dev/null -w '%{http_code}' \
    "http://${APP_PUB_IP}:8082/metrics")
[[ $code_unauth == "401" ]] || { echo "ERROR: expected 401 on unauth /metrics, got $code_unauth" >&2; exit 1; }

metrics_out=$(pub_curl --silent --show-error --fail --noproxy '*' --max-time 10 \
    -H "Authorization: Bearer $METRICS_TOKEN" "http://${APP_PUB_IP}:8082/metrics")
grep -q 'zero_host_uploads_total{source="url",outcome="ok"} 1' <<<"$metrics_out" || {
    echo "ERROR: missing expected url ok counter in /metrics" >&2
    exit 1
}
if grep -qE "sample\.txt|${UP_PUB_IP}" <<<"$metrics_out"; then
    echo "ERROR: URL or filename leaked into /metrics" >&2
    exit 1
fi

echo "PASS: fetch-contract.sh"
