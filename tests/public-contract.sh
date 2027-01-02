#!/usr/bin/env bash
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

# shellcheck source=tests/s3-fixture.sh
source tests/s3-fixture.sh

backends=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --backend)
            [[ $# -ge 2 ]] || { echo 'usage: bash tests/public-contract.sh [--backend local|s3]' >&2; exit 2; }
            case "$2" in
                local|s3) backends+=("$2") ;;
                *) echo "invalid backend: $2 (expected local or s3)" >&2; exit 2 ;;
            esac
            shift 2
            ;;
        *)
            echo 'usage: bash tests/public-contract.sh [--backend local|s3]' >&2
            exit 2
            ;;
    esac
done
if [[ ${#backends[@]} -eq 0 ]]; then
    backends=(local s3)
fi

if [[ $(id -u) -eq 0 ]]; then
    echo 'ERROR: tests/public-contract.sh must run as a non-root user' >&2
    exit 1
fi

: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL 16 URL}"

for tool in curl psql python3 openssl bwrap ffmpeg ffprobe; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool missing: $tool" >&2
        exit 1
    fi
done
if ! curl --version | grep -q 'HTTP2'; then
    echo 'ERROR: curl lacks HTTP/2 support required for no-length HTTP/2 upload test' >&2
    exit 1
fi

if [[ -n ${ZERO_HOST_BIN:-} ]]; then
    if [[ ! -x $ZERO_HOST_BIN ]]; then
        echo "ERROR: ZERO_HOST_BIN is not executable: $ZERO_HOST_BIN" >&2
        exit 1
    fi
    BIN=$ZERO_HOST_BIN
elif [[ -x $repo_root/target/debug/0x0 ]]; then
    BIN=$repo_root/target/debug/0x0
else
    cargo build --locked --bin 0x0
    BIN=$repo_root/target/debug/0x0
fi

TMP_ROOT=$(mktemp -d)
SECRETS_DIR="$TMP_ROOT/secrets"
mkdir -p "$SECRETS_DIR"
chmod 0700 "$SECRETS_DIR"
CREATED_DBS=()
ACTIVE_PIDS=()

write_secret_file() {
    local path=$1 value=$2
    (
        umask 077
        printf '%s\n' "$value" > "$path"
    )
    chmod 0600 "$path"
}

stop_pid() {
    local pid=$1
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    wait "$pid" 2>/dev/null || true
}

# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }

db_url_with_name() {
    python3 - "$1" <<'PY'
import os, sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["DATABASE_URL"])
print(urlunsplit((u.scheme, u.netloc, '/' + sys.argv[1], u.query, u.fragment)))
PY
}

run_psql() {
    local target_db=$1
    shift
    local pgpass="$SECRETS_DIR/pgpass"
    local pg_meta
    pg_meta=$(
        PGPASS_OUT="$pgpass" TARGET_DB="$target_db" python3 - <<'PY'
import os
from urllib.parse import parse_qs, unquote, urlsplit

u = urlsplit(os.environ["DATABASE_URL"])
host = u.hostname or ""
port = str(u.port or 5432)
user = unquote(u.username or "")
password = unquote(u.password or "")
db = os.environ["TARGET_DB"]
if db == "-":
    db = unquote(u.path.lstrip("/")) or "postgres"
sslmode = parse_qs(u.query).get("sslmode", [""])[0]

def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace(":", "\\:")

pgpass_path = os.environ["PGPASS_OUT"]
fd = os.open(pgpass_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.fchmod(fd, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(f"{esc(host)}:{esc(port)}:{esc(db)}:{esc(user)}:{esc(password)}\n")

for val in (host, port, user, db, sslmode):
    print(val)
PY
    ) || return 1
    local pg_fields=()
    mapfile -t pg_fields <<< "$pg_meta"
    local pghost=${pg_fields[0]:-}
    local pgport=${pg_fields[1]:-}
    local pguser=${pg_fields[2]:-}
    local pgdb=${pg_fields[3]:-}
    local pgsslmode=${pg_fields[4]:-}
    (
        export PGHOST="$pghost" PGPORT="$pgport" PGUSER="$pguser" PGDATABASE="$pgdb" PGPASSFILE="$pgpass"
        if [[ -n $pgsslmode ]]; then
            export PGSSLMODE="$pgsslmode"
        fi
        unset DATABASE_URL DATABASE_URL_FILE
        exec psql "$@"
    )
}

cleanup() {
    local rc=$?
    local pid dbname
    for pid in "${ACTIVE_PIDS[@]}"; do
        stop_pid "$pid"
    done
    ACTIVE_PIDS=()
    for dbname in "${CREATED_DBS[@]}"; do
        run_psql - -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"$dbname\" WITH (FORCE);" >/dev/null 2>&1 || true
    done
    CREATED_DBS=()
    s3_fixture_stop || true
    rm -rf -- "$TMP_ROOT"
    return "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

free_ports() {
    python3 -c '
import socket
s1 = socket.socket(); s2 = socket.socket()
s1.bind(("127.0.0.1", 0)); s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close(); s2.close()
'
}

read_vmhwm_kib() {
    local pid=$1
    awk '/^VmHWM:/{print $2}' "/proc/$pid/status"
}

wait_ready() {
    local port=$1 pid=$2
    local i
    for ((i = 0; i < 100; i++)); do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "ERROR: 0x0 process $pid exited prematurely" >&2
            return 1
        fi
        if curl -q --silent --noproxy '*' --fail --max-time 1 "http://127.0.0.1:$port/readyz" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    echo "ERROR: timed out waiting for /readyz on 127.0.0.1:$port" >&2
    return 1
}

spawn_service() {
    local backend=$1 db_url_file=$2 data_dir=$3 scratch_dir=$4 log_file=$5 extra_env=${6:-}
    local pub_port adm_port
    read -r pub_port adm_port < <(free_ports)
    local origin="http://127.0.0.1:$pub_port"
    local args=(
        serve
        --public-bind "127.0.0.1:$pub_port"
        --admin-bind "127.0.0.1:$adm_port"
        --public-origin "$origin"
        --storage-backend "$backend"
        --storage-scratch "$scratch_dir"
    )
    local envs=(
        "DATABASE_URL_FILE=$db_url_file"
        "PATH=$PATH"
    )
    if [[ $backend == local ]]; then
        args+=(--storage-root "$data_dir")
    else
        local ak_file="$SECRETS_DIR/s3_access_${backend}"
        local sk_file="$SECRETS_DIR/s3_secret_${backend}"
        write_secret_file "$ak_file" "$STORAGE_S3_ACCESS"
        write_secret_file "$sk_file" "$STORAGE_S3_SECRET"
        args+=(
            --storage-bucket "$STORAGE_S3_BUCKET"
            --storage-endpoint "$STORAGE_S3_ENDPOINT"
            --storage-region us-east-1
        )
        envs+=(
            "STORAGE_ACCESS_KEY_FILE=$ak_file"
            "STORAGE_SECRET_KEY_FILE=$sk_file"
            "NO_PROXY=127.0.0.1"
            "no_proxy=127.0.0.1"
        )
    fi
    if [[ -n $extra_env ]]; then
        envs+=("$extra_env")
    fi
    env -i "${envs[@]}" "$BIN" "${args[@]}" >"$log_file" 2>&1 &
    local pid=$!
    ACTIVE_PIDS+=("$pid")
    wait_ready "$adm_port" "$pid"
    SPAWNED_PID=$pid
    SPAWNED_PUB_PORT=$pub_port
    SPAWNED_ADM_PORT=$adm_port
    SPAWNED_ORIGIN=$origin
}

drop_active_pid() {
    local target=$1 keep=() p
    stop_pid "$target"
    for p in "${ACTIVE_PIDS[@]}"; do
        [[ $p == "$target" ]] || keep+=("$p")
    done
    ACTIVE_PIDS=("${keep[@]}")
}

create_disposable_db() {
    local label=$1
    local suffix dbname
    suffix=$(openssl rand -hex 6)
    dbname="zero_contract_${label}_${suffix}"
    run_psql - -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$dbname\";" >/dev/null
    CREATED_DBS+=("$dbname")
    local db_url db_url_file
    db_url=$(db_url_with_name "$dbname")
    db_url_file="$SECRETS_DIR/db_url_${dbname}"
    write_secret_file "$db_url_file" "$db_url"
    env -i "DATABASE_URL_FILE=$db_url_file" "PATH=$PATH" "$BIN" migrate >/dev/null
    CREATED_DB_NAME=$dbname
    CREATED_DB_URL_FILE=$db_url_file
}

stream_multipart_upload() {
    # Streams an exact-size multipart/form-data HTTP/1.1 chunked upload using a fixed 256 KiB buffer.
    # Prints "<status> <response_body>" to stdout.
    python3 - "$@" <<'PY'
import socket, sys, uuid

host, port, filename, total_bytes = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
boundary = "----0x0contract" + uuid.uuid4().hex
prefix = (
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
    f"Content-Type: application/octet-stream\r\n\r\n"
).encode("ascii")
suffix = f"\r\n--{boundary}--\r\n".encode("ascii")

sock = socket.create_connection((host, port), timeout=120)
sock.settimeout(120)

def send_chunk(data: bytes):
    if not data:
        return
    sock.sendall(f"{len(data):x}\r\n".encode("ascii"))
    sock.sendall(data)
    sock.sendall(b"\r\n")

hdr = (
    f"POST / HTTP/1.1\r\n"
    f"Host: {host}:{port}\r\n"
    f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
    f"Transfer-Encoding: chunked\r\n"
    f"Connection: close\r\n\r\n"
).encode("ascii")

try:
    sock.sendall(hdr)
    send_chunk(prefix)
    pat = (b"0123456789abcdef" * 16384)  # 256 KiB reusable buffer
    remaining = total_bytes
    while remaining > 0:
        n = min(remaining, len(pat))
        send_chunk(pat[:n])
        remaining -= n
    send_chunk(suffix)
    sock.sendall(b"0\r\n\r\n")
except (BrokenPipeError, ConnectionResetError):
    pass

resp = bytearray()
while True:
    try:
        data = sock.recv(65536)
    except (ConnectionResetError, TimeoutError):
        break
    if not data:
        break
    resp.extend(data)
sock.close()

sep = resp.find(b"\r\n\r\n")
if sep < 0:
    raise SystemExit(f"missing HTTP response headers (got {len(resp)} bytes)")
head = resp[:sep].decode("utf-8", errors="replace")
body = resp[sep + 4:].decode("utf-8", errors="replace")
status = int(head.splitlines()[0].split()[1])
print(f"{status} {body.strip()}")
PY
}

# Pre-generate two distinct synthetic sample videos once for all backends.
SAMPLE_MP4="$TMP_ROOT/sample.mp4"
ffmpeg -v error -y -f lavfi -i testsrc=duration=1:size=64x48:rate=10 \
    -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$SAMPLE_MP4"
SAMPLE_MP4_FALLBACK="$TMP_ROOT/sample-fallback.mp4"
ffmpeg -v error -y -f lavfi -i testsrc=duration=1:size=80x60:rate=10 \
    -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$SAMPLE_MP4_FALLBACK"

echo "=== Host environment: arch=$(uname -m), bin=$BIN ==="

rss_rows=()

run_backend() {
    local backend=$1
    echo ""
    echo "================================================================"
    echo "=== Running public contract suite for backend: $backend ==="
    echo "================================================================"

    local btmp="$TMP_ROOT/$backend"
    mkdir -p "$btmp/data" "$btmp/scratch" "$btmp/scratch-mem16" "$btmp/scratch-mem512" "$btmp/data-mem16" "$btmp/data-mem512" "$btmp/scratch-noposter" "$btmp/data-noposter"
    chmod 0700 "$btmp/data" "$btmp/scratch" "$btmp/scratch-mem16" "$btmp/scratch-mem512" "$btmp/data-mem16" "$btmp/data-mem512" "$btmp/scratch-noposter" "$btmp/data-noposter"

    local dbname db_url_file
    create_disposable_db "$backend"
    dbname=$CREATED_DB_NAME
    db_url_file=$CREATED_DB_URL_FILE

    if [[ $backend == s3 ]]; then
        s3_fixture_start "public-contract-$backend"
    fi

    # ------------------------------------------------------------------
    # Part A: Functional contract checks
    # ------------------------------------------------------------------
    spawn_service "$backend" "$db_url_file" "$btmp/data" "$btmp/scratch" "$btmp/server.log" "PUBLIC_UI=true"
    local pid=$SPAWNED_PID pub=$SPAWNED_PUB_PORT adm=$SPAWNED_ADM_PORT origin=$SPAWNED_ORIGIN

    # 1. Health separation
    [[ $(curl -q --silent --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:$adm/readyz") == 200 ]]
    for p in /readyz /healthz /metrics /admin /api/v1/me /api/v1/files /api/v1/audit; do
        code=$(curl -q --silent --noproxy '*' -o /dev/null -w '%{http_code}' "$origin$p")
        [[ $code == 404 ]] || { echo "FAIL: public $p returned $code (expected 404)" >&2; exit 1; }
    done
    echo "  [OK] health separation"

    # 2. Plain-text GET / & HTML uploader (Vary: Accept)
    curl -q --silent --noproxy '*' -D "$btmp/home-txt.hdr" -o "$btmp/home-txt.body" "$origin/"
    grep -iq '^content-type: text/plain' "$btmp/home-txt.hdr"
    grep -iq '^vary:.*accept' "$btmp/home-txt.hdr"
    grep -q 'curl' "$btmp/home-txt.body"
    curl -q --silent --noproxy '*' -H 'Accept: text/html' -D "$btmp/home-html.hdr" -o "$btmp/home-html.body" "$origin/"
    grep -iq '^content-type: text/html' "$btmp/home-html.hdr"
    grep -iq '^vary:.*accept' "$btmp/home-html.hdr"
    grep -q '<form' "$btmp/home-html.body"
    echo "  [OK] GET / text and HTML negotiation (Vary: Accept)"

    # 3. Piped upload with exact <origin>/<id><ext>\n and X-Expires
    local body_file="$btmp/pipe.txt"
    printf '0123456789abcdef-contract-%s\n' "$backend" > "$body_file"
    local size
    size=$(stat -c %s "$body_file")
    curl -q --silent --noproxy '*' --fail -D "$btmp/up1.hdr" -o "$btmp/up1.body" \
        -F 'file=@-;filename=hello.txt' "$origin/" < "$body_file"
    local url1
    url1=$(cat "$btmp/up1.body")
    python3 -c '
import re, sys
raw = open(sys.argv[1], "rb").read()
origin = sys.argv[2]
assert raw.endswith(b"\n") and raw.count(b"\n") == 1, repr(raw)
text = raw[:-1].decode("ascii")
assert text.startswith(origin + "/"), (text, origin)
assert re.fullmatch(r"/txt/[A-Za-z0-9][A-Za-z0-9_-]{9}[A-Za-z0-9]", text[len(origin):]), text
' "$btmp/up1.body" "$origin"
    local exp1
    exp1=$(awk -F': ' 'tolower($1)=="x-expires"{print $2}' "$btmp/up1.hdr" | tr -d '\r')
    [[ -n $exp1 ]] || { echo "FAIL: missing X-Expires header" >&2; exit 1; }
    local path1
    path1=$(long_of "$url1")
    path1=${path1#"$origin"}
    [[ $path1 == /*.txt ]] || { echo "FAIL: short link $url1 led curl to '$path1'" >&2; exit 1; }
    curl -q --silent --noproxy '*' --fail -A 'Chat/1.0' -o "$btmp/short.html" "$url1"
    grep -qF "content=\"0;url=$path1\"" "$btmp/short.html"
    grep -qF '<meta property="og:title" content="hello.txt">' "$btmp/short.html"
    echo "  [OK] piped upload ($path1, X-Expires: $exp1)"

    # 4. Duplicate reuse (same ID, non-shortened expiry)
    local db_exp1
    local id1=${path1#/}
    id1=${id1%.txt}
    db_exp1=$(run_psql "$dbname" -Atc "SELECT (extract(epoch from expires_at)*1000)::bigint FROM fhost.links WHERE id = '$id1'")
    curl -q --silent --noproxy '*' --fail -D "$btmp/up2.hdr" -o "$btmp/up2.body" \
        -F 'file=@-;filename=hello.txt' "$origin/" < "$body_file"
    local url2
    url2=$(cat "$btmp/up2.body")
    [[ $url2 == "$url1" ]] || { echo "FAIL: duplicate upload returned $url2 != $url1" >&2; exit 1; }
    local db_exp2
    db_exp2=$(run_psql "$dbname" -Atc "SELECT (extract(epoch from expires_at)*1000)::bigint FROM fhost.links WHERE id = '$id1'")
    [[ $db_exp2 -ge $db_exp1 ]] || { echo "FAIL: duplicate upload shortened expiry ($db_exp2 < $db_exp1)" >&2; exit 1; }
    echo "  [OK] duplicate reuse (same ID, non-shortened expiry)"

    # 5. HEAD, 206 single range, 416 unsatisfiable, 200 multi-range, 304 If-None-Match
    local dl="$origin/download$path1"
    curl -q --silent --noproxy '*' --fail -D "$btmp/dl-get.hdr" -o "$btmp/dl-get.body" "$dl"
    cmp "$body_file" "$btmp/dl-get.body"
    local etag1
    etag1=$(awk -F': ' 'tolower($1)=="etag"{print $2}' "$btmp/dl-get.hdr" | tr -d '\r')
    [[ -n $etag1 ]] || { echo "FAIL: missing ETag on download" >&2; exit 1; }

    python3 - 127.0.0.1 "$pub" "/download$path1" "$btmp/dl-head.hdr" "$btmp/dl-head.body" <<'PY'
import socket, sys
host, port, target, hdr_out, body_out = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
sock = socket.create_connection((host, port), timeout=10)
sock.sendall(f"HEAD {target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
buf = bytearray()
while True:
    c = sock.recv(4096)
    if not c:
        break
    buf.extend(c)
sock.close()
sep = buf.find(b"\r\n\r\n")
assert sep >= 0, f"missing headers in HEAD response: {buf!r}"
open(hdr_out, "wb").write(buf[:sep + 2])
open(body_out, "wb").write(buf[sep + 4:])
PY
    [[ ! -s "$btmp/dl-head.body" ]] || { echo "FAIL: HEAD returned non-empty body" >&2; exit 1; }
    grep -iq '^HTTP/1.1 200 ' "$btmp/dl-head.hdr"
    local head_etag
    head_etag=$(awk -F': ' 'tolower($1)=="etag"{print $2}' "$btmp/dl-head.hdr" | tr -d '\r')
    [[ $head_etag == "$etag1" ]] || { echo "FAIL: HEAD ETag mismatch" >&2; exit 1; }
    local head_len
    head_len=$(awk -F': ' 'tolower($1)=="content-length"{print $2}' "$btmp/dl-head.hdr" | tr -d '\r')
    [[ $head_len == "$size" ]] || { echo "FAIL: HEAD Content-Length $head_len != $size" >&2; exit 1; }

    local r206
    r206=$(curl -q --silent --noproxy '*' -H 'Range: bytes=0-9' -D "$btmp/r206.hdr" -o "$btmp/r206.body" -w '%{http_code}' "$dl")
    [[ $r206 == 206 ]] || { echo "FAIL: single range returned $r206" >&2; exit 1; }
    grep -iq "^content-range: bytes 0-9/$size" "$btmp/r206.hdr"
    [[ $(cat "$btmp/r206.body") == "0123456789" ]]

    local r416
    r416=$(curl -q --silent --noproxy '*' -H "Range: bytes=$((size + 100))-" -o /dev/null -w '%{http_code}' "$dl")
    [[ $r416 == 416 ]] || { echo "FAIL: unsatisfiable range returned $r416" >&2; exit 1; }

    local rmulti
    rmulti=$(curl -q --silent --noproxy '*' -H 'Range: bytes=0-1, 4-5' -o "$btmp/rmulti.body" -w '%{http_code}' "$dl")
    [[ $rmulti == 200 ]] || { echo "FAIL: multi-range returned $rmulti (expected 200)" >&2; exit 1; }
    cmp "$body_file" "$btmp/rmulti.body"

    local r304
    r304=$(curl -q --silent --noproxy '*' -H "If-None-Match: $etag1" -o "$btmp/r304.body" -w '%{http_code}' "$dl")
    [[ $r304 == 304 ]] || { echo "FAIL: If-None-Match returned $r304" >&2; exit 1; }
    [[ ! -s "$btmp/r304.body" ]]
    echo "  [OK] HEAD, 206 range, 416 unsatisfiable, 200 multi-range, 304 ETag"

    # 6. Video real poster (host bwrap sandbox)
    local vurl vpath
    vurl=$(curl -q --silent --noproxy '*' --fail -F "file=@$SAMPLE_MP4;type=video/mp4" "$origin/")
    vpath=$(long_of "$vurl")
    vpath=${vpath#"$origin"}
    curl -q --silent --noproxy '*' --fail -D "$btmp/rawv.hdr" -o "$btmp/rawv.mp4" "$origin/raw$vpath"
    grep -iq '^content-type: video/mp4' "$btmp/rawv.hdr"
    cmp "$SAMPLE_MP4" "$btmp/rawv.mp4"
    curl -q --silent --noproxy '*' --fail -D "$btmp/poster.hdr" -o "$btmp/poster.jpg" "$origin/thumb$vpath/poster.jpg"
    grep -iq '^content-type: image/jpeg' "$btmp/poster.hdr"
    python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); assert d[:3]==b"\xff\xd8\xff", d[:8]' "$btmp/poster.jpg"
    curl -q --silent --noproxy '*' --fail -o "$btmp/vpage.html" "$origin$vpath"
    grep -q '<video' "$btmp/vpage.html"
    grep -q "poster=\"/thumb$vpath/poster.jpg\"" "$btmp/vpage.html"
    grep -q "/download$vpath" "$btmp/vpage.html"
    echo "  [OK] validated video playback + real sandboxed poster + fallback link"

    # 7. Cross-generation reauthorization (new generation -> 200 new ETag; restrict -> 451; delete -> 404)
    local digest_hex old_gen new_gen
    read -r digest_hex old_gen < <(run_psql "$dbname" -Atc "
        SELECT encode(p.digest, 'hex'), p.generation::text
        FROM fhost.links l
        JOIN fhost.payloads p ON p.digest = l.digest
        WHERE l.id = '$id1'
    " | tr '|' ' ')
    new_gen=$(python3 -c 'import uuid; print(uuid.uuid4())')
    if [[ $backend == local ]]; then
        cp "$btmp/data/private/$old_gen" "$btmp/data/private/$new_gen"
    else
        s3_fixture_signed "$STORAGE_S3_ENDPOINT/$STORAGE_S3_BUCKET/private/$old_gen" -o "$btmp/gen-copy.bin"
        s3_fixture_expect_status 200 s3_fixture_signed -X PUT --upload-file "$btmp/gen-copy.bin" \
            "$STORAGE_S3_ENDPOINT/$STORAGE_S3_BUCKET/private/$new_gen"
    fi
    run_psql "$dbname" -v ON_ERROR_STOP=1 -c "
        INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
        VALUES ('$new_gen'::uuid, 'private/$new_gen', 'ordinary', 'present', gen_random_uuid(), clock_timestamp() + interval '1 hour', decode('$digest_hex', 'hex'), $size);
        UPDATE fhost.payloads SET generation = '$new_gen'::uuid WHERE digest = decode('$digest_hex', 'hex');
    " >/dev/null

    local gen_inm
    gen_inm=$(curl -q --silent --noproxy '*' -H "If-None-Match: $etag1" -D "$btmp/gen.hdr" -o /dev/null -w '%{http_code}' "$dl")
    [[ $gen_inm == 200 ]] || { echo "FAIL: cross-generation If-None-Match returned $gen_inm" >&2; exit 1; }
    local etag_new
    etag_new=$(awk -F': ' 'tolower($1)=="etag"{print $2}' "$btmp/gen.hdr" | tr -d '\r')
    [[ $etag_new != "$etag1" ]] || { echo "FAIL: cross-generation ETag did not change" >&2; exit 1; }

    local gen_ir
    gen_ir=$(curl -q --silent --noproxy '*' -H 'Range: bytes=0-4' -H "If-Range: $etag1" -o "$btmp/gen-ir.body" -w '%{http_code}' "$dl")
    [[ $gen_ir == 200 ]] || { echo "FAIL: cross-generation If-Range returned $gen_ir" >&2; exit 1; }
    cmp "$body_file" "$btmp/gen-ir.body"

    run_psql "$dbname" -v ON_ERROR_STOP=1 -c "UPDATE fhost.links SET restricted = true WHERE id = '$id1';" >/dev/null
    local r451_inm r451_rng
    r451_inm=$(curl -q --silent --noproxy '*' -H "If-None-Match: $etag_new" -o /dev/null -w '%{http_code}' "$dl")
    r451_rng=$(curl -q --silent --noproxy '*' -H 'Range: bytes=0-4' -o /dev/null -w '%{http_code}' "$dl")
    [[ $r451_inm == 451 && $r451_rng == 451 ]] || { echo "FAIL: restricted returned inm=$r451_inm rng=$r451_rng" >&2; exit 1; }

    local vid=${vpath#/}
    vid=${vid%.mp4}
    run_psql "$dbname" -v ON_ERROR_STOP=1 -c "DELETE FROM fhost.links WHERE id = '$vid';" >/dev/null
    local r404_del
    r404_del=$(curl -q --silent --noproxy '*' -o /dev/null -w '%{http_code}' "$origin/raw$vpath")
    [[ $r404_del == 404 ]] || { echo "FAIL: deleted link returned $r404_del" >&2; exit 1; }
    echo "  [OK] cross-generation reauthorization (new ETag 200, restrict 451, delete 404)"

    # 8. Raw socket HTTP/1.1 chunked upload (no Content-Length)
    local chunk_res chunk_status chunk_url
    chunk_res=$(stream_multipart_upload 127.0.0.1 "$pub" "chunked.txt" 1024)
    chunk_status=${chunk_res%% *}
    chunk_url=${chunk_res#* }
    [[ $chunk_status == 200 && $chunk_url == "$origin/txt/"* ]] || { echo "FAIL: chunked upload: $chunk_res" >&2; exit 1; }
    echo "  [OK] raw socket HTTP/1.1 chunked upload (no Content-Length)"

    # 9. No-length HTTP/2 upload
    printf 'http2-no-length-payload-%s\n' "$backend" > "$btmp/h2.txt"
    local h2_code
    h2_code=$(curl -q --silent --noproxy '*' --http2-prior-knowledge \
        -F 'file=@-;filename=h2.txt' -o "$btmp/h2.body" -w '%{http_code}' "$origin/" < "$btmp/h2.txt")
    [[ $h2_code == 200 ]] || { echo "FAIL: HTTP/2 upload returned $h2_code" >&2; exit 1; }
    grep -q "^$origin/txt/" "$btmp/h2.body"
    echo "  [OK] no-length HTTP/2 prior-knowledge upload"

    # 10. Client cancellation before commit & invalid late trailing multipart part
    local count_before
    count_before=$(run_psql "$dbname" -Atc "SELECT count(*) FROM fhost.links;")
    local h2_id
    h2_id=$(long_of "$(<"$btmp/h2.body")" | sed -E "s|^$origin/([^/.]+)\..*|\1|")
    local h2_exp_before
    h2_exp_before=$(run_psql "$dbname" -Atc "SELECT (extract(epoch from expires_at)*1000)::bigint FROM fhost.links WHERE id = '$h2_id';")

    python3 - 127.0.0.1 "$pub" <<'PY'
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
boundary = "----cancelboundary"
partial = (
    f"--{boundary}\r\n"
    'Content-Disposition: form-data; name="file"; filename="cancel.txt"\r\n\r\n'
    "partial-content-never-committed\r\n"
).encode("ascii")
sock = socket.create_connection((host, port), timeout=10)
req = (
    f"POST / HTTP/1.1\r\nHost: {host}:{port}\r\n"
    f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
    "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
).encode("ascii")
sock.sendall(req)
sock.sendall(f"{len(partial):x}\r\n".encode("ascii") + partial + b"\r\n")
sock.close()
PY
    sleep 0.2
    local count_after_cancel
    count_after_cancel=$(run_psql "$dbname" -Atc "SELECT count(*) FROM fhost.links;")
    [[ $count_after_cancel == "$count_before" ]] || { echo "FAIL: cancelled upload published alias ($count_before -> $count_after_cancel)" >&2; exit 1; }

    local late_status
    late_status=$(python3 - 127.0.0.1 "$pub" "$btmp/h2.txt" <<'PY'
import socket, sys
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
data = open(path, "rb").read()
boundary = "----latepartboundary"
body = (
    f"--{boundary}\r\n"
    'Content-Disposition: form-data; name="file"; filename="h2.txt"\r\n\r\n'
).encode("ascii") + data + (
    f"\r\n--{boundary}\r\n"
    'Content-Disposition: form-data; name="secret"\r\n\r\n'
    f"nope\r\n--{boundary}--\r\n"
).encode("ascii")
sock = socket.create_connection((host, port), timeout=10)
req = (
    f"POST / HTTP/1.1\r\nHost: {host}:{port}\r\n"
    f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
    f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
).encode("ascii")
sock.sendall(req + body)
resp = b""
while True:
    c = sock.recv(4096)
    if not c: break
    resp += c
sock.close()
print(resp.splitlines()[0].split()[1].decode())
PY
)
    [[ $late_status == 400 ]] || { echo "FAIL: late trailing part returned $late_status (expected 400)" >&2; exit 1; }
    local count_after_late h2_exp_after
    count_after_late=$(run_psql "$dbname" -Atc "SELECT count(*) FROM fhost.links;")
    h2_exp_after=$(run_psql "$dbname" -Atc "SELECT (extract(epoch from expires_at)*1000)::bigint FROM fhost.links WHERE id = '$h2_id';")
    [[ $count_after_late == "$count_before" ]]
    [[ $h2_exp_after == "$h2_exp_before" ]]
    echo "  [OK] client cancellation before commit and invalid late trailing part"

    # 11. Slow read on 2 MiB payload
    head -c 2097152 /dev/urandom > "$btmp/slow.bin"
    local slow_url slow_path
    slow_url=$(curl -q --silent --noproxy '*' --fail -F "file=@$btmp/slow.bin" "$origin/")
    slow_path=$(long_of "$slow_url")
    slow_path=${slow_path#"$origin"}
    python3 - 127.0.0.1 "$pub" "/download$slow_path" "$btmp/slow.bin" <<'PY'
import hashlib, socket, sys, time
host, port, target, src = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
expected = hashlib.sha256(open(src, "rb").read()).hexdigest()
sock = socket.create_connection((host, port), timeout=30)
sock.sendall(f"GET {target} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
buf = bytearray()
while b"\r\n\r\n" not in buf:
    c = sock.recv(4096)
    assert c, "EOF before headers"
    buf.extend(c)
sep = buf.find(b"\r\n\r\n")
head = buf[:sep].decode()
assert head.splitlines()[0].split()[1] == "200", head.splitlines()[0]
h = hashlib.sha256()
h.update(buf[sep + 4:])
total = len(buf) - (sep + 4)
while True:
    c = sock.recv(65536)
    if not c:
        break
    h.update(c)
    total += len(c)
    time.sleep(0.002)
sock.close()
assert total == 2097152, f"got {total} bytes"
assert h.hexdigest() == expected, "SHA-256 mismatch on slow read"
PY
    echo "  [OK] slow client read (2 MiB byte-exact SHA-256)"

    # 12. Graceful shutdown (SIGTERM) under in-flight load
    local dl_bg_pid=""
    curl -q --silent --noproxy '*' --limit-rate 256k -o "$btmp/drain.bin" "$origin/download$slow_path" &
    dl_bg_pid=$!
    sleep 0.2
    kill -TERM "$pid"
    local exit_code=0
    wait "$pid" || exit_code=$?
    wait "$dl_bg_pid" 2>/dev/null || true
    # Remove pid from ACTIVE_PIDS cleanly
    local keep=() p
    for p in "${ACTIVE_PIDS[@]}"; do [[ $p == "$pid" ]] || keep+=("$p"); done
    ACTIVE_PIDS=("${keep[@]}")
    [[ $exit_code == 0 ]] || { echo "FAIL: graceful SIGTERM exited with $exit_code (expected 0)" >&2; exit 1; }
    echo "  [OK] graceful shutdown (SIGTERM) under load exited 0"

    # ------------------------------------------------------------------
    # Part B: Poster fallback when sandbox socket unavailable
    # ------------------------------------------------------------------
    local dbnp dbnp_url_file
    create_disposable_db "${backend}_np"
    dbnp=$CREATED_DB_NAME
    dbnp_url_file=$CREATED_DB_URL_FILE
    spawn_service "$backend" "$dbnp_url_file" "$btmp/data-noposter" "$btmp/scratch-noposter" "$btmp/noposter.log" \
        "MEDIA_SANDBOX_SOCKET=$btmp/missing-media.sock"
    local np_pid=$SPAWNED_PID np_origin=$SPAWNED_ORIGIN
    local np_url np_path np_raw_code np_canon_ct
    np_url=$(curl -q --silent --noproxy '*' --fail -F "file=@$SAMPLE_MP4_FALLBACK;type=video/mp4" "$np_origin/")
    np_path=$(long_of "$np_url")
    np_path=${np_path#"$np_origin"}
    np_raw_code=$(curl -q --silent --noproxy '*' -o /dev/null -w '%{http_code}' "$np_origin/raw$np_path")
    np_canon_ct=$(curl -q --silent --noproxy '*' -D - -o /dev/null "$np_origin$np_path" | awk -F': ' 'tolower($1)=="content-type"{print tolower($2)}' | tr -d '\r')
    [[ $np_raw_code == 404 && $np_canon_ct == "application/octet-stream" ]] || {
        echo "FAIL: unavailable sandbox did not fail closed (raw=$np_raw_code ct=$np_canon_ct)" >&2
        exit 1
    }
    drop_active_pid "$np_pid"
    echo "  [OK] unavailable media sandbox fails closed (poster fallback, /raw/ 404)"

    # ------------------------------------------------------------------
    # Part C: 16 MiB baseline RSS measurement (fresh service PID)
    # ------------------------------------------------------------------
    local db16 db16_url_file
    create_disposable_db "${backend}_m16"
    db16=$CREATED_DB_NAME
    db16_url_file=$CREATED_DB_URL_FILE
    spawn_service "$backend" "$db16_url_file" "$btmp/data-mem16" "$btmp/scratch-mem16" "$btmp/mem16.log"
    local m16_pid=$SPAWNED_PID m16_pub=$SPAWNED_PUB_PORT
    local m16_res m16_status m16_hwm
    m16_res=$(stream_multipart_upload 127.0.0.1 "$m16_pub" "base16.bin" 16777216)
    m16_status=${m16_res%% *}
    [[ $m16_status == 200 ]] || { echo "FAIL: 16 MiB upload returned $m16_res" >&2; exit 1; }
    m16_hwm=$(read_vmhwm_kib "$m16_pid")
    drop_active_pid "$m16_pid"
    echo "  [OK] 16 MiB baseline upload succeeded (0x0 VmHWM=${m16_hwm} KiB)"

    # ------------------------------------------------------------------
    # Part D: 512 MiB exact + 512 MiB + 1 byte overflow + RSS (fresh PID)
    # ------------------------------------------------------------------
    local db512 db512_url_file
    create_disposable_db "${backend}_m512"
    db512=$CREATED_DB_NAME
    db512_url_file=$CREATED_DB_URL_FILE
    spawn_service "$backend" "$db512_url_file" "$btmp/data-mem512" "$btmp/scratch-mem512" "$btmp/mem512.log"
    local m512_pid=$SPAWNED_PID m512_pub=$SPAWNED_PUB_PORT
    local m512_res m512_status over_res over_status m512_hwm delta_kib
    m512_res=$(stream_multipart_upload 127.0.0.1 "$m512_pub" "exact512.bin" 536870912)
    m512_status=${m512_res%% *}
    [[ $m512_status == 200 ]] || { echo "FAIL: 512 MiB exact upload returned $m512_res" >&2; exit 1; }
    over_res=$(stream_multipart_upload 127.0.0.1 "$m512_pub" "over512.bin" 536870913)
    over_status=${over_res%% *}
    [[ $over_status == 413 ]] || { echo "FAIL: 512 MiB + 1 byte upload returned $over_res (expected 413)" >&2; exit 1; }
    m512_hwm=$(read_vmhwm_kib "$m512_pid")
    drop_active_pid "$m512_pid"
    delta_kib=$((m512_hwm - m16_hwm))
    echo "  [OK] 512 MiB exact=200, 512 MiB+1=413 (0x0 VmHWM=${m512_hwm} KiB, delta=${delta_kib} KiB)"
    if (( delta_kib > 131072 )); then
        echo "FAIL: service RSS grew by ${delta_kib} KiB (> 128 MiB) between 16 MiB and 512 MiB" >&2
        exit 1
    fi

    rss_rows+=("$(printf '%-8s | %10s KiB | %10s KiB | %+10s KiB | %s' "$backend" "$m16_hwm" "$m512_hwm" "$delta_kib" "$(uname -m)")")

    if [[ $backend == s3 ]]; then
        s3_fixture_stop
    fi
}

for b in "${backends[@]}"; do
    run_backend "$b"
done

echo ""
echo "=== Service process peak RSS (0x0 /proc/<pid>/status VmHWM only) ==="
printf '%-8s | %14s | %14s | %14s | %s\n' "Backend" "16 MiB VmHWM" "512 MiB VmHWM" "Delta" "Arch"
echo "---------+----------------+----------------+----------------+--------"
for row in "${rss_rows[@]}"; do
    echo "$row"
done
echo "ALL PUBLIC CONTRACT CHECKS PASSED"
