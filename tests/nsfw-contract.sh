#!/usr/bin/env bash
# NSFW contract: the shipped Compose services (server, worker, scorer, frames, a disposable
# PostgreSQL) with the real model, a harmless generated picture and video, and the staff CLI.
# NSFW_MODEL_FILE=PATH installs a local copy of the model instead of downloading it.
# Everything it creates is in a Compose project of its own and removed on exit, images included.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

for tool in docker openssl curl python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done

# The stack's settings come from here only, not from the caller's shell or .env.
model_file=${NSFW_MODEL_FILE:-}
for name in $(compgen -e); do
    [[ ! $name =~ ^(SCAN|NSFW|MEDIA|CLAMAV|ACCESS|PUBLIC|MAINTENANCE)_|^(SCRATCH_SIZE|DATABASE_MAX_CONNECTIONS)$ ]] ||
        unset "$name"
done

project="zero-nsfw-$$"
tmp=$(mktemp -d)
chmod 0700 "$tmp"
proxy=""

dc() { docker compose --env-file /dev/null -p "$project" "$@"; }

cleanup() {
    if [[ -n $proxy ]]; then
        kill "$proxy" 2>/dev/null || true
        wait "$proxy" 2>/dev/null || true
    fi
    dc down --volumes --remove-orphans --rmi local >/dev/null 2>&1 || true
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    echo "FAIL: $*" >&2
    dc logs --no-color --tail 30 app worker nsfw frames >&2 || true
    exit 1
}
wait_for() { # description, then a command that must succeed within 3 minutes
    local what=$1 end=$((SECONDS + 180))
    shift
    until "$@" >/dev/null 2>&1; do
        ((SECONDS < end)) || fail "timed out waiting: $what"
        sleep 1
    done
}

read -r PUBLIC_PORT ADMIN_PORT tls_port < <(python3 -c '
import socket
sockets = [socket.socket() for _ in range(3)]
for s in sockets:
    s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in sockets))
')
public="http://127.0.0.1:$PUBLIC_PORT"
export PUBLIC_PORT ADMIN_PORT SECRETS_DIR="$tmp/secrets" SCAN_VIRUS=off
export ACCESS_STAFF_ORIGIN="https://localhost:$tls_port"

# Throwaway credentials and certificates. Secrets travel in files and pipes, never argv.
umask 077
mkdir "$SECRETS_DIR"
password=$(openssl rand -hex 32)
printf '%s\n' "$password" >"$SECRETS_DIR/db_password"
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" >"$SECRETS_DIR/database_url"
unset password
chmod 0644 "$SECRETS_DIR/db_password" "$SECRETS_DIR/database_url"
admin_password=$(openssl rand -hex 16)
ec=(-x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2)
openssl req "${ec[@]}" -subj /CN=test-ca -keyout "$tmp/ca.key" -out "$tmp/ca.pem" 2>/dev/null
openssl req "${ec[@]}" -subj /CN=localhost -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key" \
    -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE \
    -keyout "$tmp/leaf.key" -out "$tmp/leaf.pem" 2>/dev/null

echo "== build and start the stack"
dc build --quiet migrate policy app worker media model nsfw frames
if [[ -n $model_file ]]; then
    dc run --rm --no-deps -T --entrypoint /usr/local/bin/0x0 \
        -v "$(realpath -- "$model_file"):/source.onnx:ro" \
        model model fetch --dir /models --from /source.onnx
fi
dc up -d --wait --wait-timeout 300 app worker nsfw frames
sql() { dc exec -T db psql -U fhost -d fhost -Atc "$1"; }
marked() { [[ $(sql 'SELECT count(*) FROM fhost.storage_marker') == 1 ]]; }
scorer_up() { dc exec -T app test -S /run/0x0-nsfw/scorer.sock; }
wait_for "the storage marker" marked
wait_for "the scorer (is the model installed?)" scorer_up
# The CLI of the same image, run on this host as an operator would.
docker cp -q "$(dc ps -q app):/usr/local/bin/0x0" "$tmp/0x0"
printf '%s\n' "$admin_password" |
    dc run --rm --no-deps -T app staff bootstrap --name admin --password-stdin >/dev/null

# The staff CLI speaks only HTTPS: a TLS end in front of the private port, bytes unchanged.
python3 -I - "$tls_port" "$ADMIN_PORT" "$tmp/leaf.pem" "$tmp/leaf.key" >"$tmp/proxy.log" 2>&1 <<'PY' &
import asyncio, ssl, sys

listen, target, cert, key = sys.argv[1:]

async def copy(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except OSError:
        pass
    writer.close()

async def serve(reader, writer):
    back_reader, back_writer = await asyncio.open_connection("127.0.0.1", int(target))
    await asyncio.gather(copy(reader, back_writer), copy(back_reader, writer))

async def main():
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    async with await asyncio.start_server(serve, "localhost", int(listen), ssl=context) as server:
        await server.serve_forever()

asyncio.run(main())
PY
proxy=$!

# staff ARGS...: prints the CLI's JSON. `answers` holds what it is asked after the password.
answers=()
staff() {
    printf '%s\n' "$admin_password" "${answers[@]}" |
        env -i "PATH=$PATH" "STAFF_ENDPOINT=$ACCESS_STAFF_ORIGIN" "STAFF_CA_CERT=$tmp/ca.pem" \
            "$tmp/0x0" staff --login admin --password-stdin "$@" 2>"$tmp/staff.err" ||
        { cat "$tmp/staff.err" >&2; return 1; }
}
wait_for "the staff API" staff file list
pick() { python3 -I -c "import json, sys; d = json.load(sys.stdin); print($1)"; } # EXPRESSION on `d`
subject_of() { staff file find "$public$1" | pick 'd["content_subject"]'; }
score_of() { staff file inspect "$1" | pick '(d["nsfw"] or {}).get("score") or ""'; }
scored() { [[ -n $(score_of "$1") ]]; }
allow() { # content subject
    answers=(apply)
    staff action apply allow --reason false_positive --subject "$1" >/dev/null ||
        fail "allow was refused"
    answers=()
}
policy() { # mode, threshold
    SCAN_NSFW=$1 SCAN_NSFW_THRESHOLD=$2 dc run --rm --no-deps -T policy >/dev/null ||
        fail "policy apply $1 $2"
}
jobs_idle() { [[ $(sql "SELECT count(*) FROM fhost.jobs WHERE kind='nsfw' AND state IN ('pending','running')") == 0 ]]; }

marker="private-name-$(openssl rand -hex 6)"
# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }
# upload FILE NAME: sets `code` and `path`. The name is a marker that no log may hold.
upload() {
    code=$(curl -q -s --noproxy '*' --max-time 180 -D "$tmp/headers" -o "$tmp/answer" -w '%{http_code}' \
        -F "file=@$1;filename=$marker-$2" "$public/") || fail "upload of $2 did not finish"
    path=""
    [[ $code != 200 ]] || { path=$(long_of "$(<"$tmp/answer")"); path=${path#"$public"}; }
    sha256sum "$1" | cut -d' ' -f1 >>"$tmp/digests"
}
expect() { [[ $code == "$1" ]] || fail "$2: answered $code, not $1"; }
status_of() { curl -q -s --noproxy '*' --max-time 30 -o /dev/null -w '%{http_code}' "$public$1"; }
is() { [[ $(status_of "$2") == "$1" ]]; } # status, path

# Harmless pictures: flat greys, and one of blue and white squares. Each has bytes of its own.
python3 -I - "$tmp" <<'PY'
import struct, sys, zlib

def png(name, pixel):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + b"".join(bytes(pixel(x, y)) for x in range(96)) for y in range(96))
    with open(f"{sys.argv[1]}/{name}.png", "wb") as out:
        out.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 96, 96, 8, 2, 0, 0, 0))
                  + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))

png("checks", lambda x, y: (255, 255, 255) if (x // 12 + y // 12) % 2 else (20, 60, 160))
for number in range(1, 5):
    png(f"grey{number}", lambda x, y: (127 + number,) * 3)
PY
docker run --rm --network none --entrypoint sh "$project-media" -ec '
    ffmpeg -v error -f lavfi -i testsrc=duration=12:size=160x120:rate=10 \
        -c:v libx264 -pix_fmt yuv420p -movflags +faststart /tmp/v.mp4
    cat /tmp/v.mp4' >"$tmp/video.mp4"
printf 'not a picture %s\n' "$marker" >"$tmp/note"

echo "== detect: published at once, scored by the worker"
upload "$tmp/checks.png" checks.png
expect 200 "a picture in detect"
picture=$path
upload "$tmp/video.mp4" video.mp4
expect 200 "a video in detect"
video=$path
picture_subject=$(subject_of "$picture")
video_subject=$(subject_of "$video")
wait_for "the picture's score" scored "$picture_subject"
wait_for "the video's score" scored "$video_subject"
echo "scores: picture $(score_of "$picture_subject"), video $(score_of "$video_subject")"

echo "== reject at 0.01: a new picture is refused, stored files are blocked by the job"
is 200 "$picture" || fail "the scored picture is no longer served"
is 200 "$video" || fail "the scored video is no longer served"
policy reject 0.01
upload "$tmp/grey1.png" grey1.png
expect 451 "a new picture over the threshold"
wait_for "the job to block the stored picture" is 451 "$picture"
wait_for "the job to block the stored video" is 451 "$video"

echo "== allow releases a refused upload"
# The blocked files are not listed, so this is the refused upload alone.
refused=$(staff file list --flagged |
    pick '" ".join(f["subject"] for f in d["files"] if not f["stored"])')
[[ -n $refused && $refused != *" "* ]] || fail "file list --flagged does not show the refused upload"
allow "$refused"
upload "$tmp/grey1.png" grey1.png
expect 200 "the allowed upload"

echo "== wrong extensions in reject"
upload "$tmp/grey2.png" picture.txt
expect 451 "a picture named .txt"
upload "$tmp/note" note.jpg
expect 200 "text named .jpg, which cannot be checked"
upload "$tmp/note" note.txt
expect 200 "text named .txt"

echo "== allow publishes a blocked file again"
allow "$picture_subject"
is 200 "$picture" || fail "the allowed picture answered $(status_of "$picture")"
wait_for "the nsfw job to end" jobs_idle
dc exec -T worker 0x0 prune --job nsfw >/dev/null
wait_for "another run of the nsfw job" jobs_idle
is 200 "$picture" || fail "the job blocked an allowed picture again"
is 451 "$video" || fail "allow released another file too"

echo "== the scorer is stopped"
dc stop nsfw >/dev/null 2>&1
upload "$tmp/grey3.png" grey3.png
expect 503 "a new picture in reject without a scorer"
grep -qi '^retry-after:' "$tmp/headers" || fail "503 without Retry-After"
policy detect 0.8
upload "$tmp/grey4.png" grey4.png
expect 200 "a new picture in detect without a scorer"

echo "== logs"
dc logs --no-color app worker nsfw frames >"$tmp/logs"
grep -q 'job succeeded' "$tmp/logs" || fail "the worker logged no job"
printf '%s\n' "$marker" 'postgres://' 'postgresql://' | cat - "$tmp/digests" >"$tmp/forbidden"
! grep -qFf "$tmp/forbidden" "$tmp/logs" || fail "a log holds a file name, digest or database URL"

echo "ALL NSFW CONTRACT CHECKS PASSED"
