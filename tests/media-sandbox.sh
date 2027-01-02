#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

tmp=$(mktemp -d)
project="zero-media-$$"
SECRETS_DIR=""
cleanup() {
    docker rm -f "$project-frames" >/dev/null 2>&1 || true
    docker compose -p "$project" down --volumes --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$tmp"
    if [[ -n "${SECRETS_DIR:-}" && -d "$SECRETS_DIR" ]]; then
        rm -rf "$SECRETS_DIR"
    fi
}
trap cleanup EXIT

echo "=== 1. Host bubblewrap sandbox checks ==="
command -v bwrap >/dev/null
command -v ffprobe >/dev/null
command -v ffmpeg >/dev/null

ffmpeg -v error -y -f lavfi -i testsrc=duration=1:size=64x48:rate=10 \
    -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$tmp/sample.mp4"
printf 'SECRET_SENTINEL\n' > "$tmp/secret.txt"
mkdir -p "$tmp/out"
chmod 0700 "$tmp/out"

# Real sandboxed probe
probe_json=$(bwrap \
    --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
    --dir /in --dir /out \
    --ro-bind "$tmp/sample.mp4" /in/input \
    --bind "$tmp/out" /out \
    -- /usr/bin/ffprobe -v error -protocol_whitelist file,pipe \
       -f mov,mp4,m4a,3gp,3g2,mj2 -enable_drefs 0 -use_absolute_path 0 \
       -show_entries format=duration:stream=codec_type,width,height,codec_name \
       -of json -i /in/input)
echo "$probe_json" | grep -q '"codec_type": "video"'
echo "$probe_json" | grep -q '"width": 64'

# Real sandboxed single-frame decode validation
bwrap \
    --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
    --dir /in --dir /out \
    --ro-bind "$tmp/sample.mp4" /in/input \
    --bind "$tmp/out" /out \
    -- /usr/bin/ffmpeg -v error -nostdin -protocol_whitelist file,pipe \
       -f mov,mp4,m4a,3gp,3g2,mj2 -enable_drefs 0 -use_absolute_path 0 -threads 1 \
       -xerror -err_detect +explode -i /in/input \
       -map 0:v:0 -sn -dn -an -frames:v 1 -f rawvideo -pix_fmt rgb24 -vf scale=1:1 pipe:1 > "$tmp/frame.rgb"
[[ $(wc -c < "$tmp/frame.rgb") -eq 3 ]]

# Crafted MP4 with valid metadata and corrupt mdat must be accepted by ffprobe alone
# but rejected by single-frame decode.
python3 -c '
import sys
b = bytearray(open(sys.argv[1], "rb").read())
i = b.index(b"mdat")
sz = int.from_bytes(b[i-4:i], "big")
end = len(b) if sz == 0 else min(i-4+sz, len(b))
for j in range(i+4, end):
    b[j] = 0xFF
open(sys.argv[2], "wb").write(b)
' "$tmp/sample.mp4" "$tmp/corrupt.mp4"
ffprobe -v error -protocol_whitelist file,pipe \
    -f mov,mp4,m4a,3gp,3g2,mj2 -enable_drefs 0 -use_absolute_path 0 \
    -show_entries format=duration:stream=codec_type,width,height,codec_name \
    -of json -i "$tmp/corrupt.mp4" > "$tmp/corrupt-probe.json"
grep -q '"codec_type": "video"' "$tmp/corrupt-probe.json"
if bwrap \
    --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
    --dir /in --dir /out \
    --ro-bind "$tmp/corrupt.mp4" /in/input \
    --bind "$tmp/out" /out \
    -- /usr/bin/ffmpeg -v error -nostdin -protocol_whitelist file,pipe \
       -f mov,mp4,m4a,3gp,3g2,mj2 -enable_drefs 0 -use_absolute_path 0 -threads 1 \
       -xerror -err_detect +explode -i /in/input \
       -map 0:v:0 -sn -dn -an -frames:v 1 -f rawvideo -pix_fmt rgb24 -vf scale=1:1 pipe:1 > "$tmp/bad.rgb" 2>/dev/null; then
    echo "ERROR: corrupt mdat unexpectedly decoded a frame" >&2
    exit 1
fi

# Real sandboxed poster extraction
bwrap \
    --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
    --dir /in --dir /out \
    --ro-bind "$tmp/sample.mp4" /in/input \
    --bind "$tmp/out" /out \
    -- /usr/bin/ffmpeg -v error -nostdin -protocol_whitelist file,pipe \
       -f mov,mp4,m4a,3gp,3g2,mj2 -enable_drefs 0 -use_absolute_path 0 -threads 1 -i /in/input \
       -map 0:v:0 -sn -dn -an -frames:v 1 -vf "scale='min(640,iw)':-2" \
       -f image2pipe -vcodec mjpeg -q:v 5 pipe:1 > "$tmp/poster.jpg"
test -s "$tmp/poster.jpg"
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); assert d[:3]==b'\xff\xd8\xff', d[:8]" "$tmp/poster.jpg"

# Negative isolation checks (secret file, env, extra FD closed by launcher, network).
# Note: bwrap itself does not scrub inherited FDs; our Rust launcher calls close_range(3, MAX, CLOSE_RANGE_CLOEXEC)
# (verified directly in tests/media.rs::sandbox_denies_access).
exec 9<"$tmp/secret.txt"
export ZERO_SANDBOX_SECRET="MUST_NOT_LEAK"
neg_out=$(bwrap \
    --unshare-all --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /bin /bin \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --dev /dev --proc /proc --size 67108864 --tmpfs /tmp \
    --dir /in --dir /out \
    --ro-bind "$tmp/sample.mp4" /in/input \
    --bind "$tmp/out" /out \
    -- /usr/bin/sh -c '
        echo "ENV=$(printenv ZERO_SANDBOX_SECRET 2>/dev/null || echo ABSENT)"
        echo "SECRET=$(test -e "'"$tmp/secret.txt"'" && echo VISIBLE || echo HIDDEN)"
        echo "IN=$(ls /in | tr "\n" " ")"
        echo "FD=$(test -e /proc/self/fd/9 && echo OPEN || echo CLOSED)"
        echo "NET=$(python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect((\"192.0.2.1\", 9)); print(\"OPEN\")" 2>/dev/null || echo DENIED)"
    ' 9<&-)
exec 9<&-
unset ZERO_SANDBOX_SECRET
echo "$neg_out" | grep -q 'ENV=ABSENT'
echo "$neg_out" | grep -q 'SECRET=HIDDEN'
echo "$neg_out" | grep -q 'IN=input '
echo "$neg_out" | grep -q 'FD=CLOSED'
echo "$neg_out" | grep -q 'NET=DENIED'

# Deliberately absent bwrap must fail closed
if /nonexistent/bwrap --unshare-all /usr/bin/true >/dev/null 2>&1; then
    echo "ERROR: nonexistent bwrap unexpectedly succeeded" >&2
    exit 1
fi
echo "Host bwrap sandbox checks OK"

echo "=== 2. Non-root Docker Compose media sidecar checks ==="
dc() {
    docker compose -p "$project" "$@"
}

read -r PUBLIC_PORT ADMIN_PORT < <(
    python3 -c '
import socket
s1 = socket.socket(); s2 = socket.socket()
s1.bind(("127.0.0.1", 0)); s2.bind(("127.0.0.1", 0))
print(s1.getsockname()[1], s2.getsockname()[1])
s1.close(); s2.close()
'
)
export PUBLIC_PORT ADMIN_PORT
# Uploads would answer 503 until FreshClam has fetched signatures; scan-contract.sh covers scans.
export SCAN_VIRUS=off

umask 077
SECRETS_DIR=$(mktemp -d)
export SECRETS_DIR
chmod 0700 "$SECRETS_DIR"
password=$(openssl rand -hex 32)
printf '%s\n' "$password" > "$SECRETS_DIR/db_password"
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > "$SECRETS_DIR/database_url"
unset password
chmod 0644 "$SECRETS_DIR/db_password" "$SECRETS_DIR/database_url"

dc build
dc up -d --wait --wait-timeout 90 --scale clamav=0

# Verify media container runs non-root, read-only, networkless, secretless, no appdata/DB access.
media_cid=$(dc ps -q media)
test -n "$media_cid"
[[ $(docker inspect -f '{{.Config.User}}' "$media_cid") == 10001:10001 ]]
[[ $(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$media_cid") == true ]]
[[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$media_cid") == none ]]
[[ $(docker inspect -f '{{.HostConfig.Privileged}}' "$media_cid") == false ]]
docker inspect -f '{{json .HostConfig.CapDrop}}' "$media_cid" | grep -q '"ALL"'
docker inspect -f '{{json .HostConfig.SecurityOpt}}' "$media_cid" | grep -q 'no-new-privileges:true'
[[ $(docker inspect -f '{{.HostConfig.Memory}}' "$media_cid") == 536870912 ]]
[[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$media_cid") == 64 ]]
dc exec -T media sh -ec '
    test "$(id -u):$(id -g)" = "10001:10001"
    test ! -e /run/secrets
    test ! -e /var/lib/0x0/data
    test -z "${DATABASE_URL:-}"
    test -z "${DATABASE_URL_FILE:-}"
    if touch /rw-probe 2>/dev/null; then exit 1; fi
'

# Verify per-job Landlock LSM inside the running non-root Compose media container
# denies /tmp/unrelated-canary, /etc/passwd, /tmp, and /run/0x0-media/sandbox.sock with EACCES.
dc exec -T media sh -ec '
    set -e
    trap "rm -rf /tmp/unrelated-canary /tmp/ll-probe-job" EXIT
    printf "CANARY_SECRET\n" > /tmp/unrelated-canary
    chmod 0644 /tmp/unrelated-canary
    mkdir -p /tmp/ll-probe-job/out
    chmod 0700 /tmp/ll-probe-job /tmp/ll-probe-job/out
    printf "job-input\n" > /tmp/ll-probe-job/input
    chmod 0400 /tmp/ll-probe-job/input
    /usr/local/bin/0x0 media-landlock-probe \
        --input /tmp/ll-probe-job/input \
        --out /tmp/ll-probe-job/out \
        --deny /tmp/unrelated-canary \
        --deny /etc/passwd \
        --deny /tmp \
        --deny /run/0x0-media/sandbox.sock
'

# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }

# Real upload -> probe (including single-frame decode) via sidecar -> /raw/ + /thumb/.../poster.jpg!
url=$(curl -fsS -F "file=@$tmp/sample.mp4;type=video/mp4" "http://127.0.0.1:$PUBLIC_PORT/")
url=$(long_of "$url")
path=${url#"http://127.0.0.1:$PUBLIC_PORT"}
test -n "$path"
curl -fsS -o "$tmp/dl.mp4" -D "$tmp/raw.hdr" "http://127.0.0.1:$PUBLIC_PORT/raw$path"
grep -iq '^content-type: video/mp4' "$tmp/raw.hdr"
cmp "$tmp/sample.mp4" "$tmp/dl.mp4"
curl -fsS -o "$tmp/cposter.jpg" -D "$tmp/poster.hdr" "http://127.0.0.1:$PUBLIC_PORT/thumb$path/poster.jpg"
grep -iq '^content-type: image/jpeg' "$tmp/poster.hdr"
python3 -c "import sys; d=open(sys.argv[1],'rb').read(); assert d[:3]==b'\xff\xd8\xff', d[:8]" "$tmp/cposter.jpg"

# Corrupt mdat upload while media sidecar is UP must be rejected by single-frame decode.
bad_url=$(curl -fsS -F "file=@$tmp/corrupt.mp4;type=video/mp4" "http://127.0.0.1:$PUBLIC_PORT/")
bad_url=$(long_of "$bad_url")
bad_path=${bad_url#"http://127.0.0.1:$PUBLIC_PORT"}
bad_raw_code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUBLIC_PORT/raw$bad_path")
[[ "$bad_raw_code" == 404 ]]
bad_canon_ct=$(curl -s -D - -o /dev/null "http://127.0.0.1:$PUBLIC_PORT$bad_path" | awk -F': ' 'tolower($1)=="content-type"{print tolower($2)}' | tr -d '\r')
[[ "$bad_canon_ct" == "application/octet-stream" ]]

# Verify app itself has NO ffmpeg binary (only media sidecar does).
if dc exec -T app sh -ec 'command -v ffmpeg' >/dev/null 2>&1; then
    echo "ERROR: app container unexpectedly contains ffmpeg" >&2
    exit 1
fi

# Frames for NSFW scoring, from a second sidecar made of the same image.
media_image=$(docker inspect -f '{{.Image}}' "$media_cid")

# A /tmp that cannot hold the largest input stops the sidecar at startup.
if refused=$(docker run --rm --read-only --network none \
    --tmpfs /tmp:size=64m,uid=10001,gid=10001,mode=0700 \
    "$media_image" media-sandbox --socket /tmp/frames.sock 2>&1); then
    echo "ERROR: sidecar started with a /tmp smaller than its input limit" >&2
    exit 1
fi
grep -q 'holds 67108864 bytes, but must hold more than 117440512' <<<"$refused"

# As the invoking user, so that the host test can connect to the socket.
mkdir -m 0700 "$tmp/frames"
docker run -d --name "$project-frames" --read-only --network none --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 512m --memory-swap 512m \
    --pids-limit 64 --cpus 1.0 --user "$(id -u):$(id -g)" \
    --tmpfs "/tmp:rw,noexec,nosuid,nodev,size=128m,uid=$(id -u),gid=$(id -g),mode=0700" \
    -v "$tmp/frames:/run/0x0-media" \
    "$media_image" media-sandbox --socket /run/0x0-media/frames.sock >/dev/null
for _ in $(seq 50); do
    [[ -S "$tmp/frames/frames.sock" ]] && break
    sleep 0.2
done
MEDIA_FRAMES_SOCKET="$tmp/frames/frames.sock" \
    cargo test --locked --test media frames_from_a_running_sidecar -- --ignored --nocapture
MEDIA_FRAMES_SOCKET="$tmp/frames/frames.sock" \
    cargo test --locked --test media pictures_from_a_running_sidecar -- --ignored --nocapture
MEDIA_FRAMES_SOCKET="$tmp/frames/frames.sock" \
    cargo test --locked --test media a_first_page_from_a_running_sidecar -- --ignored --nocapture
echo "frames sidecar memory peak: $(docker exec "$project-frames" cat /sys/fs/cgroup/memory.peak) bytes"
[[ $(docker inspect -f '{{.State.OOMKilled}}' "$project-frames") == false ]]
docker rm -f "$project-frames" >/dev/null

# Stop media sidecar -> new upload MUST fail closed (attachment-only, /raw/ 404, no fallback).
dc stop media
ffmpeg -v error -y -f lavfi -i testsrc=duration=1:size=80x60:rate=10 \
    -c:v libx264 -pix_fmt yuv420p -movflags +faststart "$tmp/sample2.mp4"
url2=$(curl -fsS -F "file=@$tmp/sample2.mp4;type=video/mp4" "http://127.0.0.1:$PUBLIC_PORT/")
url2=$(long_of "$url2")
path2=${url2#"http://127.0.0.1:$PUBLIC_PORT"}
raw2_code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PUBLIC_PORT/raw$path2")
[[ "$raw2_code" == 404 ]]
canon2_ct=$(curl -s -D - -o /dev/null "http://127.0.0.1:$PUBLIC_PORT$path2" | awk -F': ' 'tolower($1)=="content-type"{print tolower($2)}' | tr -d '\r')
[[ "$canon2_ct" == "application/octet-stream" ]]

echo "Docker Compose media sidecar checks OK"
