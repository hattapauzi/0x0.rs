#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

project="zero-test-$$"
SECRETS_DIR=""
TMP_CHECK=""
TMP_ENV=""
TMP_EXPORT=""

# The staff host's Nginx example is run exactly as the README has it.
nginx_example=$(awk '
    /^```nginx$/ { inside = 1; block = ""; next }
    inside && /^```$/ { if (block ~ /server_name staff[.]internal[.]example;/) { printf "%s", block; found++ } inside = 0 }
    inside { block = block $0 "\n" }
    END { exit found != 1 }
' README.md) || { echo "ERROR: README.md needs exactly one nginx block for the staff host" >&2; exit 1; }

dc() {
    docker compose -p "$project" "$@"
}

cleanup() {
    docker rm -f "$project-nginx" >/dev/null 2>&1 || true
    dc down --volumes --remove-orphans >/dev/null 2>&1 || true
    if [[ -n "${TMP_CHECK:-}" && -f "$TMP_CHECK" ]]; then
        rm -f "$TMP_CHECK"
    fi
    if [[ -n "${TMP_ENV:-}" && -f "$TMP_ENV" ]]; then
        rm -f "$TMP_ENV"
    fi
    if [[ -n "${SECRETS_DIR:-}" && -d "$SECRETS_DIR" ]]; then
        rm -rf "$SECRETS_DIR"
    fi
    if [[ -n "${TMP_EXPORT:-}" && -d "$TMP_EXPORT" ]]; then
        rm -rf "$TMP_EXPORT"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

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
TMP_ENV=$(mktemp)
password=$(openssl rand -hex 32)
printf '%s\n' "$password" > "$SECRETS_DIR/db_password"
printf 'postgresql://fhost:%s@db:5432/fhost\n' "$password" > "$SECRETS_DIR/database_url"
unset password
# Only these two individual files are mounted. The parent must stay private.
[[ $(stat -c %a "$SECRETS_DIR") == 700 ]]
chmod 0644 "$SECRETS_DIR/db_password" "$SECRETS_DIR/database_url"

services=$(dc config --services)
grep -qx worker <<<"$services"
grep -qx scheduler <<<"$services"
grep -qx clamav <<<"$services"
grep -qx policy <<<"$services"
for service in model nsfw frames previews; do
    grep -qx "$service" <<<"$services"
done
rc=0
grep -qx scrub-attribution <<<"$services" || rc=$?
[[ $rc -eq 1 ]]
dc build
# Verify no secret leaked into the built image history or invalid settings bind.
image_id=$(docker image inspect -f '{{.Id}}' "${project}-app")
[[ -n $image_id ]] || { echo "ERROR: could not resolve built image ID for ${project}-app" >&2; exit 1; }
docker history --no-trunc "$image_id" > "$TMP_CHECK"
assert_no_secret_in_file "image history" "$TMP_CHECK"
rc=0
dc run --rm --no-deps -e PUBLIC_ORIGIN=ftp://invalid app serve || rc=$?
[[ $rc -eq 2 ]]
# The scanning setting set but empty is refused too, never read as off.
rc=0
SCAN_VIRUS='' dc run --rm --no-deps policy >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q SCAN_VIRUS "$TMP_CHECK"
for service in migrate app worker; do
    dc run --rm --no-deps "$service" check
    dc run --rm --no-deps --entrypoint /bin/sh "$service" -ec \
        'test -r /run/secrets/database_url && test ! -e /run/secrets/db_password'
done
# The window set but empty is refused, not read as the default.
rc=0
MAINTENANCE_EXPIRED_LINK_DAYS='' dc run --rm --no-deps worker check >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q expired_link_days "$TMP_CHECK"
# A limit set but empty is refused by name, never read as zero or silently replaced.
rc=0
ACCESS_LOGIN_ATTEMPTS='' dc run --rm --no-deps app check >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q login_attempts "$TMP_CHECK"
rc=0
ACCESS_PREVIEWS='' dc run --rm --no-deps app check >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q previews "$TMP_CHECK"
limits=(
    ACCESS_LOGIN_ATTEMPTS=37 ACCESS_ACCOUNT_LOGIN_ATTEMPTS=38 ACCESS_LOGIN_WINDOW_MINUTES=16
    ACCESS_UPLOAD_STARTS_PER_HOUR=61 ACCESS_UPLOAD_BYTES_PER_HOUR=3221225472
    ACCESS_UPLOADS_PER_CLIENT=5 ACCESS_UPLOADS_GLOBAL=65
    ACCESS_COSTLY_JOBS_PER_CLIENT=3 ACCESS_COSTLY_JOBS_GLOBAL=9
    ACCESS_PREVIEWS=3 ACCESS_PREVIEW_SECONDS=90 ACCESS_PREVIEW_PICTURES=4 ACCESS_PREVIEW_TEXT_BYTES=32768
    ACCESS_STATUS_SECONDS=42
    PUBLIC_MAX_BYTES=1048576
    PUBLIC_UI=false PUBLIC_RETENTION=dynamic PUBLIC_MIN_DAYS=2 PUBLIC_MAX_DAYS=9
    DATABASE_MAX_CONNECTIONS=17 SCAN_NSFW_UPLOADS=7
)
# Unset limits stay unset in the container, so the built-in defaults apply.
for limit in "${limits[@]}"; do
    unset "${limit%%=*}"
done
unset ACCESS_ATTRIBUTION_DAYS ACCESS_PREVIEW_MAX_BYTES ACCESS_PREVIEW_SOCKET MAINTENANCE_EXPIRED_LINK_DAYS SCAN_VIRUS SCAN_RESCAN_DAYS SCAN_MAX_BYTES
unset SCAN_NSFW SCAN_NSFW_THRESHOLD SCAN_NSFW_FRAME_SECONDS SCAN_NSFW_MAX_FRAMES SCAN_NSFW_MAX_BYTES \
    SCAN_NSFW_SCORE_SECONDS SCAN_NSFW_DECODE_SECONDS SCAN_NSFW_DECODERS NSFW_THREADS NSFW_MEMORY \
    NSFW_FRAMES_TMP NSFW_FRAMES_MEMORY NSFW_FRAMES_CPUS NSFW_PIDS NSFW_FRAMES_PIDS PUBLIC_FIXED_DAYS \
    PREVIEWS_TMP PREVIEWS_MEMORY PREVIEWS_CPUS PREVIEWS_PIDS
unset SCRATCH_SIZE MEDIA_MAX_INPUT_BYTES MEDIA_TMP MEDIA_MEMORY MEDIA_PIDS MEDIA_CPUS CLAMAV_MEMORY CLAMAV_PIDS
# Fixed retention reaches the server: without its days it is refused, with them accepted.
rc=0
PUBLIC_RETENTION=fixed dc run --rm --no-deps app check >"$TMP_CHECK" 2>&1 || rc=$?
[[ $rc -eq 2 ]]
grep -q fixed_days "$TMP_CHECK"
PUBLIC_RETENTION=fixed PUBLIC_FIXED_DAYS=7 dc run --rm --no-deps app check
# NSFW_MODEL_FILE installs a local copy the way the README does offline; otherwise the first
# `up` downloads the model.
install_model() {
    dc run --rm --no-deps --entrypoint /usr/local/bin/0x0 \
        -v "$(realpath -- "$NSFW_MODEL_FILE"):/source.onnx:ro" \
        model model fetch --dir /models --from /source.onnx
}
if [[ -n ${NSFW_MODEL_FILE:-} ]]; then
    install_model
fi
# The server first: the worker deletes nothing until the server has marked the storage.
dc up -d --wait --wait-timeout 90 --scale clamav=0 app
marked=""
for _ in $(seq 1 60); do
    if [[ $(dc exec -T db psql -U fhost -d fhost -Atc 'SELECT count(*) FROM fhost.storage_marker') == 1 ]]; then
        marked=yes
        break
    fi
    sleep 1
done
[[ -n $marked ]] || { echo "ERROR: the server did not mark its storage" >&2; exit 1; }
dc up -d --wait --wait-timeout 300
for limit in "${limits[@]}"; do
    rc=0
    dc exec -T app printenv "${limit%%=*}" >/dev/null || rc=$?
    [[ $rc -eq 1 ]]
done
[[ $(dc exec -T worker printenv MAINTENANCE_EXPIRED_LINK_DAYS) == 30 ]]
rc=0
dc exec -T worker printenv ACCESS_ATTRIBUTION_DAYS >/dev/null || rc=$?
[[ $rc -eq 1 ]]
# Scanning is on from the first start: one rule, and no new one on a restart.
policies() {
    dc exec -T db psql -U fhost -d fhost -Atc \
        "SELECT count(*) || ' ' || (array_agg(virus ORDER BY revision DESC))[1] FROM fhost.scan_policies"
}
[[ $(policies) == "1 true" ]]
# The scheduler and worker do their work: every job kind reaches a first success. The scans job
# alone may fail until FreshClam has fetched signatures, which needs the internet.
healthy=""
for _ in $(seq 1 60); do
    dc exec -T worker 0x0 maintenance status >"$TMP_CHECK" 2>&1 || true
    if [[ $(grep -cE '^[a-z]+ .* health=(ok|working)$' "$TMP_CHECK") -ge 5 ]] &&
        ! grep -vE '^(scans|nsfw) ' "$TMP_CHECK" | grep -qvE 'health=(ok|working)$' &&
        grep -qE '^scans .*(health=(ok|working)$|failure=scanner )' "$TMP_CHECK" &&
        grep -qE '^nsfw .*(health=(ok|working)$|failure=scorer )' "$TMP_CHECK"; then
        healthy=yes
        break
    fi
    sleep 1
done
[[ -n $healthy ]] || { cat "$TMP_CHECK" >&2; exit 1; }
# Maintenance settings reach the worker from an env file (read as .env is) and from the shell.
printf 'MAINTENANCE_EXPIRED_LINK_DAYS=45\nACCESS_ATTRIBUTION_DAYS=3\n' >"$TMP_ENV"
dc --env-file "$TMP_ENV" up -d --wait --wait-timeout 300
[[ $(dc exec -T worker printenv MAINTENANCE_EXPIRED_LINK_DAYS) == 45 ]]
[[ $(dc exec -T worker printenv ACCESS_ATTRIBUTION_DAYS) == 3 ]]
MAINTENANCE_EXPIRED_LINK_DAYS=90 ACCESS_ATTRIBUTION_DAYS=4 dc up -d --wait --wait-timeout 300
[[ $(dc exec -T worker printenv MAINTENANCE_EXPIRED_LINK_DAYS) == 90 ]]
[[ $(dc exec -T worker printenv ACCESS_ATTRIBUTION_DAYS) == 4 ]]
# A changed limit reaches the running container.
export "${limits[@]}"
dc up -d --wait --wait-timeout 300
for limit in "${limits[@]}"; do
    [[ $(dc exec -T app printenv "${limit%%=*}") == "${limit#*=}" ]]
done
# The worker checks the upload size against the scan size too.
[[ $(dc exec -T worker printenv PUBLIC_MAX_BYTES) == 1048576 ]]
for service in worker scheduler; do
    [[ $(dc exec -T "$service" printenv DATABASE_MAX_CONNECTIONS) == 17 ]]
done
for service in migrate policy app scheduler worker; do
    cid=$(dc ps -aq "$service")
    [[ $(docker inspect -f '{{.Config.User}}' "$cid") == 10001:10001 ]]
    docker inspect -f '{{json .Config.Env}} {{json .Args}} {{json .Config.Cmd}}' "$cid" > "$TMP_CHECK"
    assert_no_secret_in_file "container inspect for $service" "$TMP_CHECK"
done
# Maintenance runs the server's image, publishes nothing, and mounts only what it needs.
layers() { docker image inspect -f '{{json .RootFS.Layers}}' "$(docker inspect -f '{{.Image}}' "$(dc ps -q "$1")")"; }
mounts() {
    docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}{{range $path, $_ := .HostConfig.Tmpfs}}{{println $path}}{{end}}' \
        "$(dc ps -q "$1")" | grep . | sort | tr '\n' ' '
}
app_layers=$(layers app)
for service in scheduler worker; do
    cid=$(dc ps -q "$service")
    [[ $(layers "$service") == "$app_layers" ]]
    [[ $(docker inspect -f '{{json .HostConfig.PortBindings}}' "$cid") == '{}' ]]
    [[ $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}} {{.Config.StopTimeout}}' "$cid") == "unless-stopped 45" ]]
done
[[ $(mounts scheduler) == "/run/secrets/database_url " ]]
[[ $(mounts worker) == "/run/0x0-frames /run/0x0-nsfw /run/clamav /run/secrets/database_url /var/lib/0x0/data /var/lib/0x0/scratch " ]]
# The scanner: unprivileged, no published port, and on a network of its own.
cid=$(dc ps -q clamav)
[[ $(docker inspect -f '{{.Config.User}} {{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}}' "$cid") == 'clamav ["ALL"] ["no-new-privileges:true"]' ]]
[[ $(docker inspect -f '{{json .HostConfig.PortBindings}}' "$cid") == '{}' ]]
[[ $(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$cid") == "${project}_clamav " ]]
# FreshClam can exit for good, after a refusal by the mirror for instance. It is run again after
# a pause, so that uploads do not stop two days later.
clamav_runs() { # a process line that must appear within 60 s
    for _ in $(seq 1 60); do
        docker top "$cid" -eo pid,args | grep -qE "^ *[0-9]+ +$1" && return 0
        sleep 1
    done
    return 1
}
clamav_runs 'freshclam '
dc exec -T clamav sh -c 'kill $(pidof freshclam)'
clamav_runs 'sleep 3600$'
rc=0
dc exec -T scheduler sh -c 'env | grep -qE "^(STORAGE|ACCESS|MAINTENANCE|SCAN)_"' || rc=$?
[[ $rc -eq 1 ]]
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
# Scanning turned off, the way the README says, and on again. An upload made while it was off
# downloads throughout, with or without a scanner.
upload() { # content; sets `code`, and the answer is in TMP_CHECK
    code=$(printf '%s\n' "$1" | curl -q -s --noproxy '*' -o "$TMP_CHECK" -w '%{http_code}' \
        -F 'file=@-;filename=smoke.txt' "http://127.0.0.1:$PUBLIC_PORT/")
}
# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }
downloads() { [[ $(curl -q -fsS --noproxy '*' "http://127.0.0.1:$PUBLIC_PORT/download/${link##*/}") == unscanned ]]; }
SCAN_VIRUS=off dc up -d --wait --wait-timeout 300 --scale clamav=0
[[ $(policies) == "2 false" && -z $(dc ps -q clamav) ]]
upload unscanned
[[ $code == 200 ]]
link=$(long_of "$(<"$TMP_CHECK")")
downloads
# An import beside the serving app, which the media sidecar checks the video of.
TMP_EXPORT=$(mktemp -d)
mkdir "$TMP_EXPORT/up"
dc exec -T media sh -ec 'ffmpeg -v error -y -f lavfi -i testsrc=duration=1:size=64x48:rate=10 -threads 1 \
    -c:v libx264 -pix_fmt yuv420p -movflags +faststart /tmp/import.mp4 && cat /tmp/import.mp4 && rm /tmp/import.mp4' \
    >"$TMP_EXPORT/video"
printf 'imported text\n' >"$TMP_EXPORT/text"
echo 'id,sha256,token,link,ext,removed,original_name,revision' >"$TMP_EXPORT/files.csv"
imported=()
row=0
for name in video.mp4 text.txt; do
    digest=$(sha256sum "$TMP_EXPORT/${name%.*}" | cut -d' ' -f1)
    link_id=$(printf 'import %s' "$name" | sha256sum | cut -d' ' -f1)
    row=$((row + 1))
    printf '%s,%s,\\N,%s,.%s,f,%s,b2c3d4e5f6a7\n' "$row" "$digest" "$link_id" "${name#*.}" "$name" \
        >>"$TMP_EXPORT/files.csv"
    imported+=("$link_id.${name#*.}")
    mv "$TMP_EXPORT/${name%.*}" "$TMP_EXPORT/up/$digest"
done
# The container's user has to read both.
chmod 0755 "$TMP_EXPORT" "$TMP_EXPORT/up"
chmod 0644 "$TMP_EXPORT/files.csv" "$TMP_EXPORT"/up/*
app_id=$(dc ps -q app)
SCAN_VIRUS=off dc run --rm --no-deps -T -v "$TMP_EXPORT:/import:ro" app \
    import --rows /import/files.csv --files /import/up --source-max-mib 512 --apply >"$TMP_CHECK"
grep -qx 'imported: 2' "$TMP_CHECK"
[[ $(dc ps -q app) == "$app_id" ]]
[[ $(curl -q -fsS --noproxy '*' "http://127.0.0.1:$PUBLIC_PORT/download/${imported[1]}") == 'imported text' ]]
[[ $(curl -q -fsS --noproxy '*' -o /dev/null -w '%{content_type}' "http://127.0.0.1:$PUBLIC_PORT/raw/${imported[0]}") == video/mp4 ]]
[[ $(curl -q -fsS --noproxy '*' -o /dev/null -w '%{content_type}' "http://127.0.0.1:$PUBLIC_PORT/thumb/${imported[0]}/poster.jpg") == image/jpeg ]]
dc up -d --wait --wait-timeout 90 --scale clamav=0 app
[[ $(policies) == "3 true" ]]
upload 'no scanner'
[[ $code == 503 ]]
downloads
dc up -d --wait --wait-timeout 300
# 200 if FreshClam has fetched signatures by now, otherwise 503 until it has. Nothing else:
# the smoke test must not depend on the download.
upload 'with a scanner'
[[ $code == 200 || $code == 503 ]]
if [[ $code == 503 ]]; then
    # The server did reach clamd.
    dc logs app | grep -q 'scanner signatures are out of date'
fi
downloads
# Bootstrap needs database credentials only.
admin_password=$(openssl rand -hex 24)
printf '%s\n' "$admin_password" | dc run --rm --no-deps -T app staff bootstrap --name admin --password-stdin >/dev/null
dc exec -T db psql -U fhost -d fhost -v ON_ERROR_STOP=1 -c 'CREATE TABLE fhost.restart_marker (id int)'
app_id=$(dc ps -q app)
dc stop -t 15 app
[[ $(docker inspect -f '{{.State.ExitCode}}' "$app_id") == 0 ]]
for service in scheduler worker; do
    cid=$(dc ps -q "$service")
    dc stop "$service"
    [[ $(docker inspect -f '{{.State.ExitCode}}' "$cid") == 0 ]]
done
dc down
dc up -d --wait --wait-timeout 300
[[ $(dc exec -T db psql -U fhost -d fhost -Atc "SELECT to_regclass('fhost.restart_marker') IS NOT NULL") == t ]]
[[ $(dc exec -T app cat /var/lib/0x0/data/volume_marker) == persist ]]
dc exec -T app rm /var/lib/0x0/data/volume_marker
curl -fsS "http://127.0.0.1:$ADMIN_PORT/readyz"

# NSFW scoring: both services answer on the sockets the app and worker use.
ask() { # socket, request in hex; prints the answer in hex
    dc exec -T app perl -MIO::Socket::UNIX -e '
        my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or exit 1;
        print $s pack("H*", $ARGV[1]);
        $s->shutdown(1);
        local $/;
        print unpack("H*", <$s> // "")' "$1" "$2"
}
scorer_model=""
sockets_answer() {
    scorer_model=""
    for _ in $(seq 1 120); do
        # "0X0N", version 1, the model question; the answer ends with the model's SHA-256.
        scorer_model=$(ask /run/0x0-nsfw/scorer.sock 3058304e010100000000) && break
        sleep 1
    done
    [[ $scorer_model == 3058305301432763a6899ebc418c55f784b98f90565e5fc694c778d2ffcb0294b12f6a7404 ]]
    # An operation the frames and previews sidecars do not know is still answered, with "0X0R".
    [[ $(ask /run/0x0-frames/sandbox.sock 3058304d010900000000000000000000) == 30583052* ]]
    [[ $(ask /run/0x0-previews/sandbox.sock 3058304d010900000000000000000000) == 30583052* ]]
}
sockets_answer
# Hardened like media: unprivileged, read-only, no capabilities, nothing published.
for service in model nsfw frames previews; do
    cid=$(dc ps -aq "$service")
    [[ $(docker inspect -f '{{.Config.User}} {{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}} {{.HostConfig.ReadonlyRootfs}} {{json .HostConfig.PortBindings}}' "$cid") == '10001:10001 ["ALL"] ["no-new-privileges:true"] true {}' ]]
    [[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$cid") == 64 ]]
    [[ $(docker inspect -f '{{.HostConfig.Memory}}' "$cid") -gt 0 ]]
done
for service in nsfw frames previews; do
    [[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$(dc ps -q "$service")") == none ]]
done
[[ $(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$(dc ps -aq model)") == "${project}_model " ]]
[[ $(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/models"}}{{.RW}}{{end}}{{end}}' "$(dc ps -q nsfw)") == false ]]
# media and clamav keep their limits unless set; so does the scratch of app and worker.
limits_of() { docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}} {{.HostConfig.NanoCpus}}' "$(dc ps -q "$1")"; }
scratch_kib() { dc exec -T "$1" df -k --output=size /var/lib/0x0/scratch | tail -n 1 | tr -d ' '; }
[[ $(limits_of media) == "536870912 64 1000000000" ]]
[[ $(limits_of clamav) == "3221225472 64 0" ]]
[[ $(scratch_kib app) == 1433600 && $(scratch_kib worker) == 1433600 ]]
# Every limit is set from the shell or .env.
SCAN_NSFW_SCORE_SECONDS=17 SCAN_NSFW_DECODE_SECONDS=90 SCAN_NSFW_DECODERS=2 SCAN_NSFW_MAX_BYTES=134217728 \
    NSFW_THREADS=1 NSFW_MEMORY=600m NSFW_FRAMES_TMP=200m NSFW_FRAMES_MEMORY=600m NSFW_FRAMES_CPUS=0.5 NSFW_PIDS=80 NSFW_FRAMES_PIDS=96 \
    PREVIEWS_TMP=200m PREVIEWS_MEMORY=600m PREVIEWS_CPUS=0.5 PREVIEWS_PIDS=96 \
    MEDIA_MAX_INPUT_BYTES=134217728 MEDIA_TMP=200m MEDIA_MEMORY=600m MEDIA_PIDS=80 MEDIA_CPUS=0.5 \
    CLAMAV_MEMORY=3500m CLAMAV_PIDS=80 SCRATCH_SIZE=1100m \
    dc up -d --wait --wait-timeout 300
for service in app worker; do
    [[ $(dc exec -T "$service" printenv SCAN_NSFW_SCORE_SECONDS SCAN_NSFW_DECODE_SECONDS SCAN_NSFW_DECODERS | tr '\n' ' ') == "17 90 2 " ]]
done
[[ $(dc exec -T app printenv ACCESS_PREVIEW_MAX_BYTES ACCESS_PREVIEW_SOCKET | tr '\n' ' ') == "134217728 /run/0x0-previews/sandbox.sock " ]]
[[ $(dc exec -T nsfw printenv NSFW_THREADS) == 1 ]]
[[ $(docker inspect -f '{{.HostConfig.Memory}}' "$(dc ps -q nsfw)") == 629145600 ]]
[[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$(dc ps -q nsfw)") == 80 ]]
[[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$(dc ps -aq model)") == 80 ]]
[[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$(dc ps -q frames)") == 96 ]]
[[ $(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' "$(dc ps -q frames)") == "629145600 500000000" ]]
[[ $(docker inspect -f '{{json .Args}}' "$(dc ps -q frames)") == *'"--max-input-bytes","134217728"'* ]]
[[ $(dc exec -T frames stat -f -c '%b %S' /tmp) == "51200 4096" ]]
[[ $(docker inspect -f '{{.HostConfig.PidsLimit}}' "$(dc ps -q previews)") == 96 ]]
[[ $(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' "$(dc ps -q previews)") == "629145600 500000000" ]]
[[ $(docker inspect -f '{{json .Args}}' "$(dc ps -q previews)") == *'"--max-input-bytes","134217728"'* ]]
[[ $(dc exec -T previews stat -f -c '%b %S' /tmp) == "51200 4096" ]]
[[ $(limits_of media) == "629145600 80 500000000" ]]
[[ $(docker inspect -f '{{json .Args}}' "$(dc ps -q media)") == *'"--max-input-bytes","134217728"'* ]]
[[ $(dc exec -T media stat -f -c '%b %S' /tmp) == "51200 4096" ]]
[[ $(limits_of clamav) == "3670016000 80 0" ]]
[[ $(scratch_kib app) == 1126400 && $(scratch_kib worker) == 1126400 ]]
# The rule's values reach the policy service; unset ones stay unset, and detect is the default.
policy_env() { dc run --rm --no-deps -T --entrypoint printenv policy "$@" | tr '\n' ' '; }
[[ $(policy_env SCAN_NSFW) == "detect " ]]
rc=0
dc run --rm --no-deps -T --entrypoint printenv policy SCAN_NSFW_THRESHOLD >/dev/null || rc=$?
[[ $rc -eq 1 ]]
[[ $(SCAN_NSFW=reject SCAN_NSFW_THRESHOLD=0.7 SCAN_NSFW_FRAME_SECONDS=3 SCAN_NSFW_MAX_FRAMES=60 \
    SCAN_NSFW_MAX_BYTES=1048576 policy_env SCAN_NSFW SCAN_NSFW_THRESHOLD SCAN_NSFW_FRAME_SECONDS \
    SCAN_NSFW_MAX_FRAMES SCAN_NSFW_MAX_BYTES) == "reject 0.7 3 60 1048576 " ]]
# A model download that fails (no network here) stops nothing else. SCAN_NSFW=off tries none.
cat >"$TMP_ENV" <<'EOF'
services:
  model:
    networks: !reset []
    network_mode: none
EOF
offline() { docker compose -p "$project" -f compose.yaml -f "$TMP_ENV" "$@"; }
model_exit() { docker wait "$(dc ps -aq model)"; }
no_model() { dc down && docker volume rm "${project}_nsfw_models" >/dev/null; }
no_model
SCAN_NSFW=off SCAN_VIRUS=off offline up -d --wait --wait-timeout 300 --scale clamav=0
[[ $(model_exit) == 0 ]]
rc=0
dc exec -T nsfw test -e /models/model.onnx || rc=$?
[[ $rc -eq 1 ]]
[[ $(dc ps --status running --services | grep -cxE 'app|worker|nsfw|frames|previews') == 5 ]]
# The dashboard through the README's Nginx example, and one staff preview, which succeeds even
# when SCAN_NSFW=off. Nginx shares app's network, so the example's 127.0.0.1:8082 is its admin port.
printf '%s\n' "$nginx_example" > "$SECRETS_DIR/staff.conf"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$SECRETS_DIR/staff.key" -out "$SECRETS_DIR/staff.pem" \
    -days 1 -subj "/CN=staff.internal.example" -addext "subjectAltName=DNS:staff.internal.example" >/dev/null 2>&1
staff_origin=https://staff.internal.example
SCAN_NSFW=off SCAN_VIRUS=off ACCESS_STAFF_ORIGIN=$staff_origin ACCESS_TRUSTED_PROXIES=127.0.0.1 \
    offline up -d --wait --wait-timeout 90 --scale clamav=0 app
app_id=$(dc ps -q app)
docker run -d --name "$project-nginx" --network "container:$app_id" \
    -v "$SECRETS_DIR/staff.conf:/etc/nginx/conf.d/staff.conf:ro" \
    -v "$SECRETS_DIR/staff.pem:/etc/nginx/staff.pem:ro" \
    -v "$SECRETS_DIR/staff.key:/etc/nginx/staff.key:ro" \
    nginx:stable-alpine >/dev/null
app_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{println .IPAddress}}{{end}}' "$app_id" | head -n 1)
staff() {
    curl -q -sS --noproxy '*' --resolve "staff.internal.example:443:$app_ip" --cacert "$SECRETS_DIR/staff.pem" "$@"
}
for _ in $(seq 1 30); do
    staff -o /dev/null "$staff_origin/" 2>/dev/null && break
    sleep 1
done
page=$(staff -f "$staff_origin/") || { docker logs "$project-nginx" >&2; exit 1; }
# A build without the pages answers / too; only an asset shows that they are there.
asset=$(grep -oE '/assets/[^"]+[.]js' <<<"$page" | head -n 1)
[[ $(staff -o /dev/null -w '%{http_code} %{content_type}' "$staff_origin$asset") == "200 text/javascript; charset=utf-8" ]]
for probe in healthz readyz metrics; do
    [[ $(staff -o /dev/null -w '%{http_code}' "$staff_origin/$probe") == 404 ]]
done
python3 -I - "$TMP_CHECK" <<'PY'
import struct, sys, zlib
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
raw = b"\x00\xff\x00\x00" * 4
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 1, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
open(sys.argv[1], "wb").write(png)
PY
png_link=$(curl -fsS --noproxy '*' -F "file=@$TMP_CHECK;filename=smoke.png" "http://127.0.0.1:$PUBLIC_PORT/")
png_id=$(long_of "$png_link")
png_id=${png_id##*/}
png_id=${png_id%%.*}
subj=$(dc exec -T db psql -U fhost -d fhost -Atc "SELECT p.subject_id FROM fhost.payloads p JOIN fhost.links l USING (digest) WHERE l.id = '$png_id'")
csrf=$(staff -f --cookie-jar "$SECRETS_DIR/cookies" \
    -H "Origin: $staff_origin" -H "Content-Type: application/json" \
    -d "{\"name\":\"admin\",\"password\":\"$admin_password\"}" \
    "$staff_origin/api/v1/sessions" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
prev_json=$(staff -f --cookie "$SECRETS_DIR/cookies" \
    -H "Origin: $staff_origin" -H "Content-Type: application/json" -H "x-csrf-token: $csrf" \
    -d '{}' "$staff_origin/api/v1/files/$subj/preview")
python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["kind"]=="pictures" and len(d["pictures"])==1, d' "$prev_json"
docker rm -f "$project-nginx" >/dev/null
no_model
SCAN_VIRUS=off offline up -d --scale clamav=0
[[ $(model_exit) != 0 ]]
dc logs model | grep -q 'model: download failed'
SCAN_VIRUS=off offline up -d --wait --wait-timeout 90 --scale clamav=0 app
upload 'no model'
[[ $code == 200 ]]
[[ $(dc ps --status running --services | grep -cxE 'worker|nsfw|frames|previews') == 4 ]]
rc=0
ask /run/0x0-nsfw/scorer.sock 3058304e010100000000 >/dev/null || rc=$?
[[ $rc -eq 1 ]]
# The waiting scorer starts once the model is installed.
if [[ -n ${NSFW_MODEL_FILE:-} ]]; then
    install_model
    sockets_answer
fi
