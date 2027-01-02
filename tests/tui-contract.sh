#!/usr/bin/env bash
# Terminal interface contract: the real `0x0 staff tui`, driven in tmux, against the runtime image
# as two replicas behind a TLS-terminating proxy. Everything it creates is uniquely named, on a
# tmux server of its own, and removed on exit. Only generated pictures and short texts are used.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"

for tool in docker openssl curl python3 tmux stty; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done
unset TMUX
export LC_ALL=C.UTF-8

run="zero-tui-$$-$(openssl rand -hex 4)"
tmp=$(mktemp -d)
chmod 0700 "$tmp"
containers=() volumes=() images=()
network=""
secrets=()
secret_on_screen=""

# No configuration of the user's, and a server of our own.
T() { tmux -u -L "$run" -f /dev/null "$@"; }

cleanup() {
    local name
    T kill-server >/dev/null 2>&1 || true
    for name in "${containers[@]}"; do
        docker rm -f -v "$name" >/dev/null 2>&1 || true
    done
    [[ -z $network ]] || docker network rm "$network" >/dev/null 2>&1 || true
    for name in "${volumes[@]}"; do
        docker volume rm "$name" >/dev/null 2>&1 || true
    done
    for name in "${images[@]}"; do
        docker image rm "$name" >/dev/null 2>&1 || true
    done
    rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

redact() {
    local text secret
    text=$(cat)
    for secret in "${secrets[@]}"; do
        text=${text//"$secret"/[redacted]}
    done
    printf '%s\n' "$text"
}
screen() { T capture-pane -p -t ui 2>/dev/null || true; }
fail() {
    echo "FAIL: $*" >&2
    if [[ -n $secret_on_screen ]]; then
        echo "(screen withheld: a token was on it)" >&2
    else
        echo "---- screen ----" >&2
        screen | redact >&2
        [[ ! -s $tmp/tui.err ]] || { echo "---- stderr ----" >&2; redact <"$tmp/tui.err" >&2; }
    fi
    exit 1
}
trap 'echo "FAIL: command failed at line $LINENO" >&2' ERR

if [[ -n ${ZERO_HOST_BIN:-} ]]; then
    bin=$(readlink -f "$ZERO_HOST_BIN")
else
    cargo build --locked --bin 0x0
    bin=${CARGO_TARGET_DIR:-$repo_root/target}/debug/0x0
fi

echo "== build the runtime and media images"
docker build --quiet --target runtime -t "$run" . >/dev/null
images+=("$run")
docker build --quiet --target media -t "$run-media" . >/dev/null
images+=("$run-media")

# A dedicated subnet, so the proxy and the replicas have fixed addresses.
for _ in $(seq 1 20); do
    octets="10.$((RANDOM % 200 + 40)).$((RANDOM % 250))"
    if docker network create --subnet "$octets.0/24" --gateway "$octets.1" "$run" >/dev/null 2>&1; then
        network=$run
        break
    fi
done
[[ -n $network ]] || fail "could not create a network"
proxy_ip="$octets.10"
app1_ip="$octets.11"
app2_ip="$octets.12"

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
temp_password=$(openssl rand -hex 16)
new_password=$(openssl rand -hex 16)
secrets=("$db_password" "$admin_password" "$mod_password" "$temp_password" "$new_password")
printf 'POSTGRES_USER=fhost\nPOSTGRES_DB=fhost\nPOSTGRES_PASSWORD=%s\n' "$db_password" >"$tmp/db.env"
cat >"$tmp/app.env" <<ENV
DATABASE_URL=postgresql://fhost:$db_password@db:5432/fhost
PUBLIC_BIND=0.0.0.0:8080
ADMIN_BIND=0.0.0.0:8082
PUBLIC_ORIGIN=$public
STORAGE_BACKEND=local
STORAGE_ROOT=/var/lib/0x0/data
STORAGE_SCRATCH=/var/lib/0x0/scratch
MEDIA_SANDBOX_SOCKET=/run/0x0-media/sandbox.sock
ACCESS_PREVIEW_SOCKET=/run/0x0-media/sandbox.sock
ACCESS_STAFF_ORIGIN=$staff_origin
ACCESS_TRUSTED_PROXIES=$proxy_ip/32
ACCESS_UPLOAD_STARTS_PER_HOUR=1000
ACCESS_STATUS_SECONDS=10
ENV

for volume in "$run-data" "$run-ipc"; do
    docker volume create "$volume" >/dev/null
    volumes+=("$volume")
done

start() { # name, then docker run arguments
    local name="$run-$1"
    shift
    containers+=("$name")
    docker run -d --name "$name" --network "$network" "$@" >/dev/null
}
one_shot() { # docker run options, then `--`, then an app command on the fixture database
    local name="$run-once" options=()
    while [[ $1 != -- ]]; do
        options+=("$1")
        shift
    done
    shift
    containers+=("$name")
    docker run --rm -i --name "$name" --network "$network" --env-file "$tmp/app.env" \
        "${options[@]}" "$run" "$@"
}
policy() { # SCAN_VIRUS value
    one_shot -e "SCAN_VIRUS=$1" -e SCAN_NSFW=detect -- policy apply </dev/null >/dev/null
}
sql() {
    docker exec "$run-db" psql -U fhost -d fhost -v ON_ERROR_STOP=1 -qAtc "$1"
}
wait_for() {
    for _ in $(seq 1 120); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    fail "timed out waiting: $1"
}
expect_sql() { # value, query
    local got=""
    for _ in $(seq 1 100); do
        got=$(sql "$2")
        [[ $got == "$1" ]] && return 0
        sleep 0.1
    done
    fail "expected $1, got $got: $2"
}

echo "== start PostgreSQL, the media sandbox, two replicas and the TLS proxy"
start db --network-alias db --env-file "$tmp/db.env" postgres:16-alpine
wait_for docker exec "$run-db" pg_isready -h 127.0.0.1 -U fhost -d fhost
one_shot -- migrate </dev/null >/dev/null
policy off
containers+=("$run-media")
docker run -d --name "$run-media" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 512m --pids-limit 64 \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=128m,uid=10001,gid=10001,mode=0700 \
    -v "$run-ipc:/run/0x0-media" "$run-media" >/dev/null
for app in app1:"$app1_ip" app2:"$app2_ip"; do
    start "${app%:*}" --network-alias "${app%:*}" --ip "${app#*:}" --env-file "$tmp/app.env" \
        -v "$run-data:/var/lib/0x0/data" -v "$run-ipc:/run/0x0-media" \
        --tmpfs /var/lib/0x0/scratch:rw,mode=0700,uid=10001,gid=10001,size=512m \
        "$run" serve
    wait_for docker exec "$run-${app%:*}" curl -fsS http://127.0.0.1:8082/readyz
done
cat >"$tmp/nginx.conf" <<'CONF'
events {}
http {
    access_log off;
    upstream staff { server app1:8082; server app2:8082; }
    upstream public { server app1:8080; server app2:8080; }
    proxy_connect_timeout 2s;
    proxy_read_timeout 660s;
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
start proxy --network-alias proxy --ip "$proxy_ip" \
    -p "127.0.0.1:$staff_port:8443" -p "127.0.0.1:$public_port:8080" \
    -v "$tmp/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$tmp/leaf.pem:/tls/leaf.pem:ro" -v "$tmp/leaf.key:/tls/leaf.key:ro" \
    nginx:stable-alpine
wait_for curl -q -fsS --noproxy '*' "$public/"
status_of() { curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' "$@"; }
expect_status() { [[ $(status_of "${@:2}") == "$1" ]] || fail "expected HTTP $1: ${*:2}"; }

printf '%s\n' "$admin_password" | one_shot -- staff bootstrap --name admin --password-stdin >/dev/null
# The command line client, only for what a colleague does while the interface is open.
cli() { # further input lines, then `--`, then arguments
    local lines=("$admin_password")
    while [[ $1 != -- ]]; do
        lines+=("$1")
        shift
    done
    shift
    printf '%s\n' "${lines[@]}" |
        env -u DATABASE_URL -u DATABASE_URL_FILE STAFF_ENDPOINT="$staff_origin" \
            STAFF_CA_CERT="$tmp/ca.pem" "$bin" staff --login admin --password-stdin "$@" \
            >"$tmp/cli.out" 2>"$tmp/cli.err" || { redact <"$tmp/cli.err" >&2; fail "cli $*"; }
}

echo "== upload generated files"
python3 -I - "$tmp" <<'PY'
import struct, sys, zlib

def png(name, pixel):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + b"".join(bytes(pixel(x, y)) for x in range(96)) for y in range(96))
    with open(f"{sys.argv[1]}/{name}.png", "wb") as out:
        out.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 96, 96, 8, 2, 0, 0, 0))
                  + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))

png("flag-me", lambda x, y: (200, 40, 40) if x < 48 else (40, 40, 200))
png("block-me", lambda x, y: (255, 255, 255) if (x // 12 + y // 12) % 2 else (20, 60, 160))
png("unchecked-me", lambda x, y: (40, 180, 40) if y < 48 else (20, 20, 20))
PY
for name in ban-one ban-two hold-me remove-me purge-me; do
    printf '%s\n' "$name" >"$tmp/$name.txt"
done
# The long link that a short one leads `curl` to.
long_of() { curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$1"; }
upload() { # file name; prints the long public URL
    long_of "$(curl -q -fsS --noproxy '*' -F "file=@$tmp/$1" "$public/")"
}
declare -A url
for file in flag-me.png block-me.png unchecked-me.png ban-one.txt ban-two.txt hold-me.txt \
    remove-me.txt purge-me.txt; do
    url[${file%.*}]=$(upload "$file")
done
# From a replica's own address, so that a network block of that address holds one link only.
url[from-net]=$(docker exec -i "$run-app2" curl -q -fsS --noproxy '*' -H 'Host: 127.0.0.1' \
    -F 'file=@-;filename=from-net.txt' http://proxy:8080/ <<<"from another network")
url[from-net]=$(long_of "${url[from-net]}")
link_id() { local path=${url[$1]##*/}; echo "${path%.*}"; }
digest_where() { echo "digest = (SELECT digest FROM fhost.links WHERE id = '$(link_id "$1")')"; }
content_of() { # file name -> content subject
    sql "SELECT subject_id FROM fhost.payloads WHERE $(digest_where "$1")"
}
# No scorer and no scanner run here: their results are written as they would be.
sql "INSERT INTO fhost.media_scores (digest, model, frame_seconds, max_frames, score, frames, flagged_ms, scored_at)
     SELECT l.digest, repeat('a', 64), p.frame_seconds, p.max_frames, 0.95, 1, '{0}', clock_timestamp()
     FROM fhost.links l, (SELECT * FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1) p
     WHERE l.id = '$(link_id flag-me)'"
sql "INSERT INTO fhost.media_scores (digest, failure, failures, failed_revision)
     SELECT l.digest, 'decoder', 1, p.revision
     FROM fhost.links l, (SELECT revision FROM fhost.nsfw_policies ORDER BY revision DESC LIMIT 1) p
     WHERE l.id = '$(link_id unchecked-me)'"

# ---- the terminal ----------------------------------------------------------------------------

# The pane: terminal settings before and after, stderr (unless the second argument keeps it on
# the terminal) and the exit status in files. The shell
# survives the signals, so that it can report; the program gets their default handling.
cat >"$tmp/pane.sh" <<PANE
trap : HUP INT TERM
unset DATABASE_URL DATABASE_URL_FILE NO_COLOR
export STAFF_ENDPOINT='$staff_origin' STAFF_CA_CERT='$tmp/ca.pem' LC_ALL=C.UTF-8 COLORTERM=truecolor
stty -g >'$tmp/stty.before'
err='$tmp/tui.err'
[ "\$2" != tty ] || err=/dev/tty
sh -c 'echo \$\$ >"\$0"; exec "\$@"' '$tmp/pid' '$bin' staff --login "\$1" tui 2>"\$err"
echo \$? >'$tmp/rc'
stty -g >'$tmp/stty.after' 2>/dev/null
echo "PANE DONE"
# Holds the screen for the checks; a closed terminal has nothing to hold and would leave it behind.
[ -t 0 ] && exec sleep 3600
PANE

expect() { # text that must appear on the screen
    for _ in $(seq 1 300); do
        screen | grep -qF -- "$1" && return 0
        sleep 0.1
    done
    fail "not on screen: $1"
}
expect_re() { # pattern that must appear on the screen
    for _ in $(seq 1 300); do
        screen | grep -qE -- "$1" && return 0
        sleep 0.1
    done
    fail "not on screen: $1"
}
gone() { # text that must leave the screen
    for _ in $(seq 1 300); do
        screen | grep -qF -- "$1" || return 0
        sleep 0.1
    done
    fail "still on screen: $1"
}
k() { T send-keys -t ui "$@"; }
typ() { T send-keys -t ui -l -- "$1"; } # never for secrets
paste() { # text through a tmux buffer, never in argv; extra paste-buffer options
    local text=$1
    shift
    printf '%s' "$text" | T load-buffer -b clip -
    T paste-buffer -d -b clip "$@" -t ui
}
step() { # send a key and wait until the screen has answered; at the end of a list it cannot
    local before
    before=$(screen)
    k "$@"
    for _ in $(seq 1 10); do
        [[ $(screen) == "$before" ]] || return 0
        sleep 0.05
    done
}
esc() { # Escape, then wait for what it closes: a key sent right after would read as Alt+key
    k Escape
    gone "$1"
}
select_row() { # move the list cursor to the row that shows this text
    local before key=Up
    expect "$1"
    for _ in $(seq 1 150); do
        before=$(screen)
        grep -qE "^ ?>\*? .*$1" <<<"$before" && return 0
        # One key at a time: with more on their way, the row seen here is not where Space lands.
        step "$key"
        # An end of the list turns it round; a reload may also have moved the cursor.
        if [[ $(screen) == "$before" ]]; then
            if [[ $key == Up ]]; then key=Down; else key=Up; fi
        fi
    done
    fail "cannot move to the row: $1"
}
pick() { # move a menu cursor to this entry
    for _ in $(seq 1 20); do
        screen | grep -qE "> $1( |│)" && return 0
        step Down
    done
    fail "not in the menu: $1"
}
act() { # action, then the hold deadline for the kinds that ask for one
    k a
    expect "Up/Down move   Enter next   Esc cancel"
    pick "$1"
    k Enter
    case $1 in
    restore | remove_link)
        expect "Select targets for $1"
        k Enter
        ;;
    esac
    expect "Reason for $1"
    k Enter
    case $1 in
    quarantine | set_hold)
        expect "Hold deadline for $1"
        [[ -z ${2:-} ]] || typ "$2"
        k Enter
        ;;
    esac
    expect "Confirm $1"
}
confirm() { # the consent the screen must ask for: y, apply or "apply bulk N"; then the action
    if [[ $1 == y ]]; then
        expect "Press y to apply"
        k y
    else
        expect "Type \"$1\" + Enter to apply"
        typ "$1"
        k Enter
    fi
    expect "Applied $2"
}
sessions() {
    sql "SELECT count(*) FROM fhost.staff_sessions s JOIN fhost.staff_accounts a ON a.id = s.account_id
         WHERE s.revoked_at IS NULL AND s.expires_at > clock_timestamp()
             AND s.auth_revision = a.auth_revision"
}
expect_sessions() {
    for _ in $(seq 1 100); do
        [[ $(sessions) == "$1" ]] && return 0
        sleep 0.1
    done
    fail "expected $1 open sessions, got $(sessions)"
}
start_ui() { # login, password, then `tty` to leave stderr on the terminal
    T kill-session -t ui >/dev/null 2>&1 || true
    rm -f "$tmp"/{rc,pid,stty.before,stty.after,tui.err}
    expect_sessions 0
    T new-session -d -s ui -x 160 -y 50 "bash '$tmp/pane.sh' '$1' '${3:-}'"
    expect "Password:"
    paste "$2"
    k Enter
    expect "[1]Review"
    expect_sessions 1
}
ended() { # expected exit status
    expect "PANE DONE"
    [[ $(<"$tmp/rc") == "$1" ]] || fail "exit status $(<"$tmp/rc"), expected $1"
    [[ -s $tmp/stty.before ]] && cmp -s "$tmp/stty.before" "$tmp/stty.after" ||
        fail "terminal settings were not restored"
    expect_sessions 0
}
goto_link() { # open a file's page through `/`, from any screen
    k /
    expect " / _"
    paste "${url[$1]}" -p
    expect "${url[$1]}"
    k Enter
    expect "Name: $1"
}
menu_account() { # key, on the account named `temp`
    select_row temp
    k "$1"
}
password_fields() { # password; the focus is on the first of two password fields
    paste "$1"
    k Enter
    paste "$1"
    k Enter
}

echo "== sign in as Admin"
start_ui admin "$admin_password"
expect "flag-me.png"
expect "score 0.95"

echo "== accounts: create, list, disable, enable, role, password"
k 6
expect "Accounts"
for account in "mod:$mod_password" "temp:$temp_password"; do
    k n
    expect "Create account"
    typ "${account%%:*}"
    k Enter
    k Enter # role: moderator
    password_fields "${account#*:}"
    gone "Create account"
    gone "Waiting for the server"
    expect "Account created"
    expect_re "${account%%:*} +moderator +enabled"
done
menu_account e
expect "Disable account temp"
k y
expect "Account updated"
expect_sql f "SELECT enabled FROM fhost.staff_accounts WHERE name = 'temp'"
expect_re "temp +moderator +DISABLED"
menu_account e
expect "Enable account temp"
k y
expect_sql t "SELECT enabled FROM fhost.staff_accounts WHERE name = 'temp'"
expect_re "temp +moderator +enabled"
menu_account o
expect "Change role of temp from moderator to admin"
k y
expect_sql admin "SELECT role FROM fhost.staff_accounts WHERE name = 'temp'"
expect_re "temp +admin +enabled"
old_hash=$(sql "SELECT md5(password_hash) FROM fhost.staff_accounts WHERE name = 'temp'")
menu_account p
expect "Reset password"
password_fields "$new_password"
expect "Set a new password for temp"
k y
gone "Set a new password for temp"
gone "Waiting for the server"
expect "Account updated"
[[ $(sql "SELECT md5(password_hash) FROM fhost.staff_accounts WHERE name = 'temp'") != "$old_hash" ]] ||
    fail "the password did not change"

echo "== tokens: issue, list, revoke"
k 7
expect "Service tokens"
k n
expect "Issue token"
typ ci
secret_on_screen=yes
k Enter
expect "This token is shown only once"
esc "Esc or Enter to close"
expect "Close? It cannot be shown again"
k y
gone "This token is shown only once"
secret_on_screen=""
expect "active"
k d
expect "Revoke token ci"
k y
expect "REVOKED"
expect_sql 1 "SELECT count(*) FROM fhost.api_tokens WHERE revoked_at IS NOT NULL"

echo "== a paste is text, never keys"
k 1
expect "flag-me.png"
paste "qa3/r" -p
k "?"
expect "Esc      Back / close"
esc "Esc      Back / close"
expect "[1]Review"
screen | grep -qF "Action (" && fail "a pasted letter opened an action"
screen | grep -qF "PANE DONE" && fail "a pasted letter quit the program"

echo "== find by link, inspect, preview, quarantine, restore"
goto_link block-me
expect "Type: "
expect "uploader: "
k v
expect "1/1  0 ms  384x384"
screen | grep -qE '▀|▄|█' || fail "no picture was drawn"
act quarantine
expect "Affected links: 1"
esc "Confirm quarantine" # a preview alone changes nothing
expect_status 200 "${url[block-me]}"
act quarantine
confirm y quarantine
expect_status 451 "${url[block-me]}"
expect "Restrictions:"

echo "== a blocked picture can still be previewed, and stays blocked"
audits="SELECT count(*) FROM fhost.staff_audit WHERE action = 'content_preview'"
before=$(sql "$audits")
k r
expect "Restrictions:"
expect "file quarantined" # its history
k v
expect "1/1  0 ms  384x384"
screen | grep -qE '▀|▄|█' || fail "no picture of the blocked file"
expect_sql "$((before + 1))" "$audits"
expect_status 451 "${url[block-me]}"
k Escape
expect "Flagged"
k Tab
k Tab
k r
expect "blocked: quarantine (manual)"
select_row block-me.png
k Enter
expect "Name: block-me.png"
expect "Restrictions:"
act restore
confirm y restore
expect_status 200 "${url[block-me]}"

echo "== hold, release, remove a link"
goto_link hold-me
act set_hold 1h
confirm apply set_hold
expect "Hold until:"
expect_sql 1 "SELECT count(*) FROM fhost.generations WHERE hold_until > clock_timestamp()"
act release_hold
confirm apply release_hold
expect_sql 0 "SELECT count(*) FROM fhost.generations WHERE hold_until > clock_timestamp()"
goto_link remove-me
expect "Links:"
act remove_link
confirm y remove_link
expect_status 451 "${url[remove-me]}"

echo "== allow a flagged file, review an unchecked one"
k Escape
k 1
# The Review tab is still Blocked: go round to Flagged.
k Tab
select_row flag-me.png
act allow
confirm y allow
expect_sql 1 "SELECT count(*) FROM fhost.media_scores WHERE allowed_at IS NOT NULL"
gone "flag-me.png"
k Tab
select_row unchecked-me.png
expect "not checked: nsfw decoder"
act review
confirm y review
expect_sql 1 "SELECT count(*) FROM fhost.reviews"
gone "unchecked-me.png"
expect_status 200 "${url[unchecked-me]}"

echo "== ban two files at once"
k 2
expect "Files (newest stored first)"
select_row ban-one.txt
k Space
expect "[1 selected]"
select_row ban-two.txt
k Space
expect "[2 selected]"
act ban
expect "Targets: 2"
confirm "apply bulk 2" ban
expect_status 451 "${url[ban-one]}"
expect_status 451 "${url[ban-two]}"
expect_status 451 -F "file=@$tmp/ban-one.txt" "$public/"

echo "== networks: block, list, links, act on them, unblock"
goto_link from-net
expect "uploader: $app2_ip"
k b
expect "Block a network"
expect "$app2_ip"
esc "Block a network"
k 3
expect "Blocked networks"
k n
expect "Block a network"
paste "$app2_ip/32" -p
k Enter
k Enter # the first reason
typ 600
k Enter
expect "Network blocked"
expect "$app2_ip/32"
k Enter
expect "Links uploaded from $app2_ip/32"
expect "from-net.txt"
k a
expect "Action on links from"
pick quarantine
k Enter
expect "Reason for quarantine"
k Enter
expect "Hold deadline for quarantine"
k Enter
expect "Affected links: 1"
# A network selection always asks for bulk consent.
confirm "apply bulk 1" quarantine
expect_status 451 "${url[from-net]}"
esc "Links uploaded from"
expect "Blocked networks"
k d
expect "Remove the block on $app2_ip/32"
k y
expect "Block removed"
expect_sql 0 "SELECT count(*) FROM fhost.network_bans
              WHERE expires_at IS NULL OR expires_at > clock_timestamp()"

echo "== purge, its status and a retry"
goto_link purge-me
act purge
confirm apply purge
expect_status 451 "${url[purge-me]}"
expect "Purge: pending"
k p
expect "Retry the purge"
k y
expect "Purge: pending"
gone "Retry the purge"

echo "== recheck a malware block with no stored copy"
refused=$(openssl rand -hex 32)
sql "INSERT INTO fhost.payloads (digest, blocked) VALUES ('\\x$refused', true);
     INSERT INTO fhost.restrictions (id, scope, source, kind, digest, reason, created_by_kind)
     VALUES (gen_random_uuid(), 'digest', 'scanner', 'malware', '\\x$refused', 'malware', 'system');
     INSERT INTO fhost.scans (digest, infected_at, detection)
     VALUES ('\\x$refused', clock_timestamp(), 'Test.Fixture')"
subject=$(sql "SELECT subject_id FROM fhost.payloads WHERE digest = '\\x$refused'")
policy required
k Escape
k 1
# The Review tab is still Not checked: the next one is Blocked.
k Tab
k r
select_row "$subject"
screen | grep -E "^ ?> " | grep -qF "blocked: malware" || fail "not listed as blocked for malware"
k Enter
expect "Stored: no"
act recheck
confirm apply recheck
expect_sql 0 "SELECT count(*) FROM fhost.restrictions WHERE kind = 'malware' AND lifted_at IS NULL"
policy off

echo "== audit, status, help, quit"
k 4
expect "[4]Audit"
expect "malware block forgotten"
expect "file purged"
expect "preview looked at"
k NPage
k 5
expect "[5]Status"
pkg_version=$(python3 -I -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
expect "server version $pkg_version"
k "?"
expect "Esc      Back / close"
esc "Esc      Back / close"
k q
ended 0

echo "== an account disabled while a confirmation is open"
start_ui mod "$mod_password"
screen | grep -qF "Accounts" && fail "a moderator sees the admin screens"
k 2
select_row hold-me.txt
act quarantine
restrictions="SELECT count(*) FROM fhost.restrictions"
before=$(sql "$restrictions")
mod_id=$(sql "SELECT id FROM fhost.staff_accounts WHERE name = 'mod'")
cli -- account update "$mod_id" --enabled false
k y
expect "Session expired"
screen | grep -qE 'hold-me|Confirm quarantine' && fail "file data stayed on the screen"
[[ $(sql "$restrictions") == "$before" ]] || fail "a disabled account applied an action"
expect_status 200 "${url[hold-me]}"
paste "$mod_password" -p # bracketed, as a password manager's paste
k Enter
# Refused while disabled: the dialog stays, with the refusal in it.
expect "Authentication failed"
expect_sessions 0
cli -- account update "$mod_id" --enabled true
paste "$mod_password" -p
k Enter
gone "Session expired"
expect "hold-me.txt"
screen | grep -qF "Confirm quarantine" && fail "signing in resumed the action"
[[ $(sql "$restrictions") == "$before" ]] || fail "signing in applied the action"
expect_sessions 1
k C-c
ended 0

echo "== SIGTERM"
start_ui admin "$admin_password"
expect "[1]Review"
kill -TERM "$(<"$tmp/pid")"
ended 143

echo "== a closed terminal"
# The program here does not lead its session, so no SIGHUP reaches it: it has to notice by itself.
start_ui admin "$admin_password"
pid=$(<"$tmp/pid")
T kill-session -t ui
for _ in $(seq 1 100); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.1
done
kill -0 "$pid" 2>/dev/null && { kill -9 "$pid"; fail "the program survived its terminal"; }
expect_sessions 0

echo "== a closed terminal that also held stderr"
# As after a dropped SSH connection: nothing can be written any more, and the session still ends.
start_ui admin "$admin_password" tty
T kill-session -t ui
wait_for test -s "$tmp/rc"
[[ $(<"$tmp/rc") == 129 ]] || fail "exit status $(<"$tmp/rc"), expected 129"
expect_sessions 0

echo "== Ctrl-C while a change is in flight"
sql "UPDATE fhost.media_scores SET allowed_at = NULL WHERE $(digest_where flag-me)"
start_ui admin "$admin_password"
select_row flag-me.png
act allow
expect "Press y to apply"
# `allow` reads the restrictions before it locks the session, so it waits here, unanswered, and
# signing out is not in its way.
exec {lock}> >(exec docker exec -i "$run-db" psql -U fhost -d fhost -q >/dev/null 2>&1)
echo 'BEGIN; LOCK TABLE fhost.restrictions IN ACCESS EXCLUSIVE MODE;' >&"$lock"
locks="SELECT count(*) FROM pg_locks WHERE relation = 'fhost.restrictions'::regclass"
expect_sql 1 "$locks AND granted AND mode = 'AccessExclusiveLock'"
k y
expect_sql 1 "$locks AND NOT granted"
k C-c
ended 1
grep -qF "Unknown result: the allow action." "$tmp/tui.err" || fail "quitting did not report the change"
grep -qF "Check the audit log before trying again." "$tmp/tui.err" || fail "no advice after quitting"
echo 'ROLLBACK;' >&"$lock"
exec {lock}>&-

echo "== one server stopped"
start_ui admin "$admin_password"
expect "[1]Review"
docker stop "$run-app1" >/dev/null
goto_link hold-me
act set_hold 1h
confirm apply set_hold
expect "Hold until:"
k q
ended 0
start_ui admin "$admin_password" # signing in works too
k q
ended 0

echo "ALL TERMINAL INTERFACE CONTRACT CHECKS PASSED"
