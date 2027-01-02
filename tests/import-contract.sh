#!/usr/bin/env bash
# Import contract: an old 0x0-dockerized database and its files, synthetic, exported with the
# command of the README, then imported by the real program next to a running server, with local
# and private S3 storage. One import is killed while it stages a file, which a
# trigger in its database holds there.
# Everything it creates is uniquely named and removed on exit.
set +x
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
# shellcheck source=tests/s3-fixture.sh
source tests/s3-fixture.sh

usage() { echo 'usage: bash tests/import-contract.sh [--backend local|s3]' >&2; exit 2; }
backends=()
while [[ $# -gt 0 ]]; do
    [[ $1 == --backend && $# -ge 2 && ($2 == local || $2 == s3) ]] || usage
    backends+=("$2")
    shift 2
done
[[ ${#backends[@]} -gt 0 ]] || backends=(local s3)

: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL 16 URL}"
tools=(curl psql python3 openssl cmp)
[[ " ${backends[*]} " != *" s3 "* ]] || tools+=(docker)
for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool missing: $tool" >&2; exit 1; }
done

fail() { echo "FAIL: $*" >&2; exit 1; }

# The export is run as the README has it, but on this host instead of in the old container.
export_command=$(awk '
    $0 == "<!-- export:begin -->" { inside = 1; found++; next }
    $0 == "<!-- export:end -->" { inside = 0 }
    inside && !/^```/
    END { exit found != 1 }
' README.md) || fail "README.md needs exactly one export block"
[[ $(grep -c '^docker exec postgres ' <<<"$export_command") == 1 ]] ||
    fail "the export of README.md needs exactly one 'docker exec postgres' line"
export_command=$(sed 's/^docker exec postgres //' <<<"$export_command")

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

# The old server's database and files, and what the new server has to make of them.
# `main DIR MARKER` for the whole import, `large DIR MARKER` for the interrupted one.
cat >"$tmp/fixture.py" <<'PY'
import hashlib, json, math, os, pathlib, sys, time, unicodedata

kind, out, marker = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
MIB, DAY = 1 << 20, 86_400_000
SOURCE_MAX = (64 if kind == "main" else 1024) * MIB
ADDRESS = "198.51.100.23"
now = int(time.time() * 1000)
up, plain = out / "data" / "up", out / "plain"
up.mkdir(parents=True)
plain.mkdir()
rows, expect = [], {"live": [], "moved": [], "blocked": [], "gone": [], "problems": [], "exclude": []}


def link(tag):
    return hashlib.sha256(f"link {tag}".encode()).hexdigest()


def content(tag, size=None):
    data = f"synthetic content of {tag} {marker}\n".encode()
    if size:
        data = (data * (size // len(data) + 1))[:size]
    (plain / tag).write_bytes(data)
    return data


def store(data, age=1.0, stored=None):
    """A file of `up/`, named by the digest of `data`, last changed `age` days ago."""
    digest = hashlib.sha256(data).hexdigest()
    (up / digest).write_bytes(data if stored is None else stored)
    modified = now - int(age * DAY) // 1000 * 1000 + 123
    os.utime(up / digest, ns=(modified * 1_000_000,) * 2)
    return digest, modified


def row(tag, digest, ext=".txt", token=None, removed=False, name=...):
    if name is ...:
        name = f"{marker}-{tag}{ext}"
    rows.append((len(rows) + 1, digest, token, link(tag), ext, removed, name))
    return len(rows)


def expires(size, modified):
    # cleanup.py of the old server
    days = 30 - 335 * (size / SOURCE_MAX - 1) ** 3
    return modified + math.ceil(days) * DAY


def live(tag, data, modified, ext=".txt", name=None):
    name = f"{marker}-{tag}{ext}" if name is None else name
    expect["live"].append({"id": link(tag), "path": link(tag) + ext, "file": tag,
                           "name": name, "expires": expires(len(data), modified)})


def moved(addresses, target, ext=".txt"):
    expect["moved"] += [[a + ext, link(target) + ext] for a in addresses]


def problem(tag, reason, ext=".txt"):
    expect["problems"].append(f"{link(tag)}{ext}: {reason}")
    expect["exclude"].append(link(tag) + ext)


if kind == "large":
    for tag, size in (("first", None), ("large", 16 * MIB), ("last", None)):
        data = content(tag, size)
        digest, modified = store(data)
        row(tag, digest, ".bin")
        live(tag, data, modified, ".bin")
else:
    # Several rows of one link; the name is that of the row without a token.
    a = content("a")
    digest_a, modified = store(a)
    row("a", digest_a, token="tokenAAAAAA1", name=f"{marker}-other.txt")
    row("a", digest_a)
    row("a", digest_a, token="tokenAAAAAA2")
    live("a", a, modified)
    moved(["tokenAAAAAA1", "tokenAAAAAA2"], "a")
    # Without such a row, that of the lowest id. Expiry depends on the size.
    b = content("b", MIB)
    digest, modified = store(b, age=30)
    row("b", digest, ".bin", token="tokenBBBBBB1")
    row("b", digest, ".bin", token="tokenBBBBBB2", name=f"{marker}-other.bin")
    live("b", b, modified, ".bin")
    moved(["tokenBBBBBB1", "tokenBBBBBB2"], "b", ".bin")
    # No name at all.
    c = content("c", 3 * MIB)
    digest, modified = store(c, age=100)
    row("c", digest, ".bin", name=None)
    live("c", c, modified, ".bin", link("c") + ".bin")
    # Odd extensions; a decomposed name, with what CSV has to quote.
    d = content("d", 4 * MIB)
    digest, modified = store(d, age=200)
    name = f'{marker}-re\u0301sume\u0301, "x".ab_cde-f'
    row("d", digest, ".ab_cde-f", name=name)
    live("d", d, modified, ".ab_cde-f", unicodedata.normalize("NFC", name))
    e = content("e")
    digest, modified = store(e)
    row("e", digest, "._abcdefg")
    live("e", e, modified, "._abcdefg")
    # The same bytes under another name: a link of its own.
    (plain / "q").write_bytes(a)
    row("q", digest_a)
    live("q", a, store(a)[1])
    # The same bytes under the same name as `a`: another address of it.
    row("f", digest_a, token="tokenFFFFFF1", name=f"{marker}-a.txt")
    moved([link("f"), "tokenFFFFFF1"], "a")
    # One hour before and after the old server would remove it.
    p = content("p")
    digest, modified = store(p, age=365 - 1 / 24)
    row("p", digest)
    live("p", p, modified)
    digest, _ = store(content("o"), age=365 + 1 / 24)
    row("o", digest)
    expect["gone"].append(link("o") + ".txt")
    # Uploaded to the new server before the import.
    g = content("g")
    digest, _ = store(g)
    row("g", digest)
    row("g", digest, token="tokenGGGGGG1")
    expect["uploaded"] = {"file": "g", "name": f"{marker}-g.txt",
                          "addresses": [link("g") + ".txt", "tokenGGGGGG1.txt"]}
    # Expired, and expired only because of its size, which is over the limit of the import.
    digest, _ = store(content("h"), age=400)
    row("h", digest, token="tokenHHHHHH1")
    expect["gone"] += [link("h") + ".txt", "tokenHHHHHH1.txt"]
    digest, _ = store(content("i", 6 * MIB), age=300)
    row("i", digest, ".bin")
    expect["gone"].append(link("i") + ".bin")
    # Blocked: with bytes (and one row of two removed), without bytes, without a name, a .jar.
    j = content("j")
    digest_j, _ = store(j)
    row("j", digest_j, removed=True)
    row("j", digest_j, token="tokenJJJJJJ1")
    row("k", hashlib.sha256(content("k")).hexdigest(), removed=True)
    digest, _ = store(content("l"))
    row("l", digest, removed=True, name=None)
    digest, _ = store(content("m"))
    row("m", digest, ".jar", removed=True)
    # A live link with the file and name of a blocked one opens nothing.
    row("n", digest_j, name=f"{marker}-j.txt")
    expect["blocked"] = [link(t) + ".txt" for t in ("j", "k", "l", "n")]
    expect["blocked"] += [link("m") + ".jar", "tokenJJJJJJ1.txt"]
    expect["refused_upload"] = {"file": "j", "name": f"{marker}-j.txt"}

    # Problems.
    row("missing", hashlib.sha256(content("missing")).hexdigest())
    problem("missing", "file missing")
    data = content("changed")
    digest, _ = store(data, stored=data.upper())
    row("changed", digest)
    problem("changed", "file does not match its digest")
    digest, _ = store(content("empty"), stored=b"")
    row("empty", digest)
    problem("empty", "file empty")
    digest, _ = store(content("big", 6 * MIB))
    row("big", digest, ".bin")
    problem("big", "file over the size limit", ".bin")
    digest, _ = store(content("symlink"))
    (up / digest).unlink()
    (up / digest).symlink_to(plain / "symlink")
    row("symlink", digest)
    problem("symlink", "not a regular file")
    digest, _ = store(content("jar"))
    row("jar", digest, ".jar")
    problem("jar", "prohibited file type", ".jar")
    first, _ = store(content("two"))
    second, _ = store(content("two-other"))
    row("two", first, token="tokenTWO0001")
    row("two", second, token="tokenTWO0002")
    problem("two", "one link with two digests")
    digest, _ = store(content("ext"))
    row("ext", digest, ".txt", token="tokenEXT0001")
    row("ext", digest, ".md", token="tokenEXT0002")
    problem("ext", "one link with two extensions", ".txt")
    problem("ext", "one link with two extensions", ".md")
    for tag, value, token, removed, reason in (
        ("unreadable", "not-a-digest", None, False, "malformed digest"),
        ("lost", "0" * 64, "bad token", True, "malformed token"),
    ):
        number = row(tag, value, token=token, removed=removed)
        expect["problems"].append(f"row:{number}: {reason}")
        expect["exclude"].append(f"row:{number}")
        if removed:
            expect["lost"] = f"row:{number}"
    expect["gone"] += [link(t) + ".txt" for t in ("missing", "changed", "symlink", "two")]

    # What no row names, and the old server's own directory.
    store(content("orphan"))
    (up / ".csv-index").mkdir()
    (up / ".csv-index" / "index").write_bytes(b"x")


def sql(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    return "'" + str(value).replace("'", "''") + "'"


# The tables of revision b2c3d4e5f6a7 that the export reads.
with open(out / "old.sql", "w", encoding="utf-8") as f:
    f.write("""CREATE TABLE alembic_version (version_num varchar(32) PRIMARY KEY);
CREATE TABLE file (id serial PRIMARY KEY, sha256 varchar, token varchar(32) UNIQUE,
    link varchar(64) NOT NULL, ext text, mime text, addr text, removed boolean,
    nsfw_score float, original_name text);
CREATE UNIQUE INDEX uq_file_link ON file (link) WHERE token IS NULL;
INSERT INTO alembic_version VALUES ('b2c3d4e5f6a7');
""")
    for number, digest, token, address, ext, removed, name in rows:
        values = (number, digest, token, address, ext, removed, name, ADDRESS)
        f.write("INSERT INTO file (id, sha256, token, link, ext, removed, original_name, addr) "
                f"VALUES ({', '.join(map(sql, values))});\n")
expect["max_mib"] = SOURCE_MAX // MIB
expect["address"] = ADDRESS
(out / "expect.json").write_text(json.dumps(expect))
PY

# What every address answers. Arguments: expect.json, port, plain files, and the expiries in the
# database as `id|milliseconds` lines.
cat >"$tmp/verify.py" <<'PY'
import http.client, json, pathlib, sys
from urllib.parse import unquote

expect = json.load(open(sys.argv[1]))
port, plain = int(sys.argv[2]), pathlib.Path(sys.argv[3])
expiry = dict(line.rsplit("|", 1) for line in open(sys.argv[4]).read().splitlines())


def get(path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    connection.request("GET", path)
    response = connection.getresponse()
    return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()


def status(path, wanted):
    got = get(path)[0]
    assert got == wanted, f"{path} answered {got}, expected {wanted}"


def download(path, file, name):
    code, headers, body = get("/download/" + path)
    assert code == 200, f"/download/{path} answered {code}"
    assert body == (plain / file).read_bytes(), f"/download/{path} returned other bytes"
    disposition = headers["content-disposition"]
    got = unquote(disposition.split("filename*=UTF-8''", 1)[1])
    assert got == name, f"{path} is named {got!r}, expected {name!r}"


for link in expect["live"]:
    download(link["path"], link["file"], link["name"])
    got = expiry.get(link["id"])
    assert got == str(link["expires"]), f"{link['path']} expires {got}, expected {link['expires']}"
moved = list(expect["moved"])
if "uploaded" in expect:
    there = expect["uploaded"]
    download(there["path"], there["file"], there["name"])
    moved += [[address, there["path"]] for address in there["addresses"]]
for old, new in moved:
    for prefix, query in (("/", ""), ("/download/", ""), ("/raw/", "?x=1")):
        code, headers, _ = get(prefix + old + query)
        got = (code, headers.get("location"))
        assert got == (301, prefix + new + query), f"{prefix}{old} answered {got}"
for path in expect["blocked"]:
    for prefix in ("/", "/download/", "/raw/"):
        status(prefix + path, 451)
for path in expect["gone"]:
    status("/download/" + path, 404)
PY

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
old_contents() {
    psql -q -d "$old" -v ON_ERROR_STOP=1 -Atc 'SELECT * FROM file ORDER BY id' \
        -c 'SELECT * FROM alembic_version'
}
wait_for() { # description, then a command that must succeed within 60 s
    local what=$1
    shift
    for _ in $(seq 1 1200); do
        "$@" >/dev/null 2>&1 && return 0
        sleep 0.05
    done
    fail "timed out waiting: $what"
}
is() { [[ $(sql "$1") == "$2" ]]; } # query, expected
spawn() { # name, extra environment (from the `extra` array), then 0x0 arguments
    local name=$1
    shift
    env -i "PATH=$PATH" "DATABASE_URL_FILE=$dir/url-$name" "${extra[@]}" "$bin" "$@" \
        >"$dir/$name.log" 2>&1 &
    pids[$name]=$!
}
stop_clean() { # name: SIGTERM must end it with exit 0
    local rc=0
    kill -TERM "${pids[$1]}"
    wait "${pids[$1]}" || rc=$?
    unset "pids[$1]"
    [[ $rc -eq 0 ]] || fail "$1 exited $rc on SIGTERM"
}

new_db() { # prefix; sets `name` to a database that is dropped on exit
    name="${1}_$(openssl rand -hex 8)"
    psql -q -d "$admin_db" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$name\""
    dbs+=("$name")
}

# Old and new database, export, storage and a running server, for the fixture `main` or `large`.
prepare() {
    dir="$tmp/$backend/$1"
    mkdir -p -m 0700 "$dir" "$dir/data" "$dir/scratch" "$dir/import-scratch"
    python3 -I "$tmp/fixture.py" "$1" "$dir/export" "$marker"

    new_db zero_import_old
    old=$name
    psql -q -d "$old" -v ON_ERROR_STOP=1 -f "$dir/export/old.sql" >/dev/null
    old_contents >"$dir/old.before"
    (cd "$dir/export" && POSTGRES_USER=$PGUSER POSTGRES_DB=$old bash -euc "$export_command")
    rows="$dir/export/files.csv"
    files="$dir/export/up"
    [[ -s $rows && -d $files ]] || fail "the export of README.md made no files.csv and up/"
    ! grep -qF "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' \
        "$dir/export/expect.json")" "$rows" || fail "files.csv holds an uploader address"

    new_db zero_import
    db=$name
    local process
    for process in migrate server import worker status; do
        (umask 077 && python3 -c '
import os, sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["DATABASE_URL"])
query = "&".join(filter(None, [u.query, "application_name=" + sys.argv[2]]))
print(urlunsplit((u.scheme, u.netloc, "/" + sys.argv[1], query, "")))
' "$db" "$process" >"$dir/url-$process")
    done

    storage=("STORAGE_BACKEND=$backend")
    if [[ $backend == local ]]; then
        storage+=("STORAGE_ROOT=$dir/data")
    else
        s3_fixture_start import-contract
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
    server_env=("${storage[@]}" "STORAGE_SCRATCH=$dir/scratch" "PUBLIC_BIND=127.0.0.1:$pub"
        "ADMIN_BIND=127.0.0.1:$adm" "PUBLIC_ORIGIN=$origin")
    extra=("${server_env[@]}")
    spawn server serve
    wait_for "server ready" curl -q -fsS --noproxy '*' "http://127.0.0.1:$adm/readyz"
    wait_for "the storage marker" is "SELECT count(*) FROM fhost.storage_marker" 1
}

max_mib() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["max_mib"])' "$dir/export/expect.json"; }

# import EXPECTED_STATUS [arguments]; the report is in $dir/report, messages in $dir/import.log
import() {
    local wanted=$1 rc=0
    shift
    extra=("${storage[@]}" "STORAGE_SCRATCH=$dir/import-scratch" "PUBLIC_ORIGIN=$origin"
        "PUBLIC_MAX_BYTES=$limit")
    env -i "PATH=$PATH" "DATABASE_URL_FILE=$dir/url-import" "${extra[@]}" "$bin" import \
        --rows "$rows" --files "$files" --source-max-mib "$(max_mib)" "$@" \
        >"$dir/report" 2>"$dir/import.log" || rc=$?
    cat "$dir/report" "$dir/import.log" >>"$dir/reports"
    [[ $rc -eq $wanted ]] ||
        { cat "$dir/report" "$dir/import.log" >&2; fail "import $* exited $rc, expected $wanted"; }
}
reported() { # lines that the report must hold exactly
    local line
    for line in "$@"; do
        grep -qxF "$line" "$dir/report" || { cat "$dir/report" >&2; fail "the report lacks: $line"; }
    done
}

objects() {
    if [[ $backend == local ]]; then
        (cd "$dir/data" && find . -type f -printf '%p %s\n' | sort)
    else
        s3_fixture_signed --fail "$STORAGE_S3_ENDPOINT/$STORAGE_S3_BUCKET?list-type=2" >"$dir/list" ||
            fail "could not list the bucket"
        { grep -o '<Key>[^<]*' "$dir/list" || true; } | sort
    fi
}
# Everything an import may write.
state() {
    local table
    for table in links link_aliases payloads generations generation_facts restrictions scans \
        media_scores jobs staff_audit; do
        echo "== $table"
        # set -e is off inside $(state): a failed query must not leave two equal snapshots.
        sql "SELECT t::text FROM fhost.$table t ORDER BY 1" || fail "could not read $table"
    done
    echo "== objects"
    objects
}

verify() {
    sql "SELECT id || '|' || (extract(epoch FROM expires_at) * 1000)::bigint FROM fhost.links
         WHERE expires_at IS NOT NULL" >"$dir/expiry"
    python3 -I "$tmp/verify.py" "$dir/export/expect.json" "$pub" "$dir/export/plain" "$dir/expiry" ||
        fail "an imported link does not answer as on the old server"
}

finish() { # the old database is as it was, and no report or log names a file or an address
    old_contents >"$dir/old.after"
    cmp -s "$dir/old.before" "$dir/old.after" || fail "the old database changed"
    stop_clean server
    ! grep -qF -e "$marker" -e 198.51.100.23 -e 'postgres://' -e 'postgresql://' \
        "$dir/reports" "$dir/server.log" || fail "a report or log holds a file name, address or credential"
    s3_fixture_stop
}

main_import() {
    echo "== $backend: export and dry run"
    prepare main
    limit=$((5 * 1024 * 1024))

    # The same content as `g` of the old server, uploaded to the new one first.
    local url
    url=$(curl -q -fsS --noproxy '*' \
        -F "file=@$dir/export/plain/g;filename=$marker-g.txt" "$origin/")
    # The long link that it leads to.
    url=$(curl -q -fsS --noproxy '*' -o /dev/null -w '%{redirect_url}' "$url")
    python3 -I - "$dir/export/expect.json" "${url#"$origin/"}" <<'PY'
import json, sys
expect = json.load(open(sys.argv[1]))
expect["uploaded"]["path"] = sys.argv[2]
json.dump(expect, open(sys.argv[1], "w"))
PY
    local uploaded=${url#"$origin/"}
    local uploaded_expiry
    uploaded_expiry=$(sql "SELECT expires_at FROM fhost.links WHERE id = '${uploaded%.*}'")
    [[ -n $uploaded_expiry ]] || fail "the uploaded link has no expiry"

    local before
    before=$(state)

    # An export of another revision is refused.
    sed 's/b2c3d4e5f6a7/a1b2c3d4e5f6/' "$rows" >"$dir/other.csv"
    rows="$dir/other.csv" import 1
    grep -qxF 'import: the export is from another schema revision' "$dir/import.log" ||
        fail "a wrong revision was not named"

    local excluded=() named
    python3 -I - "$dir/export/expect.json" "$dir/problems.expected" "$dir/excluded" <<'PY'
import json, sys
expect = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write("".join(line + "\n" for line in sorted(expect["problems"])))
open(sys.argv[3], "w").write("".join(line + "\n" for line in expect["exclude"]))
PY
    while read -r named; do
        excluded+=(--exclude "$named")
    done <"$dir/excluded"

    import 1
    sed -n '/^problems:$/,/^$/p' "$dir/report" | sed '1d;/^$/d' | LC_ALL=C sort >"$dir/problems.got"
    diff "$dir/problems.expected" "$dir/problems.got" || fail "the dry run found other problems"
    [[ $(state) == "$before" ]] || fail "a dry run wrote something"

    echo "== $backend: --apply with problems, then without them"
    import 1 --apply
    grep -qxF 'import: fix or exclude the problems; nothing was written' "$dir/import.log" ||
        fail "--apply did not say why it stopped"
    [[ $(state) == "$before" ]] || fail "--apply with a problem wrote something"

    import 0 "${excluded[@]}"
    # to import: a b c d e g p q; blocked: j k l m, of which l and the .jar have no name
    reported "to import: 8" "expired: 3" "blocked: 4" "blocked with unknown name: 2" \
        "excluded: $((${#excluded[@]} / 2))" "files without a row: 1"
    local lost
    lost=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lost"])' "$dir/export/expect.json")
    [[ -n $lost ]] || fail "the fixture names no lost block"
    grep -qxF "$lost" "$dir/report" || fail "the lost block is not named"
    [[ $(state) == "$before" ]] || fail "a dry run with --exclude wrote something"

    import 0 --apply "${excluded[@]}"
    reported "imported: 7" "led to a link that had the file: 1" "blocks written: 4" "refused by checks: 0" "could not be checked: 0"
    verify
    [[ $(sql "SELECT expires_at FROM fhost.links WHERE id = '${uploaded%.*}'") == "$uploaded_expiry" ]] ||
        fail "the import changed the expiry of a link that was here"
    # An upload of blocked bytes under the same name is refused, as on the old server.
    [[ $(curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' \
        -F "file=@$dir/export/plain/j;filename=$marker-j.txt" "$origin/") == 451 ]] ||
        fail "a blocked file could be uploaded again"

    echo "== $backend: a second run"
    before=$(state)
    import 0 --apply "${excluded[@]}"
    reported "to import: 0" "imported: 0" "blocks written: 0" "addresses added to links here: 0"
    [[ $(state) == "$before" ]] || fail "a second run changed something"
    verify
    finish
}

interrupted_import() {
    echo "== $backend: killed while a large file is staged"
    prepare large
    limit=$((512 * 1024 * 1024))
    local unfinished="SELECT count(*) FROM fhost.generations WHERE state IN ('pending', 'verified', 'deleting')"
    local large_id
    large_id=$(python3 -c 'import hashlib; print(hashlib.sha256(b"link large").hexdigest())')
    # The import stops where the large file, stored and read back, is about to be marked staged.
    sql "CREATE FUNCTION fhost.hold() RETURNS trigger LANGUAGE plpgsql
            AS 'BEGIN PERFORM pg_sleep(600); RETURN NEW; END';
         CREATE TRIGGER hold BEFORE UPDATE ON fhost.generations FOR EACH ROW
            WHEN (NEW.state = 'verified' AND NEW.size = $((16 * 1024 * 1024)))
            EXECUTE FUNCTION fhost.hold()" >/dev/null
    local sessions="SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND application_name = 'import'"

    extra=("${storage[@]}" "STORAGE_SCRATCH=$dir/import-scratch" "PUBLIC_ORIGIN=$origin"
        "PUBLIC_MAX_BYTES=$limit")
    spawn import import --rows "$rows" --files "$files" --source-max-mib "$(max_mib)" --apply
    local tries=0
    until is "$sessions AND wait_event = 'PgSleep'" 1; do
        kill -0 "${pids[import]}" 2>/dev/null && ((++tries < 1200)) ||
            { cat "$dir/import.log" >&2; fail "the import did not reach the large file's staging"; }
        sleep 0.05
    done
    kill -KILL "${pids[import]}"
    local rc=0
    wait "${pids[import]}" 2>/dev/null || rc=$?
    unset "pids[import]"
    [[ $rc -eq 137 ]] || fail "the import ended before it was killed"
    mv "$dir/import.log" "$dir/killed.log"
    cat "$dir/killed.log" >>"$dir/reports"
    # Its database session still sleeps: end it, so that the held update never happens.
    sql "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datname = current_database() AND application_name = 'import'" >/dev/null
    wait_for "the killed import's sessions to end" is "$sessions" 0
    sql "DROP TRIGGER hold ON fhost.generations" >/dev/null
    is "$unfinished AND state = 'pending'" 1 || fail "the large file was not being staged"
    is "SELECT count(*) FROM fhost.links" 1 || fail "the file before the large one is not there"
    local prefix
    for prefix in / /download/ /raw/; do
        [[ $(curl -q -s --noproxy '*' -o /dev/null -w '%{http_code}' "$origin$prefix$large_id.bin") == 404 ]] ||
            fail "the interrupted copy answers"
    done

    import 0 --apply
    reported "to import: 2" "already there: 1" "imported: 2"
    verify

    echo "== $backend: cleanup"
    # The marker, three payloads and what the killed import left.
    [[ $(objects | wc -l) -eq 5 ]] || fail "the killed import left no bytes"
    is "$unfinished" 1 || fail "the interrupted copy is not kept until its lease runs out"
    sql "UPDATE fhost.generations SET lease_until = clock_timestamp() WHERE state <> 'present'" >/dev/null
    extra=("${server_env[@]}")
    spawn worker worker
    extra=()
    spawn status prune --job reclaim
    wait "${pids[status]}" || fail "prune"
    unset "pids[status]"
    wait_for "the interrupted copy to go" is "$unfinished" 0
    stop_clean worker
    # One object for each payload, and the storage marker.
    objects >"$dir/list.after"
    is "SELECT count(*) FROM fhost.payloads" 3 || fail "expected three payloads"
    [[ $(wc -l <"$dir/list.after") -eq 4 ]] ||
        { cat "$dir/list.after" >&2; fail "expected one copy of each payload"; }
    verify
    finish
}

for backend in "${backends[@]}"; do
    mkdir -m 0700 "$tmp/$backend"
    marker="private-name-$(openssl rand -hex 6)"
    main_import
    interrupted_import
done
echo "ALL IMPORT CONTRACT CHECKS PASSED"
