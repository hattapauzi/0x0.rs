#!/usr/bin/env bash
# Offline checks of packaging/deploy/ and the release workflow. Compose only renders config, and
# docker, curl, ssh, df, date and getent are shims: nothing is built, pulled or contacted.
# The shimmed SQL checks control flow and output, not that PostgreSQL accepts the queries.
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
for tool in docker git python3 rsync flock sha256sum; do
  command -v "$tool" >/dev/null || { echo "deploy.sh: $tool is needed" >&2; exit 1; }
done

# Nothing from the caller's shell or home may reach the scripts under test.
for var in $(compgen -e); do
  case $var in
    ZERO_* | BACKUP_* | COMPOSE_* | PUBLIC_* | ACCESS_* | APP_* | WORKER_* | CLAMAV_* | GIT_* | \
      ADMIN_PORT | SECRETS_DIR | DEPLOY_ROOT | SSH_BIN | RSYNC_BIN) unset "$var" ;;
  esac
done
export DOCKER_CONFIG="${DOCKER_CONFIG:-$HOME/.docker}" # a Compose plugin installed for the user
export REAL_DOCKER REAL_DATE
REAL_DOCKER="$(command -v docker)" REAL_DATE="$(command -v date)"
"$REAL_DOCKER" compose version >/dev/null

# Under /tmp: pull-backup only accepts a plain remote path.
tmp="$(mktemp -d /tmp/deploy-test.XXXXXX)"
cleanup() {
  local status=$?
  chmod -R u+rwX -- "$tmp" 2>/dev/null || true
  rm -rf -- "$tmp"
  exit "$status"
}
trap cleanup EXIT
export HOME="$tmp/home" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 \
  GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com \
  GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
mkdir -p "$HOME"

# ---- helpers ----
name=""
t() { name="$1"; echo "- $name"; }
fail() {
  echo "FAIL: $name: $*" >&2
  printf -- '--- output ---\n%s\n' "${out-}" >&2
  [[ ! -f ${SHIM-}/log ]] || { echo "--- log ---" >&2; cat "$SHIM/log" >&2; }
  exit 1
}
out="" rc=0
run() { rc=0; out="$("$@" 2>&1)" || rc=$?; }
ok() { run "$@"; ((rc == 0)) || fail "exit $rc from: $*"; }
refused() { # message, command
  local message="$1"
  shift
  run "$@"
  ((rc != 0)) || fail "should have failed: $*"
  has "$message"
}
has() { [[ $out == *"$1"* ]] || fail "output lacks: $1"; }
hasnt() { [[ $out != *"$1"* ]] || fail "output has: $1"; }
logged() { grep -qE -- "$1" "$SHIM/log" || fail "not called: $1"; }
unlogged() { ! grep -qE -- "$1" "$SHIM/log" || fail "should not be called: $1"; }
count() { grep -cE -- "$1" "$SHIM/log" || true; }

# ---- static checks ----
t "bash -n on the deploy scripts and this test"
for file in "$repo"/packaging/deploy/{dc,update,restore,pull-backup,collect-debian-sources.sh,bump-version,release-tags.sh} "$repo/tests/deploy.sh"; do
  ok bash -n "$file"
  [[ -x $file ]] || fail "$file is not executable"
done

t "release workflow: run blocks parse, no unconditional latest tag"
ok python3 -I - "$repo/.github/workflows/release.yml" <<'PY'
import re, subprocess, sys, textwrap
text = open(sys.argv[1]).read()
# "ubuntu-latest" is a runner, not a tag.
assert not re.search(r':latest\b|value=latest|^\s*latest\s*$', text, re.M), "a latest tag"
try:
    import yaml
    steps = [s for job in yaml.safe_load(text)["jobs"].values() for s in job["steps"]]
    blocks = [s["run"] for s in steps if "run" in s]
    for step in steps:
        if "build-push" in step.get("uses", ""):
            assert "latest" not in step["with"]["tags"], step["with"]["tags"]
except ImportError:  # the indented text after each "run: |"
    blocks = [textwrap.dedent(m[2]) for m in
              re.finditer(r'^( +)(?:- )?run: \|\n((?:(?:\1 .*)?\n)+)', text + "\n", re.M)]
assert blocks and len(blocks) == len(re.findall(r'^ +(?:- )?run:', text, re.M)), "run blocks missed"
for block in blocks:
    subprocess.run(["bash", "-n"], input=block, text=True, check=True)
PY

t "release workflow: load, collect, release, then push"
ok python3 -I - "$repo/.github/workflows/release.yml" <<'PY'
import sys
text = open(sys.argv[1]).read()
order = [text.index(s) for s in ("target: runtime", "target: media", "target: nsfw",
         "collect-debian-sources.sh --version", "gh release create", "docker/login-action", "docker push",
         "git fetch --no-tags --force origin '+refs/tags/v*", "tags=$(packaging/deploy/release-tags.sh", "docker tag")]
assert order == sorted(order), order
assert text.count("load: true") == text.count("push: false") == 3 and "push: true" not in text
assert "visibility-check" not in text
# The notes: generated before the release, and written after the source notice.
notes = [text.index(s) for s in ("releases/generate-notes", "corresponding source\n", '"$changelog" >>', "gh release create")]
assert notes == sorted(notes), notes
PY

t "privacy: only loopback and documentation addresses, only example and public hosts"
# An allow-list: a list of the private names to refuse would itself publish them.
ok python3 -I - "$repo"/packaging/deploy/* "$repo/.github/workflows/release.yml" <<'PY'
import ipaddress, re, sys
nets = [ipaddress.ip_network(n) for n in
        ("127.0.0.0/8", "0.0.0.0/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
         "172.30.99.0/24")]  # the last is the example Compose subnet
hosts = re.compile(r'(^|\.)(example\.(com|org|net|ts\.net)|ghcr\.io|github\.com|(deb|snapshot)\.debian\.org)$')
bad = []
for path in sys.argv[1:]:
    for number, line in enumerate(open(path), 1):
        found = [a for a in re.findall(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', line)
                 if not any(ipaddress.ip_address(a) in n for n in nets)]
        found += [h for h in re.findall(r'(?:://|[\w-]@)((?:[\w-]+\.)+[A-Za-z]{2,})', line)
                  if not hosts.search(h)]
        found += re.findall(r'(?<![\w.-])[\w-]+\.(?:lan|internal|home\.arpa|cc)(?![\w-])', line)
        found += re.findall(r'/home/[a-z]\w*', line)
        bad += [f"{path}:{number}: {item}" for item in found]
print("\n".join(bad))
sys.exit(bool(bad))
PY

# ---- release-tags.sh ----
tags_are() { # version, expected tags, existing v* tags
  local version="$1" expected="$2"
  shift 2
  ok "$repo/packaging/deploy/release-tags.sh" --stdin "$version" <<<"$(printf '%s\n' "$@")"
  [[ ${out//$'\n'/ } == "$expected" ]] || fail "$version: expected '$expected'"
}

t "release tags: 0.y.z and pre-releases get only the exact tag"
tags_are 0.9.2 "0.9.2" v0.9.1 v0.9.2
tags_are 1.0.0-rc.1 "1.0.0-rc.1" v0.9.2
tags_are 1.2.0-0.x-y.7 "1.2.0-0.x-y.7" v1.1.0

t "release tags: a stable release moves X.Y, X and latest"
tags_are 1.0.0 "1.0.0 1.0 1 latest"
tags_are 1.0.0 "1.0.0 1.0 1 latest" v0.9.2 v1.0.0-rc.1 v1.0.0
tags_are 1.1.0 "1.1.0 1.1 1 latest" v1.0.0 v1.0.1 v1.1.0
tags_are 1.10.0 "1.10.0 1.10 1 latest" v1.9.0 v1.1.5
tags_are 2.0.0 "2.0.0 2.0 2 latest" v1.0.0 v1.10.3

t "release tags: an older release does not take a tag from a newer one"
tags_are 1.0.2 "1.0.2 1.0" v1.0.0 v1.0.1 v1.1.0
tags_are 1.0.0 "1.0.0" v1.0.2
tags_are 1.9.0 "1.9.0 1.9" v1.10.0
tags_are 1.2.0 "1.2.0 1.2 1" v1.1.0 v2.0.0 v10.0.0

t "release tags: tags that are not stable releases do not count"
tags_are 1.0.0 "1.0.0 1.0 1 latest" v2.0.0-rc.1 v1.1 v1.08.0 v1.0.01 vnext 3.0.0 xv3.0.0

t "release tags: reads the Git tags by default, and fails without a repository"
mkdir "$tmp/tagged" "$tmp/untagged"
git -C "$tmp/tagged" init -q
git -C "$tmp/tagged" commit -qm one --allow-empty
git -C "$tmp/tagged" tag v1.0.1
git -C "$tmp/tagged" tag -a v1.1.0 -m v1.1.0
ok env -C "$tmp/tagged" "$repo/packaging/deploy/release-tags.sh" 1.0.1
[[ $out == $'1.0.1\n1.0' ]] || fail "wrong tags"
refused "not a git repository" env -C "$tmp/untagged" "$repo/packaging/deploy/release-tags.sh" 1.0.1

not_semver=(01.0.0 1.00.0 1.0.01 1.0 1.0.0.0 1.0.0- 1.0.0-rc..1 1.0.0-rc.01 1.0.0+build $'1.0.0\n' latest)
t "release tags: rejects what is not a semantic version"
for version in "${not_semver[@]}" v1.0.0 ""; do
  refused "not a semantic version" "$repo/packaging/deploy/release-tags.sh" --stdin "$version" </dev/null
done

# ---- bump-version ----
# A small project whose dependencies have its own version.
bumped="$tmp/bumped"
mkdir -p "$bumped/dashboard" "$bumped/packaging/deploy"
git -C "$bumped" init -q
project() { # version
  cat >"$bumped/Cargo.toml" <<EOF
[package]
name = "zero-host"
version = "$1"

[dependencies.liba]
version = "$1"
EOF
  printf '[[package]]\nname = "%s"\nversion = "%s"\n\n' liba "$1" zero-host "$1" zero-host-x "$1" >"$bumped/Cargo.lock"
  printf '{\n  "name": "d",\n  "version": "%s",\n  "dependencies": {\n    "version": "%s"\n  }\n}\n' \
    "$1" "$1" >"$bumped/dashboard/package.json"
  cat >"$bumped/dashboard/package-lock.json" <<EOF
{
  "name": "d",
  "version": "$1",
  "packages": {
    "": {
      "version": "$1"
    },
    "node_modules/version": {
      "version": "$1"
    }
  }
}
EOF
  printf '# é\n\n> **Warning — NOT production-ready (v%s).** Not v%s yet; see v0.9 and v%s1.\n\nSince v%s.\n' \
    "$1" "$1" "$1" "$1" >"$bumped/README.md"
  printf '#   ZERO_VERSION=%s\n# v%s\n' "$1" "$1" >"$bumped/packaging/deploy/compose.server.example.yaml"
  git -C "$bumped" add -A
  git -C "$bumped" commit -qm "$1" --allow-empty
}
bump() { "$repo/packaging/deploy/bump-version" --repo "$bumped" "$@"; }
bumps() { # from, argument, to
  project "$1"
  ok bump "$2"
  has "$1 -> $3"
  has "git tag -a v$3 -m \"v$3\" && git push origin refs/tags/v$3"
  ok python3 -I - "$bumped" "$1" "$3" <<'PY'
import json, sys, tomllib
root, old, new = sys.argv[1:]
read = lambda path: open(f"{root}/{path}", encoding="utf-8").read()
cargo = tomllib.loads(read("Cargo.toml"))
assert (cargo["package"]["version"], cargo["dependencies"]["liba"]["version"]) == (new, old), cargo
crates = {p["name"]: p["version"] for p in tomllib.loads(read("Cargo.lock"))["package"]}
assert crates == {"liba": old, "zero-host": new, "zero-host-x": old}, crates
package = json.loads(read("dashboard/package.json"))
assert (package["version"], package["dependencies"]["version"]) == (new, old), package
lock = json.loads(read("dashboard/package-lock.json"))
assert lock["version"] == lock["packages"][""]["version"] == new, lock
assert lock["packages"]["node_modules/version"]["version"] == old, lock
assert read("README.md") == (f"# é\n\n> **Warning — NOT production-ready (v{new}).** Not v{new} yet; "
                             f"see v0.9 and v{old}1.\n\nSince v{old}.\n"), read("README.md")
assert read("packaging/deploy/compose.server.example.yaml") == f"#   ZERO_VERSION={new}\n# v{old}\n"
PY
  [[ $(git -C "$bumped" diff --numstat | awk '{ a += $1; d += $2 } END { print a, d }') == "7 7" ]] ||
    fail "other lines changed: $(git -C "$bumped" diff)"
}
not_bumped() { # message, argument…
  refused "$1" bump "${@:2}"
  [[ -z $(git -C "$bumped" status --porcelain) ]] || fail "files changed: $*"
}

t "bump-version: patch, minor, major and explicit versions, leaving dependencies alone"
bumps 0.9.1 patch 0.9.2
bumps 0.9.9 patch 0.9.10
bumps 0.9.1 minor 0.10.0
bumps 0.9.1 major 1.0.0
bumps 1.2.3 major 2.0.0
bumps 0.9.1 1.0.0-rc.1 1.0.0-rc.1
bumps 1.0.0-rc.1 1.0.0-rc.2 1.0.0-rc.2
bumps 1.0.0-rc.1 1.0.0 1.0.0

t "bump-version: refusals change nothing"
project 1.0.0-rc.1
for part in patch minor major; do not_bumped "give the next version in full, for example 1.0.0" "$part"; done
not_bumped "already 1.0.0-rc.1" 1.0.0-rc.1
not_bumped "without the leading v: 1.0.0" v1.0.0
for version in "${not_semver[@]}"; do not_bumped "a semantic version" "$version"; done
not_bumped "usage: bump-version"
not_bumped "give one version" 1.0.0 1.0.1
sed -i 's/"version": "1.0.0-rc.1"/"version": "0.9.1"/' "$bumped/dashboard/package.json"
git -C "$bumped" commit -qam mismatch
not_bumped "dashboard/package.json has 0.9.1" 1.0.0
project 0.9.1
sed -i 's/^name = "zero-host"$/name = "other"/' "$bumped/Cargo.lock"
git -C "$bumped" commit -qam "no lock entry"
not_bumped "in Cargo.lock, found 0" patch

t "bump-version: changes only version lines in this repository's own files"
for file in Cargo.toml Cargo.lock dashboard/package.json dashboard/package-lock.json README.md \
  packaging/deploy/compose.server.example.yaml; do
  cp "$repo/$file" "$bumped/$file"
done
git -C "$bumped" commit -qam real
ok bump 999.0.0-test.1
ok git -C "$bumped" diff --numstat -- Cargo.toml Cargo.lock dashboard packaging
[[ $out == $'1\t1\tCargo.lock\n1\t1\tCargo.toml\n2\t2\tdashboard/package-lock.json\n1\t1\tdashboard/package.json\n1\t1\tpackaging/deploy/compose.server.example.yaml' ]] ||
  fail "unexpected changes"
warnings="$(grep -c '^> \*\*Warning.*NOT production-ready' "$repo/README.md" || true)"
[[ $(grep -c 'NOT production-ready (v999.0.0-test.1)' "$bumped/README.md" || true) == "$warnings" ]] || fail "README warning"

t "bump-version: --help"
ok bump --help
has "usage: bump-version"

# ---- collect-debian-sources.sh ----
# The docker shim lists two images and stands in for apt: it copies $FIX/apt into the mount.
# The curl shim is snapshot.debian.org, serving $FIX/snapshot.
export FIX="$tmp/sources"
mkdir -p "$FIX/bin" "$FIX/apt" "$FIX/snapshot/file"
cat >"$FIX/bin/docker" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
case $* in
  *dpkg-query*one*) printf 'liba\t1:1.0\tamd64\taaa\t1:1.0\t\n' ;;
  *dpkg-query*two*)
    printf 'liba\t1:1.0\tamd64\taaa\t1:1.0\t\n'
    printf 'b-bin\t2.0+b1\tamd64\tbbb\t2.0\tccc (= 3.0-1)\n'
    ;;
  *debian.sources) printf 'Types: deb\n# http://snapshot.debian.org/archive/debian/x\n' ;;
  "run "*:/work*)
    while [[ $1 != *:/work ]]; do shift; done
    cp "$FIX"/apt/* "${1%:/work}/src/"
    ;;
  *) echo "docker shim: unknown: $*" >&2; exit 99 ;;
esac
SHIM
cat >"$FIX/bin/curl" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
out=/dev/stdout url="${!#}"
while (($#)); do [[ $1 != -o ]] || out=$2; shift; done
cat "$FIX/snapshot/${url#https://snapshot.debian.org/}" 2>/dev/null >"$out" || exit 22
SHIM
chmod +x "$FIX"/bin/*
# aaa comes from apt; bbb and ccc only from snapshot.
ok python3 -I - "$FIX" <<'PY'
import hashlib, json, os, sys
fix = sys.argv[1]
for name, version, where in (("aaa", "1:1.0", "apt"), ("bbb", "2.0", "snapshot"), ("ccc", "3.0-1", "snapshot")):
    stem = f"{name}_{version.split(':')[-1]}"
    data = f"source of {name}\n".encode()
    dsc = (f"Source: {name}\nVersion: {version}\nChecksums-Sha256:\n"
           f" {hashlib.sha256(data).hexdigest()} {len(data)} {stem}.tar.xz\n").encode()
    if name == "aaa":  # signed: the signature has a Version of its own
        dsc = (b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + dsc +
               b"\n-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG v2\n\nabc=\n-----END PGP SIGNATURE-----\n")
    info, result = {}, []
    for file, body in ((stem + ".dsc", dsc), (stem + ".tar.xz", data)):
        sha1 = hashlib.sha1(body).hexdigest()
        path = f"{fix}/apt/{file}" if where == "apt" else f"{fix}/snapshot/file/{sha1}"
        open(path, "wb").write(body)
        info[sha1] = [{"name": file}]
        result.append({"hash": sha1})
    if where == "snapshot":
        path = f"{fix}/snapshot/mr/package/{name}/{version}"
        os.makedirs(path)
        json.dump({"result": result, "fileinfo": info}, open(path + "/srcfiles?fileinfo=1", "w"))
PY
collect() { # [VAR=value …]
  run env PATH="$FIX/bin:$PATH" "$@" "$repo/packaging/deploy/collect-debian-sources.sh" \
    --version 1.2.3 --arch amd64 --out "$FIX/out" one two
}
nothing_written() {
  ((rc != 0)) || fail "succeeded"
  has "no verified source for: $1"
  [[ -z $(ls -A "$FIX/out") ]] || fail "left behind: $(ls -A "$FIX/out")"
}

t "collect sources: manifest, snapshot fallback, archive and checksums"
collect
((rc == 0)) || fail "exit $rc"
has "Verified 3 source packages (2 from snapshot.debian.org), 6 files"
listed="$FIX/out/debian-packages-v1.2.3-amd64.txt"
[[ $(grep -c $'^one\t' "$listed") == 1 && $(grep -c $'^two\t' "$listed") == 3 ]] || fail "manifest rows"
grep -q $'^two\tb-bin\t2.0+b1\tamd64\tccc\t3.0-1$' "$listed" || fail "Built-Using is not listed"
[[ $(tar -tf "$FIX/out/debian-sources-v1.2.3-amd64.tar" | tr '\n' ' ') == \
  "aaa_1.0.dsc aaa_1.0.tar.xz bbb_2.0.dsc bbb_2.0.tar.xz ccc_3.0-1.dsc ccc_3.0-1.tar.xz " ]] || fail "archive"
(cd "$FIX/out" && sha256sum -c --quiet SHA256SUMS) || fail "SHA256SUMS"
[[ $(wc -l <"$FIX/out/SHA256SUMS") == 2 ]] || fail "not two checksums"
cp "$FIX/out/debian-sources-v1.2.3-amd64.tar" "$FIX/whole.tar"

t "collect sources: a large archive is split, and the parts join to the same bytes"
collect SOURCES_PART_BYTES=4096
((rc == 0)) || fail "exit $rc"
[[ -f $FIX/out/debian-sources-v1.2.3-amd64.tar.part01 && ! -e $FIX/out/debian-sources-v1.2.3-amd64.tar ]] || fail "not split"
cat "$FIX"/out/*.part* | cmp - "$FIX/whole.tar" || fail "parts differ from the whole"
(cd "$FIX/out" && sha256sum -c --quiet SHA256SUMS) || fail "SHA256SUMS"

t "collect sources: a wrong checksum fails and writes nothing"
echo tampered >"$FIX/apt/aaa_1.0.tar.xz"
collect
nothing_written "aaa=1:1.0"

t "collect sources: a missing .dsc fails and writes nothing"
echo 'source of aaa' >"$FIX/apt/aaa_1.0.tar.xz"
rm "$FIX/snapshot/mr/package/ccc/3.0-1/srcfiles?fileinfo=1"
collect
nothing_written "ccc=3.0-1"

# ---- overlays, with real `docker compose config` ----
overlay="$tmp/overlay"
mkdir -p "$overlay"
cp "$repo/packaging/deploy/compose.server.example.yaml" "$overlay/compose.server.yaml"
printf 'PUBLIC_LISTEN=192.0.2.10\nDEPLOY_ROOT=/srv/0x0-rs\n' >"$overlay/.env"
dc_config() { # [VAR=value …]
  run env ZERO_APP_DIR="$repo" ZERO_DEPLOY_ROOT="$overlay" "$@" \
    "$repo/packaging/deploy/dc" config --format json
}
check_config() { # python expression over c (the config) and s (its services)
  ok python3 -I -c 'import json, sys
c = json.loads(sys.argv[1]); s = c["services"]
assert eval(f"({sys.argv[2]})"), sys.argv[2]' "$json" "$1"
}
render() { dc_config "$@"; ((rc == 0)) || fail "config failed"; json="$out"; }

t "overlays: ZERO_VERSION is required"
dc_config
((rc != 0)) || fail "config succeeded without ZERO_VERSION"
has "ZERO_VERSION must be set"

t "overlays: images, no builds, logging, ports"
render ZERO_VERSION=0.9.0
check_config 'len(s) == 12 and not any("build" in v for v in s.values())'
check_config 'all(s[n]["image"].endswith(":0.9.0") for n in
  "migrate policy app scheduler worker media frames previews model nsfw".split())'
check_config 's["db"]["image"] == "postgres:16-alpine" and s["clamav"]["image"].startswith("clamav/clamav-debian:")'
check_config 'all(v["logging"]["options"] == {"max-size": "10m", "max-file": "5"} for v in s.values())'
check_config 'sorted((p["target"], p["host_ip"], p["published"]) for p in s["app"]["ports"]) ==
  [(8080, "192.0.2.10", "8083"), (8082, "127.0.0.1", "8082")]'

t "overlays: the shell's PUBLIC_LISTEN wins over .env"
render ZERO_VERSION=0.9.0 PUBLIC_LISTEN=127.0.0.1
check_config '[p["host_ip"] for p in s["app"]["ports"] if p["target"] == 8080] == ["127.0.0.1"]'

t "overlays: deploy root, project name and limits are per instance"
render ZERO_VERSION=0.9.0
root_check="c['volumes']['pgdata']['driver_opts']['device'] == '$overlay/db'
  and c['volumes']['appdata']['driver_opts']['device'] == '$overlay/data'
  and c['secrets']['db_password']['file'] == '$overlay/secrets/db_password'
  and c['secrets']['database_url']['file'] == '$overlay/secrets/database_url'"
check_config "$root_check"
check_config 'c["name"] == "zero-rs"'
render ZERO_VERSION=0.9.0 ZERO_PROJECT=rehearsal APP_MEMORY=1g WORKER_MEMORY=2g CLAMAV_MEMORY=4g CLAMAV_CPUS=1.5
check_config 'c["name"] == "rehearsal"'
check_config '[int(s[n]["mem_limit"]) >> 30 for n in ("app", "worker", "clamav")] == [1, 2, 4]'
check_config 'float(s["clamav"]["cpus"]) == 1.5'

t "dc: a missing .env or compose.server.yaml is reported"
mkdir "$tmp/empty"
refused "dc: missing $tmp/empty/.env" env ZERO_DEPLOY_ROOT="$tmp/empty" "$repo/packaging/deploy/dc" config
touch "$tmp/empty/.env"
refused "dc: missing $tmp/empty/compose.server.yaml" env ZERO_DEPLOY_ROOT="$tmp/empty" "$repo/packaging/deploy/dc" config

# ---- shims ----
bin="$tmp/bin"
mkdir "$bin"

cat >"$bin/docker" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
unknown() { echo "docker shim: unknown: $*" >&2; exit 99; }
if [[ $1 == image && $2 == inspect ]]; then exit 0; fi
if [[ $1 == run ]]; then # pull-backup's container: /data is the mounted directory
  src=""
  while (($#)) && [[ $1 != 0x0-backup-rsync:local ]]; do
    [[ $1 != type=bind,src=* ]] || { src="${1#type=bind,src=}"; src="${src%%,*}"; }
    shift
  done
  shift
  [[ $1 == rsync || $1 == find ]] || unknown "$@"
  args=()
  for arg in "$@"; do
    [[ $arg != /data && $arg != /data/* ]] || arg="$src${arg#/data}"
    args+=("$arg")
  done
  if [[ $1 == find && -f $SHIM/size_extra ]]; then # same count, another total
    "${args[@]}" | sed '1s/^/9/'
  else
    "${args[@]}"
    [[ $1 != find || ! -f $SHIM/count_extra ]] || echo 0 # same total, another count
  fi
  exit
fi
[[ $1 == compose ]] || unknown "$@"
all=("$@")
shift
while [[ $1 == -p || $1 == --env-file || $1 == -f ]]; do shift 2; done
cmd="$*"
echo "docker L=${PUBLIC_LISTEN-} V=${ZERO_VERSION-} A=${ZERO_APP_DIR-} :: $cmd" >>"$SHIM/log"
if [[ -f $SHIM/fail && $cmd =~ $(<"$SHIM/fail") ]]; then
  [[ $cmd != *pg_dump* ]] || echo partial
  echo "docker shim: injected failure" >&2
  exit 1
fi

sql() { # database, query
  local q="$2" side=after
  [[ $1 == fhost || $1 == postgres ]] && : || side=before
  rows() { cat "$SHIM/rows/$1" 2>/dev/null || true; }
  case $q in
    *information_schema*) echo 1 ;;
    *"starts_with(datname"*) grep '^fhost_before_' "$SHIM/dbs" | sort || true ;;
    "SELECT 1 FROM pg_database"*)
      local want="${q#*datname = \'}"
      ! grep -qx "${want%\'}" "$SHIM/dbs" || echo 1
      ;;
    *pg_terminate_backend*) ;;
    "ALTER DATABASE fhost RENAME TO "*)
      local to="${q##* \"}"
      sed -i "s/^fhost\$/${to%\"}/" "$SHIM/dbs"
      ;;
    "ALTER DATABASE "*" RENAME TO fhost")
      local from="${q#*\"}"
      sed -i "s/^${from%%\"*}\$/fhost/" "$SHIM/dbs"
      ;;
    "CREATE DATABASE fhost OWNER fhost") echo fhost >>"$SHIM/dbs" ;;
    "DROP DATABASE IF EXISTS fhost WITH (FORCE)") sed -i '/^fhost$/d' "$SHIM/dbs" ;;
    *to_regclass*) cat "$SHIM/has_schema" ;;
    "SELECT version FROM public._sqlx_migrations"*) cat "$SHIM/applied" ;;
    # Before the link queries: this one has a subquery on links.
    *"FROM fhost.payloads"*) rows after.map ;;
    *"to_jsonb(l)"*) rows after.links ;;
    *"GROUP BY digest"*) rows before.map ;;
    *"lifted_at IS NOT NULL"*) rows before.lifted ;;
    *"lifted_at IS NULL"*) rows $side.active ;;
    *"FROM fhost.network_bans"*) rows $side.bans ;;
    *"FROM fhost.generations"*) rows $side.holds ;;
    *"FROM fhost.purges"*) rows $side.purges ;;
    *"WHERE purged"*) rows $side.purged ;;
    *) unknown "SQL: $q" ;;
  esac
}

case $cmd in
  config*) exec "$REAL_DOCKER" "${all[@]}" ;;
  "up -d --no-recreate --wait db" | "pull --policy missing" | "stop app worker scheduler" | "stop app" | \
    "restart clamav" | "exec -T clamav clamdscan --ping 1") ;;
  "up -d"*) # a started stack has run this version's migrations
    ls "${ZERO_APP_DIR}/migrations" | sed -n 's/^0*\([0-9]*\)_.*/\1/p' | sort -u >"$SHIM/applied"
    echo t >"$SHIM/has_schema"
    echo "${PUBLIC_LISTEN:-192.0.2.10}" >"$SHIM/listen"
    ;;
  "ps -q --status running clamav") echo abc123 ;;
  "port app 8082") echo 127.0.0.1:8082 ;;
  "port app 8080") echo "$(cat "$SHIM/listen" 2>/dev/null || echo 192.0.2.10):8083" ;;
  "exec -T db pg_dump -U fhost -Fc fhost") echo DUMP ;;
  "exec -T db pg_restore --list" | "exec -T db pg_restore --single-transaction "*) cat >/dev/null ;;
  "exec -T db psql "*)
    db="" queries=()
    while (($#)); do
      [[ $1 != -d ]] || db="$2"
      [[ $1 != -c ]] || queries+=("$2")
      shift
    done
    for query in "${queries[@]}"; do
      sql "$db" "$(sed -e 's/^[[:space:]]*//' <<<"$query")"
    done
    ;;
  *) unknown "$cmd" ;;
esac
SHIM

cat >"$bin/curl" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
url="${!#}" out="" upload=""
while (($#)); do
  case $1 in
    -o) out="$2"; shift ;;
    -F) upload="${2#file=@}"; upload="${upload%%;*}"; shift ;;
  esac
  shift
done
echo "curl ${upload:+upload }$url" >>"$SHIM/log"
if [[ -n $upload ]]; then
  code=200
  if [[ -s $SHIM/codes ]]; then
    code="$(head -n 1 "$SHIM/codes")"
    sed -i 1d "$SHIM/codes"
  fi
  printf '%s' "$code"
  ((code < 400)) || { echo "curl: HTTP $code" >&2; exit 22; }
  cp "$upload" "$SHIM/uploaded"
  echo "http://files.example.com/txt/4uhD_5ct-8x" >"$out"
  exit
fi
case $url in
  http://127.0.0.1:8082/readyz) [[ ! -f $SHIM/notready ]] ;;
  https://files.example.com/) [[ ! -f $SHIM/origin_fail ]] ;;
  http://*:8083/txt/4uhD_5ct-8x) printf '%s' "${url%/txt/*}/abc.txt" ;; # where it redirects to
  http://*:8083/download/abc.txt) cp "$SHIM/uploaded" "$out" ;;
  http://*:8083/abc.txt) echo "<!doctype html><pre>$(<"$SHIM/uploaded")</pre>" >"$out" ;; # the preview page
  *) echo "curl shim: unknown URL $url" >&2; exit 99 ;;
esac
SHIM

cat >"$bin/df" <<'SHIM'
#!/usr/bin/env bash
echo "Filesystem 1B-blocks Used Available Capacity Mounted"
echo "fs 1 1 $(cat "$SHIM/free" 2>/dev/null || echo 99999999999) 1% /"
SHIM

# Without it the PUBLIC_ORIGIN check would ask real DNS.
cat >"$bin/getent" <<'SHIM'
#!/usr/bin/env bash
echo "192.0.2.30 files.example.com"
SHIM

# Dump and backup names have one-second resolution: every call is a new second.
cat >"$bin/date" <<'SHIM'
#!/usr/bin/env bash
case $* in
  "-u +%Y%m%dT%H%M%SZ") format='20270101T%06dZ' ;;
  "-u +%Y%m%d%H%M%S") format='20270101%06d' ;;
  *) exec "$REAL_DATE" "$@" ;;
esac
n=$(($(cat "$SHIM/clock" 2>/dev/null || echo 0) + 1))
echo "$n" >"$SHIM/clock"
printf "$format\n" "$n"
SHIM

# Like ssh, joins the words and lets a shell parse them again.
cat >"$bin/ssh" <<'SHIM'
#!/usr/bin/env bash
while [[ $1 == -* ]]; do
  case $1 in
    -l) shift 2 ;;
    --) shift; break ;;
    *) echo "ssh shim: unknown option $1" >&2; exit 99 ;;
  esac
done
echo "ssh $*" >>"$SHIM/log"
shift
exec bash -c "$*"
SHIM
chmod +x "$bin"/*
PATH="$bin:$PATH"

# ---- a release history and servers ----
src="$tmp/src"
mkdir "$src"
cp -a "$repo/compose.yaml" "$repo/packaging" "$src/"
mkdir "$src/migrations"
echo 'SELECT 1;' >"$src/migrations/0001_a.sql"
git -C "$src" init -q
release() { git -C "$src" add -A && git -C "$src" commit -qm "$1" --allow-empty && git -C "$src" tag "v$1"; }
release 0.9.0
release 0.9.1
echo 'SELECT 2;' >"$src/migrations/0002_b.sql"
release 0.10.0

servers=0
new_server() { # sets root, app, SHIM
  servers=$((servers + 1))
  root="$tmp/${1-server}$servers"
  app="$root/app"
  export SHIM="$tmp/shim$servers"
  mkdir -p "$root/secrets" "$root/data" "$SHIM/rows"
  git clone -q "$src" "$app"
  git -C "$app" checkout -q --detach v0.9.0
  printf 'ZERO_VERSION=0.9.0\nPUBLIC_ORIGIN=https://files.example.com\nPUBLIC_LISTEN=192.0.2.10\n' >"$root/.env"
  chmod 600 "$root/.env"
  # The example, with its own clamd.conf switched on.
  sed -e 's/^    # volumes:$/    volumes:/' -e 's/^    #   - \${DEPLOY_ROOT/      - ${DEPLOY_ROOT/' \
    "$repo/packaging/deploy/compose.server.example.yaml" >"$root/compose.server.yaml"
  echo 'StreamMaxLength 512M' >"$root/clamd.conf"
  echo 1 >"$SHIM/applied"
  echo t >"$SHIM/has_schema"
  echo fhost >"$SHIM/dbs"
  : >"$SHIM/log"
}
update() { run env ZERO_POLL_INTERVAL=0 ZERO_UPLOAD_POLL_INTERVAL=0 ZERO_READYZ_TIMEOUT=0 "$app/packaging/deploy/update" "$@"; }
updated() { update "$@"; ((rc == 0)) || fail "update $* exit $rc"; }
stopped_with() { # message, version
  update "$2"
  ((rc != 0)) || fail "update $2 should have failed"
  has "$1"
}
head_is() { [[ $(git -C "$app" rev-parse HEAD) == $(git -C "$app" rev-parse "v$1^{commit}") ]] || fail "clone is not at v$1"; }
env_is() { grep -qx "ZERO_VERSION=$1" "$root/.env" || fail ".env does not say $1"; }

# ---- update ----
t "update: refuses a dirty clone, an unknown tag and low space"
new_server
touch "$app/stray"
stopped_with "has local changes" 0.9.1
rm "$app/stray"
stopped_with "there is no tag v7.7.7" 7.7.7
echo 100 >"$SHIM/free"
run env ZERO_MIN_FREE_BYTES=101 "$app/packaging/deploy/update" 0.9.1
((rc != 0)) || fail "accepted low space"
has "not enough free space"
unlogged ':: (stop|pull|up -d$)'
head_is 0.9.0

t "update: refuses a tag that lacks an applied migration"
printf '1\n2\n' >"$SHIM/applied"
rm "$SHIM/free"
stopped_with "that v0.9.1 lacks" 0.9.1
has "packaging/deploy/restore <dump> 0.9.1"
unlogged ':: (stop|pull|up -d$)'

t "update: happy path"
new_server
chmod 644 "$root/.env"
updated 0.9.1
has "0.9.0 -> 0.9.1 is running"
head_is 0.9.1
env_is 0.9.1
[[ $(stat -c %a "$root/.env") == 600 ]] || fail ".env is not 0600"
[[ $(cat "$root"/dumps/fhost-0.9.0-*.dump) == DUMP ]] || fail "no dump"
logged 'curl upload http://192.0.2.10:8083/$'
logged 'curl http://192.0.2.10:8083/download/abc.txt$'
logged 'curl https://files.example.com/$'

t "update: clamav restarts only when clamd.conf changed, also after a failed up"
[[ $(count ':: restart clamav') == 1 ]] || fail "first run should restart clamav once"
marker="$(cat "$root/.clamd.conf.sha256")"
: >"$SHIM/log"
updated 0.9.1
unlogged ':: restart clamav'
echo 'StreamMaxLength 1G' >"$root/clamd.conf"
echo '^up -d$' >"$SHIM/fail"
stopped_with "stopped at step" 0.9.1
unlogged ':: restart clamav'
rm "$SHIM/fail"
updated 0.9.1
logged ':: restart clamav'
[[ $(cat "$root/.clamd.conf.sha256") != "$marker" ]] || fail "marker not updated"
[[ $(cat "$root/.clamd.conf.sha256") == "$(sha256sum <"$root/clamd.conf")" ]] || fail "wrong marker"

t "update: failure at steps 4 and 5 says to start the old version"
for step in '^stop app worker' 'pg_dump'; do
  new_server
  echo "$step" >"$SHIM/fail"
  stopped_with "Start the old version again:" 0.9.1
  has "$app/packaging/deploy/dc up -d"
  hasnt "packaging/deploy/restore"
  env_is 0.9.0
  [[ -z $(find "$root" -name '*.partial') ]] || fail "partial dump left"
done

t "update: failure after checkout advises update or restore by schema"
new_server
echo '^up -d$' >"$SHIM/fail"
stopped_with "$app/packaging/deploy/update 0.9.0" 0.9.1
hasnt "packaging/deploy/restore"
new_server
echo '^up -d$' >"$SHIM/fail"
stopped_with "$app/packaging/deploy/restore $root/dumps/fhost-0.9.0-" 0.10.0
has ".dump 0.9.0"
hasnt "packaging/deploy/update"

t "update: retries keep the dump from the prior version and still advise restore"
new_server fhost-backup-x # such a path must not hide every dump from the pruning
touch "$SHIM/notready" # the migration runs, then the app never answers
stopped_with "packaging/deploy/restore" 0.10.0
grep -qx 2 "$SHIM/applied" || fail "the migration did not run"
prior="$(ls "$root"/dumps/fhost-0.9.0-*.dump)"
touch "$root/dumps/fhost-backup-20270101T999999Z.dump"
touch -d '+1 hour' "$root/dumps/fhost-backup-20270101T999999Z.dump"
for _ in 1 2 3 4 5 6 7; do
  stopped_with "$app/packaging/deploy/restore $prior 0.9.0" 0.10.0
done
[[ -f $prior && -f $root/dumps/fhost-backup-20270101T999999Z.dump ]] || fail "a protected dump was pruned"
# The newest five and the preserved one.
[[ $(ls "$root"/dumps/fhost-0.*.dump | wc -l) == 6 ]] || fail "update dumps: $(ls "$root/dumps")"

t "update: at most 5 update dumps, backup dumps neither counted nor removed"
new_server
mkdir "$root/dumps"
for i in 1 2 3 4 5 6; do
  touch -d "2026-01-0$i" "$root/dumps/fhost-0.8.0-2026010${i}T000000Z.dump"
  touch -d "+$i hour" "$root/dumps/fhost-backup-2027010${i}T000000Z.dump"
done
updated 0.9.1
[[ $(ls "$root"/dumps/fhost-0.*.dump | wc -l) == 5 ]] || fail "not 5 update dumps"
[[ $(ls "$root"/dumps/fhost-backup-*.dump | wc -l) == 6 ]] || fail "backup dumps were pruned"
: >"$SHIM/log"
rm "$root"/dumps/fhost-0.8.0-*
echo '^up -d$' >"$SHIM/fail"
stopped_with "$app/packaging/deploy/update 0.9.0" 0.9.1
stopped_with "$app/packaging/deploy/update 0.9.0" 0.9.1 # a retry: only the dumps know 0.9.0

t "update: smoke probe retries a 503 after pinging ClamAV"
new_server
printf '503\n200\n' >"$SHIM/codes"
updated 0.9.1
[[ $(count '^curl upload') == 2 ]] || fail "not two uploads"
[[ $(grep -nE 'clamdscan --ping|^curl upload' "$SHIM/log" | head -n 1) == *clamdscan* ]] || fail "upload before ping"

t "update: a rate limit or a public origin failure never advises going back"
new_server
echo 429 >"$SHIM/codes"
stopped_with "upload rate limit reached" 0.9.1
has "Do not roll back"
hasnt "packaging/deploy/restore"
hasnt "packaging/deploy/update"
[[ $(count '^curl upload') == 1 ]] || fail "429 was retried"
new_server
touch "$SHIM/origin_fail"
stopped_with "https://files.example.com does not answer" 0.9.1
has "Do not roll back"
hasnt "packaging/deploy/restore"
hasnt "packaging/deploy/update"

# ---- restore ----
restore() { # answer, arguments
  local answer="$1"
  shift
  run "$app/packaging/deploy/restore" "$@" <<<"$answer"
}
new_restore() { # a server on 0.10.0 with a dump from 0.9.0
  new_server
  git -C "$app" checkout -q --detach v0.10.0
  sed -i 's/^ZERO_VERSION=.*/ZERO_VERSION=0.10.0/' "$root/.env"
  printf '1\n2\n' >"$SHIM/applied"
  dump="$root/fhost-0.9.0-x.dump"
  echo DUMP >"$dump"
}
unchanged() {
  head_is 0.10.0
  env_is 0.10.0
  [[ $(cat "$SHIM/dbs") == fhost ]] || fail "databases: $(cat "$SHIM/dbs")"
}

t "restore: needs 'yes'"
new_restore
restore no "$dump" 0.9.0
((rc != 0)) || fail "went on without yes"
has "not confirmed"
has "Nothing was changed"
unlogged ':: stop'
unchanged

t "restore: refuses a public port that ignores PUBLIC_LISTEN before stopping anything"
for listen in '192.0.2.10:' '0.0.0.0:' '[::]:' ''; do
  new_restore
  sed -i "s/\\\${PUBLIC_LISTEN:-192.0.2.10}:/$listen/" "$root/compose.server.yaml"
  grep -qF -- "- \"$listen\${PUBLIC_LISTEN_PORT:-8083}:8080\"" "$root/compose.server.yaml" || fail "port not edited"
  restore yes "$dump" 0.9.0
  ((rc != 0)) || fail "accepted the public port on '$listen'"
  has "app's public port 8080 would be published beyond 127.0.0.1"
  unlogged ':: stop'
  unchanged
done

t "restore: a staff port on another address is allowed"
new_restore
sed -i 's/127.0.0.1:\${ADMIN_PORT:-8082}:8082/192.0.2.10:8082:8082/' "$root/compose.server.yaml"
grep -qF -- '- "192.0.2.10:8082:8082"' "$root/compose.server.yaml" || fail "port not edited"
restore yes "$dump" 0.9.0
((rc == 0)) || fail "exit $rc"
head_is 0.9.0
env_is 0.9.0
logged '^docker L=127.0.0.1 V=0.9.0 .* :: up -d db migrate'

t "restore: an earlier fhost_before_ database needs --compare-against"
new_restore
echo fhost_before_20260101000000 >>"$SHIM/dbs"
restore yes "$dump" 0.9.0
((rc != 0)) || fail "ignored the earlier database"
has "--compare-against fhost_before_20260101000000"
unlogged ':: stop'
restore yes --compare-against fhost_before_20260101000000 "$dump" 0.9.0
((rc == 0)) || fail "exit $rc with --compare-against"
has "Compared with fhost_before_20260101000000"

t "restore: a failed pg_restore renames the database back"
new_restore
echo 'pg_restore --single-transaction' >"$SHIM/fail"
restore yes "$dump" 0.9.0
((rc != 0)) || fail "succeeded"
has "Rolled back: fhost is as it was before"
logged 'RENAME TO "fhost_before_'
unlogged ':: up -d migrate|:: up -d db migrate'
unchanged

t "restore: happy path starts closed and lists the moderation since the dump"
new_restore
row() { local IFS=$'\t'; echo "$*"; }
{
  row r1 manual content block abcd.txt spam 2027-01-01 d1
  row r2 scanner content block efgh.txt Eicar 2027-01-01 d2
} >"$SHIM/rows/before.active"
row r3 manual content block ijkl.txt old 2026-12-01 d1 >"$SHIM/rows/after.active"
row r3 >"$SHIM/rows/before.lifted"
row d1 subject-1 abcd.txt >"$SHIM/rows/after.map"
row d1 abcd.txt >"$SHIM/rows/before.map"
row d2 efgh.txt >>"$SHIM/rows/before.map"
row b1 192.0.2.0/24 flood 2027-01-01 permanent >"$SHIM/rows/before.bans"
row b2 198.51.100.0/24 old 2026-12-01 permanent >"$SHIM/rows/after.bans"
row "d1 1" 99 2027-02-01 d1 >"$SHIM/rows/before.holds"
row p1 2027-01-01 pending d1 >"$SHIM/rows/before.purges"
row abcd.txt d1 >"$SHIM/rows/before.purged"
restore yes "$dump" 0.9.0
((rc == 0)) || fail "exit $rc"
head_is 0.9.0
env_is 0.9.0
[[ $(grep -c . "$SHIM/dbs") == 2 ]] && grep -q '^fhost_before_' "$SHIM/dbs" || fail "the old database is gone"
logged '^docker L=127.0.0.1 V=0.9.0 .* :: up -d db migrate policy clamav media model nsfw frames previews app$'
unlogged ':: up -d .*(worker|scheduler)|:: up -d$'
section() { sed -n "/^== $1/,/^\$/p" <<<"$out"; }
expect() { [[ $(section "$1") == *"$2"* ]] || fail "section '$1' lacks: $2"; }
expect "Blocks to repeat" $'r1\tmanual\tcontent\tblock\tabcd.txt\tspam\t2027-01-01\tsubject=subject-1\tlinks=abcd.txt'
expect "Blocks to repeat" $'r2\tscanner'
expect "Blocks to repeat" "[not in restored db"
expect "Blocks to repeat" $'links before=efgh.txt\tsha256=d2'
expect "Blocks lifted since the dump" $'r3\tmanual'
expect "Blocks lifted since the dump" "subject=subject-1"
expect "Network bans to repeat" "192.0.2.0/24"
expect "Network bans removed" "198.51.100.0/24"
expect "Holds to repeat" $'2027-02-01\tsubject=subject-1\tlinks=abcd.txt'
expect "Purges to repeat" $'p1\t2027-01-01\tpending\tsubject=subject-1'
expect "Purged links" $'abcd.txt\tsubject=subject-1'
has "Re-check staff accounts and API tokens"

# ---- pull-backup ----
new_server
remote="$root"
mkdir -p "$root/data/ab" "$root/data/lost+found" "$root/dumps"
printf 'one' >"$root/data/ab/one"
printf 'three' >"$root/data/three"
chmod 000 "$root/data/lost+found"
echo secret >"$root/secrets/db_password"
echo DUMP >"$root/dumps/fhost-0.9.0-20260101T000000Z.dump"
touch -d 2026-01-01 "$root/last-backup"
backups="$tmp/backups"
pull() { run "$repo/packaging/deploy/pull-backup" --host files.example.com --remote-dir "$remote" --local-dir "$backups" "$@"; }
pulled() { pull "$@"; ((rc == 0)) || fail "exit $rc"; }
completed() { find "$backups" -mindepth 1 -maxdepth 1 -type d -name '2*Z' | sort; }

t "pull-backup: rejects shell characters before connecting"
for args in "--host=a;b" "--host=-oProxyCommand=x" "--remote-dir=/srv/\$(id)" "--remote-dir=relative" \
  "--rsync-image=a b" "--project=A;b"; do
  pull "${args%%=*}" "${args#*=}"
  ((rc != 0)) || fail "accepted $args"
  [[ $out == *"not a"* || $out == *"must be"* ]] || fail "wrong refusal of $args"
done
unlogged '.'

t "pull-backup: a held lock or a failed dump leaves nothing behind"
exec 7>"$remote/.deploy.lock"
flock 7
pull
exec 7>&-
((rc != 0)) || fail "ignored the lock"
has "an update, restore or backup is running on the server"
echo pg_dump >"$SHIM/fail"
pull
rm "$SHIM/fail"
((rc != 0)) || fail "succeeded"
has "the server could not write the dump"
[[ -z $(find "$remote/dumps" "$backups" -name '*.partial' -o -name '.in-progress-*' -o -name 'fhost-backup-*') ]] ||
  fail "leftovers"
[[ -z $(completed) ]] || fail "a backup appeared"

t "pull-backup: happy path"
pulled
first="$(completed)"
[[ $(stat -c %a "$first") == 700 ]] || fail "not 0700"
[[ ! -e $first/data/lost+found ]] || fail "copied lost+found"
cmp -s "$first/data/ab/one" "$root/data/ab/one" && cmp -s "$first/data/three" "$root/data/three" || fail "data differs"
[[ -s $first/.env && -s $first/compose.server.yaml && -s $first/clamd.conf && -s $first/secrets/db_password ]] ||
  fail "settings or secrets missing"
[[ $(cat "$first"/dumps/fhost-backup-*.dump) == DUMP ]] || fail "no dump"
has "2 files, 8 bytes in data/"
[[ $(stat -c %Y "$root/last-backup") != $(date -d 2026-01-01 +%s) ]] || fail "last-backup not touched"

t "pull-backup: unchanged files are hard links to the previous copy"
pulled
second="$(completed | tail -n 1)"
[[ $second != "$first" && $first/data/three -ef $second/data/three ]] || fail "not hard-linked"

t "pull-backup: a held lock, failed dump, count or size mismatch leaves good copies alone"
touch -d 2026-01-01 "$root/last-backup"
good() { completed | while read -r dir; do echo "$dir"; find "$dir" -type f -exec sha256sum {} + | sort; done; }
before="$(good)"
kept() {
  ((rc != 0)) || fail "succeeded: $1"
  has "$1"
  [[ $(good) == "$before" ]] || fail "good copies changed: $1"
  [[ $(stat -c %Y "$root/last-backup") == $(date -d 2026-01-01 +%s) ]] || fail "last-backup touched: $1"
}
exec 7>"$remote/.deploy.lock"
flock 7
pull
exec 7>&-
kept "is running on the server"
echo pg_dump >"$SHIM/fail"
pull
rm "$SHIM/fail"
kept "the server could not write the dump"
for flag in count_extra size_extra; do
  touch "$SHIM/$flag"
  pull
  rm "$SHIM/$flag"
  kept "data/ differs"
done
[[ $(find "$backups" -maxdepth 1 -name '.in-progress-*' | wc -l) == 2 ]] || fail "staging is gone"

t "pull-backup: keeps 3 copies and 3 backup dumps, leaves update's dumps"
pulled
pulled
[[ $(completed | wc -l) == 3 && ! -e $first ]] || fail "rotation: $(completed)"
[[ -n $(find "$backups" -maxdepth 1 -name '.in-progress-*') ]] || fail "rotation removed staging"
[[ $(ls "$remote"/dumps/fhost-backup-*.dump | wc -l) == 3 ]] || fail "server backup dumps"
[[ -f $remote/dumps/fhost-0.9.0-20260101T000000Z.dump ]] || fail "update's dump was removed"

echo "deploy.sh: all checks passed in ${SECONDS}s"
