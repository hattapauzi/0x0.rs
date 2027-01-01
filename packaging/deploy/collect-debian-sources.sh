#!/usr/bin/env bash
# Collects the Debian source of every Debian package in the given local images, including the
# sources named in Built-Using, as GPL/LGPL ask of whoever hands out the images.
# Fails, writing nothing, unless every source is present and matches the checksums in its .dsc.
set -euo pipefail

fail() { echo "collect-debian-sources: $*" >&2; exit 1; }
usage="usage: collect-debian-sources.sh --version <ver> --arch <arch> --out <dir> <image>..."

version="" arch="" out="" images=()
while (($#)); do
  case $1 in
    --version) version=${2-}; shift 2 || fail "$usage" ;;
    --arch) arch=${2-}; shift 2 || fail "$usage" ;;
    --out) out=${2-}; shift 2 || fail "$usage" ;;
    -*) fail "$usage" ;;
    *) images+=("$1"); shift ;;
  esac
done
[[ $version =~ ^[0-9A-Za-z.+-]+$ && $arch =~ ^[0-9a-z]+$ && -n $out ]] && ((${#images[@]})) || fail "$usage"

manifest=debian-packages-v$version-$arch.txt
archive=debian-sources-v$version-$arch.tar
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)
rm -f -- "$out/$manifest" "$out/$archive" "$out/$archive".part* "$out/SHA256SUMS"
work=$(mktemp -d "$out/.work.XXXXXX") # not /tmp: the sources can be larger than a tmpfs
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src"

# image, package, version, arch, source package, source version
for image in "${images[@]}"; do
  docker run --rm --entrypoint /usr/bin/dpkg-query "$image" -W \
    -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${Built-Using}\n' \
    >"$work/dpkg"
  [[ -s $work/dpkg ]] || fail "no packages listed for $image"
  awk -F'\t' -v OFS='\t' -v image="$image" '
    { print image, $1, $2, $3, $4, $5 }
    $6 != "" {
      n = split($6, used, /, */)
      for (i = 1; i <= n; i++) {
        if (split(used[i], part, /[ ()=]+/) < 2) { print "bad Built-Using: " $6 >"/dev/stderr"; exit 1 }
        print image, $1, $2, $3, part[1], part[2]
      }
    }' "$work/dpkg" >>"$work/rows"
done
docker run --rm --entrypoint /bin/cat "${images[0]}" /etc/apt/sources.list.d/debian.sources \
  >"$work/debian.sources"
cut -f5,6 "$work/rows" | LC_ALL=C sort -u >"$work/pairs"

{
  echo "# Debian packages in the $arch images of v$version."
  echo "# A package listed with a second source was built using it (Built-Using)."
  grep '^# http' "$work/debian.sources" || true
  printf 'image\tpackage\tversion\tarch\tsource_package\tsource_version\n'
  LC_ALL=C sort -u "$work/rows"
} >"$work/$manifest"

echo "Fetching $(wc -l <"$work/pairs") source packages"
docker run --rm -v "$work:/work" -e OWNER="$(id -u):$(id -g)" --entrypoint /bin/bash \
  debian:bookworm-slim -c '
    set -euo pipefail
    trap "chown -R $OWNER /work/src" EXIT # so that the caller can delete the downloads
    sed "s/^Types: deb$/Types: deb deb-src/" /work/debian.sources >/etc/apt/sources.list.d/debian.sources
    apt-get update -q
    cd /work/src
    while IFS=$'\''\t'\'' read -r -u3 name version; do
      apt-get source -qq -o APT::Sandbox::User=root --only-source --download-only "$name=$version" ||
        echo "apt has no $name=$version"
    done 3</work/pairs
  '

# Whatever apt did not deliver whole (an older version than the archive now holds) comes from
# snapshot.debian.org. Then every pair is checked, and only checked files are listed for packing.
python3 -I - "$work" <<'PY'
import hashlib, json, os, re, subprocess, sys, urllib.parse

work = sys.argv[1]
src = os.path.join(work, "src")
safe = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~_-]*")  # no path, no option
api = "https://snapshot.debian.org"

def digest(name, kind):
    with open(os.path.join(src, name), "rb") as f:
        return hashlib.file_digest(f, kind).hexdigest()

def checked(pair):
    """The .dsc of this source and version with all its files, if all are here and intact."""
    for dsc in sorted(n for n in os.listdir(src) if n.endswith(".dsc")):
        fields, key = {}, None
        with open(os.path.join(src, dsc), errors="replace") as f:
            for line in f:
                if line.startswith("-----BEGIN PGP SIGNATURE"):
                    break  # its "Version: GnuPG" is not the package's
                if line[:1] in (" ", "\t") and key:
                    fields[key].append(line.split())
                elif ":" in line:
                    key, value = line.split(":", 1)
                    fields[key] = [value.split()]
                else:
                    key = None
        if (fields.get("Source", [[]])[0], fields.get("Version", [[]])[0]) != ([pair[0]], [pair[1]]):
            continue
        listed = [e for e in fields.get("Checksums-Sha256", []) if e]
        if listed and all(safe.fullmatch(n) and os.path.isfile(os.path.join(src, n))
                          and digest(n, "sha256") == want for want, _, n in listed):
            return [dsc] + [n for _, _, n in listed]

def curl(url, *args):
    # --retry backs off on 429 and 503 and honours Retry-After; --retry-all-errors covers resets.
    return subprocess.run(
        ["curl", "-fsSL", "--proto", "=https", "--retry", "8", "--retry-all-errors",
         "--connect-timeout", "30", "--speed-limit", "1024", "--speed-time", "60", *args, url],
        check=True, stdout=subprocess.PIPE).stdout

def snapshot(pair):
    name, version = (urllib.parse.quote(part, safe="") for part in pair)
    info = json.loads(curl(f"{api}/mr/package/{name}/{version}/srcfiles?fileinfo=1"))
    for entry in info["result"]:
        sha1 = entry["hash"]
        assert re.fullmatch(r"[0-9a-f]{40}", sha1), sha1
        for file in sorted({i["name"] for i in info["fileinfo"][sha1]}):
            assert safe.fullmatch(file), f"unsafe file name {file!r}"
            part = os.path.join(src, file + ".part")
            curl(f"{api}/file/{sha1}", "-o", part)
            assert digest(file + ".part", "sha1") == sha1, f"wrong SHA-1 for {file}"
            os.replace(part, os.path.join(src, file))

with open(os.path.join(work, "pairs")) as f:
    pairs = [tuple(line.rstrip("\n").split("\t")) for line in f]
files, missing, fallback = set(), [], 0
for pair in pairs:
    found = checked(pair)
    if not found:
        print(f"snapshot.debian.org: {pair[0]}={pair[1]}", flush=True)
        try:
            snapshot(pair)
            found, fallback = checked(pair), fallback + 1
        except (subprocess.CalledProcessError, AssertionError, KeyError, ValueError) as error:
            print(error, file=sys.stderr)
    if found:
        files.update(found)
    else:
        missing.append("=".join(pair))
if missing:
    sys.exit("collect-debian-sources: no verified source for: " + " ".join(missing))
with open(os.path.join(work, "files"), "w") as f:
    f.writelines(name + "\n" for name in sorted(files))
print(f"Verified {len(pairs)} source packages ({fallback} from snapshot.debian.org), {len(files)} files")
PY

tar -C "$work/src" --format=gnu --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=0644 \
  -cf "$work/$archive" --files-from="$work/files"
rm -rf -- "$work/src"
# GitHub refuses release files of 2 GiB or more. The variable is for the test.
part=${SOURCES_PART_BYTES:-$((1900 * 1024 * 1024))}
if (($(stat -c %s "$work/$archive") > part)); then
  split -b "$part" -d -a 2 "$work/$archive" "$out/$archive.part"
else
  mv -- "$work/$archive" "$out/"
fi
mv -- "$work/$manifest" "$out/"
(cd "$out" && sha256sum -- "$manifest" "$archive"* >SHA256SUMS)
cat "$out/SHA256SUMS"
