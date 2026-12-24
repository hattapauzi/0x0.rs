#!/usr/bin/env bash
# Run the ignored scanner tests against the pinned ClamAV and the shipped clamd.conf.
# The daemon needs about 1.1 GiB of memory.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

image='clamav/clamav-debian:1.5.5@sha256:cae7b04f62d66416f2355847b4b300df1d6c18244a15cc6ec1733665eafac9a4'
scratch=$(mktemp -d)
container=''
cleanup() {
    if [[ -n $container ]]; then
        docker rm -fv "$container" >/dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# The daemon runs as its own user and creates the socket here.
mkdir "$scratch/run" "$scratch/fixtures"
chmod 777 "$scratch/run"

python3 -I - "$scratch/fixtures" <<'PY'
import sys, zipfile

def archive(name):
    return zipfile.ZipFile(f"{sys.argv[1]}/{name}", "w", zipfile.ZIP_DEFLATED)

# Split so that virus scanners do not flag this script.
eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
with archive("eicar.zip") as z:
    z.writestr("eicar.com", eicar)
# 1.2 GiB unpacked, each member below MaxFileSize.
with archive("bomb.zip") as z:
    for member in range(3):
        with z.open(f"{member}.bin", "w") as out:
            for _ in range(400):
                out.write(bytes(1 << 20))
PY

container=$(docker create --network none --entrypoint clamd \
    --volume "$PWD/packaging/clamav/clamd.conf:/etc/clamav/clamd.conf:ro" \
    --volume "$scratch/run:/run/clamav" \
    "$image")
docker start "$container" >/dev/null
for ((attempt = 0; attempt < 180; attempt++)); do
    [[ -S $scratch/run/clamd.sock ]] && break
    if [[ $(docker inspect -f '{{.State.Running}}' "$container") != true ]]; then
        break
    fi
    sleep 1
done
if [[ ! -S $scratch/run/clamd.sock ]]; then
    docker logs "$container" >&2
    echo 'clamd did not become ready' >&2
    exit 1
fi

CLAMD_TEST_SOCKET=$scratch/run/clamd.sock CLAMD_TEST_FIXTURES=$scratch/fixtures \
    cargo test --locked --test scan real_clamd -- --ignored --test-threads=1 --nocapture |
    tee "$scratch/results"
grep -Eq '^test result: ok\. 3 passed; 0 failed;' "$scratch/results" || {
    echo 'expected the three clamd tests' >&2
    exit 1
}
