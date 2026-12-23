#!/usr/bin/env bash
set +x
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

case "${1:-}" in
    '') memory=false ;;
    --memory) memory=true ;;
    *) echo 'usage: bash tests/storage-s3.sh [--memory]' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2
: "${DATABASE_URL:?set DATABASE_URL to a disposable PostgreSQL 16 SQLx test URL}"

# RustFS v1.1.0, Docker Hub image index (amd64/arm64).
image=rustfs/rustfs@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620
scratch=$(mktemp -d)
container=
cleanup() {
    local result=0
    if [[ -n $container ]]; then docker rm -fv "$container" >/dev/null || result=$?; fi
    rm -rf -- "$scratch"
    return "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

STORAGE_S3_ACCESS=$(openssl rand -hex 12)
STORAGE_S3_SECRET=$(openssl rand -hex 32)
export STORAGE_S3_ACCESS STORAGE_S3_SECRET
export RUSTFS_ACCESS_KEY=$STORAGE_S3_ACCESS RUSTFS_SECRET_KEY=$STORAGE_S3_SECRET
container=$(docker create --publish 127.0.0.1::9000 --env RUSTFS_ACCESS_KEY --env RUSTFS_SECRET_KEY "$image")
unset RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY
docker start "$container" >/dev/null
binding=$(docker port "$container" 9000/tcp)
[[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo 'invalid fixture port binding' >&2; exit 1; }
export STORAGE_S3_ENDPOINT=http://$binding
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

fixture_curl() { curl -q --silent --noproxy '*' --max-time 5 "$@"; }
healthy=false
for ((attempt = 0; attempt < 30; attempt++)); do
    if fixture_curl --max-time 1 --fail "$STORAGE_S3_ENDPOINT/health" >/dev/null; then
        healthy=true
        break
    fi
    sleep 1
done
$healthy || { echo 'private S3 fixture did not become healthy' >&2; exit 1; }

signed() {
    fixture_curl --config <(printf 'aws-sigv4 = "aws:amz:us-east-1:s3"\nuser = "%s:%s"\n' "$STORAGE_S3_ACCESS" "$STORAGE_S3_SECRET") "$@"
}
expect_status() {
    local expected=$1 actual
    shift
    actual=$("$@" --output "$scratch/body" --write-out '%{http_code}')
    [[ $actual == "$expected" ]] || { printf 'S3 fixture preflight: expected HTTP %s, got %s\n' "$expected" "$actual" >&2; exit 1; }
}
bucket=$STORAGE_S3_ENDPOINT/storage-contract
expect_status 200 signed -X PUT "$bucket"
expect_status 200 signed "$bucket?versioning"
grep -q 'VersioningConfiguration' "$scratch/body"
if grep -Eq 'Enabled|Suspended|<Status>' "$scratch/body"; then
    echo 'fixture bucket must never have been versioned' >&2
    exit 1
fi
rule='<LifecycleConfiguration><Rule><ID>abort-incomplete</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>'
expect_status 200 signed -X PUT --data-binary "$rule" "$bucket?lifecycle"
expect_status 200 signed "$bucket?lifecycle"
for field in '<ID>abort-incomplete</ID>' '<Status>Enabled</Status>' '<AbortIncompleteMultipartUpload>' '<DaysAfterInitiation>1</DaysAfterInitiation>'; do
    grep -Fq "$field" "$scratch/body" || { echo 'fixture lacks the enabled abort lifecycle rule' >&2; exit 1; }
done
expect_status 404 signed --head "$bucket/private/known-absent"
expect_status 200 signed -X PUT --data-binary 'disposable' "$bucket/private/preflight"
expect_status 200 signed "$bucket/private/preflight"
expect_status 403 fixture_curl "$bucket/private/preflight"
expect_status 204 signed -X DELETE "$bucket/private/preflight"

run_one() {
    env -u DATABASE_URL_FILE cargo test --locked "$@" -- --ignored --exact --nocapture | tee "$scratch/results"
    grep -Eq '^test result: ok\. 1 passed; 0 failed;' "$scratch/results" || {
        echo 'expected exactly one selected test' >&2
        exit 1
    }
}
run_one --lib storage::tests::private_s3_round_trip
run_one --test storage_contract s3_backend_contract
if $memory; then
    for backend in local s3; do
        STORAGE_MEMORY_BASELINE=1 run_one --test storage_contract "${backend}_stream_memory"
        (unset STORAGE_MEMORY_BASELINE; run_one --test storage_contract "${backend}_stream_memory")
    done
fi
