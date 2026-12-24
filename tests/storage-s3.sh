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

# shellcheck source=tests/s3-fixture.sh
source tests/s3-fixture.sh

scratch=$(mktemp -d)
cleanup() {
    local result=0
    s3_fixture_stop || result=$?
    rm -rf -- "$scratch"
    return "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

s3_fixture_start storage-contract

run_one() {
    env -u DATABASE_URL_FILE cargo test --locked "$@" -- --ignored --exact --nocapture | tee "$scratch/results"
    grep -Eq '^test result: ok\. 1 passed; 0 failed;' "$scratch/results" || {
        echo 'expected exactly one selected test' >&2
        exit 1
    }
}
run_one --lib storage::tests::private_s3_round_trip
run_one --test storage_contract s3_backend_contract
run_one --test storage_contract s3_storage_marker
if $memory; then
    for backend in local s3; do
        STORAGE_MEMORY_BASELINE=1 run_one --test storage_contract "${backend}_stream_memory"
        (unset STORAGE_MEMORY_BASELINE; run_one --test storage_contract "${backend}_stream_memory")
    done
fi
