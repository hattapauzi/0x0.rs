#!/usr/bin/env bash
# Shared disposable private S3 fixture helper (RustFS v1.1.0, Docker Hub amd64/arm64 index).
# Sourced by tests/storage-s3.sh and tests/public-contract.sh. Do not execute standalone.
# Never enables shell tracing or prints generated credentials.

S3_FIXTURE_IMAGE='rustfs/rustfs@sha256:2b7ab5b97481d4670de29826b09999ec809ad94e1825cec39642023477742620'
S3_FIXTURE_CONTAINER=''
S3_FIXTURE_SCRATCH=''

s3_fixture_curl() {
    curl -q --silent --noproxy '*' --max-time 5 "$@"
}

s3_fixture_signed() {
    s3_fixture_curl \
        --config <(printf 'aws-sigv4 = "aws:amz:us-east-1:s3"\nuser = "%s:%s"\n' "$STORAGE_S3_ACCESS" "$STORAGE_S3_SECRET") \
        "$@"
}

s3_fixture_expect_status() {
    local expected=$1 actual
    shift
    actual=$("$@" --output "$S3_FIXTURE_SCRATCH/body" --write-out '%{http_code}')
    if [[ $actual != "$expected" ]]; then
        printf 'S3 fixture preflight: expected HTTP %s, got %s\n' "$expected" "$actual" >&2
        return 1
    fi
}

s3_fixture_start() {
    local bucket_name=${1:-storage-contract}
    S3_FIXTURE_SCRATCH=$(mktemp -d)
    STORAGE_S3_ACCESS=$(openssl rand -hex 12)
    STORAGE_S3_SECRET=$(openssl rand -hex 32)
    export STORAGE_S3_ACCESS STORAGE_S3_SECRET
    export RUSTFS_ACCESS_KEY=$STORAGE_S3_ACCESS RUSTFS_SECRET_KEY=$STORAGE_S3_SECRET
    S3_FIXTURE_CONTAINER=$(docker create --publish 127.0.0.1::9000 --env RUSTFS_ACCESS_KEY --env RUSTFS_SECRET_KEY "$S3_FIXTURE_IMAGE")
    unset RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY
    docker start "$S3_FIXTURE_CONTAINER" >/dev/null
    local binding
    binding=$(docker port "$S3_FIXTURE_CONTAINER" 9000/tcp)
    if [[ ! $binding =~ ^127\.0\.0\.1:[0-9]+$ ]]; then
        echo 'invalid fixture port binding' >&2
        return 1
    fi
    export STORAGE_S3_ENDPOINT="http://$binding"
    export STORAGE_S3_BUCKET="$bucket_name"
    export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

    local healthy=false attempt
    for ((attempt = 0; attempt < 30; attempt++)); do
        if s3_fixture_curl --max-time 1 --fail "$STORAGE_S3_ENDPOINT/health" >/dev/null; then
            healthy=true
            break
        fi
        sleep 1
    done
    $healthy || { echo 'private S3 fixture did not become healthy' >&2; return 1; }

    local bucket="$STORAGE_S3_ENDPOINT/$bucket_name"
    s3_fixture_expect_status 200 s3_fixture_signed -X PUT "$bucket"
    s3_fixture_expect_status 200 s3_fixture_signed "$bucket?versioning"
    grep -q 'VersioningConfiguration' "$S3_FIXTURE_SCRATCH/body"
    if grep -Eq 'Enabled|Suspended|<Status>' "$S3_FIXTURE_SCRATCH/body"; then
        echo 'fixture bucket must never have been versioned' >&2
        return 1
    fi
    local rule='<LifecycleConfiguration><Rule><ID>abort-incomplete</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>'
    s3_fixture_expect_status 200 s3_fixture_signed -X PUT --data-binary "$rule" "$bucket?lifecycle"
    s3_fixture_expect_status 200 s3_fixture_signed "$bucket?lifecycle"
    local field
    for field in '<ID>abort-incomplete</ID>' '<Status>Enabled</Status>' '<AbortIncompleteMultipartUpload>' '<DaysAfterInitiation>1</DaysAfterInitiation>'; do
        grep -Fq "$field" "$S3_FIXTURE_SCRATCH/body" || { echo 'fixture lacks the enabled abort lifecycle rule' >&2; return 1; }
    done
    s3_fixture_expect_status 404 s3_fixture_signed --head "$bucket/private/known-absent"
    s3_fixture_expect_status 200 s3_fixture_signed -X PUT --data-binary 'disposable' "$bucket/private/preflight"
    s3_fixture_expect_status 200 s3_fixture_signed "$bucket/private/preflight"
    s3_fixture_expect_status 403 s3_fixture_curl "$bucket/private/preflight"
    s3_fixture_expect_status 204 s3_fixture_signed -X DELETE "$bucket/private/preflight"
}

s3_fixture_stop() {
    local result=0
    if [[ -n ${S3_FIXTURE_CONTAINER:-} ]]; then
        docker rm -fv "$S3_FIXTURE_CONTAINER" >/dev/null || result=$?
        S3_FIXTURE_CONTAINER=''
    fi
    if [[ -n ${S3_FIXTURE_SCRATCH:-} && -d $S3_FIXTURE_SCRATCH ]]; then
        rm -rf -- "$S3_FIXTURE_SCRATCH"
        S3_FIXTURE_SCRATCH=''
    fi
    return "$result"
}
