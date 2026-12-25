#!/usr/bin/env bash
# Build the nsfw image, install the pinned model and score generated, harmless pictures
# through the real service. NSFW_MODEL_FILE=PATH installs a local copy instead of downloading.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

image=${NSFW_IMAGE:-0x0-nsfw-test}
scratch=$(mktemp -d)
container=''
cleanup() {
    if [[ -n $container ]]; then
        docker rm -f "$container" >/dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker build --quiet --target nsfw --tag "$image" . >/dev/null
mkdir "$scratch/models" "$scratch/run"

# This user, so that the model and the socket belong to whoever runs the test.
user="$(id -u):$(id -g)"
if [[ -n ${NSFW_MODEL_FILE:-} ]]; then
    docker run --rm --network none --user "$user" \
        --volume "$scratch/models:/models" \
        --volume "$(realpath -- "$NSFW_MODEL_FILE"):/source.onnx:ro" \
        "$image" model fetch --dir /models --from /source.onnx
else
    # An interrupted download leaves nothing behind.
    mkdir "$scratch/partial"
    for stop in INT TERM; do
        container=$(docker run --detach --user "$user" --volume "$scratch/partial:/models" \
            "$image" model fetch --dir /models)
        for ((attempt = 0; attempt < 600; attempt++)); do
            [[ -n $(ls -A "$scratch/partial") ]] && break
            sleep 0.05
        done
        [[ -n $(ls -A "$scratch/partial") ]] || { echo 'the download did not start' >&2; exit 1; }
        docker kill --signal "$stop" "$container" >/dev/null
        status=$(timeout 30 docker wait "$container") || status="still running"
        docker rm -f "$container" >/dev/null
        container=''
        if [[ $status != 1 || -n $(ls -A "$scratch/partial") ]]; then
            echo "SIG$stop: status $status, left: $(ls -A "$scratch/partial")" >&2
            exit 1
        fi
        echo "download stopped by SIG$stop: nothing left"
    done
    docker run --rm --user "$user" --volume "$scratch/models:/models" \
        "$image" model fetch --dir /models
fi

# The runtime's own messages name nodes and source paths: only ours may appear, even with ORT_LOG set.
python3 -I - "$scratch/run" <<'PY'
import struct, sys

def number(n):
    out = b""
    while n > 127:
        out, n = out + bytes([n & 127 | 128]), n >> 7
    return out + bytes([n])

def field(tag, value):
    if isinstance(value, int):
        return number(tag << 3) + number(value)
    value = value.encode() if isinstance(value, str) else value
    return number(tag << 3 | 2) + number(len(value)) + value

def tensor(name, dims):
    shape = b"".join(field(1, field(2, d) if isinstance(d, str) else field(1, d)) for d in dims)
    return field(1, name) + field(2, field(1, field(1, 1) + field(2, shape)))

def model(operator):
    node = field(1, "pixel_values") + field(1, "shape") + field(2, "logits")
    node += field(3, "secret_node") + field(4, operator)
    shape = field(1, 2) + field(2, 7) + field(8, "shape") + field(9, struct.pack("<2q", 1, 2))
    graph = field(1, node) + field(2, "g") + field(5, shape)
    graph += field(11, tensor("pixel_values", ["n", 3, 384, 384])) + field(12, tensor("logits", ["n", 2]))
    return field(1, 8) + field(8, field(2, 13)) + field(7, graph)

# An unknown operator fails while loading; this reshape fails while running.
for name, operator in (("load", "SecretOperator"), ("run", "Reshape")):
    with open(f"{sys.argv[1]}/{name}.onnx", "wb") as out:
        out.write(model(operator))
PY
for case in 'load:cannot load the model' 'run:the model failed its first run'; do
    status=0
    output=$(docker run --rm --network none --read-only --user "$user" --env ORT_LOG=verbose \
        --volume "$scratch/run:/run/0x0-nsfw" "$image" \
        nsfw-scorer --socket /run/0x0-nsfw/scorer.sock --model "/run/0x0-nsfw/${case%%:*}.onnx" 2>&1) || status=$?
    if [[ $status != 2 || $output != "nsfw-scorer: ${case#*:}" ]]; then
        printf 'status %s, output:\n%s\n' "$status" "$output" >&2
        exit 1
    fi
    echo "broken model (${case%%:*}): only our message"
done

start() {
    container=$(docker run --detach --network none --read-only --user "$user" \
        --volume "$scratch/models:/models:ro" \
        --volume "$scratch/run:/run/0x0-nsfw" \
        "$image")
    for ((attempt = 0; attempt < 60; attempt++)); do
        [[ -S $scratch/run/scorer.sock ]] && return
        [[ $(docker inspect -f '{{.State.Running}}' "$container") == true ]] || break
        sleep 1
    done
    docker logs "$container" >&2
    echo 'the scorer did not become ready' >&2
    exit 1
}
start

python3 -I - "$scratch/run/scorer.sock" <<'PY'
import hashlib, socket, struct, sys, time

SIDE = 384

def picture(pixel):
    return b"".join(bytes(pixel(x, y)) for y in range(SIDE) for x in range(SIDE))

def noise(seed):
    return hashlib.shake_256(seed).digest(SIDE * SIDE * 3)

# Reference scores: ONNX Runtime 1.32.0 from Python on the same pixels.
PICTURES = {
    "black": (picture(lambda x, y: (0, 0, 0)), 0.2722),
    "grey": (picture(lambda x, y: (128, 128, 128)), 0.1471),
    "skin": (picture(lambda x, y: (224, 172, 138)), 0.1428),
    "gradient": (picture(lambda x, y: (x * 255 // 383, y * 255 // 383, 128)), 0.0382),
    "checks": (picture(lambda x, y: (255, 255, 255) if (x // 48 + y // 48) % 2 else (20, 60, 160)), 0.1706),
    "disc": (picture(lambda x, y: (230, 40, 40) if (x - 192) ** 2 + (y - 192) ** 2 < 120 ** 2 else (240, 240, 240)), 0.0915),
    "noise": (noise(b"0x0"), 0.0549),
}

def ask(op, frames):
    stream = socket.socket(socket.AF_UNIX)
    stream.settimeout(300)
    stream.connect(sys.argv[1])
    stream.sendall(b"0X0N\x01" + struct.pack(">BI", op, len(frames)) + b"".join(frames))
    stream.shutdown(socket.SHUT_WR)
    reply = b""
    while chunk := stream.recv(65536):
        reply += chunk
    assert reply[:5] == b"0X0S\x01", reply[:16]
    return reply[5:]

print("model", ask(1, []).hex())
frames = [pixels for pixels, _ in PICTURES.values()]
ask(2, frames[:1])
started = time.monotonic()
reply = ask(2, frames)
each = (time.monotonic() - started) / len(frames)
scores = struct.unpack(f">{len(frames)}f", reply)
failed = False
for (name, (_, expected)), score in zip(PICTURES.items(), scores):
    print(f"{name:10} {score:.4f} (reference {expected})")
    failed |= abs(score - expected) > 0.02
print(f"time per frame: {each:.2f} s")
sys.exit("scores differ from the reference" if failed else 0)
PY

echo "peak container memory: $(($(docker exec "$container" cat /sys/fs/cgroup/memory.peak) >> 20)) MiB"
docker exec "$container" grep VmHWM /proc/1/status

# SIGTERM must end the service while it is scoring.
python3 -I - "$scratch/run/scorer.sock" <<'PY' &
import socket, struct, sys
stream = socket.socket(socket.AF_UNIX)
stream.connect(sys.argv[1])
try:
    stream.sendall(b"0X0N\x01\x02" + struct.pack(">I", 100) + bytes(384 * 384 * 3 * 100))
    stream.shutdown(socket.SHUT_WR)
    assert stream.recv(1) == b"", "a stopped scorer answered"
except (BrokenPipeError, ConnectionResetError):
    pass
PY
client=$!
sleep 3
started=$(date +%s%N)
docker stop --time 30 "$container" >/dev/null
echo "stopped while scoring in $((($(date +%s%N) - started) / 1000000)) ms"
[[ $(docker inspect -f '{{.State.ExitCode}}' "$container") == 0 ]] || {
    echo 'the scorer did not exit cleanly' >&2
    exit 1
}
wait "$client"
echo ok
