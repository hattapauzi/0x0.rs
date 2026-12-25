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
    docker run --rm --user "$user" --volume "$scratch/models:/models" \
        "$image" model fetch --dir /models
fi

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
