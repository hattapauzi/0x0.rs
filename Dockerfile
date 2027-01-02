# The dashboard's static files. Node.js stays in this stage.
FROM node:24.24.0-bookworm-slim AS dashboard

WORKDIR /app/dashboard

COPY dashboard/package.json dashboard/package-lock.json dashboard/.npmrc ./
RUN npm ci --ignore-scripts

COPY dashboard ./
RUN npm run build

FROM rust:1.95.0-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY templates ./templates
COPY assets ./assets
COPY migrations ./migrations
COPY --from=dashboard /app/dashboard/dist ./dashboard/dist

# A released program must not lack its dashboard.
ENV ZERO_HOST_REQUIRE_DASHBOARD=1

RUN cargo build --locked --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/0x0/data /var/lib/0x0/scratch /run/0x0-media

COPY --from=builder /app/target/release/0x0 /usr/local/bin/0x0

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/0x0"]
CMD ["serve"]

FROM debian:bookworm-slim AS onnxruntime

ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) arch=x64; sum=bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503 ;; \
        arm64) arch=aarch64; sum=81a46251dd90da4122f4b9ceb4433f836fbc79ee1eddffca7c09033af81a1939 ;; \
        *) echo "no ONNX Runtime for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    name=onnxruntime-linux-$arch-1.32.0; \
    curl -fsSL --proto '=https' -o /tmp/ort.tgz \
        "https://github.com/microsoft/onnxruntime/releases/download/v1.32.0/$name.tgz"; \
    echo "$sum  /tmp/ort.tgz" | sha256sum -c -; \
    mkdir /ort; \
    tar -xzf /tmp/ort.tgz -C /ort --strip-components=1

FROM debian:bookworm-slim AS nsfw

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /models /run/0x0-nsfw

COPY --from=onnxruntime /ort/lib/libonnxruntime.so.1.32.0 /usr/local/lib/
COPY --from=onnxruntime /ort/LICENSE /ort/ThirdPartyNotices.txt /usr/share/doc/onnxruntime/
COPY --from=builder /app/target/release/0x0 /usr/local/bin/0x0

ENV ORT_DYLIB_PATH=/usr/local/lib/libonnxruntime.so.1.32.0

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/0x0"]
CMD ["nsfw-scorer", "--socket", "/run/0x0-nsfw/scorer.sock", "--model", "/models/model.onnx"]

FROM debian:bookworm-slim AS media

RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg fonts-liberation poppler-utils \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /run/0x0-media

COPY --from=builder /app/target/release/0x0 /usr/local/bin/0x0

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/0x0"]
CMD ["media-sandbox", "--socket", "/run/0x0-media/sandbox.sock"]
