FROM rust:1.95.0-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY templates ./templates
COPY assets ./assets
COPY migrations ./migrations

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

FROM debian:bookworm-slim AS media

RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0700 -o 10001 -g 10001 /run/0x0-media

COPY --from=builder /app/target/release/0x0 /usr/local/bin/0x0

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/0x0"]
CMD ["media-sandbox", "--socket", "/run/0x0-media/sandbox.sock"]
