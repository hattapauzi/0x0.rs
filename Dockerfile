FROM rust:1.95.0-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY migrations ./migrations

RUN cargo build --locked --release

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/0x0 /usr/local/bin/0x0

USER 10001:10001

ENTRYPOINT ["/usr/local/bin/0x0"]
CMD ["serve"]
