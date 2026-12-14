# Multi-stage build for the GeometerDB CLI and HTTP/MCP server.

FROM rust:1.85-bookworm AS builder

WORKDIR /usr/src/geometerdb

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked -p geometerdb-cli --bin geometerdb

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/src/geometerdb/target/release/geometerdb /usr/local/bin/geometerdb

WORKDIR /data

EXPOSE 7432

ENTRYPOINT ["geometerdb"]
CMD ["demo"]
