# Build with the same toolchain as the native release archives.
FROM rust:1.96.1-bookworm AS builder
WORKDIR /usr/src/geometerdb
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p geometerdb-cli --bin geometerdb \
    && ./target/release/geometerdb demo \
    && ./target/release/geometerdb test --template support

FROM debian:bookworm-slim AS runtime
RUN groupadd --gid 10001 geometerdb \
    && useradd --uid 10001 --gid geometerdb --home-dir /data --create-home geometerdb
COPY --from=builder /usr/src/geometerdb/target/release/geometerdb /usr/local/bin/geometerdb
COPY LICENSE /usr/share/doc/geometerdb/LICENSE
WORKDIR /data
USER 10001:10001
EXPOSE 7432
ENTRYPOINT ["geometerdb"]
CMD ["demo"]
