# Multi-stage build for authorityd. Build from the repository root:
#   docker build -f deploy/docker/authorityd.Dockerfile -t dns-detective/authorityd .

FROM rust:1-slim-bookworm AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release -p authorityd

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin dnsuser
COPY --from=builder /build/target/release/authorityd /usr/local/bin/authorityd
COPY --from=builder /build/deploy/zones /etc/dns-detective/zones
USER dnsuser
EXPOSE 53/udp 53/tcp 9154/tcp
ENTRYPOINT ["/usr/local/bin/authorityd"]
CMD ["--bind", "0.0.0.0", "--port", "53", "--origin", "example.com", "--zone-file", "/etc/dns-detective/zones/example.com.zone"]
