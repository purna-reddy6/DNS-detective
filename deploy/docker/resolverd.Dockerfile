# Multi-stage build for resolverd (Blueprint Section 17: "the
# authoritative and recursive server engines are packaged as lightweight
# multi-stage Docker containers"). Build from the repository root:
#   docker build -f deploy/docker/resolverd.Dockerfile -t dns-detective/resolverd .

FROM rust:1-slim-bookworm AS builder
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release -p resolverd

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --no-create-home --shell /usr/sbin/nologin dnsuser
COPY --from=builder /build/target/release/resolverd /usr/local/bin/resolverd
USER dnsuser
EXPOSE 53/udp 53/tcp 853/tcp 443/tcp 853/udp 9153/tcp
ENTRYPOINT ["/usr/local/bin/resolverd"]
CMD ["--bind", "0.0.0.0", "--port", "53"]
