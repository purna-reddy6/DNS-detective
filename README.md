# DNS Detective

A production-grade, encrypted, distributed DNS infrastructure built from
scratch in Rust — a recursive resolver, an authoritative server, a custom
wire-format parser, a 2Q cache, DNSSEC, and DNS-over-TLS/HTTPS/QUIC —
implemented end-to-end from the plan in `Advanced DNS Infrastructure
Blueprint.pdf`.

For the full, phase-by-phase build log (what was built, why, the design
decisions made, and the actual commands used to verify each piece), see
**[`PROGRESS.md`](./PROGRESS.md)**. This README is the practical "how do I
run it" guide.

## What this project actually is

Two programs that speak real DNS to each other and to the internet:

1. **`resolverd`** — a *recursive resolver*. You ask it "what's the
   address for example.com?" and it goes out and does the real, live
   lookup (root → `.com` → example.com's own servers), caches the answer,
   and gives it back to you — exactly what your laptop's DNS settings
   point at today.
2. **`authorityd`** — an *authoritative server*. It owns one specific
   domain's records (read from a zone file) and answers questions about
   that domain directly, without needing the internet at all. Two
   instances of it can also replicate a zone between each other
   (primary/secondary, via NOTIFY + AXFR/IXFR).

Everything else this project implements — the 2Q cache, DNSSEC
validation, encrypted transports, rate limiting, telemetry — is machinery
*inside* those two programs. You only ever run `resolverd` or `authorityd`
directly.

## Architecture at a glance

```
Client (dig / curl / openssl s_client / a QUIC client)
   |  UDP / TCP / DoT(853) / DoH(443) / DoQ(853)
   v
dns-transport  (the network engine, shared by both daemons)
   |
   +-- resolverd -> dns-resolver::resolve() -> dns-cache (2Q) -> the internet
   |
   `-- authorityd -> dns-zonedb::MemoryZoneBackend -> a zone file on disk
```

Everything is one Cargo workspace: 8 library crates (`crates/`) + 2
binaries (`bin/resolverd`, `bin/authorityd`) + standalone test crates
(`tests/`) + a fuzz target (`fuzz/`).

## Prerequisites

- **Rust**, installed via [rustup](https://rustup.rs):
  ```bash
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  source "$HOME/.cargo/env"
  ```
  This project was built and tested against stable Rust 1.96 on macOS
  (aarch64/Darwin). It also builds on Linux (see the
  [Running on Linux](#running-on-linux) section below for what changes).
- **`dig`** for manually querying the servers (pre-installed on macOS and
  most Linux distributions; on Debian/Ubuntu: `sudo apt install dnsutils`).
- **`openssl`** to test the encrypted transports (pre-installed almost
  everywhere).
- **Docker** (optional) if you want to run it in containers —
  see [Docker](#docker-optional).

## Quick start

```bash
cd DNS-detective
source "$HOME/.cargo/env"      # once per new terminal
cargo build --workspace        # compiles everything
cargo test --workspace         # runs all 133 automated checks
```

## Running the recursive resolver (`resolverd`)

Start it (plain UDP/TCP, on an unprivileged port so you don't need `sudo`):
```bash
cargo run -p resolverd -- --bind 127.0.0.1 --port 15353
```
Leave that terminal running. In a **second terminal**, ask it something:
```bash
dig @127.0.0.1 -p 15353 example.com A
dig @127.0.0.1 -p 15353 +tcp example.com A
```
Stop it with `Ctrl+C` in its terminal when you're done.

### With encrypted transports (DoT / DoH / DoQ)

A dev certificate is already generated at `deploy/certs/` (if it's
missing, regenerate it — see [Regenerating the dev
certificate](#regenerating-the-dev-certificate)):
```bash
cargo run -p resolverd -- --bind 127.0.0.1 --port 15353 \
  --tls-cert deploy/certs/dev.crt --tls-key deploy/certs/dev.key \
  --dot-port 8853 --doh-port 8443 --doq-port 8854
```
```bash
openssl s_client -connect 127.0.0.1:8853 -tls1_3          # DNS over TLS
curl -sk -H 'content-type: application/dns-message' \
  --data-binary @query.bin https://127.0.0.1:8443/dns-query    # DNS over HTTPS
```

### Metrics

```bash
curl http://127.0.0.1:9153/metrics
```

## Running the authoritative server (`authorityd`)

Serve the sample zone included in this repo:
```bash
cargo run -p authorityd -- --bind 127.0.0.1 --port 15354 \
  --origin example.com --zone-file deploy/zones/example.com.zone
```
```bash
dig @127.0.0.1 -p 15354 www.example.com A
```

### Primary + secondary replication

Two terminals:
```bash
# Terminal A -- primary, notifies the secondary on every change
cargo run -p authorityd -- --bind 127.0.0.1 --port 15364 --origin example.com \
  --zone-file deploy/zones/example.com.zone --notify 127.0.0.1:15365

# Terminal B -- secondary, bootstraps via AXFR then stays in sync via IXFR
cargo run -p authorityd -- --bind 127.0.0.1 --port 15365 --origin example.com \
  --secondary-of 127.0.0.1:15364 --refresh-secs 3
```
Reload the primary's zone file live without dropping connections:
```bash
kill -HUP <authorityd-pid>
```

## Understanding a `dig` query and its output

A command like:
```bash
dig @127.0.0.1 -p 15354 www.example.com A
```
breaks down as: *"Ask the server at `127.0.0.1`, port `15354`, for the
**A record** of `www.example.com`."*

**`A` is the record type** — it tells the server what *kind* of answer you
want. Swap it out for a different one to get a different kind of answer
for the same name:

| Type | Asks for | Example answer |
|---|---|---|
| `A` | IPv4 address | `192.0.2.10` |
| `AAAA` | IPv6 address | `2001:db8::10` |
| `MX` | Mail server for this domain | where email gets delivered |
| `TXT` | Arbitrary text | SPF/verification strings |
| `NS` | Who's authoritative for this zone | `ns1.example.com` |
| `SOA` | Zone admin info (serial number, etc.) | used for replication/caching |
| `CNAME` | "This name is really an alias for another name" | |

Try a few against the sample zone:
```bash
dig @127.0.0.1 -p 15354 example.com MX +short
dig @127.0.0.1 -p 15354 example.com TXT +short
dig @127.0.0.1 -p 15354 example.com SOA +short
```

### Reading the full output, section by section

Example (from actually running `resolverd` against the live internet):
```
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 39038
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;example.com.                   IN      A

;; ANSWER SECTION:
EXaMPLE.coM.            300     IN      A       172.66.147.243
EXaMPLE.coM.            300     IN      A       104.20.23.154

;; Query time: 73 msec
;; SERVER: 127.0.0.1#15353(127.0.0.1)
;; MSG SIZE  rcvd: 83
```

- **`opcode: QUERY`** — a normal lookup request (not an update or a zone
  transfer).
- **`status: NOERROR`** — success. (A non-existent domain would say
  `NXDOMAIN` instead.)
- **`id: 39038`** — a random ticket number matching this reply to the
  question that was asked.
- **`flags: qr rd ra`** — three yes/no switches: `qr` = "this is a
  **r**esponse", `rd` = "**r**ecursion was **d**esired" (you asked the
  server to do all the legwork), `ra` = "**r**ecursion is **a**vailable"
  (yes, it can).
- **`QUERY: 1, ANSWER: 2, ...`** — counts of items in each section below.
- **QUESTION SECTION** — echoes back what you asked.
- **ANSWER SECTION** — the real result. Here, example.com has *two* IP
  addresses (common, for load balancing). `300` is the TTL — "cache this
  for 300 seconds before asking again."
- **The mixed-up capitalization (`EXaMPLE.coM`) is not a bug** — DNS names
  are case-insensitive, so this resolver deliberately scrambles the case
  when it asks the *real* upstream server, as a security measure: an
  off-path attacker trying to forge a reply would have to guess that exact
  scrambled pattern too, which is very hard, making forged answers much
  harder to slip past the resolver. The real server echoing the same
  scrambled case back proves it's the genuine server, and that text just
  passes straight through to you.
- **`Query time`** — how long the real, live lookup took.
- **`MSG SIZE`** — the reply's size in bytes on the wire.

## Running on Linux

Everything above works identically on Linux — the commands don't change.
A few things are different under the hood:

- **This project was built and tested on macOS**; Linux builds are
  expected to work (the code is portable, ordinary `tokio`-based Rust) but
  haven't been run on Linux in this project's own verification. If you hit
  a build issue on Linux, it's most likely a missing system package for
  the TLS/crypto dependencies — install a C toolchain and OpenSSL headers
  first:
  ```bash
  sudo apt install build-essential pkg-config libssl-dev   # Debian/Ubuntu
  ```
- **Extra Linux-only code paths compile in automatically.** This project
  has a few features that only exist on Linux (gated with
  `#[cfg(target_os = "linux")]`), because the underlying kernel APIs don't
  exist on macOS:
  - `core_affinity`-based CPU-core pinning.
  - A best-effort `io_uring` UDP receive-loop implementation
    (`crates/transport/src/platform/linux/io_uring.rs`) — written against
    the `io-uring` crate's documented API but never compiled or run, since
    this development machine has no `io_uring` at all. Treat it as an
    unverified starting point, not tested code.
  - `AF_XDP` and eBPF/XDP packet filtering are **deliberately left
    unimplemented** even on Linux (`af_xdp.rs`, `ebpf_stub.rs` return a
    clear error) — both need real kernel/hardware/root access to write
    safely, which wasn't available to validate against during
    development. See `deploy/ebpf/xdp_filter.md` for what a real
    implementation would do.
- **`SO_REUSEPORT` load-balances properly on Linux.** This project's
  `bind_reuseport_udp` (letting several worker sockets share one port) was
  tested on macOS and found that macOS doesn't spread UDP traffic evenly
  across such sockets the way Linux does — on Linux you should see actual
  even distribution across workers, which is the behavior the code was
  originally designed around.
- **Binding to port 53 directly** (the real DNS port, instead of the
  unprivileged `15353`/`15354` used throughout this guide) needs root on
  both platforms:
  ```bash
  sudo cargo run -p resolverd -- --bind 0.0.0.0 --port 53
  ```

## Docker (optional)

Multi-stage Dockerfiles and a full compose stack (both daemons +
Prometheus + Grafana) are in `deploy/docker/`:
```bash
docker compose -f deploy/docker/compose.yaml up --build
```
Requires a running Docker daemon (Docker Desktop, OrbStack, or
equivalent).

## Regenerating the dev certificate

`deploy/certs/` is git-ignored (it's local, throwaway dev material). If
it's missing:
```bash
mkdir -p deploy/certs
openssl req -x509 -newkey rsa:2048 -keyout deploy/certs/dev.key \
  -out deploy/certs/dev.crt -days 365 -nodes -subj "/CN=localhost"
```

## Project layout

```
crates/
  wire/        # DNS wire-format parser/serializer (zero-copy)
  cache/       # concurrent 2Q cache with RFC 2308 negative caching
  zonedb/      # authoritative zone database + RFC1035 zone file parser
  resolver/    # the recursive resolution engine
  dnssec/      # DNSSEC validation & signing
  transport/   # UDP/TCP/DoT/DoH/DoQ + rate limiting + DNS cookies
  telemetry/   # Prometheus metrics + logging
  config/      # the typed YAML configuration schema
bin/
  resolverd/   # the recursive resolver daemon
  authorityd/  # the authoritative server daemon
deploy/        # Docker, Kubernetes, BGP, and observability configs
tests/         # RFC-compliance and differential test suites
fuzz/          # cargo-fuzz target for the wire parser
```

## Further reading

- **`PROGRESS.md`** — the full build log: every phase, every design
  decision, every verification command actually run, and what's honestly
  scaffolded vs. fully working.
- **`CHAT_HISTORY.md`** — the conversation this project was built through,
  end to end.
- **`Advanced DNS Infrastructure Blueprint.pdf`** — the original 51-page
  spec this project implements.
