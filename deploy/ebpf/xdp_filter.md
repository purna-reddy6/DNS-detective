# eBPF/XDP early-drop filter policy

Referenced from `crates/transport/src/platform/linux/ebpf_stub.rs`, which
documents why no BPF bytecode is included in this repository: loading a
real eBPF program requires a Linux kernel with BPF support (and typically
`CAP_BPF`/root), and the eBPF-target half of an `aya`-based build normally
needs a nightly Rust toolchain — none of which is available to compile,
load, or verify against in this development environment. This document
describes the *policy* a real filter would enforce; it is not itself
runnable.

## Intended behavior

An XDP program attached to the DNS-serving interface(s) would, entirely in
kernel space before any packet reaches userspace:

1. Parse just the Ethernet/IP/UDP headers (never touching the DNS payload)
   to extract the source subnet (masked per `security.rate_limiting.
   subnet_ipv4_mask`/`subnet_ipv6_mask`, matching `dns-config`'s Section 18
   schema) and destination port.
2. Look up a per-subnet counter in a BPF hash map, incrementing it and
   comparing against `security.rate_limiting.queries_per_second_threshold`.
3. Return `XDP_DROP` for traffic over budget, `XDP_PASS` otherwise.

This is functionally the same policy `crates/transport::rrl::RateLimiter`
already implements and this project already tests in userspace — the eBPF
version would enforce it several layers earlier (before the kernel even
allocates a socket buffer for the packet), which is the actual performance
win Blueprint Section 14 describes, at the cost of needing a real Linux
kernel and BPF toolchain to build and load.

## Why the userspace `RateLimiter` is what's actually shipped

Given this environment can't compile, load, or test BPF bytecode at all,
shipping a `.bpf.rs` program here would be unverified in a way that's
qualitatively worse than the honest "not implemented" stance taken in
`ebpf_stub.rs`: a userspace bug is at worst a bad response; a wrong eBPF
verifier interaction can fail to load entirely, or (in principle, though
the verifier is designed to prevent this) misbehave in kernel context. The
userspace `RateLimiter` in `crates/transport::rrl` is the actual, tested
enforcement point in this project.
