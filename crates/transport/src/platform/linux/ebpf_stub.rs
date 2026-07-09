//! eBPF/XDP early-drop packet filtering (Blueprint Section 14): attaching
//! a filter program directly to the network driver's execution path so
//! malicious traffic (random-subdomain floods, reflection vectors) is
//! dropped in kernel space, before the packet is even copied to
//! userspace or a connection is allocated for it.
//!
//! **Status: design notes only, no implementation attempted.** Loading
//! an eBPF program needs a Linux kernel with BPF support, typically root
//! or `CAP_BPF`/`CAP_NET_ADMIN`, and (for the `aya` pure-Rust eBPF
//! framework) the eBPF-target half of the build normally needs a nightly
//! Rust toolchain to compile the BPF bytecode itself. None of that is
//! available here, and eBPF verifier rejection is exactly the kind of
//! failure mode that can only be discovered by actually loading a
//! program into a real kernel — there is no meaningful way to
//! "best-effort" write a `.bpf.rs` program and claim any confidence in it
//! without that. This module documents the intended design and the
//! `deploy/ebpf/xdp_filter.md` companion note describes the policy, but
//! no BPF bytecode is included.
//!
//! A real implementation (e.g. via `aya`) would attach an XDP program
//! that: parses just the UDP/IP headers (never touching payload) to hash
//! `{source subnet, destination port}`, checks that hash against a
//! kernel-space (BPF map) rate-limit table updated by the userspace RRL
//! logic (`crate::rrl`) this project already implements, and returns
//! `XDP_DROP` for anything over budget -- functionally the same policy as
//! `RateLimiter`, just enforced several layers earlier for traffic that
//! would otherwise reach userspace at all.

pub struct EbpfFilterHandle;

impl EbpfFilterHandle {
    /// Always returns an error on this project: see the module
    /// documentation for why loading real BPF bytecode was not attempted
    /// without a kernel to load it into or verify it against.
    pub fn attach(_interface: &str) -> std::io::Result<Self> {
        Err(std::io::Error::other(
            "eBPF/XDP filtering is not implemented: requires a Linux kernel with BPF support (and typically root), unavailable in this environment",
        ))
    }
}
