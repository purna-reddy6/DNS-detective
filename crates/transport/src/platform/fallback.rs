//! The portable (non-Linux) fallback for `platform::active`: every
//! function here is a documented no-op with the same signature its Linux
//! counterpart has, so calling code doesn't need `#[cfg]` blocks. This is
//! what actually runs on this development machine (macOS/XNU).

/// io_uring is Linux-only; on every other platform this is a no-op and
/// callers should keep using the portable tokio-based UDP/TCP engine
/// (Phases 2/7-9), which is what this project runs on in practice here.
pub fn io_uring_available() -> bool {
    false
}

/// AF_XDP is Linux-only (and further requires root + an XDP-capable NIC
/// driver); always unavailable elsewhere.
pub fn af_xdp_available() -> bool {
    false
}

/// eBPF/XDP packet filtering is Linux-only; always unavailable elsewhere.
pub fn ebpf_filter_available() -> bool {
    false
}

/// NUMA-aware / core-affinity thread pinning is Linux-only in this
/// project (see `dns-resolver::affinity` and `dns-cache::affinity`); a
/// no-op here.
pub fn pin_current_thread_to_core(_core_id: usize) -> bool {
    false
}
