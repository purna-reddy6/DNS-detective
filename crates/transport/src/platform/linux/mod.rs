//! Linux-only kernel-bypass performance paths. Compiled only under
//! `cfg(target_os = "linux")`, so `cargo build`/`cargo check` on this
//! macOS machine never even attempts to compile this module — the
//! absence of build errors referencing it is itself the evidence the
//! `cfg` gating is correct here, not evidence the code inside is correct.
//! Every item in this module is explicitly best-effort: written against
//! the target crate's documented API to the best of this session's
//! knowledge, but never compiled, run, or tested, since doing any of
//! those requires an actual Linux kernel this environment doesn't have.

pub mod af_xdp;
pub mod ebpf_stub;
pub mod io_uring;

pub fn io_uring_available() -> bool {
    io_uring::is_supported()
}

pub fn af_xdp_available() -> bool {
    false // see af_xdp.rs -- requires hardware this project can't validate against
}

pub fn ebpf_filter_available() -> bool {
    false // see ebpf_stub.rs -- requires a BPF-capable kernel + typically root
}

pub fn pin_current_thread_to_core(core_id: usize) -> bool {
    core_affinity::set_for_current(core_affinity::CoreId { id: core_id })
}
