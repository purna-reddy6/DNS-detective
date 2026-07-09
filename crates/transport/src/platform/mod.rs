//! Platform-specific performance paths (Blueprint Section 7 / Section 14
//! / Phase 12). The kernel-bypass techniques described there — `io_uring`,
//! `AF_XDP`, eBPF/XDP packet filtering — are Linux-specific and cannot be
//! compiled, run, or verified on this development machine (macOS/XNU).
//! `linux` holds real, best-effort code behind `cfg(target_os = "linux")`
//! for each, explicitly marked as unverified here; `fallback` is the
//! portable no-op used everywhere else (including this machine), so the
//! rest of the codebase can call these functions unconditionally without
//! `#[cfg]` scattered through it.

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(not(target_os = "linux"))]
pub mod fallback;

#[cfg(target_os = "linux")]
pub use linux as active;

#[cfg(not(target_os = "linux"))]
pub use fallback as active;
