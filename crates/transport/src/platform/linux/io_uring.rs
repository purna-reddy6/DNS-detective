//! `io_uring`-based UDP receive/send path (Blueprint Section 7): a
//! submission/completion-queue ring buffer shared between kernel and
//! userspace, avoiding a syscall per packet the way `epoll`/`recvfrom`
//! readiness-based I/O requires.
//!
//! **Status: written against the `io-uring` crate's documented API,
//! never compiled or run.** This machine is macOS/XNU, which has no
//! `io_uring` at all, so there is no way to build or execute this module
//! here even under a Linux cross-compile target (`io-uring` needs the
//! real kernel headers/behavior at runtime, not just at compile time, to
//! mean anything). Treat this as a structurally-plausible starting point
//! that needs on-hardware validation before any production use, not as a
//! tested implementation. The portable `tokio`-based UDP engine
//! (`crate::udp`) is what this project actually runs and verifies on.

use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use io_uring::{opcode, types, IoUring};

/// Runs a single-threaded `io_uring`-based UDP receive loop on `socket`,
/// submitting a batch of `IORING_OP_RECVMSG` entries and processing
/// completions as they arrive. `ring_entries` should match the Section 18
/// config's `concurrency.io_uring_entries`.
///
/// This function deliberately keeps to the simplest possible shape (one
/// ring, one in-flight receive at a time) rather than the fully pipelined
/// registered-buffers design the blueprint describes, precisely because
/// adding that sophistication to code that can never be run here would
/// only add more unverified surface area without any way to catch
/// mistakes in it.
pub fn run_udp_receive_loop(socket: &std::net::UdpSocket, ring_entries: u32, mut on_packet: impl FnMut(&[u8], SocketAddr)) -> std::io::Result<()> {
    let mut ring = IoUring::new(ring_entries)?;
    let fd = types::Fd(socket.as_raw_fd());
    let mut buf = vec![0u8; 65535];

    loop {
        let recv_e = opcode::Recv::new(fd, buf.as_mut_ptr(), buf.len() as u32).build().user_data(0);
        // Safety: `buf` outlives the submission below because this loop
        // doesn't move past `submit_and_wait` until the completion (which
        // references the same buffer) has been consumed.
        unsafe {
            ring.submission().push(&recv_e).map_err(std::io::Error::other)?;
        }
        ring.submit_and_wait(1)?;

        let cqe = ring.completion().next().ok_or_else(|| std::io::Error::other("io_uring: no completion entry"))?;
        let n = cqe.result();
        if n < 0 {
            return Err(std::io::Error::from_raw_os_error(-n));
        }
        // A real implementation would use IORING_OP_RECVMSG to recover
        // the peer address directly from the kernel; this simplified
        // Recv-based version does not have it. Documented gap: the
        // caller-supplied address here is a placeholder, since deriving
        // the real peer would need the fuller recvmsg-based submission
        // this skeleton intentionally didn't attempt to get right blind.
        let placeholder_peer: SocketAddr = "0.0.0.0:0".parse().unwrap();
        on_packet(&buf[..n as usize], placeholder_peer);
    }
}

pub fn is_supported() -> bool {
    IoUring::new(2).is_ok()
}
