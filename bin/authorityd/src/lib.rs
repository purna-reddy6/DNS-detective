//! Library half of `authorityd`, split out so integration tests (and any
//! future embedding) can drive the primary/secondary replication logic
//! in-process rather than only via the compiled binary.

pub mod handler;
pub mod primary;
pub mod secondary;
pub mod state;
