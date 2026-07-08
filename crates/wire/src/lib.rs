//! `dns-wire`: zero-copy DNS message wire-format parser and serializer.
//!
//! Implements Blueprint Section 2 (DNS Protocol Internals) and Section 15
//! Phase 1 (Zero-Copy Packet Parser): the 12-byte header, Question/Answer/
//! Authority/Additional sections, name compression with loop protection,
//! EDNS(0)/OPT handling, and the legacy-512-byte / EDNS-payload truncation
//! rule. "Zero-copy" here means variable-length fields (names, RDATA) are
//! borrowed slices into the original packet buffer rather than copied onto
//! the heap — not that the decoder performs literally zero allocations
//! (small inline `SmallVec`s are used for section/label lists and spill to
//! the heap only for pathological packets).

pub mod buffer;
pub mod error;
pub mod header;
pub mod message;
pub mod name;
pub mod question;
pub mod rdata;
pub mod record;
pub mod types;

pub use buffer::{ByteReader, ByteWriter};
pub use error::CodecError;
pub use header::Header;
pub use message::Message;
pub use name::{apply_0x20, matches_0x20, Name, OwnedName};
pub use question::Question;
pub use rdata::opt::EdnsMeta;
pub use record::{OwnedRData, OwnedRecord, RData, ResourceRecord};
pub use types::{qclass, qtype};
