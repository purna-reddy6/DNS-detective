pub mod memory;

use dns_wire::{OwnedName, OwnedRecord};
use thiserror::Error;

use crate::dynamic_update::ZoneChange;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("zone file parse error: {0}")]
    ZoneFile(#[from] crate::zonefile::ZoneFileError),
}

/// The outcome of a lookup against a zone database, distinguishing a
/// direct hit, a wildcard-synthesized hit, an empty-but-existing name
/// (NODATA), and a name that doesn't exist at all (NXDOMAIN) -- the three
/// response shapes an authoritative server must be able to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupStatus {
    Found,
    FoundWildcard,
    NoData,
    NxDomain,
}

/// The storage abstraction decoupling the authoritative query-answering
/// path from how zone data is actually held (Blueprint Section 5's
/// `ZoneBackend` trait). `MemoryZoneBackend` is the implementation used
/// throughout this project; a `sled`-backed variant for the "millions of
/// dynamically updated domains" scale path (Blueprint Section 4) is a
/// natural extension behind the same trait, added under the
/// `persistent-backend` feature.
pub trait ZoneBackend: Send + Sync {
    fn origin(&self) -> &OwnedName;
    fn find_records(&self, name: &OwnedName, rtype: u16) -> (Vec<OwnedRecord>, LookupStatus);
    fn find_closest_delegation(&self, name: &OwnedName) -> Option<(OwnedName, Vec<OwnedRecord>)>;
    fn apply_changes(&self, changes: Vec<ZoneChange>) -> Result<u32, DbError>;
    fn load_zone_file(&self, path: &str) -> Result<(), DbError>;
    fn all_records(&self) -> Vec<OwnedRecord>;
    /// Atomically replaces the entire zone content (used when a secondary
    /// applies a full-zone AXFR response, Blueprint Phase 11).
    fn replace_all(&self, records: Vec<OwnedRecord>);
}
