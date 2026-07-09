use arc_swap::ArcSwap;
use dns_wire::{OwnedName, OwnedRecord};
use std::sync::Arc;

use crate::backend::{DbError, LookupStatus, ZoneBackend};
use crate::dynamic_update::ZoneChange;
use crate::radix::RadixDb;
use crate::zonefile;

/// The in-memory `ZoneBackend`: an `ArcSwap<RadixDb>` gives lock-free reads
/// and an atomic, zero-downtime swap on reload (Blueprint Section 4(c)):
/// a new `RadixDb` is built completely off to the side (from a full zone
/// file re-parse, or a cloned-and-mutated copy for dynamic updates), and
/// only once it's fully constructed does `ArcSwap::store` publish it —
/// concurrent readers always see either the fully-old or fully-new
/// database, never a partially-updated one.
pub struct MemoryZoneBackend {
    origin: OwnedName,
    db: ArcSwap<RadixDb>,
}

impl MemoryZoneBackend {
    pub fn new(origin: OwnedName) -> Self {
        MemoryZoneBackend {
            origin,
            db: ArcSwap::from(Arc::new(RadixDb::new())),
        }
    }

    pub fn from_records(origin: OwnedName, records: Vec<OwnedRecord>) -> Self {
        MemoryZoneBackend {
            origin,
            db: ArcSwap::from(Arc::new(RadixDb::from_records(records))),
        }
    }
}

impl ZoneBackend for MemoryZoneBackend {
    fn origin(&self) -> &OwnedName {
        &self.origin
    }

    fn find_records(&self, name: &OwnedName, rtype: u16) -> (Vec<OwnedRecord>, LookupStatus) {
        let db = self.db.load();
        let (records, was_wildcard) = db.find_with_wildcard(name, rtype);
        if !records.is_empty() {
            (records, if was_wildcard { LookupStatus::FoundWildcard } else { LookupStatus::Found })
        } else if db.exists(name) {
            (Vec::new(), LookupStatus::NoData)
        } else {
            (Vec::new(), LookupStatus::NxDomain)
        }
    }

    fn find_closest_delegation(&self, name: &OwnedName) -> Option<(OwnedName, Vec<OwnedRecord>)> {
        self.db.load().find_closest_delegation(name)
    }

    fn apply_changes(&self, changes: Vec<ZoneChange>) -> Result<u32, DbError> {
        let current = self.db.load();
        let mut new_db = (**current).clone();
        for change in changes {
            if change.delete {
                new_db.remove(&change.record);
            } else {
                new_db.insert(change.record);
            }
        }
        let new_serial = new_db.bump_soa_serial(&self.origin);
        self.db.store(Arc::new(new_db));
        Ok(new_serial)
    }

    fn load_zone_file(&self, path: &str) -> Result<(), DbError> {
        let parsed = zonefile::parse_zone_file(path)?;
        let new_db = RadixDb::from_records(parsed.records);
        self.db.store(Arc::new(new_db));
        Ok(())
    }

    fn all_records(&self) -> Vec<OwnedRecord> {
        self.db.load().all_records()
    }

    fn replace_all(&self, records: Vec<OwnedRecord>) {
        self.db.store(Arc::new(RadixDb::from_records(records)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_wire::{qclass, qtype, OwnedRData};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Barrier;

    fn a_record(owner: &str) -> OwnedRecord {
        OwnedRecord {
            name: OwnedName::from_ascii(owner).unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A([1, 2, 3, 4]),
        }
    }

    #[test]
    fn nxdomain_vs_nodata_vs_found() {
        let backend = MemoryZoneBackend::from_records(
            OwnedName::from_ascii("example.com").unwrap(),
            vec![a_record("www.example.com")],
        );
        let (records, status) = backend.find_records(&OwnedName::from_ascii("www.example.com").unwrap(), qtype::A);
        assert_eq!(status, LookupStatus::Found);
        assert_eq!(records.len(), 1);

        let (_, status) = backend.find_records(&OwnedName::from_ascii("www.example.com").unwrap(), qtype::MX);
        assert_eq!(status, LookupStatus::NoData);

        let (_, status) = backend.find_records(&OwnedName::from_ascii("nope.example.com").unwrap(), qtype::A);
        assert_eq!(status, LookupStatus::NxDomain);
    }

    /// Concurrent readers must never observe a torn/partial database while
    /// a reload is in progress, and must eventually see the new one.
    #[test]
    fn atomic_swap_is_never_torn_under_concurrent_reads() {
        let backend = Arc::new(MemoryZoneBackend::from_records(
            OwnedName::from_ascii("example.com").unwrap(),
            vec![a_record("stable.example.com")],
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(9));

        let mut readers = Vec::new();
        for _ in 0..8 {
            let backend = Arc::clone(&backend);
            let stop = Arc::clone(&stop);
            let barrier = Arc::clone(&barrier);
            readers.push(std::thread::spawn(move || {
                barrier.wait();
                let name = OwnedName::from_ascii("stable.example.com").unwrap();
                while !stop.load(Ordering::Relaxed) {
                    let (records, status) = backend.find_records(&name, qtype::A);
                    // The pre-existing record must always be readable
                    // consistently, regardless of concurrent reloads.
                    assert_eq!(status, LookupStatus::Found);
                    assert_eq!(records.len(), 1);
                }
            }));
        }

        let writer_backend = Arc::clone(&backend);
        let writer_barrier = Arc::clone(&barrier);
        let writer = std::thread::spawn(move || {
            writer_barrier.wait();
            for i in 0..200 {
                writer_backend
                    .apply_changes(vec![ZoneChange {
                        delete: false,
                        record: a_record(&format!("dynamic{i}.example.com")),
                    }])
                    .unwrap();
            }
        });

        writer.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(backend.all_records().len(), 201); // stable + 200 dynamic
    }
}
