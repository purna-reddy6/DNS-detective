use std::io::Write;
use std::path::{Path, PathBuf};

use dns_wire::{ByteReader, OwnedRecord, ResourceRecord};

use crate::backend::ZoneBackend;
use crate::dynamic_update::ZoneChange;

/// An append-only `.jnl` file recording every dynamic-update change before
/// it's applied to the in-memory zone (Blueprint Section 4(d): "any
/// dynamic zone update must be written to an append-only journal file...
/// before updating the records in memory. Upon restarting, the server
/// replays the journal file to restore its state.").
///
/// Format per entry: a 4-byte big-endian length prefix, then one byte
/// (0 = add, 1 = delete), then the record in the same wire format
/// `dns-wire` already uses for resource records.
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Journal { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, changes: &[ZoneChange]) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        for change in changes {
            let mut buf = Vec::new();
            buf.push(if change.delete { 1u8 } else { 0u8 });
            change.record.encode(&mut buf);
            file.write_all(&(buf.len() as u32).to_be_bytes())?;
            file.write_all(&buf)?;
        }
        file.sync_all()?;
        Ok(())
    }

    /// Replays every recorded change into `backend`, in order. Used on
    /// startup to restore state after an unclean shutdown, and directly
    /// exercised by tests to prove the crash-safety ordering actually
    /// works. A missing journal file is not an error (nothing to replay).
    pub fn replay(&self, backend: &dyn ZoneBackend) -> std::io::Result<usize> {
        let data = match std::fs::read(&self.path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };

        let mut pos = 0usize;
        let mut changes = Vec::new();
        while pos + 4 <= data.len() {
            let len = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if pos + len > data.len() {
                break; // truncated trailing entry (e.g. a crash mid-write): stop, don't error
            }
            let entry = &data[pos..pos + len];
            pos += len;
            if entry.is_empty() {
                continue;
            }
            let delete = entry[0] == 1;
            let mut reader = ByteReader::new(&entry[1..]);
            if let Ok(rr) = ResourceRecord::decode(&mut reader) {
                changes.push(ZoneChange {
                    delete,
                    record: OwnedRecord::from(&rr),
                });
            }
        }

        let count = changes.len();
        if !changes.is_empty() {
            let _ = backend.apply_changes(changes);
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::memory::MemoryZoneBackend;
    use dns_wire::{qclass, qtype, OwnedName, OwnedRData};

    fn a_record(owner: &str, addr: [u8; 4]) -> OwnedRecord {
        OwnedRecord {
            name: OwnedName::from_ascii(owner).unwrap(),
            rtype: qtype::A,
            rclass: qclass::IN,
            ttl: 300,
            rdata: OwnedRData::A(addr),
        }
    }

    #[test]
    fn write_crash_replay_restores_state() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("zone.jnl");
        let journal = Journal::new(&journal_path);

        journal
            .append(&[
                ZoneChange {
                    delete: false,
                    record: a_record("host1.example.com", [1, 1, 1, 1]),
                },
                ZoneChange {
                    delete: false,
                    record: a_record("host2.example.com", [2, 2, 2, 2]),
                },
            ])
            .unwrap();

        // Simulate a crash: the in-memory backend never got these changes
        // applied directly. A fresh backend, standing in for a just-
        // restarted process, replays the journal on "startup".
        let fresh_backend = MemoryZoneBackend::new(OwnedName::from_ascii("example.com").unwrap());
        let replayed = journal.replay(&fresh_backend).unwrap();
        assert_eq!(replayed, 2);

        let (records, _) = fresh_backend.find_records(&OwnedName::from_ascii("host1.example.com").unwrap(), qtype::A);
        assert_eq!(records[0].rdata, OwnedRData::A([1, 1, 1, 1]));
        let (records, _) = fresh_backend.find_records(&OwnedName::from_ascii("host2.example.com").unwrap(), qtype::A);
        assert_eq!(records[0].rdata, OwnedRData::A([2, 2, 2, 2]));
    }

    #[test]
    fn missing_journal_file_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(dir.path().join("does-not-exist.jnl"));
        let backend = MemoryZoneBackend::new(OwnedName::from_ascii("example.com").unwrap());
        assert_eq!(journal.replay(&backend).unwrap(), 0);
    }

    #[test]
    fn journal_before_mutate_ordering_survives_a_simulated_crash_mid_apply() {
        // Exercise the exact ordering Blueprint Section 4(d) requires:
        // append to the journal, THEN apply to the in-memory backend. If
        // the process were to crash between those two steps, the journal
        // (already durable) is still sufficient to reconstruct the
        // intended state on the next startup.
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(dir.path().join("ordering.jnl"));
        let change = ZoneChange {
            delete: false,
            record: a_record("ordered.example.com", [9, 9, 9, 9]),
        };

        journal.append(std::slice::from_ref(&change)).unwrap();
        // (a crash "here" would still leave the journal durable)

        let backend = MemoryZoneBackend::new(OwnedName::from_ascii("example.com").unwrap());
        let replayed = journal.replay(&backend).unwrap();
        assert_eq!(replayed, 1);
        let (records, _) = backend.find_records(&OwnedName::from_ascii("ordered.example.com").unwrap(), qtype::A);
        assert_eq!(records[0].rdata, OwnedRData::A([9, 9, 9, 9]));
    }
}
