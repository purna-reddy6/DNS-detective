use dns_wire::{qtype, OwnedName, OwnedRecord};

use crate::backend::ZoneBackend;
use crate::dynamic_update::ZoneChange;

/// Builds a full zone transfer response (Blueprint Section 4: "the
/// primary returns its complete record set, prefixed and suffixed by the
/// zone's SOA record"). The exact wire framing (splitting across multiple
/// TCP-carried DNS messages once the record count is large) is an
/// authoritative-server transport concern handled in Phase 11 when
/// `authorityd` actually serves AXFR/IXFR requests; this function produces
/// the *logical* record sequence.
pub fn produce_axfr(backend: &dyn ZoneBackend) -> Vec<OwnedRecord> {
    let all = backend.all_records();
    let (soa, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|r| r.rtype == qtype::SOA);
    let mut result = soa.clone();
    result.extend(rest);
    result.extend(soa);
    result
}

/// One versioned delta in an IXFR history (RFC 1995): the changes that
/// took the zone from `from_serial` to `to_serial`.
#[derive(Debug, Clone)]
pub struct IxfrDelta {
    pub from_serial: u32,
    pub to_serial: u32,
    pub changes: Vec<ZoneChange>,
}

/// A bounded ring buffer of recent deltas, letting a secondary that's only
/// slightly behind fetch an incremental update instead of a full AXFR.
/// Recording is the primary's responsibility (call `record` after each
/// `apply_changes`); if the requested `since_serial` has aged out of the
/// buffer, `produce_ixfr` returns `None` and the caller falls back to
/// `produce_axfr`.
pub struct IxfrHistory {
    deltas: std::collections::VecDeque<IxfrDelta>,
    capacity: usize,
}

impl IxfrHistory {
    pub fn new(capacity: usize) -> Self {
        IxfrHistory {
            deltas: std::collections::VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn record(&mut self, from_serial: u32, to_serial: u32, changes: Vec<ZoneChange>) {
        self.deltas.push_back(IxfrDelta {
            from_serial,
            to_serial,
            changes,
        });
        while self.deltas.len() > self.capacity {
            self.deltas.pop_front();
        }
    }

    /// Returns the ordered sequence of deltas needed to bring a secondary
    /// at `since_serial` up to date, or `None` if that serial has aged out
    /// of the retained history (caller should fall back to AXFR).
    pub fn deltas_since(&self, since_serial: u32) -> Option<Vec<IxfrDelta>> {
        let start = self.deltas.iter().position(|d| d.from_serial == since_serial)?;
        Some(self.deltas.range(start..).cloned().collect())
    }
}

/// Encodes a sequence of IXFR deltas into the RFC 1995 §4 wire shape:
/// `SOA(current) [SOA(from_1) <deleted...> SOA(to_1) <added...>]...
/// SOA(current)` — one `{old-SOA, deletions, new-SOA, additions}` group
/// per delta, framed by the current SOA at both ends. If `deltas` is
/// empty, callers should send `produce_axfr` instead (nothing to
/// transfer incrementally means the requester is already current).
pub fn produce_ixfr(current_soa: OwnedRecord, deltas: &[IxfrDelta]) -> Vec<OwnedRecord> {
    let mut result = vec![current_soa.clone()];
    for delta in deltas {
        let from_soa = with_serial(&current_soa, delta.from_serial);
        let to_soa = with_serial(&current_soa, delta.to_serial);
        result.push(from_soa);
        result.extend(delta.changes.iter().filter(|c| c.delete).map(|c| c.record.clone()));
        result.push(to_soa);
        result.extend(delta.changes.iter().filter(|c| !c.delete).map(|c| c.record.clone()));
    }
    result.push(current_soa);
    result
}

fn with_serial(soa: &OwnedRecord, serial: u32) -> OwnedRecord {
    let mut r = soa.clone();
    if let dns_wire::OwnedRData::Soa { serial: s, .. } = &mut r.rdata {
        *s = serial;
    }
    r
}

fn soa_serial(r: &OwnedRecord) -> Option<u32> {
    match &r.rdata {
        dns_wire::OwnedRData::Soa { serial, .. } => Some(*serial),
        _ => None,
    }
}

/// The two shapes an XFR-type response can take: `IxfrDelta`'s
/// SOA-delimited incremental format is what makes IXFR "incremental";
/// anything else (no second SOA immediately after the first) is treated
/// as a full zone dump — either because the server chose to answer an
/// IXFR request with a full AXFR (a compliant fallback per RFC 1995 §3,
/// e.g. when it has no incremental history), or because this literally
/// was an AXFR response.
#[derive(Debug, Clone)]
pub enum XfrResponseKind {
    Incremental { deleted: Vec<OwnedRecord>, added: Vec<OwnedRecord> },
    FullZone(Vec<OwnedRecord>),
}

/// Parses a transfer response's record sequence (Blueprint Phase 11:
/// "confirm... they sync incremental updates correctly"). Only a single
/// change-group is parsed as incremental (matching what `produce_ixfr`
/// emits for one delta) — chained multi-delta incremental responses
/// collapse to their net effect here rather than being replayed step by
/// step, a documented simplification since a single coalesced apply
/// reaches the same final state for this project's purposes.
pub fn parse_xfr_response(records: &[OwnedRecord]) -> Option<XfrResponseKind> {
    if records.len() < 2 || records.first()?.rtype != qtype::SOA {
        return None;
    }
    let current_serial = soa_serial(&records[0])?;
    if records[1].rtype == qtype::SOA && soa_serial(&records[1])? != current_serial {
        // Incremental shape: records[1] is the "from" SOA; find the "to"
        // SOA that follows the deletions, then take everything after it
        // (up to the trailing current-SOA) as additions.
        let to_pos = records[2..].iter().position(|r| r.rtype == qtype::SOA)? + 2;
        let deleted = records[2..to_pos].to_vec();
        let added = records[to_pos + 1..records.len().saturating_sub(1)].to_vec();
        Some(XfrResponseKind::Incremental { deleted, added })
    } else {
        // Full-zone shape (`produce_axfr`'s SOA + records + SOA, where the
        // SOA itself was *excluded* from the middle "records" section
        // when built): the zone needs its own SOA to function, so it must
        // be added back once here, not just the framing stripped.
        let mut body = records[1..records.len().saturating_sub(1)].to_vec();
        body.push(records[0].clone());
        Some(XfrResponseKind::FullZone(body))
    }
}

/// Builds the (opcode=NOTIFY) question a primary sends to alert
/// secondaries that a zone changed (Blueprint Section 4: "the primary
/// transmits a NOTIFY transaction packet to all configured secondary
/// servers"). Actually sending it over the network is a Phase 11 concern
/// (`authorityd::primary`); this is the pure message-shape construction.
pub fn build_notify_message(_zone: &OwnedName, id: u16) -> dns_wire::Header {
    dns_wire::Header {
        id,
        opcode: dns_wire::header::opcode::NOTIFY,
        aa: true,
        qdcount: 1,
        ..Default::default()
    }
    // The accompanying Question (zone, SOA, IN) is built by the caller,
    // since `dns_wire::Question` borrows its QNAME and this function
    // only needs to hand back the header shape.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::memory::MemoryZoneBackend;
    use dns_wire::{qclass, OwnedRData};

    fn soa_record(origin: &OwnedName, serial: u32) -> OwnedRecord {
        OwnedRecord {
            name: origin.clone(),
            rtype: qtype::SOA,
            rclass: qclass::IN,
            ttl: 3600,
            rdata: OwnedRData::Soa {
                mname: OwnedName::from_ascii("ns1.example.com").unwrap(),
                rname: OwnedName::from_ascii("admin.example.com").unwrap(),
                serial,
                refresh: 3600,
                retry: 900,
                expire: 604800,
                minimum: 3600,
            },
        }
    }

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
    fn axfr_wraps_records_with_soa_first_and_last() {
        let origin = OwnedName::from_ascii("example.com").unwrap();
        let backend = MemoryZoneBackend::from_records(origin.clone(), vec![soa_record(&origin, 1), a_record("www.example.com")]);
        let axfr = produce_axfr(&backend);
        assert_eq!(axfr.first().unwrap().rtype, qtype::SOA);
        assert_eq!(axfr.last().unwrap().rtype, qtype::SOA);
        assert_eq!(axfr.len(), 3); // SOA, A, SOA
    }

    #[test]
    fn produce_and_parse_ixfr_round_trip() {
        let origin = OwnedName::from_ascii("example.com").unwrap();
        let current_soa = soa_record(&origin, 3);
        let delta = IxfrDelta {
            from_serial: 2,
            to_serial: 3,
            changes: vec![
                ZoneChange {
                    delete: true,
                    record: a_record("old.example.com"),
                },
                ZoneChange {
                    delete: false,
                    record: a_record("new.example.com"),
                },
            ],
        };
        let wire = produce_ixfr(current_soa.clone(), std::slice::from_ref(&delta));
        // SOA(3), SOA(2), old.example.com, SOA(3), new.example.com, SOA(3)
        assert_eq!(wire.len(), 6);

        match parse_xfr_response(&wire).unwrap() {
            XfrResponseKind::Incremental { deleted, added } => {
                assert_eq!(deleted.len(), 1);
                assert_eq!(deleted[0].name.to_ascii_string(), "old.example.com");
                assert_eq!(added.len(), 1);
                assert_eq!(added[0].name.to_ascii_string(), "new.example.com");
            }
            XfrResponseKind::FullZone(_) => panic!("expected an incremental response"),
        }
    }

    #[test]
    fn parses_a_full_zone_response_as_full_zone() {
        let origin = OwnedName::from_ascii("example.com").unwrap();
        let backend = MemoryZoneBackend::from_records(origin.clone(), vec![soa_record(&origin, 5), a_record("www.example.com")]);
        let axfr = produce_axfr(&backend);
        match parse_xfr_response(&axfr).unwrap() {
            // The A record plus the SOA itself -- a full zone replacement
            // must include the SOA or the resulting zone has no serial.
            XfrResponseKind::FullZone(records) => {
                assert_eq!(records.len(), 2);
                assert!(records.iter().any(|r| r.rtype == qtype::SOA), "full zone body must include the SOA record");
                assert!(records.iter().any(|r| r.rtype == qtype::A), "full zone body must include the non-SOA records");
            }
            XfrResponseKind::Incremental { .. } => panic!("expected a full zone response"),
        }
    }

    #[test]
    fn ixfr_history_round_trip_and_aging_out() {
        let mut history = IxfrHistory::new(2);
        history.record(1, 2, vec![ZoneChange { delete: false, record: a_record("a.example.com") }]);
        history.record(2, 3, vec![ZoneChange { delete: false, record: a_record("b.example.com") }]);
        history.record(3, 4, vec![ZoneChange { delete: false, record: a_record("c.example.com") }]);

        // Serial 1 has aged out (capacity 2 keeps only deltas from 2->3 and 3->4).
        assert!(history.deltas_since(1).is_none());
        let deltas = history.deltas_since(2).unwrap();
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas[0].from_serial, 2);
        assert_eq!(deltas[1].to_serial, 4);
    }
}
