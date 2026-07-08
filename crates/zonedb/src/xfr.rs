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
