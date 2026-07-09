use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dns_wire::header::rcode;
use dns_wire::{qclass, qtype, Header, Message, OwnedName, OwnedRData, OwnedRecord, Question, ResourceRecord};
use dns_zonedb::{XfrResponseKind, ZoneBackend, ZoneChange};
use futures::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{info, warn};

use crate::state::AuthorityState;

#[derive(Debug, Clone)]
pub struct SecondaryConfig {
    pub primary: SocketAddr,
    pub zone: OwnedName,
    pub refresh_interval: Duration,
}

fn framed_codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder().length_field_length(2).big_endian().new_codec()
}

async fn tcp_query(addr: SocketAddr, packet: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let stream = TcpStream::connect(addr).await?;
    let mut framed = Framed::new(stream, framed_codec());
    framed.send(Bytes::from(packet)).await?;
    let frame = framed
        .next()
        .await
        .ok_or_else(|| std::io::Error::other("connection closed with no response"))??;
    Ok(frame.to_vec())
}

fn current_local_serial(state: &AuthorityState) -> u32 {
    let (records, _) = state.backend.find_records(state.backend.origin(), qtype::SOA);
    records
        .first()
        .and_then(|r| match &r.rdata {
            OwnedRData::Soa { serial, .. } => Some(*serial),
            _ => None,
        })
        .unwrap_or(0)
}

async fn query_primary_serial(primary: SocketAddr, zone: &OwnedName) -> std::io::Result<u32> {
    let mut wire = Vec::new();
    zone.encode(&mut wire);
    let mut reader = dns_wire::ByteReader::new(&wire);
    let qname = dns_wire::Name::decode(&mut reader).expect("just-encoded name must decode");
    let header = Header {
        id: rand::random(),
        rd: false,
        qdcount: 1,
        ..Default::default()
    };
    let question = Question {
        qname,
        qtype: qtype::SOA,
        qclass: qclass::IN,
    };
    let mut packet = Vec::new();
    header.encode(&mut packet);
    question.encode(&mut packet);

    let response = tcp_query(primary, packet).await?;
    let msg = Message::decode(&response).map_err(std::io::Error::other)?;
    msg.answers
        .iter()
        .find_map(|r| match &r.rdata {
            dns_wire::RData::Soa { serial, .. } => Some(*serial),
            _ => None,
        })
        .ok_or_else(|| std::io::Error::other("primary SOA response had no SOA record"))
}

/// Requests a transfer from `primary`: IXFR carrying `local_serial` in the
/// Authority section per RFC 1995, which the primary may answer either
/// incrementally or with a full zone (a compliant fallback it takes when
/// it has no matching history).
async fn request_transfer(primary: SocketAddr, zone: &OwnedName, local_serial: u32) -> std::io::Result<Vec<OwnedRecord>> {
    let mut wire = Vec::new();
    zone.encode(&mut wire);
    let mut reader = dns_wire::ByteReader::new(&wire);
    let qname = dns_wire::Name::decode(&mut reader).expect("just-encoded name must decode");
    let header = Header {
        id: rand::random(),
        qdcount: 1,
        nscount: 1,
        ..Default::default()
    };
    let question = Question {
        qname,
        qtype: qtype::IXFR,
        qclass: qclass::IN,
    };
    let requester_soa = ResourceRecord {
        name: dns_wire::Name::root(),
        rtype: qtype::SOA,
        rclass: qclass::IN,
        ttl: 0,
        rdata: dns_wire::RData::Soa {
            mname: dns_wire::Name::root(),
            rname: dns_wire::Name::root(),
            serial: local_serial,
            refresh: 0,
            retry: 0,
            expire: 0,
            minimum: 0,
        },
    };

    let mut packet = Vec::new();
    header.encode(&mut packet);
    question.encode(&mut packet);
    requester_soa.encode(&mut packet);

    let response = tcp_query(primary, packet).await?;
    let msg = Message::decode(&response).map_err(std::io::Error::other)?;
    if msg.header.rcode != rcode::NOERROR {
        return Err(std::io::Error::other(format!("transfer request refused: rcode {}", msg.header.rcode)));
    }
    Ok(msg.answers.iter().map(OwnedRecord::from).collect())
}

async fn check_and_sync(state: &AuthorityState, config: &SecondaryConfig) {
    let local_serial = current_local_serial(state);
    let primary_serial = match query_primary_serial(config.primary, &config.zone).await {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "secondary: failed to query primary SOA");
            return;
        }
    };
    if primary_serial <= local_serial {
        return; // already current
    }

    match request_transfer(config.primary, &config.zone, local_serial).await {
        Ok(records) => match dns_zonedb::parse_xfr_response(&records) {
            Some(XfrResponseKind::Incremental { deleted, added }) => {
                let mut changes: Vec<ZoneChange> = deleted.into_iter().map(|record| ZoneChange { delete: true, record }).collect();
                changes.extend(added.into_iter().map(|record| ZoneChange { delete: false, record }));
                match state.backend.apply_changes(changes) {
                    Ok(new_serial) => info!(new_serial, "secondary converged via IXFR"),
                    Err(e) => warn!(error = %e, "secondary: failed applying IXFR changes"),
                }
            }
            Some(XfrResponseKind::FullZone(records)) => {
                state.backend.replace_all(records);
                info!(new_serial = primary_serial, "secondary converged via full AXFR");
            }
            None => warn!("secondary: primary returned an unparseable transfer response"),
        },
        Err(e) => warn!(error = %e, "secondary: transfer request failed"),
    }
}

/// The secondary's replication loop (Blueprint Phase 11): re-checks the
/// primary's SOA serial on a timer, or immediately when a NOTIFY wakes it
/// up, and converges via IXFR (falling back to AXFR) whenever it's behind.
pub async fn run_secondary_loop(state: Arc<AuthorityState>, config: SecondaryConfig) {
    loop {
        check_and_sync(&state, &config).await;
        tokio::select! {
            _ = tokio::time::sleep(config.refresh_interval) => {}
            _ = state.notify_received.notified() => {}
        }
    }
}
