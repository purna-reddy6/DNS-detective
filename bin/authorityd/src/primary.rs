use std::net::SocketAddr;
use std::time::Duration;

use dns_wire::header::opcode;
use dns_wire::{qclass, qtype, Header, OwnedName, Question};
use tokio::net::UdpSocket;
use tracing::warn;

/// Sends a NOTIFY packet to every configured secondary (Blueprint Section
/// 4: "when a zone file is updated on the primary server, the primary
/// transmits a NOTIFY transaction packet to all configured secondary
/// servers"). Best-effort: a secondary that's temporarily unreachable
/// just falls back to its own refresh-timer polling, so failures here are
/// logged, not propagated.
pub async fn notify_secondaries(secondaries: &[SocketAddr], zone: &OwnedName) {
    for &addr in secondaries {
        if let Err(e) = send_notify(addr, zone).await {
            warn!(error = %e, %addr, %zone, "failed to send NOTIFY");
        }
    }
}

async fn send_notify(addr: SocketAddr, zone: &OwnedName) -> std::io::Result<()> {
    let id: u16 = rand::random();
    let header = Header {
        id,
        opcode: opcode::NOTIFY,
        aa: true,
        qdcount: 1,
        ..Default::default()
    };
    let mut owned_wire = Vec::new();
    zone.encode(&mut owned_wire);
    let mut reader = dns_wire::ByteReader::new(&owned_wire);
    let qname = dns_wire::Name::decode(&mut reader).expect("just-encoded name must decode");
    let question = Question {
        qname,
        qtype: qtype::SOA,
        qclass: qclass::IN,
    };

    let mut packet = Vec::new();
    header.encode(&mut packet);
    question.encode(&mut packet);

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&packet, addr).await?;
    // Best-effort ack wait; a missed ack doesn't matter since the
    // secondary's own refresh timer is the reliability backstop.
    let mut buf = [0u8; 512];
    let _ = tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut buf)).await;
    Ok(())
}
