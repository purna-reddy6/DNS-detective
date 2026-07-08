use std::sync::Arc;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::warn;

use crate::handler::{ClientContext, QueryHandler, TransportKind};

/// Serves DNS-over-TCP on an already-bound listener. Per RFC 1035 §4.2.2,
/// every DNS message on a TCP stream is prefixed with a 16-bit big-endian
/// length field with no 512-byte ceiling. Rather than hand-rolling that
/// framing loop, this reuses `tokio_util::codec::LengthDelimitedCodec`
/// configured for a 2-byte big-endian length field — a well-maintained,
/// widely used implementation of exactly that framing rule.
pub async fn serve_tcp(listener: TcpListener, handler: Arc<dyn QueryHandler>) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let handler = handler.clone();
        tokio::spawn(async move {
            let codec = LengthDelimitedCodec::builder()
                .length_field_length(2)
                .big_endian()
                .new_codec();
            let mut framed = Framed::new(stream, codec);
            while let Some(frame) = framed.next().await {
                let bytes = match frame {
                    Ok(b) => b,
                    Err(e) => {
                        warn!(error = %e, %peer, "TCP frame decode error");
                        break;
                    }
                };
                let ctx = ClientContext {
                    peer,
                    transport: TransportKind::Tcp,
                    is_encrypted: false,
                };
                let response = handler.handle(bytes.to_vec(), ctx).await;
                if response.is_empty() {
                    continue;
                }
                if let Err(e) = framed.send(Bytes::from(response)).await {
                    warn!(error = %e, %peer, "failed to send TCP response");
                    break;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::StubHandler;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn build_query(qname_labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&42u16.to_be_bytes());
        buf.push(0x01);
        buf.push(0x00);
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        for l in qname_labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf
    }

    #[tokio::test]
    async fn round_trips_a_query_over_tcp_with_length_prefix_framing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(127, 0, 0, 9),
        });
        tokio::spawn(serve_tcp(listener, handler));

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let codec = LengthDelimitedCodec::builder()
            .length_field_length(2)
            .big_endian()
            .new_codec();
        let mut framed = Framed::new(stream, codec);
        let query = build_query(&["tcp", "example"], dns_wire::qtype::A);
        framed.send(Bytes::from(query)).await.unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), framed.next())
            .await
            .expect("response timed out")
            .unwrap()
            .unwrap();
        let response = dns_wire::Message::decode(&frame).unwrap();
        assert!(response.header.qr);
        assert_eq!(response.answers[0].rdata, dns_wire::RData::A([127, 0, 0, 9]));
    }
}
