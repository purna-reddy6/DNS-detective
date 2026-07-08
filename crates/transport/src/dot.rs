use std::sync::Arc;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use rustls_pemfile::{certs, private_key};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::warn;

use crate::error::TransportError;
use crate::handler::{ClientContext, QueryHandler, TransportKind};

/// Loads a TLS server configuration from a PEM certificate chain and
/// private key, restricted to TLS 1.3 (Blueprint Phase 7: "configure TLS
/// handshakes using safe cryptographic suites, such as Rustls with TLS
/// 1.3"). `rustls`'s default provider already refuses to negotiate below
/// TLS 1.2 and prefers 1.3; this pins it to 1.3 only.
pub fn load_tls_config(cert_path: &str, key_path: &str) -> Result<ServerConfig, TransportError> {
    crate::ensure_crypto_provider();
    let cert_file = std::fs::File::open(cert_path)?;
    let mut cert_reader = std::io::BufReader::new(cert_file);
    let cert_chain = certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;

    let key_file = std::fs::File::open(key_path)?;
    let mut key_reader = std::io::BufReader::new(key_file);
    let key = private_key(&mut key_reader)
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?
        .ok_or_else(|| TransportError::Io(std::io::Error::other("no private key found in key file")))?;

    let config = ServerConfig::builder_with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;
    Ok(config)
}

/// Serves DNS-over-TLS (RFC 7858) on an already-bound listener: TLS-1.3
/// handshake, then the same RFC 1035 2-byte length-prefixed framing as
/// plain TCP (Phase 2), just running over the encrypted stream instead.
pub async fn serve_dot(listener: TcpListener, acceptor: TlsAcceptor, handler: Arc<dyn QueryHandler>) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    warn!(error = %e, %peer, "DoT TLS handshake failed");
                    return;
                }
            };
            let codec = LengthDelimitedCodec::builder().length_field_length(2).big_endian().new_codec();
            let mut framed = Framed::new(tls_stream, codec);
            while let Some(frame) = framed.next().await {
                let bytes = match frame {
                    Ok(b) => b,
                    Err(e) => {
                        warn!(error = %e, %peer, "DoT frame decode error");
                        break;
                    }
                };
                let ctx = ClientContext {
                    peer,
                    transport: TransportKind::Dot,
                    is_encrypted: true,
                };
                let response = handler.handle(bytes.to_vec(), ctx).await;
                if response.is_empty() {
                    continue;
                }
                if let Err(e) = framed.send(Bytes::from(response)).await {
                    warn!(error = %e, %peer, "failed to send DoT response");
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
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;

    fn build_query(qname_labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&99u16.to_be_bytes());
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
    async fn dot_round_trip_over_a_self_signed_certificate() {
        crate::ensure_crypto_provider();
        // Generate a throwaway self-signed cert/key for this test only.
        let rcgen::CertifiedKey { cert, key_pair } = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.der().clone();
        let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());

        let server_config = ServerConfig::builder_with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler: Arc<dyn QueryHandler> = Arc::new(StubHandler {
            answer_ip: Ipv4Addr::new(127, 0, 0, 55),
        });
        tokio::spawn(serve_dot(listener, acceptor, handler));

        // Client trusts only our one self-signed cert (no system CA store
        // involved), proving the handshake actually authenticates against
        // the certificate this test generated.
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_config));

        let tcp_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from("localhost").unwrap();
        let tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();

        let codec = LengthDelimitedCodec::builder().length_field_length(2).big_endian().new_codec();
        let mut framed = Framed::new(tls_stream, codec);
        let query = build_query(&["dot", "example"], dns_wire::qtype::A);
        framed.send(Bytes::from(query)).await.unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), framed.next())
            .await
            .expect("response timed out")
            .unwrap()
            .unwrap();
        let response = dns_wire::Message::decode(&frame).unwrap();
        assert!(response.header.qr);
        assert_eq!(response.answers[0].rdata, dns_wire::RData::A([127, 0, 0, 55]));
    }
}
