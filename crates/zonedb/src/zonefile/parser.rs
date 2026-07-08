use std::net::{Ipv4Addr, Ipv6Addr};

use dns_wire::{qclass, qtype, OwnedName, OwnedRData, OwnedRecord};
use thiserror::Error;

use super::lexer::{preprocess, tokenize, unquote};

#[derive(Debug, Error)]
pub enum ZoneFileError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("name error: {0}")]
    Name(#[from] dns_wire::CodecError),
    #[error("syntax error: {0}")]
    Syntax(String),
}

#[derive(Debug, Clone)]
pub struct ParsedZone {
    pub origin: OwnedName,
    pub records: Vec<OwnedRecord>,
}

pub fn parse_zone_file(path: &str) -> Result<ParsedZone, ZoneFileError> {
    let content = std::fs::read_to_string(path)?;
    parse_zone_str(&content, None)
}

fn parse_name_token(tok: &str, origin: &OwnedName) -> Result<OwnedName, ZoneFileError> {
    if tok == "@" {
        return Ok(origin.clone());
    }
    if let Some(stripped) = tok.strip_suffix('.') {
        return Ok(OwnedName::from_ascii(stripped)?);
    }
    if origin.is_root() {
        Ok(OwnedName::from_ascii(tok)?)
    } else {
        let combined = format!("{tok}.{}", origin.to_ascii_string());
        Ok(OwnedName::from_ascii(&combined)?)
    }
}

fn is_class_token(tok: &str) -> Option<u16> {
    if tok.eq_ignore_ascii_case("IN") {
        Some(qclass::IN)
    } else {
        None
    }
}

/// Parses zone-file text into a flat list of records. `default_origin`
/// seeds `$ORIGIN` for files that don't declare one explicitly (as
/// `named.conf`-style zone declarations typically supply externally).
pub fn parse_zone_str(content: &str, default_origin: Option<&str>) -> Result<ParsedZone, ZoneFileError> {
    let mut origin = match default_origin {
        Some(s) => OwnedName::from_ascii(s)?,
        None => OwnedName::root(),
    };
    let mut default_ttl: Option<u32> = None;
    let mut last_name: Option<OwnedName> = None;
    let mut last_class: u16 = qclass::IN;
    let mut records = Vec::new();

    for logical_line in preprocess(content) {
        let tokens = tokenize(&logical_line.text);
        if tokens.is_empty() {
            continue;
        }

        if tokens[0].eq_ignore_ascii_case("$ORIGIN") {
            let tok = tokens.get(1).ok_or_else(|| ZoneFileError::Syntax("$ORIGIN missing argument".into()))?;
            origin = parse_name_token(tok, &origin)?;
            continue;
        }
        if tokens[0].eq_ignore_ascii_case("$TTL") {
            let tok = tokens.get(1).ok_or_else(|| ZoneFileError::Syntax("$TTL missing argument".into()))?;
            default_ttl = Some(tok.parse().map_err(|_| ZoneFileError::Syntax(format!("invalid $TTL value: {tok}")))?);
            continue;
        }

        let mut idx = 0usize;
        let name = if logical_line.name_omitted {
            last_name.clone().ok_or_else(|| ZoneFileError::Syntax("owner name omitted with no prior record".into()))?
        } else {
            let tok = tokens.first().ok_or_else(|| ZoneFileError::Syntax("empty record line".into()))?;
            idx = 1;
            parse_name_token(tok, &origin)?
        };

        let mut ttl = default_ttl;
        let mut class = last_class;
        loop {
            let Some(tok) = tokens.get(idx) else {
                return Err(ZoneFileError::Syntax(format!("record for {name} has no type")));
            };
            if tok.chars().all(|c| c.is_ascii_digit()) && !tok.is_empty() {
                ttl = Some(tok.parse().map_err(|_| ZoneFileError::Syntax(format!("invalid TTL: {tok}")))?);
                idx += 1;
            } else if let Some(c) = is_class_token(tok) {
                class = c;
                idx += 1;
            } else {
                break;
            }
        }

        let rtype_str = tokens[idx].to_ascii_uppercase();
        idx += 1;
        let rdata_tokens = &tokens[idx..];
        let rdata = parse_rdata(&rtype_str, rdata_tokens, &origin)?;
        let rtype = rtype_code(&rtype_str)?;

        records.push(OwnedRecord {
            name: name.clone(),
            rtype,
            rclass: class,
            ttl: ttl.unwrap_or(3600),
            rdata,
        });

        last_name = Some(name);
        last_class = class;
    }

    Ok(ParsedZone { origin, records })
}

fn rtype_code(s: &str) -> Result<u16, ZoneFileError> {
    Ok(match s {
        "A" => qtype::A,
        "AAAA" => qtype::AAAA,
        "NS" => qtype::NS,
        "CNAME" => qtype::CNAME,
        "SOA" => qtype::SOA,
        "MX" => qtype::MX,
        "TXT" => qtype::TXT,
        "CAA" => qtype::CAA,
        "SRV" => qtype::SRV,
        "PTR" => qtype::PTR,
        "NAPTR" => qtype::NAPTR,
        "SVCB" => qtype::SVCB,
        "HTTPS" => qtype::HTTPS,
        other => return Err(ZoneFileError::Syntax(format!("unsupported record type: {other}"))),
    })
}

fn parse_rdata(rtype: &str, tokens: &[String], origin: &OwnedName) -> Result<OwnedRData, ZoneFileError> {
    let need = |i: usize| -> Result<&String, ZoneFileError> {
        tokens.get(i).ok_or_else(|| ZoneFileError::Syntax(format!("{rtype} record missing field {i}")))
    };
    Ok(match rtype {
        "A" => {
            let tok = need(0)?;
            let addr: Ipv4Addr = tok.parse().map_err(|_| ZoneFileError::Syntax(format!("invalid IPv4 address: {tok}")))?;
            OwnedRData::A(addr.octets())
        }
        "AAAA" => {
            let tok = need(0)?;
            let addr: Ipv6Addr = tok.parse().map_err(|_| ZoneFileError::Syntax(format!("invalid IPv6 address: {tok}")))?;
            OwnedRData::Aaaa(addr.octets())
        }
        "NS" => OwnedRData::Ns(parse_name_token(need(0)?, origin)?),
        "CNAME" => OwnedRData::Cname(parse_name_token(need(0)?, origin)?),
        "PTR" => OwnedRData::Ptr(parse_name_token(need(0)?, origin)?),
        "SOA" => OwnedRData::Soa {
            mname: parse_name_token(need(0)?, origin)?,
            rname: parse_name_token(need(1)?, origin)?,
            serial: need(2)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SOA serial".into()))?,
            refresh: need(3)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SOA refresh".into()))?,
            retry: need(4)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SOA retry".into()))?,
            expire: need(5)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SOA expire".into()))?,
            minimum: need(6)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SOA minimum".into()))?,
        },
        "MX" => OwnedRData::Mx {
            preference: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid MX preference".into()))?,
            exchange: parse_name_token(need(1)?, origin)?,
        },
        "TXT" => {
            let strings = tokens.iter().map(|t| unquote(t).as_bytes().to_vec()).collect();
            OwnedRData::Txt(strings)
        }
        "CAA" => OwnedRData::Caa {
            flags: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid CAA flags".into()))?,
            tag: unquote(need(1)?).as_bytes().to_vec(),
            value: unquote(need(2)?).as_bytes().to_vec(),
        },
        "SRV" => OwnedRData::Srv {
            priority: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SRV priority".into()))?,
            weight: need(1)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SRV weight".into()))?,
            port: need(2)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SRV port".into()))?,
            target: parse_name_token(need(3)?, origin)?,
        },
        "NAPTR" => OwnedRData::Naptr {
            order: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid NAPTR order".into()))?,
            preference: need(1)?.parse().map_err(|_| ZoneFileError::Syntax("invalid NAPTR preference".into()))?,
            flags: unquote(need(2)?).as_bytes().to_vec(),
            services: unquote(need(3)?).as_bytes().to_vec(),
            regexp: unquote(need(4)?).as_bytes().to_vec(),
            replacement: parse_name_token(need(5)?, origin)?,
        },
        // SvcParams (the key=value list following priority+target) aren't
        // parsed into structured fields here -- stored as an empty params
        // blob. A documented simplification: SVCB/HTTPS records with only
        // priority+target (e.g. AliasMode, priority 0) round-trip fully;
        // ServiceMode params do not.
        "SVCB" => OwnedRData::Svcb {
            priority: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid SVCB priority".into()))?,
            target: parse_name_token(need(1)?, origin)?,
            params: Vec::new(),
        },
        "HTTPS" => OwnedRData::Https {
            priority: need(0)?.parse().map_err(|_| ZoneFileError::Syntax("invalid HTTPS priority".into()))?,
            target: parse_name_token(need(1)?, origin)?,
            params: Vec::new(),
        },
        other => return Err(ZoneFileError::Syntax(format!("unsupported record type: {other}"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_soa_ns_a_mx_txt_fixture() {
        let zone = r#"
$ORIGIN example.com.
$TTL 3600
@       IN  SOA ns1.example.com. admin.example.com. (
                2024010100 ; serial
                3600       ; refresh
                900        ; retry
                604800     ; expire
                3600 )     ; minimum
@       IN  NS  ns1.example.com.
@       IN  MX  10 mail.example.com.
www     IN  A   192.0.2.1
        IN  A   192.0.2.2
mail    IN  A   192.0.2.10
txt     IN  TXT "hello world"
"#;
        let parsed = parse_zone_str(zone, None).unwrap();
        assert_eq!(parsed.origin.to_ascii_string(), "example.com");

        let soa = parsed.records.iter().find(|r| r.rtype == qtype::SOA).unwrap();
        assert_eq!(soa.name.to_ascii_string(), "example.com");
        match &soa.rdata {
            OwnedRData::Soa { serial, minimum, .. } => {
                assert_eq!(*serial, 2024010100);
                assert_eq!(*minimum, 3600);
            }
            _ => panic!("expected SOA rdata"),
        }

        let a_records: Vec<_> = parsed.records.iter().filter(|r| r.rtype == qtype::A && r.name.to_ascii_string() == "www.example.com").collect();
        assert_eq!(a_records.len(), 2, "owner-name-omitted continuation line should inherit www's name");

        let mx = parsed.records.iter().find(|r| r.rtype == qtype::MX).unwrap();
        match &mx.rdata {
            OwnedRData::Mx { preference, exchange } => {
                assert_eq!(*preference, 10);
                assert_eq!(exchange.to_ascii_string(), "mail.example.com");
            }
            _ => panic!("expected MX rdata"),
        }

        let txt = parsed.records.iter().find(|r| r.rtype == qtype::TXT).unwrap();
        match &txt.rdata {
            OwnedRData::Txt(strings) => assert_eq!(strings[0], b"hello world"),
            _ => panic!("expected TXT rdata"),
        }
    }

    #[test]
    fn relative_names_are_qualified_against_origin() {
        let zone = "$ORIGIN foo.com.\nwww IN A 10.0.0.1\n";
        let parsed = parse_zone_str(zone, None).unwrap();
        assert_eq!(parsed.records[0].name.to_ascii_string(), "www.foo.com");
    }

    #[test]
    fn caa_srv_naptr_records_parse() {
        let zone = r#"
$ORIGIN example.com.
@    IN CAA 0 issue "letsencrypt.org"
_sip._tcp IN SRV 10 60 5060 sipserver.example.com.
naptr IN NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .
"#;
        let parsed = parse_zone_str(zone, None).unwrap();
        let caa = parsed.records.iter().find(|r| r.rtype == qtype::CAA).unwrap();
        match &caa.rdata {
            OwnedRData::Caa { flags, tag, value } => {
                assert_eq!(*flags, 0);
                assert_eq!(tag, b"issue");
                assert_eq!(value, b"letsencrypt.org");
            }
            _ => panic!("expected CAA"),
        }
        let srv = parsed.records.iter().find(|r| r.rtype == qtype::SRV).unwrap();
        assert_eq!(srv.name.to_ascii_string(), "_sip._tcp.example.com");
        let naptr = parsed.records.iter().find(|r| r.rtype == qtype::NAPTR).unwrap();
        match &naptr.rdata {
            OwnedRData::Naptr { order, .. } => assert_eq!(*order, 100),
            _ => panic!("expected NAPTR"),
        }
    }

    #[test]
    fn unsupported_record_type_is_a_syntax_error_not_a_panic() {
        let zone = "www IN WEIRDTYPE something\n";
        let err = parse_zone_str(zone, None).unwrap_err();
        assert!(matches!(err, ZoneFileError::Syntax(_)));
    }
}
