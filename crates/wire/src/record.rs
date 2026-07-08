use smallvec::SmallVec;

use crate::buffer::{ByteReader, ByteWriter};
use crate::error::CodecError;
use crate::name::{Name, OwnedName};
use crate::types::qtype;

/// The variable-length RDATA payload of a resource record, parsed
/// according to its TYPE. `Unknown` is the required fallback for any
/// record type this codec doesn't recognize (Blueprint Section 2 rule 4):
/// the parser must never crash on an unrecognized type, only skip
/// RDLENGTH bytes and retain them as opaque data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData<'a> {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Ns(Name<'a>),
    Cname(Name<'a>),
    Ptr(Name<'a>),
    Soa {
        mname: Name<'a>,
        rname: Name<'a>,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Mx {
        preference: u16,
        exchange: Name<'a>,
    },
    Txt(SmallVec<[&'a [u8]; 4]>),
    Caa {
        flags: u8,
        tag: &'a [u8],
        value: &'a [u8],
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name<'a>,
    },
    Naptr {
        order: u16,
        preference: u16,
        flags: &'a [u8],
        services: &'a [u8],
        regexp: &'a [u8],
        replacement: Name<'a>,
    },
    Svcb {
        priority: u16,
        target: Name<'a>,
        params: &'a [u8],
    },
    Https {
        priority: u16,
        target: Name<'a>,
        params: &'a [u8],
    },
    /// RDATA of an OPT pseudo-RR: a raw TLV option stream. See
    /// `rdata::opt::{EdnsMeta, parse_options}` for interpretation — the
    /// OPT record's real metadata (payload size, extended RCODE, DO flag)
    /// lives in the CLASS/TTL fields, not here.
    Opt(&'a [u8]),
    Rrsig {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        sig_expiration: u32,
        sig_inception: u32,
        key_tag: u16,
        signer_name: Name<'a>,
        signature: &'a [u8],
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: &'a [u8],
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: &'a [u8],
    },
    Nsec {
        next_domain: Name<'a>,
        type_bitmap: &'a [u8],
    },
    Nsec3 {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: &'a [u8],
        next_hashed_owner: &'a [u8],
        type_bitmap: &'a [u8],
    },
    Nsec3Param {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: &'a [u8],
    },
    /// Any record type this codec does not (yet) parse structurally. The
    /// raw RDATA bytes are retained unmodified so the record can still be
    /// forwarded, cached, and re-encoded byte-for-byte.
    Unknown(&'a [u8]),
}

fn read_char_string<'a>(reader: &mut ByteReader<'a>) -> Result<&'a [u8], CodecError> {
    let len = reader.read_u8()? as usize;
    reader.read_bytes(len)
}

fn write_char_string(out: &mut dyn ByteWriter, s: &[u8]) {
    out.write_u8(s.len() as u8);
    out.write_bytes(s);
}

fn decode_svcb_body<'a>(
    reader: &mut ByteReader<'a>,
    end: usize,
) -> Result<(u16, Name<'a>, &'a [u8]), CodecError> {
    let priority = reader.read_u16()?;
    let target = Name::decode(reader)?;
    let params_len = end.saturating_sub(reader.position());
    let params = reader.read_bytes(params_len)?;
    Ok((priority, target, params))
}

impl<'a> RData<'a> {
    /// Decodes RDATA for `rtype`, given `rdlength` bytes are available
    /// starting at the reader's current position. `end` (the absolute
    /// buffer offset immediately after this record's RDATA) is used both
    /// to bound variable-length trailing fields (signatures, digests,
    /// bitmaps) and to defensively resynchronize the cursor afterward.
    pub fn decode(reader: &mut ByteReader<'a>, rtype: u16, rdlength: u16) -> Result<RData<'a>, CodecError> {
        let start = reader.position();
        let end = start
            .checked_add(rdlength as usize)
            .ok_or(CodecError::InvalidRdlength)?;
        if end > reader.len() {
            return Err(CodecError::InvalidRdlength);
        }

        let rdata = match rtype {
            qtype::A => {
                let b = reader.read_bytes(4)?;
                RData::A([b[0], b[1], b[2], b[3]])
            }
            qtype::AAAA => {
                let b = reader.read_bytes(16)?;
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                RData::Aaaa(a)
            }
            qtype::NS => RData::Ns(Name::decode(reader)?),
            qtype::CNAME => RData::Cname(Name::decode(reader)?),
            qtype::PTR => RData::Ptr(Name::decode(reader)?),
            qtype::SOA => {
                let mname = Name::decode(reader)?;
                let rname = Name::decode(reader)?;
                let serial = reader.read_u32()?;
                let refresh = reader.read_u32()?;
                let retry = reader.read_u32()?;
                let expire = reader.read_u32()?;
                let minimum = reader.read_u32()?;
                RData::Soa {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                }
            }
            qtype::MX => {
                let preference = reader.read_u16()?;
                let exchange = Name::decode(reader)?;
                RData::Mx {
                    preference,
                    exchange,
                }
            }
            qtype::TXT => {
                let mut strings: SmallVec<[&'a [u8]; 4]> = SmallVec::new();
                while reader.position() < end {
                    strings.push(read_char_string(reader)?);
                }
                RData::Txt(strings)
            }
            qtype::SRV => {
                let priority = reader.read_u16()?;
                let weight = reader.read_u16()?;
                let port = reader.read_u16()?;
                let target = Name::decode(reader)?;
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            qtype::NAPTR => {
                let order = reader.read_u16()?;
                let preference = reader.read_u16()?;
                let flags = read_char_string(reader)?;
                let services = read_char_string(reader)?;
                let regexp = read_char_string(reader)?;
                let replacement = Name::decode(reader)?;
                RData::Naptr {
                    order,
                    preference,
                    flags,
                    services,
                    regexp,
                    replacement,
                }
            }
            qtype::CAA => {
                let flags = reader.read_u8()?;
                let tag_len = reader.read_u8()? as usize;
                let tag = reader.read_bytes(tag_len)?;
                let value_len = end.saturating_sub(reader.position());
                let value = reader.read_bytes(value_len)?;
                RData::Caa { flags, tag, value }
            }
            qtype::SVCB => {
                let (priority, target, params) = decode_svcb_body(reader, end)?;
                RData::Svcb {
                    priority,
                    target,
                    params,
                }
            }
            qtype::HTTPS => {
                let (priority, target, params) = decode_svcb_body(reader, end)?;
                RData::Https {
                    priority,
                    target,
                    params,
                }
            }
            qtype::OPT => RData::Opt(reader.read_bytes(rdlength as usize)?),
            qtype::RRSIG => {
                let type_covered = reader.read_u16()?;
                let algorithm = reader.read_u8()?;
                let labels = reader.read_u8()?;
                let original_ttl = reader.read_u32()?;
                let sig_expiration = reader.read_u32()?;
                let sig_inception = reader.read_u32()?;
                let key_tag = reader.read_u16()?;
                let signer_name = Name::decode(reader)?;
                let sig_len = end.saturating_sub(reader.position());
                let signature = reader.read_bytes(sig_len)?;
                RData::Rrsig {
                    type_covered,
                    algorithm,
                    labels,
                    original_ttl,
                    sig_expiration,
                    sig_inception,
                    key_tag,
                    signer_name,
                    signature,
                }
            }
            qtype::DNSKEY => {
                let flags = reader.read_u16()?;
                let protocol = reader.read_u8()?;
                let algorithm = reader.read_u8()?;
                let key_len = end.saturating_sub(reader.position());
                let public_key = reader.read_bytes(key_len)?;
                RData::Dnskey {
                    flags,
                    protocol,
                    algorithm,
                    public_key,
                }
            }
            qtype::DS => {
                let key_tag = reader.read_u16()?;
                let algorithm = reader.read_u8()?;
                let digest_type = reader.read_u8()?;
                let digest_len = end.saturating_sub(reader.position());
                let digest = reader.read_bytes(digest_len)?;
                RData::Ds {
                    key_tag,
                    algorithm,
                    digest_type,
                    digest,
                }
            }
            qtype::NSEC => {
                let next_domain = Name::decode(reader)?;
                let bitmap_len = end.saturating_sub(reader.position());
                let type_bitmap = reader.read_bytes(bitmap_len)?;
                RData::Nsec {
                    next_domain,
                    type_bitmap,
                }
            }
            qtype::NSEC3 => {
                let hash_algorithm = reader.read_u8()?;
                let flags = reader.read_u8()?;
                let iterations = reader.read_u16()?;
                let salt_len = reader.read_u8()? as usize;
                let salt = reader.read_bytes(salt_len)?;
                let hash_len = reader.read_u8()? as usize;
                let next_hashed_owner = reader.read_bytes(hash_len)?;
                let bitmap_len = end.saturating_sub(reader.position());
                let type_bitmap = reader.read_bytes(bitmap_len)?;
                RData::Nsec3 {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt,
                    next_hashed_owner,
                    type_bitmap,
                }
            }
            qtype::NSEC3PARAM => {
                let hash_algorithm = reader.read_u8()?;
                let flags = reader.read_u8()?;
                let iterations = reader.read_u16()?;
                let salt_len = reader.read_u8()? as usize;
                let salt = reader.read_bytes(salt_len)?;
                RData::Nsec3Param {
                    hash_algorithm,
                    flags,
                    iterations,
                    salt,
                }
            }
            _ => RData::Unknown(reader.read_bytes(rdlength as usize)?),
        };

        // Defensive resync: whatever the structured parse above consumed,
        // the record's RDATA is exactly `rdlength` bytes by definition, so
        // realign the cursor to `end` in case a variable-length subfield
        // (a compressed Name, an off-spec bitmap) left it short or long.
        // This keeps a single malformed record from cascading into every
        // subsequent record failing to parse.
        if reader.position() != end {
            reader.set_position(end);
        }

        Ok(rdata)
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        match self {
            RData::A(addr) => out.write_bytes(addr),
            RData::Aaaa(addr) => out.write_bytes(addr),
            RData::Ns(n) => n.encode(out),
            RData::Cname(n) => n.encode(out),
            RData::Ptr(n) => n.encode(out),
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                mname.encode(out);
                rname.encode(out);
                out.write_u32(*serial);
                out.write_u32(*refresh);
                out.write_u32(*retry);
                out.write_u32(*expire);
                out.write_u32(*minimum);
            }
            RData::Mx {
                preference,
                exchange,
            } => {
                out.write_u16(*preference);
                exchange.encode(out);
            }
            RData::Txt(strings) => {
                for s in strings {
                    write_char_string(out, s);
                }
            }
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.write_u16(*priority);
                out.write_u16(*weight);
                out.write_u16(*port);
                target.encode(out);
            }
            RData::Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            } => {
                out.write_u16(*order);
                out.write_u16(*preference);
                write_char_string(out, flags);
                write_char_string(out, services);
                write_char_string(out, regexp);
                replacement.encode(out);
            }
            RData::Caa { flags, tag, value } => {
                out.write_u8(*flags);
                out.write_u8(tag.len() as u8);
                out.write_bytes(tag);
                out.write_bytes(value);
            }
            RData::Svcb {
                priority,
                target,
                params,
            }
            | RData::Https {
                priority,
                target,
                params,
            } => {
                out.write_u16(*priority);
                target.encode(out);
                out.write_bytes(params);
            }
            RData::Opt(raw) => out.write_bytes(raw),
            RData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                sig_expiration,
                sig_inception,
                key_tag,
                signer_name,
                signature,
            } => {
                out.write_u16(*type_covered);
                out.write_u8(*algorithm);
                out.write_u8(*labels);
                out.write_u32(*original_ttl);
                out.write_u32(*sig_expiration);
                out.write_u32(*sig_inception);
                out.write_u16(*key_tag);
                signer_name.encode(out);
                out.write_bytes(signature);
            }
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                out.write_u16(*flags);
                out.write_u8(*protocol);
                out.write_u8(*algorithm);
                out.write_bytes(public_key);
            }
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                out.write_u16(*key_tag);
                out.write_u8(*algorithm);
                out.write_u8(*digest_type);
                out.write_bytes(digest);
            }
            RData::Nsec {
                next_domain,
                type_bitmap,
            } => {
                next_domain.encode(out);
                out.write_bytes(type_bitmap);
            }
            RData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed_owner,
                type_bitmap,
            } => {
                out.write_u8(*hash_algorithm);
                out.write_u8(*flags);
                out.write_u16(*iterations);
                out.write_u8(salt.len() as u8);
                out.write_bytes(salt);
                out.write_u8(next_hashed_owner.len() as u8);
                out.write_bytes(next_hashed_owner);
                out.write_bytes(type_bitmap);
            }
            RData::Nsec3Param {
                hash_algorithm,
                flags,
                iterations,
                salt,
            } => {
                out.write_u8(*hash_algorithm);
                out.write_u8(*flags);
                out.write_u16(*iterations);
                out.write_u8(salt.len() as u8);
                out.write_bytes(salt);
            }
            RData::Unknown(raw) => out.write_bytes(raw),
        }
    }
}

/// A resource record as it appears on the wire (RFC 1035 §4.1.3). For an
/// OPT pseudo-RR, `rclass`/`ttl` do not carry class/TTL semantics at all —
/// see `rdata::opt::EdnsMeta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord<'a> {
    pub name: Name<'a>,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: RData<'a>,
}

impl<'a> ResourceRecord<'a> {
    pub fn decode(reader: &mut ByteReader<'a>) -> Result<Self, CodecError> {
        let name = Name::decode(reader)?;
        let rtype = reader.read_u16()?;
        let rclass = reader.read_u16()?;
        let ttl = reader.read_u32()?;
        let rdlength = reader.read_u16()?;
        let rdata = RData::decode(reader, rtype, rdlength)?;
        Ok(ResourceRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        })
    }

    pub fn encode(&self, out: &mut dyn ByteWriter) {
        self.name.encode(out);
        out.write_u16(self.rtype);
        out.write_u16(self.rclass);
        out.write_u32(self.ttl);
        let placeholder = out.len();
        out.write_u16(0);
        let rdata_start = out.len();
        self.rdata.encode(out);
        let rdlen = (out.len() - rdata_start) as u16;
        out.patch_u16_at(placeholder, rdlen);
    }

    pub fn to_owned_record(&self) -> OwnedRecord {
        OwnedRecord::from(self)
    }
}

/// An owned mirror of `RData`, used once a record must outlive the packet
/// buffer it was parsed from (cache entries, zone database contents,
/// resolver state). Kept as a single shared type across crates rather than
/// each crate defining its own, to avoid duplicated conversion code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedRData {
    A([u8; 4]),
    Aaaa([u8; 16]),
    Ns(OwnedName),
    Cname(OwnedName),
    Ptr(OwnedName),
    Soa {
        mname: OwnedName,
        rname: OwnedName,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Mx {
        preference: u16,
        exchange: OwnedName,
    },
    Txt(Vec<Vec<u8>>),
    Caa {
        flags: u8,
        tag: Vec<u8>,
        value: Vec<u8>,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: OwnedName,
    },
    Naptr {
        order: u16,
        preference: u16,
        flags: Vec<u8>,
        services: Vec<u8>,
        regexp: Vec<u8>,
        replacement: OwnedName,
    },
    Svcb {
        priority: u16,
        target: OwnedName,
        params: Vec<u8>,
    },
    Https {
        priority: u16,
        target: OwnedName,
        params: Vec<u8>,
    },
    Opt(Vec<u8>),
    Rrsig {
        type_covered: u16,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        sig_expiration: u32,
        sig_inception: u32,
        key_tag: u16,
        signer_name: OwnedName,
        signature: Vec<u8>,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: Vec<u8>,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: Vec<u8>,
    },
    Nsec {
        next_domain: OwnedName,
        type_bitmap: Vec<u8>,
    },
    Nsec3 {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
        next_hashed_owner: Vec<u8>,
        type_bitmap: Vec<u8>,
    },
    Nsec3Param {
        hash_algorithm: u8,
        flags: u8,
        iterations: u16,
        salt: Vec<u8>,
    },
    Unknown(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRecord {
    pub name: OwnedName,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: OwnedRData,
}

impl<'a> From<&RData<'a>> for OwnedRData {
    fn from(r: &RData<'a>) -> Self {
        match r {
            RData::A(a) => OwnedRData::A(*a),
            RData::Aaaa(a) => OwnedRData::Aaaa(*a),
            RData::Ns(n) => OwnedRData::Ns(n.to_owned_name()),
            RData::Cname(n) => OwnedRData::Cname(n.to_owned_name()),
            RData::Ptr(n) => OwnedRData::Ptr(n.to_owned_name()),
            RData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => OwnedRData::Soa {
                mname: mname.to_owned_name(),
                rname: rname.to_owned_name(),
                serial: *serial,
                refresh: *refresh,
                retry: *retry,
                expire: *expire,
                minimum: *minimum,
            },
            RData::Mx {
                preference,
                exchange,
            } => OwnedRData::Mx {
                preference: *preference,
                exchange: exchange.to_owned_name(),
            },
            RData::Txt(strings) => OwnedRData::Txt(strings.iter().map(|s| s.to_vec()).collect()),
            RData::Caa { flags, tag, value } => OwnedRData::Caa {
                flags: *flags,
                tag: tag.to_vec(),
                value: value.to_vec(),
            },
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => OwnedRData::Srv {
                priority: *priority,
                weight: *weight,
                port: *port,
                target: target.to_owned_name(),
            },
            RData::Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            } => OwnedRData::Naptr {
                order: *order,
                preference: *preference,
                flags: flags.to_vec(),
                services: services.to_vec(),
                regexp: regexp.to_vec(),
                replacement: replacement.to_owned_name(),
            },
            RData::Svcb {
                priority,
                target,
                params,
            } => OwnedRData::Svcb {
                priority: *priority,
                target: target.to_owned_name(),
                params: params.to_vec(),
            },
            RData::Https {
                priority,
                target,
                params,
            } => OwnedRData::Https {
                priority: *priority,
                target: target.to_owned_name(),
                params: params.to_vec(),
            },
            RData::Opt(raw) => OwnedRData::Opt(raw.to_vec()),
            RData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                sig_expiration,
                sig_inception,
                key_tag,
                signer_name,
                signature,
            } => OwnedRData::Rrsig {
                type_covered: *type_covered,
                algorithm: *algorithm,
                labels: *labels,
                original_ttl: *original_ttl,
                sig_expiration: *sig_expiration,
                sig_inception: *sig_inception,
                key_tag: *key_tag,
                signer_name: signer_name.to_owned_name(),
                signature: signature.to_vec(),
            },
            RData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => OwnedRData::Dnskey {
                flags: *flags,
                protocol: *protocol,
                algorithm: *algorithm,
                public_key: public_key.to_vec(),
            },
            RData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => OwnedRData::Ds {
                key_tag: *key_tag,
                algorithm: *algorithm,
                digest_type: *digest_type,
                digest: digest.to_vec(),
            },
            RData::Nsec {
                next_domain,
                type_bitmap,
            } => OwnedRData::Nsec {
                next_domain: next_domain.to_owned_name(),
                type_bitmap: type_bitmap.to_vec(),
            },
            RData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed_owner,
                type_bitmap,
            } => OwnedRData::Nsec3 {
                hash_algorithm: *hash_algorithm,
                flags: *flags,
                iterations: *iterations,
                salt: salt.to_vec(),
                next_hashed_owner: next_hashed_owner.to_vec(),
                type_bitmap: type_bitmap.to_vec(),
            },
            RData::Nsec3Param {
                hash_algorithm,
                flags,
                iterations,
                salt,
            } => OwnedRData::Nsec3Param {
                hash_algorithm: *hash_algorithm,
                flags: *flags,
                iterations: *iterations,
                salt: salt.to_vec(),
            },
            RData::Unknown(raw) => OwnedRData::Unknown(raw.to_vec()),
        }
    }
}

impl<'a> From<&ResourceRecord<'a>> for OwnedRecord {
    fn from(rr: &ResourceRecord<'a>) -> Self {
        OwnedRecord {
            name: rr.name.to_owned_name(),
            rtype: rr.rtype,
            rclass: rr.rclass,
            ttl: rr.ttl,
            rdata: OwnedRData::from(&rr.rdata),
        }
    }
}

impl OwnedRData {
    pub fn encode(&self, out: &mut dyn ByteWriter) {
        match self {
            OwnedRData::A(a) => out.write_bytes(a),
            OwnedRData::Aaaa(a) => out.write_bytes(a),
            OwnedRData::Ns(n) => n.encode(out),
            OwnedRData::Cname(n) => n.encode(out),
            OwnedRData::Ptr(n) => n.encode(out),
            OwnedRData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                mname.encode(out);
                rname.encode(out);
                out.write_u32(*serial);
                out.write_u32(*refresh);
                out.write_u32(*retry);
                out.write_u32(*expire);
                out.write_u32(*minimum);
            }
            OwnedRData::Mx {
                preference,
                exchange,
            } => {
                out.write_u16(*preference);
                exchange.encode(out);
            }
            OwnedRData::Txt(strings) => {
                for s in strings {
                    write_char_string(out, s);
                }
            }
            OwnedRData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.write_u16(*priority);
                out.write_u16(*weight);
                out.write_u16(*port);
                target.encode(out);
            }
            OwnedRData::Naptr {
                order,
                preference,
                flags,
                services,
                regexp,
                replacement,
            } => {
                out.write_u16(*order);
                out.write_u16(*preference);
                write_char_string(out, flags);
                write_char_string(out, services);
                write_char_string(out, regexp);
                replacement.encode(out);
            }
            OwnedRData::Caa { flags, tag, value } => {
                out.write_u8(*flags);
                out.write_u8(tag.len() as u8);
                out.write_bytes(tag);
                out.write_bytes(value);
            }
            OwnedRData::Svcb {
                priority,
                target,
                params,
            }
            | OwnedRData::Https {
                priority,
                target,
                params,
            } => {
                out.write_u16(*priority);
                target.encode(out);
                out.write_bytes(params);
            }
            OwnedRData::Opt(raw) => out.write_bytes(raw),
            OwnedRData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                sig_expiration,
                sig_inception,
                key_tag,
                signer_name,
                signature,
            } => {
                out.write_u16(*type_covered);
                out.write_u8(*algorithm);
                out.write_u8(*labels);
                out.write_u32(*original_ttl);
                out.write_u32(*sig_expiration);
                out.write_u32(*sig_inception);
                out.write_u16(*key_tag);
                signer_name.encode(out);
                out.write_bytes(signature);
            }
            OwnedRData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => {
                out.write_u16(*flags);
                out.write_u8(*protocol);
                out.write_u8(*algorithm);
                out.write_bytes(public_key);
            }
            OwnedRData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => {
                out.write_u16(*key_tag);
                out.write_u8(*algorithm);
                out.write_u8(*digest_type);
                out.write_bytes(digest);
            }
            OwnedRData::Nsec {
                next_domain,
                type_bitmap,
            } => {
                next_domain.encode(out);
                out.write_bytes(type_bitmap);
            }
            OwnedRData::Nsec3 {
                hash_algorithm,
                flags,
                iterations,
                salt,
                next_hashed_owner,
                type_bitmap,
            } => {
                out.write_u8(*hash_algorithm);
                out.write_u8(*flags);
                out.write_u16(*iterations);
                out.write_u8(salt.len() as u8);
                out.write_bytes(salt);
                out.write_u8(next_hashed_owner.len() as u8);
                out.write_bytes(next_hashed_owner);
                out.write_bytes(type_bitmap);
            }
            OwnedRData::Nsec3Param {
                hash_algorithm,
                flags,
                iterations,
                salt,
            } => {
                out.write_u8(*hash_algorithm);
                out.write_u8(*flags);
                out.write_u16(*iterations);
                out.write_u8(salt.len() as u8);
                out.write_bytes(salt);
            }
            OwnedRData::Unknown(raw) => out.write_bytes(raw),
        }
    }
}

impl OwnedRecord {
    pub fn encode(&self, out: &mut dyn ByteWriter) {
        self.name.encode(out);
        out.write_u16(self.rtype);
        out.write_u16(self.rclass);
        out.write_u32(self.ttl);
        let placeholder = out.len();
        out.write_u16(0);
        let rdata_start = out.len();
        self.rdata.encode(out);
        let rdlen = (out.len() - rdata_start) as u16;
        out.patch_u16_at(placeholder, rdlen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(labels: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        for l in labels {
            buf.push(l.len() as u8);
            buf.extend_from_slice(l);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn round_trips_an_a_record() {
        let mut wire = encode_name(&[b"foo", b"com"]);
        wire.extend_from_slice(&qtype::A.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes()); // class IN
        wire.extend_from_slice(&300u32.to_be_bytes()); // ttl
        wire.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        wire.extend_from_slice(&[192, 0, 2, 1]);

        let mut reader = ByteReader::new(&wire);
        let rr = ResourceRecord::decode(&mut reader).unwrap();
        assert_eq!(rr.name.to_string(), "foo.com");
        assert_eq!(rr.rtype, qtype::A);
        assert_eq!(rr.ttl, 300);
        assert_eq!(rr.rdata, RData::A([192, 0, 2, 1]));

        let mut out = Vec::new();
        rr.encode(&mut out);
        let expected = rr.to_owned_record();
        let mut reader2 = ByteReader::new(&out);
        let rr2 = ResourceRecord::decode(&mut reader2).unwrap();
        assert_eq!(rr2.to_owned_record(), expected);
    }

    #[test]
    fn unknown_rr_type_is_skipped_without_crashing() {
        let mut wire = encode_name(&[b"weird"]);
        wire.extend_from_slice(&9999u16.to_be_bytes()); // made-up type
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&3u16.to_be_bytes());
        wire.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        // A well-formed record after it, to prove parsing continues.
        let mut trailing = encode_name(&[b"a"]);
        trailing.extend_from_slice(&qtype::A.to_be_bytes());
        trailing.extend_from_slice(&1u16.to_be_bytes());
        trailing.extend_from_slice(&60u32.to_be_bytes());
        trailing.extend_from_slice(&4u16.to_be_bytes());
        trailing.extend_from_slice(&[10, 0, 0, 1]);
        wire.extend_from_slice(&trailing);

        let mut reader = ByteReader::new(&wire);
        let rr1 = ResourceRecord::decode(&mut reader).unwrap();
        assert_eq!(rr1.rdata, RData::Unknown(&[0xAA, 0xBB, 0xCC]));
        let rr2 = ResourceRecord::decode(&mut reader).unwrap();
        assert_eq!(rr2.rdata, RData::A([10, 0, 0, 1]));
    }

    #[test]
    fn owned_record_round_trip() {
        let mut wire = encode_name(&[b"foo", b"com"]);
        wire.extend_from_slice(&qtype::MX.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&10u16.to_be_bytes());
        rdata.extend_from_slice(&encode_name(&[b"mail", b"foo", b"com"]));
        wire.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        wire.extend_from_slice(&rdata);

        let mut reader = ByteReader::new(&wire);
        let rr = ResourceRecord::decode(&mut reader).unwrap();
        let owned = rr.to_owned_record();
        assert_eq!(owned.name.to_ascii_string(), "foo.com");
        let mut out = Vec::new();
        owned.encode(&mut out);
        let mut reader2 = ByteReader::new(&out);
        let rr2 = ResourceRecord::decode(&mut reader2).unwrap();
        assert_eq!(rr2.to_owned_record(), owned);
    }
}
