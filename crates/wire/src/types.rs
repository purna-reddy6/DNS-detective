//! QTYPE/QCLASS constants (RFC 1035, RFC 3596, RFC 2782, RFC 6844,
//! RFC 4034, RFC 5155, RFC 9460, RFC 6891, RFC 1995/2136).

pub mod qtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const CNAME: u16 = 5;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const MX: u16 = 15;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    pub const NAPTR: u16 = 35;
    pub const DS: u16 = 43;
    pub const RRSIG: u16 = 46;
    pub const NSEC: u16 = 47;
    pub const DNSKEY: u16 = 48;
    pub const NSEC3: u16 = 50;
    pub const NSEC3PARAM: u16 = 51;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const OPT: u16 = 41;
    pub const CAA: u16 = 257;
    pub const IXFR: u16 = 251;
    pub const AXFR: u16 = 252;
    pub const ANY: u16 = 255;

    pub fn name(t: u16) -> &'static str {
        match t {
            A => "A",
            NS => "NS",
            CNAME => "CNAME",
            SOA => "SOA",
            PTR => "PTR",
            MX => "MX",
            TXT => "TXT",
            AAAA => "AAAA",
            SRV => "SRV",
            NAPTR => "NAPTR",
            DS => "DS",
            RRSIG => "RRSIG",
            NSEC => "NSEC",
            DNSKEY => "DNSKEY",
            NSEC3 => "NSEC3",
            NSEC3PARAM => "NSEC3PARAM",
            SVCB => "SVCB",
            HTTPS => "HTTPS",
            OPT => "OPT",
            CAA => "CAA",
            IXFR => "IXFR",
            AXFR => "AXFR",
            ANY => "ANY",
            _ => "UNKNOWN",
        }
    }
}

pub mod qclass {
    pub const IN: u16 = 1;
    /// RFC 2136 dynamic-update delete-specific-RR sentinel class.
    pub const NONE: u16 = 254;
    pub const ANY: u16 = 255;
}
