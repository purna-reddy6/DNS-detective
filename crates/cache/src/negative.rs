use std::time::Duration;

/// RFC 2308's ceiling on negative caching duration, regardless of what a
/// zone's SOA fields claim — bounds how long a resolver will keep asserting
/// a domain doesn't exist even if an authoritative server misconfigures a
/// very large SOA MINIMUM/TTL.
pub const RFC2308_NEGATIVE_CAP_SECS: u64 = 10800;

/// `Negative TTL = min(SOA.minimum, SOA.ttl, 10800)`, exactly per Blueprint
/// Section 3 / RFC 2308 §5. Applied to both NXDOMAIN and NODATA responses.
pub fn negative_ttl(soa_minimum: u32, soa_ttl: u32) -> Duration {
    let capped = (soa_minimum as u64)
        .min(soa_ttl as u64)
        .min(RFC2308_NEGATIVE_CAP_SECS);
    Duration::from_secs(capped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_minimum_of_all_three_bounds() {
        assert_eq!(negative_ttl(3600, 7200), Duration::from_secs(3600));
        assert_eq!(negative_ttl(7200, 3600), Duration::from_secs(3600));
    }

    #[test]
    fn enforces_the_10800_second_cap_even_if_soa_claims_more() {
        assert_eq!(negative_ttl(999_999, 999_999), Duration::from_secs(10800));
    }

    #[test]
    fn zero_minimum_yields_zero_negative_ttl() {
        assert_eq!(negative_ttl(0, 3600), Duration::from_secs(0));
    }
}
