use std::net::IpAddr;
use std::time::Duration;

use dns_wire::OwnedName;

/// Exponential weighting factor for the smoothed round-trip time update —
/// the same 0.125 constant used by TCP's classic RTT estimator (Jacobson
/// 1988), reused here per Blueprint Section 3's "smoothed round-trip time
/// (SRTT) metric" for prioritizing faster, more reliable authoritative
/// nameservers.
const SRTT_ALPHA: f64 = 0.125;

/// A conservative starting estimate for a nameserver we've never queried,
/// so newly-discovered servers aren't immediately deprioritized against
/// ones with an established fast SRTT.
const DEFAULT_SRTT_MS: u64 = 400;

pub fn default_srtt() -> Duration {
    Duration::from_millis(DEFAULT_SRTT_MS)
}

/// The standard DNS service port. Real delegations never specify a port
/// (glue records are just addresses), so every zone cut built from live
/// referrals or root hints uses this; `port` is nonetheless a field on
/// `NameserverStats` rather than a hardcoded constant in the query path so
/// integration tests can point a "nameserver" at a mock server bound to an
/// arbitrary unprivileged port.
pub const STANDARD_DNS_PORT: u16 = 53;

/// A nameserver known for some zone cut, with its address and running
/// performance/reliability stats.
#[derive(Debug, Clone)]
pub struct NameserverStats {
    pub ip: IpAddr,
    pub port: u16,
    pub name: OwnedName,
    pub srtt: Duration,
    pub failures: u32,
}

/// `srtt' = (1 - alpha) * srtt + alpha * measured` — the standard EWMA
/// smoothing update.
pub fn update_srtt(old: Duration, measured: Duration) -> Duration {
    let old_ms = old.as_secs_f64() * 1000.0;
    let measured_ms = measured.as_secs_f64() * 1000.0;
    let new_ms = (1.0 - SRTT_ALPHA) * old_ms + SRTT_ALPHA * measured_ms;
    Duration::from_secs_f64(new_ms.max(0.0) / 1000.0)
}

/// Sorts nameservers fastest-first so the resolver prefers faster, more
/// reliable paths (Blueprint Section 3 step 4).
pub fn sort_by_srtt(servers: &mut [NameserverStats]) {
    servers.sort_by(|a, b| a.srtt.cmp(&b.srtt));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smooths_toward_the_measured_sample() {
        let old = Duration::from_millis(400);
        let measured = Duration::from_millis(100);
        let updated = update_srtt(old, measured);
        // Should move toward 100ms but not jump all the way there.
        assert!(updated < old);
        assert!(updated > measured);
    }

    #[test]
    fn sorts_fastest_first() {
        let mut servers = vec![
            NameserverStats {
                ip: "1.1.1.1".parse().unwrap(),
                port: STANDARD_DNS_PORT,
                name: OwnedName::from_ascii("slow").unwrap(),
                srtt: Duration::from_millis(900),
                failures: 0,
            },
            NameserverStats {
                ip: "2.2.2.2".parse().unwrap(),
                port: STANDARD_DNS_PORT,
                name: OwnedName::from_ascii("fast").unwrap(),
                srtt: Duration::from_millis(50),
                failures: 0,
            },
        ];
        sort_by_srtt(&mut servers);
        assert_eq!(servers[0].name.to_ascii_string(), "fast");
    }
}
