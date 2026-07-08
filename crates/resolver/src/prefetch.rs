/// True once the fraction of TTL remaining drops below the configured
/// prefetch threshold (Blueprint Section 3/6/18: `prefetch_threshold_percent`,
/// default 10 — i.e. refresh once less than 10% of the original TTL
/// remains, so the client gets an immediate cached answer while a
/// background task refreshes the entry before it actually expires).
pub fn should_prefetch(remaining_ttl_ratio: f64, threshold_percent: u8) -> bool {
    remaining_ttl_ratio < (threshold_percent as f64 / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_under_the_threshold() {
        assert!(should_prefetch(0.05, 10));
        assert!(!should_prefetch(0.50, 10));
        assert!(!should_prefetch(0.10, 10)); // exactly at threshold: not yet due
    }
}
