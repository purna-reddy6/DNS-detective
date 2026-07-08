use std::time::Duration;

/// Which phase of a key rollover a zone is currently in (Blueprint
/// Section 9). These are pure decision helpers, not a live rollover
/// daemon: the actual re-signing work is a one-shot operation an
/// administrator triggers (`authorityd --sign-zone`, Phase 11), since key
/// rollover is fundamentally an operational workflow with human-scale
/// timers (propagation waits measured in TTLs/days), not a resolver
/// runtime concern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverPhase {
    /// The new key has been published in the DNSKEY RRset but isn't
    /// signing anything yet — waiting for it to propagate to caching
    /// resolvers.
    PrePublish,
    /// Both old and new keys are actively signing every RRset, so a
    /// resolver caching either key's data can still validate.
    DoubleSignature,
    /// The new key is now the sole signer; the old key is scheduled for
    /// retirement.
    Active,
    /// The old key has been removed from the zone entirely.
    Retired,
}

/// Pre-Publish rollover (Blueprint Section 9): the new key propagates
/// silently for at least the old key's TTL before it starts signing.
/// Returns whether it's now safe to switch to signing with the new key.
pub fn pre_publish_ready(time_since_publish: Duration, old_key_ttl: Duration) -> bool {
    time_since_publish >= old_key_ttl
}

/// Double-Signature rollover (Blueprint Section 9): both keys sign every
/// RRset during the transition; returns whether enough time has passed
/// (at least the new key's TTL, so every resolver has had a chance to
/// cache the doubly-signed data) to safely drop the old key.
pub fn double_signature_transition_complete(time_since_start: Duration, propagation_ttl: Duration) -> bool {
    time_since_start >= propagation_ttl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_publish_waits_for_full_ttl() {
        let ttl = Duration::from_secs(3600);
        assert!(!pre_publish_ready(Duration::from_secs(1800), ttl));
        assert!(pre_publish_ready(Duration::from_secs(3600), ttl));
        assert!(pre_publish_ready(Duration::from_secs(7200), ttl));
    }

    #[test]
    fn double_signature_waits_for_propagation() {
        let ttl = Duration::from_secs(86400);
        assert!(!double_signature_transition_complete(Duration::from_secs(3600), ttl));
        assert!(double_signature_transition_complete(Duration::from_secs(86400), ttl));
    }
}
