use std::time::Duration;

use rand::Rng;

/// Retry attempts are capped to prevent resource exhaustion (Blueprint
/// Section 3).
pub const MAX_RETRY_ATTEMPTS: u32 = 3;

/// `Timeout_i = BaseTimeout * 2^i + jitter`, exactly per Blueprint Section
/// 3's exponential backoff formula for retrying a timed-out upstream
/// query. Jitter is a uniformly random duration up to half of `base`,
/// which avoids synchronized retry storms across concurrent queries
/// without needing a more elaborate jitter scheme.
pub fn timeout_for_attempt(base: Duration, attempt: u32, rng: &mut impl Rng) -> Duration {
    let multiplier: u32 = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    let scaled = base.saturating_mul(multiplier);
    let jitter_bound_ms = ((base.as_millis() as u64) / 2).max(1);
    let jitter = Duration::from_millis(rng.gen_range(0..=jitter_bound_ms));
    scaled + jitter
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_exponentially_with_attempt() {
        let base = Duration::from_millis(200);
        let mut rng = rand::thread_rng();
        for attempt in 0..MAX_RETRY_ATTEMPTS {
            let t = timeout_for_attempt(base, attempt, &mut rng);
            let expected_floor = base * (1u32 << attempt);
            let expected_ceiling = expected_floor + base / 2;
            assert!(
                t >= expected_floor && t <= expected_ceiling,
                "attempt {attempt}: {t:?} not in [{expected_floor:?}, {expected_ceiling:?}]"
            );
        }
    }

    #[test]
    fn attempt_zero_is_roughly_base() {
        let base = Duration::from_millis(100);
        let mut rng = rand::thread_rng();
        let t = timeout_for_attempt(base, 0, &mut rng);
        assert!(t >= base);
        assert!(t <= base + base / 2);
    }
}
