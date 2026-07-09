use std::net::IpAddr;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use dns_wire::rdata::opt::{option_code, parse_options};
use dns_wire::qtype;
use dns_wire::Message;

type HmacSha256 = Hmac<Sha256>;

/// A DNS Cookie is a 16-byte EDNS option value: an 8-byte client cookie
/// (opaque, chosen by the client) followed by an 8-byte server cookie
/// (Blueprint Section 8, RFC 7873).
pub const COOKIE_LEN: usize = 16;
pub const CLIENT_COOKIE_LEN: usize = 8;

/// Computes the server cookie as HMAC-SHA256(secret, client_cookie ||
/// client_ip), truncated to 8 bytes. Deterministic for a given (client
/// cookie, client IP, secret) triple, so the server never needs to store
/// per-client state — it just recomputes and compares on the next query.
pub fn compute_server_cookie(client_cookie: &[u8; CLIENT_COOKIE_LEN], client_ip: IpAddr, secret: &[u8]) -> [u8; 8] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(client_cookie);
    match client_ip {
        IpAddr::V4(v4) => mac.update(&v4.octets()),
        IpAddr::V6(v6) => mac.update(&v6.octets()),
    }
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 8];
    out.copy_from_slice(&result[..8]);
    out
}

/// Builds the 16-byte EDNS Cookie option value for a response.
pub fn build_cookie_option(client_cookie: &[u8; CLIENT_COOKIE_LEN], client_ip: IpAddr, secret: &[u8]) -> [u8; COOKIE_LEN] {
    let server_cookie = compute_server_cookie(client_cookie, client_ip, secret);
    let mut out = [0u8; COOKIE_LEN];
    out[..8].copy_from_slice(client_cookie);
    out[8..].copy_from_slice(&server_cookie);
    out
}

/// Extracts the raw Cookie option value (if present) from a query's OPT
/// record.
pub fn extract_cookie(msg: &Message) -> Option<Vec<u8>> {
    let opt_rr = msg.additional.iter().find(|r| r.rtype == qtype::OPT)?;
    let raw = match &opt_rr.rdata {
        dns_wire::RData::Opt(raw) => *raw,
        _ => return None,
    };
    let options = parse_options(raw).ok()?;
    options.into_iter().find(|o| o.code == option_code::COOKIE).map(|o| o.value.to_vec())
}

/// Validates a previously-issued cookie: recomputes the expected server
/// cookie from the client cookie half of `full_cookie` and compares.
/// Prevents off-path packet spoofing and mitigates reflection abuse
/// (Blueprint Section 8): an attacker spoofing a victim's source address
/// cannot have seen the server cookie the real client was issued, so a
/// forged follow-up query without a valid cookie can be deprioritized or
/// rejected.
pub fn verify_cookie(full_cookie: &[u8], client_ip: IpAddr, secret: &[u8]) -> bool {
    if full_cookie.len() != COOKIE_LEN {
        return false;
    }
    let mut client_cookie = [0u8; CLIENT_COOKIE_LEN];
    client_cookie.copy_from_slice(&full_cookie[..CLIENT_COOKIE_LEN]);
    let expected = compute_server_cookie(&client_cookie, client_ip, secret);
    full_cookie[8..] == expected
}

/// A rotating HMAC secret (Blueprint Section 18: `secret_key_rotation_
/// seconds`). Rotating limits how long a compromised secret remains
/// useful without invalidating cookies mid-flight (the previous secret is
/// kept for one rotation period so cookies issued just before a rotation
/// still validate).
pub struct CookieSecret {
    current: [u8; 32],
    previous: [u8; 32],
    rotated_at: Instant,
    rotation_period: Duration,
}

impl CookieSecret {
    pub fn new(rotation_period: Duration) -> Self {
        CookieSecret {
            current: rand::random(),
            previous: rand::random(),
            rotated_at: Instant::now(),
            rotation_period,
        }
    }

    /// Rotates if the rotation period has elapsed. Call periodically
    /// (e.g. from a background tick); a no-op otherwise.
    pub fn maybe_rotate(&mut self) {
        if self.rotated_at.elapsed() >= self.rotation_period {
            self.previous = self.current;
            self.current = rand::random();
            self.rotated_at = Instant::now();
        }
    }

    /// Validates against either the current or the just-previous secret,
    /// so cookies issued right before a rotation aren't immediately
    /// rejected.
    pub fn verify(&self, full_cookie: &[u8], client_ip: IpAddr) -> bool {
        verify_cookie(full_cookie, client_ip, &self.current) || verify_cookie(full_cookie, client_ip, &self.previous)
    }

    pub fn build_response_cookie(&self, client_cookie: &[u8; CLIENT_COOKIE_LEN], client_ip: IpAddr) -> [u8; COOKIE_LEN] {
        build_cookie_option(client_cookie, client_ip, &self.current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_cookie_is_deterministic_for_same_inputs() {
        let secret = [7u8; 32];
        let client_cookie = [1, 2, 3, 4, 5, 6, 7, 8];
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let a = compute_server_cookie(&client_cookie, ip, &secret);
        let b = compute_server_cookie(&client_cookie, ip, &secret);
        assert_eq!(a, b);
    }

    #[test]
    fn verify_accepts_genuine_cookie_and_rejects_spoofed_ip() {
        let secret = [7u8; 32];
        let client_cookie = [1, 2, 3, 4, 5, 6, 7, 8];
        let real_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let attacker_ip: IpAddr = "198.51.100.9".parse().unwrap();

        let cookie = build_cookie_option(&client_cookie, real_ip, &secret);
        assert!(verify_cookie(&cookie, real_ip, &secret));
        // An off-path attacker spoofing the victim's source address
        // wasn't the one who received this cookie, so replaying/reusing
        // it from a different apparent source fails validation -- this
        // models the check a server does against the *claimed* source
        // address of the packet carrying the cookie.
        assert!(!verify_cookie(&cookie, attacker_ip, &secret));
    }

    #[test]
    fn secret_rotation_still_accepts_cookies_from_the_previous_period() {
        let mut secret = CookieSecret::new(Duration::from_secs(3600));
        let client_cookie = [9u8; 8];
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let cookie = secret.build_response_cookie(&client_cookie, ip);
        assert!(secret.verify(&cookie, ip));

        // Force a rotation without waiting a real hour.
        secret.rotated_at = Instant::now() - Duration::from_secs(4000);
        secret.maybe_rotate();

        // The cookie issued under the old "current" (now "previous")
        // secret must still validate.
        assert!(secret.verify(&cookie, ip));
    }

    #[test]
    fn wrong_secret_is_rejected() {
        let secret_a = [1u8; 32];
        let secret_b = [2u8; 32];
        let client_cookie = [1, 2, 3, 4, 5, 6, 7, 8];
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let cookie = build_cookie_option(&client_cookie, ip, &secret_a);
        assert!(!verify_cookie(&cookie, ip, &secret_b));
    }
}
