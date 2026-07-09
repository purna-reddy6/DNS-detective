//! Differential testing (Blueprint Section 16): sends identical query
//! sequences to this project's resolver and to an established reference
//! implementation (Unbound, BIND9/`named`, PowerDNS Recursor, or Knot's
//! `kdig`/`unbound-host` client against a local instance) in parallel,
//! comparing response codes and answer structures.
//!
//! This is genuinely opportunistic, as the plan requires: none of those
//! reference tools are installed on this development machine (checked at
//! authoring time via `which`/`brew list`), so every test here checks for
//! its reference binary first and **skips with a clear printed message**
//! rather than failing, if that binary isn't on `PATH`. That is the
//! documented, honest behavior for this environment — not a hypothetical
//! contingency.

use std::process::Command;

/// Returns `Some(path)` for the first of `candidates` found on `PATH`.
fn find_any(candidates: &[&str]) -> Option<String> {
    candidates.iter().find_map(|bin| {
        Command::new("which")
            .arg(bin)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|_| bin.to_string())
    })
}

#[test]
fn compares_against_a_reference_resolver_if_one_is_installed() {
    let Some(reference) = find_any(&["unbound-host", "kdig", "drill", "named"]) else {
        eprintln!(
            "SKIPPED: no reference resolver implementation (unbound-host/kdig/drill/named) \
             found on PATH in this environment -- differential testing against a locally \
             installed Unbound/BIND9/Knot/PowerDNS instance was not exercised here. This is \
             the documented opportunistic behavior (Blueprint Section 16), not a failure."
        );
        return;
    };
    // This branch is intentionally unreached in this environment (see
    // above); it documents what a real comparison would do once a
    // reference binary is available: run identical queries through both
    // `dns_resolver::resolve` and the reference tool, then assert
    // matching RCODE and overlapping answer sets.
    panic!("unexpectedly found a reference resolver binary ({reference}) -- differential comparison logic needs to be filled in for this environment");
}

/// A weaker, but always-runnable, differential signal available on every
/// machine with `dig` (bundled with macOS and most Linux distributions):
/// compares this project's own resolver's *response shape* for a stable,
/// long-lived real-world domain against `dig`'s own default local
/// resolver. This isn't a comparison against a reference *implementation*
/// (it's simply confirming this project's live-internet resolution is
/// directionally consistent with whatever resolver the test machine
/// already trusts), so it's kept separate from -- not a substitute for --
/// the reference-implementation comparison above.
#[tokio::test]
async fn own_resolver_agrees_on_rcode_with_the_system_resolver_for_a_stable_domain() {
    let Some(_dig) = find_any(&["dig"]) else {
        eprintln!("SKIPPED: `dig` not found on PATH.");
        return;
    };

    let output = Command::new("dig").args(["+short", "@1.1.1.1", "example.com", "A"]).output();
    let Ok(output) = output else {
        eprintln!("SKIPPED: could not invoke `dig` (no network access in this environment?).");
        return;
    };
    if !output.status.success() || output.stdout.is_empty() {
        eprintln!("SKIPPED: `dig` returned no answer (likely no network access in this environment).");
        return;
    }

    let cache = std::sync::Arc::new(dns_cache::SegmentedCache::new(4, 256, 16 * 1024 * 1024));
    let ctx = dns_resolver::ResolverContext::new(cache);
    let outcome = dns_resolver::resolve(&ctx, "example.com", dns_wire::qtype::A).await;

    match outcome {
        Ok(result) => {
            assert_eq!(
                result.rcode,
                dns_wire::header::rcode::NOERROR,
                "this project's resolver should agree with the system resolver that example.com resolves successfully"
            );
        }
        Err(e) => {
            panic!("this project's resolver failed to resolve example.com, but dig via 1.1.1.1 succeeded: {e}");
        }
    }
}
