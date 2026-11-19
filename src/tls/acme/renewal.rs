//! When to renew: at a random instant in the CA's suggested window (RFC 9773 §4.2) when it
//! publishes one, else two thirds through the certificate's lifetime — Let's Encrypt's advice
//! for clients without ARI — and in either case before a sixth of the lifetime is left. A
//! lifetime cap makes a longer certificate count as one of the capped length.

use std::time::{Duration, SystemTime};

use super::client::RenewalInfo;
use crate::tls::CertificateInfo;
use crate::tls::backend::lib::rand::{SecureRandom as _, SystemRandom};

const BACKOFF_INITIAL: Duration = Duration::from_mins(5);
/// Short enough that a 160-hour certificate survives a day of failed renewals with retries
/// to spare.
const BACKOFF_MAX: Duration = Duration::from_hours(6);
/// The most a CA's `Retry-After` may hold renewal back: Let's Encrypt's longest rate-limit
/// window. A longer one would only let a hostile CA stall renewal for good.
const RETRY_AFTER_MAX: Duration = Duration::from_hours(7 * 24);

/// The renewal state of one ACME certificate, as read from
/// [`ServerInfo::renewals`](crate::ServerInfo::renewals).
///
/// Renewal starts well ahead of expiry and retries on its own, so a single failure is no
/// emergency; one still failing close to expiry is. A health check for an external monitor:
///
/// ```rust,no_run
/// use std::time::{Duration, SystemTime};
///
/// use axum::http::StatusCode;
/// use tachyon_web::ServerInfo;
///
/// async fn health(info: ServerInfo) -> (StatusCode, String) {
///     let horizon = SystemTime::now() + Duration::from_hours(72);
///     let failing: Vec<String> = info
///         .renewals()
///         .into_iter()
///         .filter(|r| r.last_error.is_some() && r.not_after.is_none_or(|t| t < horizon))
///         .map(|r| format!("{:?}: {}", r.names, r.last_error.unwrap_or_default()))
///         .collect();
///     if failing.is_empty() {
///         (StatusCode::OK, "ok".into())
///     } else {
///         (StatusCode::SERVICE_UNAVAILABLE, failing.join("\n"))
///     }
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RenewalStatus {
    /// The CA's directory URL.
    pub directory: String,
    /// The names the certificate is ordered for.
    pub names: Vec<String>,
    /// The ACME account URL, once the account is loaded or registered. It is the
    /// `accounturi` of a CAA record (RFC 8657) that lets only this account issue for the
    /// names, and is logged in that form.
    pub account: Option<String>,
    /// When the certificate being served expires; `None` until one is loaded or issued.
    pub not_after: Option<SystemTime>,
    /// When the next order is due: the scheduled renewal, or the retry after a failure.
    /// `None` while an order is under way.
    pub next_attempt: Option<SystemTime>,
    /// Why the latest order failed; `None` once one succeeds.
    pub last_error: Option<String>,
}

impl RenewalStatus {
    pub(super) const fn new(directory: String, names: Vec<String>) -> Self {
        Self {
            directory,
            names,
            account: None,
            not_after: None,
            next_attempt: None,
            last_error: None,
        }
    }
}

/// The renewal loop's pace between orders. Failures back off exponentially, and so does a
/// certificate that is due as soon as it is issued — a clock running ahead, which would
/// otherwise re-order back to back, exempt from rate limits as a renewal.
pub(super) struct Pacing {
    backoff: Duration,
    just_issued: bool,
}

impl Pacing {
    pub(super) const fn new() -> Self {
        Self {
            backoff: BACKOFF_INITIAL,
            just_issued: false,
        }
    }

    /// The served certificate is not yet due: whatever went wrong has cleared.
    pub(super) const fn settled(&mut self) {
        *self = Self::new();
    }

    pub(super) const fn issued(&mut self) {
        self.just_issued = true;
    }

    /// Whether to order now; not straight after an issuance, as that order would be due too.
    pub(super) const fn may_order(&self) -> bool {
        !self.just_issued
    }

    /// Records a failed attempt, and returns how long to wait before the next: the backoff,
    /// or the CA's `Retry-After` when that is longer — but never more than half the `remaining`
    /// life of the certificate being served, so no wait can outlast it.
    pub(super) fn failed(
        &mut self,
        retry_after: Option<Duration>,
        remaining: Option<Duration>,
    ) -> Duration {
        let backoff = self.backoff;
        self.backoff = backoff.saturating_mul(2).min(BACKOFF_MAX);
        self.just_issued = false;
        let wait = retry_after.map_or(backoff, |after| after.min(RETRY_AFTER_MAX).max(backoff));
        remaining
            .and_then(|remaining| remaining.checked_div(2))
            .map_or(wait, |half| wait.min(half.max(BACKOFF_INITIAL)))
    }
}

/// The renewal time to use without renewal information.
pub(super) fn fallback(cert: &CertificateInfo, max_lifetime: Option<Duration>) -> SystemTime {
    through_lifetime(cert, max_lifetime, 2, 3)
}

/// The latest renewal time any schedule may set, so a CA's window can delay renewal but never
/// let a certificate run out: 15 days early on a 90-day certificate, 26 hours on a 160-hour one.
pub(super) fn deadline(cert: &CertificateInfo, max_lifetime: Option<Duration>) -> SystemTime {
    through_lifetime(cert, max_lifetime, 5, 6)
}

/// `numerator / denominator` of the way through the lifetime, capped at `max_lifetime`.
fn through_lifetime(
    cert: &CertificateInfo,
    max_lifetime: Option<Duration>,
    numerator: u32,
    denominator: u32,
) -> SystemTime {
    let lifetime = cert
        .not_after
        .duration_since(cert.not_before)
        .unwrap_or_default()
        .min(max_lifetime.unwrap_or(Duration::MAX));
    lifetime
        .checked_div(denominator)
        .and_then(|part| part.checked_mul(numerator))
        .and_then(|elapsed| cert.not_before.checked_add(elapsed))
        .unwrap_or(cert.not_before)
}

/// The renewal time for `window`: `chosen` while the window still holds it, so re-polling an
/// unchanged window doesn't skew renewal early, otherwise a fresh uniform pick.
pub(super) fn pick(window: &RenewalInfo, chosen: Option<SystemTime>) -> SystemTime {
    if let Some(chosen) = chosen.filter(|t| (window.start..=window.end).contains(t)) {
        return chosen;
    }
    let span = window
        .end
        .duration_since(window.start)
        .unwrap_or_default()
        .as_secs();
    let mut bytes = [0; 8];
    // Without randomness, the start of the window is still inside it.
    let offset = SystemRandom::new()
        .fill(&mut bytes)
        .ok()
        .and_then(|()| u64::from_le_bytes(bytes).checked_rem(span.checked_add(1)?))
        .unwrap_or(0);
    window
        .start
        .checked_add(Duration::from_secs(offset))
        .unwrap_or(window.start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::Issuer;

    fn hours(n: u64) -> Duration {
        Duration::from_hours(n)
    }

    fn cert(lifetime: Duration) -> CertificateInfo {
        let not_before = SystemTime::now();
        CertificateInfo {
            chain: Vec::new(),
            pem: String::new(),
            sha256: [0; 32],
            spki_sha256: [0; 32],
            algorithm: None,
            issuer: Issuer::Provided,
            names: Vec::new(),
            not_before,
            not_after: not_before.checked_add(lifetime).unwrap(),
            endpoints: Vec::new(),
        }
    }

    /// Let's Encrypt's lifetimes: 6-day `shortlived`, 45-day `tlsserver`, 64- and 90-day
    /// `classic`. Renewal falls at two thirds, and never later than five sixths — of at most
    /// 45 days under Let's Encrypt's cap.
    #[test]
    fn fallback_and_deadline_scale_with_the_capped_lifetime() {
        let cap = hours(45 * 24);
        for lifetime in [hours(160), hours(45 * 24), hours(64 * 24), hours(90 * 24)] {
            let cert = cert(lifetime);
            let at = |t: SystemTime| t.duration_since(cert.not_before).unwrap().as_secs();
            for (max_lifetime, whole) in [(None, lifetime), (Some(cap), lifetime.min(cap))] {
                let whole = whole.as_secs();
                assert!(at(fallback(&cert, max_lifetime)).abs_diff(whole * 2 / 3) <= 1);
                assert!(at(deadline(&cert, max_lifetime)).abs_diff(whole * 5 / 6) <= 1);
            }
        }
    }

    /// A clock that makes every certificate due on issue gets one order per backoff, growing
    /// to the cap, never two back to back; a certificate that is not yet due resets it.
    #[test]
    fn a_cert_due_on_issue_backs_off() {
        let mut pacing = Pacing::new();
        let mut waits = Vec::new();
        for _ in 0..rand::random_range(8..32) {
            assert!(pacing.may_order());
            pacing.issued();
            assert!(!pacing.may_order());
            waits.push(pacing.failed(None, None));
        }
        assert!(waits.is_sorted());
        assert_eq!(waits.first(), Some(&BACKOFF_INITIAL));
        assert_eq!(waits.last(), Some(&BACKOFF_MAX));

        pacing.issued();
        pacing.settled();
        assert!(pacing.may_order());
        assert_eq!(pacing.failed(None, None), BACKOFF_INITIAL);

        // A rate-limited CA's `Retry-After` stretches the wait, within reason, never shortens it.
        let after = hours(rand::random_range(7..24 * 7));
        assert_eq!(pacing.failed(Some(after), None), after);
        assert_eq!(
            pacing.failed(Some(Duration::ZERO), None),
            BACKOFF_INITIAL * 4
        );
        assert_eq!(pacing.failed(Some(Duration::MAX), None), RETRY_AFTER_MAX);

        // ...unless the served certificate would expire first: then half of what is left, and
        // retries quicken toward expiry rather than sleep through it.
        let left = hours(rand::random_range(1..48));
        assert_eq!(pacing.failed(Some(Duration::MAX), Some(left)), left / 2);
        assert_eq!(
            pacing.failed(None, Some(Duration::ZERO)),
            BACKOFF_INITIAL,
            "never a busy loop"
        );
    }

    /// A pick lands inside the window, and survives a re-poll of a window that still holds it.
    #[test]
    fn a_pick_stays_inside_its_window() {
        let start = SystemTime::now() + hours(rand::random_range(1..1000));
        let window = |start, end| RenewalInfo {
            start,
            end,
            recheck: hours(6),
            explanation: None,
        };
        let first = window(start, start + hours(rand::random_range(1..100)));
        let chosen = pick(&first, None);
        assert!((first.start..=first.end).contains(&chosen));
        assert_eq!(pick(&first, Some(chosen)), chosen);

        let moved = window(first.end + hours(1), first.end + hours(2));
        assert!((moved.start..=moved.end).contains(&pick(&moved, Some(chosen))));
    }
}
