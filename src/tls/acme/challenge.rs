//! Challenge responses being served: HTTP-01 key authorizations for the port-80 listener, and
//! TLS-ALPN-01 certificates (RFC 8737) for the HTTPS resolver.
//!
//! Module-private writes: anything that can register here publishes arbitrary bytes on every
//! port-80 listener, or a certificate on every ACME endpoint, in the process.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use rustls::sign::CertifiedKey;
use tokio::sync::Notify;

use crate::telemetry_error as error;

/// The ALPN protocol of a TLS-ALPN-01 validation (RFC 8737 §6.2).
pub(crate) const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

type Registry<T> = OnceLock<RwLock<HashMap<String, T>>>;

/// `token → key authorization`.
static HTTP01: Registry<String> = OnceLock::new();
/// `SNI name → challenge certificate`.
static TLS_ALPN01: Registry<Arc<CertifiedKey>> = OnceLock::new();

fn registry<T>(cell: &'static Registry<T>) -> &'static RwLock<HashMap<String, T>> {
    cell.get_or_init(|| RwLock::new(HashMap::new()))
}

fn lookup<T: Clone>(cell: &'static Registry<T>, key: &str) -> Option<T> {
    registry(cell).read().ok()?.get(key).cloned()
}

/// The key authorization for an active HTTP-01 `token`, for the port-80 listener to answer.
pub(crate) fn http01(token: &str) -> Option<String> {
    lookup(&HTTP01, token)
}

/// The challenge certificate for a TLS-ALPN-01 handshake naming `server_name`.
pub(crate) fn tls_alpn01(server_name: &str) -> Option<Arc<CertifiedKey>> {
    lookup(&TLS_ALPN01, &server_name.to_ascii_lowercase())
}

/// The SNI a validator sends for `identifier`: the name itself, or for an IP address its
/// reverse-DNS name (RFC 8738 §6).
pub(super) fn sni_name(identifier: &str) -> String {
    match identifier.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(ip)) => {
            let nibbles: Vec<String> = ip
                .octets()
                .iter()
                .rev()
                .map(|byte| format!("{:x}.{:x}", byte & 0xf, byte >> 4))
                .collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
        Err(_) => identifier.to_ascii_lowercase(),
    }
}

/// Names an order in this process holds, in [`sni_name`] form.
static CLAIMED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static RELEASED: Notify = Notify::const_new();

/// One order's exclusive hold on its names, from ordering to the certificate. A TLS-ALPN-01
/// validator can only be shown one challenge certificate per name, and a CA may hand two
/// orders for the same names one shared order or authorization, which neither may withdraw
/// from under the other.
pub(super) struct Claim(Vec<String>);

impl Claim {
    /// Waits until no other order holds any of `identifiers`, then takes them all at once, so
    /// orders overlapping in different names queue rather than deadlock.
    pub(super) async fn acquire(identifiers: &[String]) -> Self {
        let names: Vec<String> = identifiers
            .iter()
            .map(String::as_str)
            .map(sni_name)
            .collect();
        loop {
            let mut released = std::pin::pin!(RELEASED.notified());
            // Registered before the check, so a release in between still wakes this.
            let _ = released.as_mut().enable();
            if Self::take(&names) {
                return Self(names);
            }
            released.await;
        }
    }

    /// Takes all of `names` if none is held.
    fn take(names: &[String]) -> bool {
        let mut claimed = CLAIMED.lock().unwrap_or_else(PoisonError::into_inner);
        let free = !names.iter().any(|name| claimed.contains(name));
        if free {
            claimed.extend(names.iter().cloned());
        }
        free
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut claimed = CLAIMED.lock().unwrap_or_else(PoisonError::into_inner);
        for name in &self.0 {
            let _ = claimed.remove(name);
        }
        drop(claimed);
        RELEASED.notify_waiters();
    }
}

/// A challenge response being served; withdrawn when dropped.
pub(super) enum Served {
    Http01(String),
    TlsAlpn01(String),
}

impl Served {
    pub(super) fn http01(token: String, key_authorization: String) -> Self {
        insert(&HTTP01, token.clone(), key_authorization);
        Self::Http01(token)
    }

    pub(super) fn tls_alpn01(identifier: &str, key: CertifiedKey) -> Self {
        let name = sni_name(identifier);
        insert(&TLS_ALPN01, name.clone(), Arc::new(key));
        Self::TlsAlpn01(name)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        match self {
            Self::Http01(token) => remove(&HTTP01, token),
            Self::TlsAlpn01(name) => remove(&TLS_ALPN01, name),
        }
    }
}

fn insert<T>(cell: &'static Registry<T>, key: String, value: T) {
    if let Ok(mut map) = registry(cell).write() {
        let _ = map.insert(key, value);
    } else {
        error!("[acme] failed to acquire write lock for challenge registration");
    }
}

fn remove<T>(cell: &'static Registry<T>, key: &str) {
    if let Ok(mut map) = registry(cell).write() {
        let _ = map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8738 §6's own examples.
    #[test]
    fn ip_identifiers_use_reverse_dns_names() {
        assert_eq!(sni_name("192.0.2.1"), "1.2.0.192.in-addr.arpa");
        assert_eq!(
            sni_name("2001:db8::1"),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert_eq!(sni_name("Example.COM"), "example.com");
    }

    /// The port-80 listener answers a served HTTP-01 token with its key authorization, and
    /// redirects it like any other path once the token is withdrawn.
    #[tokio::test]
    async fn the_redirect_listener_answers_only_active_challenges() {
        use http_body_util::BodyExt as _;

        let token = format!("{:x}", rand::random::<u128>());
        let key_authorization = format!("{token}.{:x}", rand::random::<u128>());
        let hosts = vec![format!("{:x}.example", rand::random::<u64>())];
        let request = || {
            hyper::Request::get(format!("/.well-known/acme-challenge/{token}"))
                .header(hyper::header::HOST, hosts.concat())
                .body(())
                .expect("request")
        };

        let served = Served::http01(token.clone(), key_authorization.clone());
        let answer = crate::server::redirect::redirect_or_challenge(&request(), &hosts, "");
        assert_eq!(answer.status(), hyper::StatusCode::OK);
        let body = answer.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(body, key_authorization.as_bytes());

        drop(served);
        let moved = crate::server::redirect::redirect_or_challenge(&request(), &hosts, "");
        assert_eq!(moved.status(), hyper::StatusCode::PERMANENT_REDIRECT);
    }

    /// Orders sharing a name take turns; orders sharing none run together. Three orders
    /// overlapping in a cycle, each waiting on the next, still all get through.
    #[tokio::test]
    async fn orders_sharing_a_name_take_turns() {
        let names: Vec<String> = (0..3)
            .map(|_| format!("{:x}.example", rand::random::<u64>()))
            .collect();
        let cycle: Vec<Vec<String>> = names
            .iter()
            .zip(names.iter().cycle().skip(1))
            .map(|(a, b)| vec![a.clone(), b.clone()])
            .collect();
        let first = cycle.first().expect("an order");

        let held = Claim::acquire(first).await;
        let unrelated = vec![format!("{:x}.example", rand::random::<u64>())];
        drop(Claim::acquire(&unrelated).await);
        let orders = cycle
            .iter()
            .map(|names| async move { drop(Claim::acquire(names).await) });
        let mut waiting = std::pin::pin!(futures::future::join_all(orders));
        let pending = tokio::time::timeout(std::time::Duration::from_millis(50), waiting.as_mut());
        assert!(pending.await.is_err(), "every order shares a held name");

        drop(held);
        let all = tokio::time::timeout(std::time::Duration::from_secs(5), waiting);
        all.await.expect("each in turn");
    }
}
