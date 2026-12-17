//! What the Tor and I2P transports share: an optional TLS layer terminated on each stream, over
//! a network that exposes no peer address.

use std::sync::Arc;

use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::server::accept::{ConnectionLimit, ConnectionPermit};
use crate::server::conn::{Either, Protocol, race, serve_connection};
use crate::server::http::hyper_handler;
use crate::server::shared::{Origin, Shared};
use crate::server::stall::WriteDeadline;

#[cfg(feature = "tls")]
pub(crate) type Acceptor = tokio_rustls::TlsAcceptor;
/// Uninhabited: without `tls` there is never an acceptor.
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
pub(crate) enum Acceptor {}

/// The connections and TLS handshakes every Tor and I2P transport draws on together.
#[derive(Clone, Debug)]
pub(crate) struct Budget {
    pub(crate) connections: ConnectionLimit,
    /// `None` when the server's whole handshake budget is theirs.
    #[cfg(feature = "tls")]
    tls_handshakes: Option<Arc<tokio::sync::Semaphore>>,
}

impl Budget {
    /// The server's whole budget, or beside a clearnet transport only
    /// [`Limits::anonymous_share`](crate::Limits::anonymous_share) of it: an anonymous peer can
    /// be neither told apart nor blocked, so it must not be able to starve the clearnet.
    pub(crate) fn new(shared: &Shared, clearnet: bool) -> Self {
        if !clearnet {
            return Self {
                connections: shared.connections.clone(),
                #[cfg(feature = "tls")]
                tls_handshakes: None,
            };
        }
        Self {
            connections: shared
                .connections
                .with_share(shared.limits.anonymous_connections()),
            #[cfg(feature = "tls")]
            tls_handshakes: Some(Arc::new(tokio::sync::Semaphore::new(
                shared.limits.anonymous_handshakes(),
            ))),
        }
    }
}

/// Loads `tls`'s certificates for the service at `host`, which is always among their names,
/// and publishes them. Under the automatic host rule their names are answered too, as a
/// clearnet endpoint's are.
#[cfg(feature = "tls")]
pub(crate) fn acceptor(
    shared: &Shared,
    tls: Option<&crate::tls::Tls>,
    host: &str,
) -> Result<Option<Acceptor>, crate::Error> {
    let Some(tls) = tls else {
        return Ok(None);
    };
    let names: Vec<String> = std::iter::once(host.to_string())
        .chain(tls.domains.iter().cloned())
        .collect();
    let built = crate::tls::certs::build(
        tls,
        &shared.tls_policy,
        &names,
        &format!("https://{host}"),
        crate::server::alpn(),
    )?;
    if matches!(
        shared.security.host_rule(),
        crate::server::security::HostRule::Auto
    ) {
        let cert_names = built
            .store
            .infos()
            .into_iter()
            .flat_map(|info| info.names.clone());
        shared.allow_hosts(tls.domains.iter().cloned().chain(cert_names));
    }
    shared.info.add_certificates(built.store);
    Ok(Some(Acceptor::from(built.config)))
}

/// The wait before the first retry of a Tor or I2P start; it doubles up to [`RETRY_MAX`].
const RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(30);
const RETRY_MAX: std::time::Duration = std::time::Duration::from_mins(30);

/// Runs `attempt` until it succeeds, logging each failure and backing off: a network that is
/// unreachable at boot must not leave the service down until a restart. `None` once shutdown is
/// requested.
pub(crate) async fn retrying<T, F>(
    shared: &Shared,
    name: &str,
    mut attempt: impl FnMut() -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Result<T, crate::Error>>,
{
    let mut wait = RETRY_FIRST;
    loop {
        match race(shared.shutdown.requested(), attempt()).await {
            Either::Left(()) => return None,
            Either::Right(Ok(started)) => return Some(started),
            Either::Right(Err(e)) => {
                crate::telemetry_error!("[{name}] failed to start: {e}; retrying in {wait:?}");
            }
        }
        let backoff = tokio::time::sleep(wait);
        if matches!(
            race(shared.shutdown.requested(), backoff).await,
            Either::Left(())
        ) {
            return None;
        }
        wait = wait.saturating_mul(2).min(RETRY_MAX);
    }
}

/// Rejects nicknames that could escape the data directory in `<data_dir>/<nickname>.<ext>`.
pub(crate) fn validate_nickname(kind: &str, nickname: &str) -> Result<(), crate::Error> {
    // Both separators by hand on every platform; `components()` covers empty, `.`, `..`, and
    // Windows drive prefixes like `C:`, which `Path::join` treats as absolute.
    let mut components = std::path::Path::new(nickname).components();
    let is_plain_name = !nickname.contains(['/', '\\'])
        && matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    if !is_plain_name {
        return Err(crate::Error::config(format!(
            "invalid {kind} nickname {nickname:?}"
        )));
    }
    Ok(())
}

/// Serves HTTP on one stream, admitted by `permit` from `budget`, behind TLS when `acceptor` is
/// set.
pub(crate) async fn serve_stream<IO>(
    shared: Arc<Shared>,
    stream: IO,
    permit: ConnectionPermit,
    acceptor: Option<Acceptor>,
    budget: &Budget,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(not(feature = "tls"))]
    let _ = budget;
    let stream = WriteDeadline::new(stream, permit);
    let handler = shared.clone();
    match acceptor {
        None => {
            let svc =
                service_fn(move |req| hyper_handler(handler.clone(), req, Origin::plain(None)));
            let protocol = Protocol::plain(shared.security.allows_h2c());
            serve_connection(stream, svc, protocol, &shared.shutdown).await
        }
        #[cfg(feature = "tls")]
        Some(acceptor) => {
            let Some(tls) = crate::server::http::tls_handshake(
                &shared,
                budget.tls_handshakes.as_deref(),
                None,
                &acceptor,
                stream,
                crate::server::ANONYMOUS_TLS_HANDSHAKE_TIMEOUT,
            )
            .await
            else {
                return Ok(());
            };
            let origin = Origin {
                peer: None,
                secure: true,
                h3_port: None,
                #[cfg(feature = "ja4")]
                ja4: tls.get_ref().0.ja4(),
            };
            let protocol = Protocol::negotiated(tls.get_ref().1.alpn_protocol());
            let svc = service_fn(move |req| hyper_handler(handler.clone(), req, origin));
            serve_connection(tls, svc, protocol, &shared.shutdown).await
        }
        #[cfg(not(feature = "tls"))]
        Some(never) => match never {},
    }
}

#[cfg(all(test, any(feature = "http1", feature = "tls")))]
mod tests {
    use super::*;
    use crate::server::conn::Shutdown;
    use crate::{Limits, SecurityPolicy, ServerInfo};

    /// Keep the returned trigger alive: dropping it requests shutdown.
    fn shared(
        router: axum::Router,
        policy: SecurityPolicy,
    ) -> (Shared, tokio::sync::watch::Sender<bool>) {
        let (trigger, shutdown) = Shutdown::new();
        let shared = Shared::new(
            router,
            Limits::default(),
            policy,
            ServerInfo::new(),
            shutdown,
            #[cfg(feature = "tls")]
            crate::tls::TlsPolicy::new(),
        );
        (shared, trigger)
    }

    /// An anonymous stream has no peer address, so even a trust-everything proxy list must not
    /// let it supply forwarding headers.
    #[cfg(feature = "http1")]
    #[tokio::test]
    async fn an_anonymous_stream_never_passes_forwarding_headers_through() {
        use axum::http::HeaderMap;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let router = axum::Router::new().route(
            "/",
            axum::routing::get(|headers: HeaderMap| async move {
                headers.contains_key("x-forwarded-for").to_string()
            }),
        );
        let trust_all = ["0.0.0.0/0", "::/0"].map(|cidr| cidr.parse().expect("valid CIDR"));
        let (shared, _trigger) = shared(router, SecurityPolicy::new().trusted_proxies(trust_all));
        let (mut client, server) = tokio::io::duplex(8 * 1024);
        let shared = Arc::new(shared);
        let budget = Budget::new(&shared, false);
        let permit = budget.connections.acquire().await;
        let connection = tokio::spawn(async move {
            serve_stream(shared.clone(), server, permit, None, &budget).await
        });

        let forwarded = std::net::Ipv4Addr::from(rand::random::<u32>());
        let request = format!(
            "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {forwarded}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.expect("write");
        let mut response = String::new();
        client.read_to_string(&mut response).await.expect("read");

        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.ends_with("false"), "{response}");
        connection.await.expect("join").expect("served");
    }

    /// An anonymous endpoint's extra TLS names are answered like a clearnet endpoint's, but
    /// never widen an explicit allow-list.
    #[cfg(feature = "tls")]
    #[test]
    fn tls_names_join_only_the_automatic_allow_list() {
        use crate::tls::{KeyAlgorithm, Tls};

        let host = format!("{:x}.onion", rand::random::<u128>());
        let extra = format!("{:x}.example", rand::random::<u64>());
        let tls = Tls::new()
            .domains([extra.clone()])
            .self_signed(KeyAlgorithm::EcdsaP384);
        let explicit = SecurityPolicy::new().allowed_hosts(["clearnet.example"]);

        for (policy, answers_extra) in [(SecurityPolicy::new(), true), (explicit, false)] {
            let (shared, _trigger) = shared(axum::Router::new(), policy);
            shared.set_hosts(Some(vec!["clearnet.example".to_string()]));
            shared.allow_hosts([host.clone()]);
            assert!(
                acceptor(&shared, Some(&tls), &host)
                    .expect("build")
                    .is_some()
            );

            let hosts = shared.hosts().expect("an enforced list");
            assert_eq!(hosts.iter().filter(|name| **name == host).count(), 1);
            assert_eq!(hosts.contains(&extra), answers_extra);
        }
    }
}

#[cfg(test)]
mod nickname_tests {
    use super::validate_nickname;

    #[test]
    fn nicknames_cannot_escape_the_data_dir() {
        let nickname = format!("site-{:x}", rand::random::<u64>());
        assert!(validate_nickname("test", &nickname).is_ok());
        for bad in [
            "..",
            ".",
            "",
            "../../etc/passwd",
            "/etc/passwd",
            "a/b",
            "a\\b",
        ] {
            let err = validate_nickname("test", bad).expect_err(bad);
            assert!(err.to_string().contains(&format!("{bad:?}")), "{err}");
        }
        // Drive-relative on Windows, where `Path::join` would drop `data_dir` entirely.
        #[cfg(windows)]
        assert!(validate_nickname("test", "C:keys").is_err());
    }
}
