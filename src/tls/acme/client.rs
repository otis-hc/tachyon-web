//! A minimal RFC 8555 client: account, order, HTTP-01 or TLS-ALPN-01 (RFC 8737) challenge,
//! finalize, download, plus renewal information (RFC 9773) and certificate profiles
//! (`draft-ietf-acme-profiles`).
//!
//! Every exchange is bounded by a timeout, a response cap and a polling deadline, so a stalled
//! or hostile CA costs one failed attempt, never a hung renewal loop.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderName, LOCATION, RETRY_AFTER, USER_AGENT};
use hyper::http::uri::Scheme;
use hyper::{Method, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{Map, Value, json};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use super::jws::AccountKey;
use super::{AcmeChallenge, Failure, acme_error};
use crate::tls::der::{base64url, base64url_decode, parse_http_date, parse_rfc3339};

const AGENT: &str = concat!("tachyon-web/", env!("CARGO_PKG_VERSION"));
const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE: usize = 1 << 20;
const POLL_DEADLINE: Duration = Duration::from_mins(2);
const POLL_DELAY_MAX: Duration = Duration::from_secs(10);
/// RFC 8555 §6.5: a `badNonce` rejection carries a fresh nonce to retry with.
const NONCE_ATTEMPTS: usize = 3;
/// RFC 9773 §4.3: what to wait without a usable `Retry-After`, and the bounds to clamp one to.
pub(super) const ARI_RECHECK_DEFAULT: Duration = Duration::from_hours(6);
const ARI_RECHECK_MIN: Duration = Duration::from_mins(1);
const ARI_RECHECK_MAX: Duration = Duration::from_hours(24);

/// How long to wait before asking for renewal information again, given the CA's
/// `Retry-After`.
pub(super) fn ari_recheck(retry_after: Option<Duration>) -> Duration {
    retry_after.map_or(ARI_RECHECK_DEFAULT, |after| {
        after.clamp(ARI_RECHECK_MIN, ARI_RECHECK_MAX)
    })
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Response {
    /// The response, or its problem document (RFC 8555 §6.7) and `Retry-After` as the error.
    fn success(self) -> Result<Self, Failure> {
        if self.status.is_success() {
            return Ok(self);
        }
        let problem: Value = serde_json::from_slice(&self.body).unwrap_or_default();
        let kind = optional(&problem, "/type");
        // CA-supplied text: `Debug` escapes it for the log.
        let mut failure = acme_error(format!(
            "{} {kind:?}: {:?}",
            self.status,
            optional(&problem, "/detail")
        ));
        failure.problem = Some(kind.to_owned()).filter(|kind| !kind.is_empty());
        failure.retry_after = self.retry_after();
        Err(failure)
    }

    fn problem_type(&self) -> Option<String> {
        let problem: Value = serde_json::from_slice(&self.body).ok()?;
        Some(optional(&problem, "/type").to_owned())
    }

    fn json(&self) -> Result<Value, Failure> {
        serde_json::from_slice(&self.body)
            .map_err(|e| acme_error(format!("malformed response: {e}")))
    }

    fn header(&self, name: &HeaderName) -> Option<String> {
        self.headers.get(name)?.to_str().ok().map(str::to_owned)
    }

    fn location(&self) -> Result<String, Failure> {
        self.header(&LOCATION)
            .ok_or_else(|| acme_error("response has no Location"))
    }

    /// `Retry-After` (RFC 9110 §10.2.3), as delay-seconds or an HTTP-date.
    fn retry_after(&self) -> Option<Duration> {
        let value = self.header(&RETRY_AFTER)?;
        let value = value.trim();
        if let Ok(seconds) = value.parse() {
            return Some(Duration::from_secs(seconds));
        }
        let at = parse_http_date(value).ok()?;
        Some(at.duration_since(SystemTime::now()).unwrap_or_default())
    }
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Failure> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| acme_error(format!("response lacks {field:?}")))
}

/// The string at JSON `pointer`, or `""`.
fn optional<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// A CA's directory (RFC 8555 §7.1.1) and the next unused nonce.
pub(super) struct Client {
    tls: TlsConnector,
    new_nonce: String,
    new_account: String,
    new_order: String,
    /// RFC 9773's endpoint, when the CA serves renewal information.
    renewal_info: Option<String>,
    /// The names in `meta.profiles`, when the CA offers profiles.
    profiles: Option<Vec<String>>,
    /// The first of `meta.caaIdentities`: the CA's name in CAA records (RFC 8659).
    pub(super) caa_identity: Option<String>,
    nonce: Option<String>,
}

/// A CA's suggested renewal window (RFC 9773 §4.2) and when to ask again.
pub(super) struct RenewalInfo {
    pub(super) start: SystemTime,
    pub(super) end: SystemTime,
    pub(super) recheck: Duration,
    pub(super) explanation: Option<String>,
}

impl Client {
    /// Fetches the directory at `url`, trusting what `tls` trusts.
    pub(super) async fn connect(url: &str, tls: rustls::ClientConfig) -> Result<Self, Failure> {
        let mut client = Self {
            tls: TlsConnector::from(Arc::new(tls)),
            new_nonce: String::new(),
            new_account: String::new(),
            new_order: String::new(),
            renewal_info: None,
            profiles: None,
            caa_identity: None,
            nonce: None,
        };
        let directory = client
            .send(Method::GET, url, None)
            .await?
            .success()?
            .json()?;
        let url = |name| text(&directory, name).map(str::to_owned);
        (client.new_nonce, client.new_account, client.new_order) =
            (url("newNonce")?, url("newAccount")?, url("newOrder")?);
        client.renewal_info = url("renewalInfo").ok();
        client.profiles = directory
            .pointer("/meta/profiles")
            .and_then(Value::as_object)
            .map(|profiles| profiles.keys().cloned().collect());
        client.caa_identity = directory
            .pointer("/meta/caaIdentities/0")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(client)
    }

    /// The CA's suggested renewal window for the certificate `cert_id` names (RFC 9773 §4.1),
    /// or `None` when the CA serves no renewal information.
    pub(super) async fn renewal_info(
        &mut self,
        cert_id: &str,
    ) -> Result<Option<RenewalInfo>, Failure> {
        let Some(base) = &self.renewal_info else {
            return Ok(None);
        };
        let url = format!("{}/{cert_id}", base.trim_end_matches('/'));
        let response = self.send(Method::GET, &url, None).await?.success()?;
        let body = response.json()?;
        let time = |pointer| {
            parse_rfc3339(optional(&body, pointer))
                .map_err(|e| acme_error(format!("renewal window {pointer}: {e}")))
        };
        let (start, end) = (
            time("/suggestedWindow/start")?,
            time("/suggestedWindow/end")?,
        );
        // §4.2: an empty or inverted window is as good as no answer.
        if end <= start {
            return Err(acme_error("the CA suggested an empty renewal window"));
        }
        Ok(Some(RenewalInfo {
            start,
            end,
            recheck: ari_recheck(response.retry_after()),
            explanation: body
                .get("explanationURL")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }))
    }

    async fn send(
        &mut self,
        method: Method,
        url: &str,
        jws: Option<Vec<u8>>,
    ) -> Result<Response, Failure> {
        let uri: Uri = url.parse().map_err(|e| acme_error(format!("{url}: {e}")))?;
        let authority = uri
            .authority()
            .filter(|_| uri.scheme() == Some(&Scheme::HTTPS))
            .ok_or_else(|| acme_error(format!("{url} is not an https URL")))?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server_name = ServerName::try_from(host.to_owned()).map_err(acme_error)?;
        let mut request = Request::builder()
            .method(method)
            .uri(uri.path_and_query().map_or("/", |path| path.as_str()))
            .header(HOST, authority.as_str())
            .header(USER_AGENT, AGENT);
        if jws.is_some() {
            request = request.header(CONTENT_TYPE, "application/jose+json");
        }
        let request = request
            .body(Full::<Bytes>::from(jws.unwrap_or_default()))
            .map_err(acme_error)?;
        let failed = |e: &dyn std::fmt::Display| acme_error(format!("{url}: {e}"));
        let exchange = async {
            let tcp = TcpStream::connect((host, authority.port_u16().unwrap_or(443)))
                .await
                .map_err(|e| failed(&e))?;
            let tls = self
                .tls
                .connect(server_name, tcp)
                .await
                .map_err(|e| failed(&e))?;
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| failed(&e))?;
            // Dropping the set aborts the connection task, even when the timeout cuts this short.
            let mut connection_task = JoinSet::new();
            connection_task.spawn(connection);
            let (parts, body) = sender
                .send_request(request)
                .await
                .map_err(|e| failed(&e))?
                .into_parts();
            let body = Limited::new(body, MAX_RESPONSE)
                .collect()
                .await
                .map_err(|e| failed(&e))?
                .to_bytes();
            Ok::<_, Failure>(Response {
                status: parts.status,
                headers: parts.headers,
                body,
            })
        };
        let response = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| acme_error(format!("{url} did not answer in {REQUEST_TIMEOUT:?}")))??;
        // §7.2: any response may hand out the next nonce.
        if let Some(nonce) = response.header(&REPLAY_NONCE) {
            self.nonce = Some(nonce);
        }
        Ok(response)
    }

    /// A JWS-signed POST (§6.2), or a POST-as-GET without `payload`; any final status.
    async fn post_any(
        &mut self,
        key: &AccountKey,
        kid: Option<&str>,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<Response, Failure> {
        for _ in 0..NONCE_ATTEMPTS {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => self.fresh_nonce().await?,
            };
            let jws = key.sign(kid, &nonce, url, payload)?;
            let response = self.send(Method::POST, url, Some(jws)).await?;
            let bad_nonce = response.status == StatusCode::BAD_REQUEST
                && response.problem_type().as_deref()
                    == Some("urn:ietf:params:acme:error:badNonce");
            if !bad_nonce {
                return Ok(response);
            }
        }
        Err(acme_error("the CA rejected every nonce"))
    }

    async fn post(
        &mut self,
        key: &AccountKey,
        kid: Option<&str>,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<Response, Failure> {
        self.post_any(key, kid, url, payload).await?.success()
    }

    async fn fresh_nonce(&mut self) -> Result<String, Failure> {
        let url = self.new_nonce.clone();
        self.send(Method::HEAD, &url, None).await?.success()?;
        self.nonce
            .take()
            .ok_or_else(|| acme_error("newNonce returned no Replay-Nonce"))
    }
}

/// An account's cached key and URL, in the JSON `instant-acme` wrote, so accounts carry over.
pub(super) struct Credentials {
    kid: String,
    key: AccountKey,
}

impl Credentials {
    pub(super) fn parse(json: &[u8]) -> Result<Self, Failure> {
        let value: Value =
            serde_json::from_slice(json).map_err(|e| acme_error(format!("credentials: {e}")))?;
        let pkcs8 = base64url_decode(text(&value, "key_pkcs8")?)
            .ok_or_else(|| acme_error("credentials: key_pkcs8 is not base64url"))?;
        Ok(Self {
            kid: text(&value, "id")?.to_owned(),
            key: AccountKey::from_pkcs8(&pkcs8)?,
        })
    }
}

/// An order (RFC 8555 §7.1.3) in flight.
pub(super) struct Order {
    url: String,
    pub(super) authorizations: Vec<String>,
    finalize: String,
}

/// A pending challenge and what its response is built from.
pub(super) struct Challenge {
    pub(super) url: String,
    /// The identifier's value: a DNS name or an IP address.
    pub(super) identifier: String,
    pub(super) token: String,
    pub(super) key_authorization: String,
}

pub(super) struct Account {
    client: Client,
    key: AccountKey,
    kid: String,
}

impl Account {
    pub(super) fn restore(client: Client, credentials: Credentials) -> Self {
        Self {
            client,
            key: credentials.key,
            kid: credentials.kid,
        }
    }

    /// The account URL: its `kid`, and a CAA `accounturi` (RFC 8657).
    pub(super) fn url(&self) -> &str {
        &self.kid
    }

    pub(super) fn caa_identity(&self) -> Option<&str> {
        self.client.caa_identity.as_deref()
    }

    pub(super) fn into_client(self) -> Client {
        self.client
    }

    /// Whether the CA still holds this account as `valid` (§7.1.2): not deactivated, revoked,
    /// or unknown to it.
    pub(super) async fn is_valid(&mut self) -> Result<bool, Failure> {
        let url = self.kid.clone();
        match self.post(&url, None).await {
            Ok(response) => Ok(text(&response.json()?, "status")? == "valid"),
            Err(e) if e.blames_account() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Deactivates the account (§7.3.6), as an operator retiring it would.
    #[cfg(test)]
    pub(super) async fn deactivate(&mut self) -> Result<(), Failure> {
        let url = self.kid.clone();
        let payload = json!({"status": "deactivated"});
        self.post(&url, Some(&payload)).await.map(drop)
    }

    /// Registers a new account (§7.3), returning it with the credentials to cache.
    pub(super) async fn register(
        mut client: Client,
        contact: &[String],
    ) -> Result<(Self, Vec<u8>), Failure> {
        let (key, pkcs8) = AccountKey::generate()?;
        let url = client.new_account.clone();
        let payload = json!({"termsOfServiceAgreed": true, "contact": contact});
        let kid = client
            .post(&key, None, &url, Some(&payload))
            .await?
            .location()?;
        let credentials = json!({"id": kid, "key_pkcs8": base64url(&pkcs8)});
        Ok((
            Self { client, key, kid },
            credentials.to_string().into_bytes(),
        ))
    }

    async fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Response, Failure> {
        self.client
            .post(&self.key, Some(&self.kid), url, payload)
            .await
    }

    async fn post_any(&mut self, url: &str, payload: Option<&Value>) -> Result<Response, Failure> {
        self.client
            .post_any(&self.key, Some(&self.kid), url, payload)
            .await
    }

    /// Orders a certificate for `names` (§7.4), DNS names or IP addresses (RFC 8738), under
    /// `profile` if any, as the successor of the certificate `replaces` names (RFC 9773 §5).
    pub(super) async fn new_order(
        &mut self,
        names: &[String],
        profile: Option<&str>,
        replaces: Option<&str>,
    ) -> Result<Order, Failure> {
        let identifiers: Vec<Value> = names
            .iter()
            .map(|name| match name.parse::<IpAddr>() {
                Ok(_) => json!({"type": "ip", "value": name}),
                Err(_) => json!({"type": "dns", "value": name}),
            })
            .collect();
        let mut payload = Map::from_iter([("identifiers".to_owned(), json!(identifiers))]);
        if let Some(profile) = profile {
            match &self.client.profiles {
                Some(offered) if offered.iter().any(|p| p == profile) => {}
                Some(offered) => {
                    return Err(acme_error(format!(
                        "the CA has no {profile:?} profile; it offers {offered:?}"
                    )));
                }
                None => {
                    return Err(acme_error(format!(
                        "the CA offers no profiles, so none named {profile:?}"
                    )));
                }
            }
            let _ = payload.insert("profile".to_owned(), json!(profile));
        }
        // §5: only a CA serving renewal information accepts `replaces`.
        if let Some(replaces) = replaces.filter(|_| self.client.renewal_info.is_some()) {
            let _ = payload.insert("replaces".to_owned(), json!(replaces));
        }
        let url = self.client.new_order.clone();
        let mut response = self.post_any(&url, Some(&payload.clone().into())).await?;
        // A predecessor already replaced by an earlier, abandoned order: order afresh.
        if response.status == StatusCode::CONFLICT
            && response.problem_type().as_deref()
                == Some("urn:ietf:params:acme:error:alreadyReplaced")
            && payload.remove("replaces").is_some()
        {
            response = self.post_any(&url, Some(&payload.into())).await?;
        }
        let response = response.success()?;
        let body = response.json()?;
        let authorizations = body
            .get("authorizations")
            .and_then(Value::as_array)
            .ok_or_else(|| acme_error("order lacks \"authorizations\""))?
            .iter()
            .map(|url| url.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| acme_error("malformed authorization URL"))?;
        Ok(Order {
            url: response.location()?,
            authorizations,
            finalize: text(&body, "finalize")?.to_owned(),
        })
    }

    /// The `kind` challenge of a pending authorization (§7.5), or `None` once it is valid: the
    /// CA reuses recent validations, so a renewal often finds some already done.
    pub(super) async fn challenge(
        &mut self,
        authorization: &str,
        kind: AcmeChallenge,
    ) -> Result<Option<Challenge>, Failure> {
        let body = self.post(authorization, None).await?.json()?;
        match text(&body, "status")? {
            "valid" => return Ok(None),
            "pending" => {}
            status => return Err(acme_error(format!("authorization is {status:?}"))),
        }
        let challenge = body
            .get("challenges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|challenge| optional(challenge, "/type") == kind.name())
            .ok_or_else(|| acme_error(format!("the CA offered no {} challenge", kind.name())))?;
        let token = text(challenge, "token")?;
        // §8.3: a token is base64url, so it is safe to serve under a URL path.
        if base64url_decode(token).is_none_or(|bytes| bytes.is_empty()) {
            return Err(acme_error(format!("malformed {} token", kind.name())));
        }
        let identifier = optional(&body, "/identifier/value");
        if identifier.is_empty() {
            return Err(acme_error("authorization lacks an identifier"));
        }
        Ok(Some(Challenge {
            url: text(challenge, "url")?.to_owned(),
            identifier: identifier.to_ascii_lowercase(),
            token: token.to_owned(),
            key_authorization: self.key.key_authorization(token),
        }))
    }

    /// Asks the CA to validate `challenge`, now being served (§7.5.1).
    pub(super) async fn respond(&mut self, challenge: &Challenge) -> Result<(), Failure> {
        self.post(&challenge.url, Some(&json!({}))).await.map(drop)
    }

    /// Waits for the CA to validate every authorization.
    pub(super) async fn await_ready(&mut self, order: &Order) -> Result<(), Failure> {
        let Err(e) = self.poll(order, "pending", "ready").await else {
            return Ok(());
        };
        // An invalid order often carries no error of its own; why validation failed is on the
        // challenge (§7.1.4).
        let mut reasons = Vec::new();
        for authorization in &order.authorizations {
            let Ok(body) = self.post(authorization, None).await.and_then(|r| r.json()) else {
                continue;
            };
            let failed = body
                .get("challenges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|challenge| optional(challenge, "/error/detail"))
                .find(|detail| !detail.is_empty());
            if let Some(detail) = failed {
                // CA-supplied text: `Debug` escapes it for the log.
                reasons.push(format!(
                    "{:?}: {detail:?}",
                    optional(&body, "/identifier/value")
                ));
            }
        }
        if reasons.is_empty() {
            Err(e)
        } else {
            Err(acme_error(format!(
                "validation failed: {}",
                reasons.join("; ")
            )))
        }
    }

    /// Finalizes `order` with `csr` (§7.4) and downloads the issued chain as PEM.
    pub(super) async fn certificate(
        &mut self,
        order: &Order,
        csr: &[u8],
    ) -> Result<String, Failure> {
        let finalize = order.finalize.clone();
        self.post(&finalize, Some(&json!({"csr": base64url(csr)})))
            .await?;
        let body = self.poll(order, "processing", "valid").await?;
        let url = text(&body, "certificate")?.to_owned();
        let chain = self.post(&url, None).await?.body;
        String::from_utf8(chain.to_vec())
            .map_err(|_| acme_error("the certificate chain is not PEM"))
    }

    /// Polls `order` while it is `waiting` until it is `want`, honouring `Retry-After`.
    async fn poll(&mut self, order: &Order, waiting: &str, want: &str) -> Result<Value, Failure> {
        let deadline = Instant::now().checked_add(POLL_DEADLINE);
        let mut delay = Duration::from_secs(1);
        loop {
            let response = self.post(&order.url, None).await?;
            let body = response.json()?;
            let status = text(&body, "status")?;
            if status == want {
                return Ok(body);
            }
            if status != waiting {
                return Err(acme_error(format!(
                    "order is {status:?}: {:?}",
                    optional(&body, "/error/detail")
                )));
            }
            let pause = response.retry_after().unwrap_or(delay).min(POLL_DELAY_MAX);
            if Instant::now().checked_add(pause) > deadline {
                return Err(acme_error(format!(
                    "order still {status:?} after {POLL_DEADLINE:?}"
                )));
            }
            tokio::time::sleep(pause).await;
            delay = delay.saturating_mul(2).min(POLL_DELAY_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An account cached by `instant-acme` 0.8 (its own test fixture) still loads.
    #[test]
    fn restores_instant_acme_credentials() {
        let cached = br#"{"id":"https://ca.example/acct/1","key_pkcs8":"MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgJVWC_QzOTCS5vtsJp2IG-UDc8cdDfeoKtxSZxaznM-mhRANCAAQenCPoGgPFTdPJ7VLLKt56RxPlYT1wNXnHc54PEyBg3LxKaH0-sJkX0mL8LyPEdsfL_Oz4TxHkWLJGrXVtNhfH","directory":"https://ca.example/dir"}"#;
        let credentials = Credentials::parse(cached).unwrap();
        assert_eq!(credentials.kid, "https://ca.example/acct/1");
        assert!(Credentials::parse(br#"{"id":"x","key_pkcs8":"AAAA"}"#).is_err());
    }
}
