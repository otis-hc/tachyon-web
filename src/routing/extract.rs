//! Type-safe request extractors.

use crate::http::error::Error;
use bytes::Bytes;

#[derive(Clone)]
pub(crate) struct RequestInfo {
    pub(crate) peer_addr: std::net::SocketAddr,
    pub(crate) original_uri: Uri,
}

tokio::task_local! {
    pub(crate) static CURRENT_REQUEST_INFO: RequestInfo;
}

use cookie::{Cookie, CookieJar};
use hyper::header::HeaderMap;
use hyper::{Method, StatusCode, Uri};
use serde::de::DeserializeOwned;
use std::convert::Infallible;

/// Trait for extracting data from request parts (metadata).
pub trait FromRequestParts<S>: Sized + Send {
    /// The rejection type returned if extraction fails.
    type Rejection: crate::http::response::IntoResponse + Send + 'static;

    /// Extract this type from the request parts and state.
    ///
    /// # Errors
    ///
    /// Returns a rejection if the extraction from the request parts fails.
    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection>;
}

/// Trait for extracting data from a request (possibly consuming the body).
pub trait FromRequest<S>: Sized + Send {
    /// The rejection type returned if extraction fails.
    type Rejection: crate::http::response::IntoResponse + Send + 'static;

    /// Extract this type from the request and state.
    ///
    /// # Errors
    ///
    /// Returns a rejection if the extraction from the request body/parts fails.
    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection>;
}

/// Helper trait to obtain sub-state from app state.
pub trait FromRef<S> {
    /// Extract a reference/clone from the parent state.
    fn from_ref(state: &S) -> Self;
}

impl<T: Clone> FromRef<T> for T {
    fn from_ref(state: &T) -> Self {
        state.clone()
    }
}

/// Extractor for application state.
#[derive(Debug, Clone, Copy)]
pub struct State<T>(pub T);

impl<S, T> FromRequestParts<S> for State<T>
where
    T: FromRef<S> + Send + Sync + 'static,
{
    type Rejection = Infallible;

    fn from_request_parts(
        _parts: &mut hyper::http::request::Parts,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(T::from_ref(state)))
    }
}

impl<S, T> FromRequest<S> for State<T>
where
    T: FromRef<S> + Send + Sync + 'static,
{
    type Rejection = Infallible;

    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        Self::from_request_parts(&mut parts, state)
    }
}

/// Extractor for path parameters.
#[derive(Debug, Clone)]
struct QueryIter<'de> {
    input: &'de str,
}

struct CoercingCowDeserializer<'de> {
    val: std::borrow::Cow<'de, str>,
}

impl<'de> serde::de::Deserializer<'de> for CoercingCowDeserializer<'de> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.val {
            std::borrow::Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            std::borrow::Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.val {
            std::borrow::Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            std::borrow::Cow::Owned(s) => visitor.visit_string(s),
        }
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_str(visitor)
    }

    fn deserialize_u8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<u8>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u8(n)
    }

    fn deserialize_u16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<u16>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u16(n)
    }

    fn deserialize_u32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<u32>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u32(n)
    }

    fn deserialize_u64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<u64>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u64(n)
    }

    fn deserialize_i8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<i8>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i8(n)
    }

    fn deserialize_i16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<i16>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i16(n)
    }

    fn deserialize_i32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<i32>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i32(n)
    }

    fn deserialize_i64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<i64>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i64(n)
    }

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<f32>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_f32(n)
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self
            .val
            .parse::<f64>()
            .map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_f64(n)
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let b = match self.val.as_ref() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => self
                .val
                .parse::<bool>()
                .map_err(|e| serde::de::Error::custom(e.to_string()))?,
        };
        visitor.visit_bool(b)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_some(self)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        use serde::de::IntoDeserializer;
        visitor.visit_enum(self.val.into_deserializer())
    }

    serde::forward_to_deserialize_any! {
        char bytes byte_buf unit unit_struct newtype_struct
        seq tuple tuple_struct map struct identifier ignored_any
    }
}

impl<'de> serde::de::IntoDeserializer<'de, serde::de::value::Error>
    for CoercingCowDeserializer<'de>
{
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Iterator for QueryIter<'de> {
    type Item = (std::borrow::Cow<'de, str>, CoercingCowDeserializer<'de>);

    fn next(&mut self) -> Option<Self::Item> {
        if self.input.is_empty() {
            return None;
        }

        let bytes = self.input.as_bytes();
        let len = bytes.len();
        let end = bytes.iter().position(|&b| b == b'&').unwrap_or(len);
        let pair_str = &self.input[..end];

        if end < len {
            self.input = &self.input[end + 1..];
        } else {
            self.input = "";
        }

        if pair_str.is_empty() {
            return self.next();
        }

        let pair_bytes = pair_str.as_bytes();
        let (key_raw, val_raw) = pair_bytes
            .iter()
            .position(|&b| b == b'=')
            .map_or((pair_str, ""), |eq_idx| {
                (&pair_str[..eq_idx], &pair_str[eq_idx + 1..])
            });

        let key = decode_query_param(key_raw);
        let val = decode_query_param(val_raw);
        Some((key, CoercingCowDeserializer { val }))
    }
}

fn decode_query_param(s: &str) -> std::borrow::Cow<'_, str> {
    let bytes = s.as_bytes();
    if !bytes.iter().any(|&b| b == b'%' || b == b'+') {
        return std::borrow::Cow::Borrowed(s);
    }

    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex, 16)
                {
                    decoded.push(val);
                    i += 3;
                    continue;
                }
                decoded.push(b'%');
                i += 1;
            }
            b'+' => {
                decoded.push(b' ');
                i += 1;
            }
            b => {
                decoded.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(decoded).map_or_else(|_| std::borrow::Cow::Borrowed(s), std::borrow::Cow::Owned)
}

/// Extractor for URI path parameters.
#[derive(Debug, Clone)]
pub struct Path<T>(pub T);

/// Internal path parameters container stored in request extensions.
#[derive(Debug, Clone)]
pub struct PathParams(pub Vec<(String, String)>);

impl<S, T> FromRequestParts<S> for Path<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let params = parts
            .extensions
            .get::<PathParams>()
            .map(|p| &p.0)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "No path parameters found in request extensions".to_string(),
            })?;

        let map_de = serde::de::value::MapDeserializer::new(params.iter().map(|(k, v)| {
            (
                std::borrow::Cow::Borrowed(k.as_str()),
                CoercingCowDeserializer {
                    val: std::borrow::Cow::Borrowed(v.as_str()),
                },
            )
        }));
        T::deserialize(map_de)
            .map(Path)
            .map_err(|e: serde::de::value::Error| Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: format!("Failed to deserialize path parameters: {e}"),
            })
    }
}

impl<S, T> FromRequest<S> for Path<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        Self::from_request_parts(&mut parts, state)
    }
}

/// Extractor for query parameters.
#[derive(Debug, Clone)]
pub struct Query<T>(pub T);

impl<S, T> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let query_str = parts.uri.query().unwrap_or("");
        let iter = QueryIter { input: query_str };
        let map_de = serde::de::value::MapDeserializer::new(iter);
        T::deserialize(map_de)
            .map(Query)
            .map_err(|e: serde::de::value::Error| Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: format!("Failed to deserialize query parameters: {e}"),
            })
    }
}

impl<S, T> FromRequest<S> for Query<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        Self::from_request_parts(&mut parts, state)
    }
}

/// Extractor for JSON payloads.
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<S, T> FromRequest<S> for Json<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        // Validate Content-Type: must be application/json (or application/json; charset=utf-8).
        let ct = req
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct.starts_with("application/json") {
            return Err(Error::Rejection {
                status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                message: format!("Expected Content-Type: application/json, got: '{ct}'"),
            });
        }
        let body = req.into_body();
        serde_json::from_slice::<T>(&body)
            .map(Json)
            .map_err(|e| Error::Rejection {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: format!("Failed to deserialize JSON payload: {e}"),
            })
    }
}

impl<S> FromRequestParts<S> for HeaderMap {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts.headers.clone())
    }
}

impl<S> FromRequestParts<S> for Method {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts.method.clone())
    }
}

impl<S> FromRequestParts<S> for Uri {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts.uri.clone())
    }
}

impl<S> FromRequest<S> for Bytes {
    type Rejection = Infallible;

    fn from_request(req: hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.into_body())
    }
}

impl<S> FromRequest<S> for String {
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let body = req.into_body();
        Self::from_utf8(Vec::from(body)).map_err(|e| Error::Rejection {
            status: StatusCode::BAD_REQUEST,
            message: format!("Request body is not valid UTF-8: {e}"),
        })
    }
}

/// Extractor for form-urlencoded payloads.
#[derive(Debug, Clone)]
pub struct Form<T>(pub T);

impl<S, T> FromRequest<S> for Form<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        // Validate Content-Type: must be application/x-www-form-urlencoded.
        let ct = req
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct.starts_with("application/x-www-form-urlencoded") {
            return Err(Error::Rejection {
                status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
                message: format!(
                    "Expected Content-Type: application/x-www-form-urlencoded, got: '{ct}'"
                ),
            });
        }
        let body = req.into_body();
        let body_str = std::str::from_utf8(&body).map_err(|_| Error::Rejection {
            status: StatusCode::BAD_REQUEST,
            message: "Form body is not valid UTF-8".to_string(),
        })?;
        let iter = QueryIter { input: body_str };
        let map_de = serde::de::value::MapDeserializer::new(iter);
        T::deserialize(map_de)
            .map(Form)
            .map_err(|e: serde::de::value::Error| Error::Rejection {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: format!("Failed to deserialize form payload: {e}"),
            })
    }
}

/// Extractor for request-local extensions.
#[derive(Debug, Clone, Copy)]
pub struct Extension<T>(pub T);

impl<S, T> FromRequestParts<S> for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<T>()
            .cloned()
            .map(Extension)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("Missing extension: {}", std::any::type_name::<T>()),
            })
    }
}

impl<S, T> FromRequest<S> for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        Self::from_request_parts(&mut parts, state)
    }
}

/// Extractor for reading and managing Cookies.
#[derive(Debug, Clone)]
pub struct Cookies {
    /// The internal cookie jar
    pub jar: CookieJar,
}

impl Cookies {
    /// Create a new empty Cookies jar.
    #[must_use]
    pub fn new() -> Self {
        Self {
            jar: CookieJar::new(),
        }
    }

    /// Get a cookie by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Cookie<'static>> {
        self.jar.get(name)
    }

    /// Add a new cookie to the jar.
    pub fn add(&mut self, cookie: Cookie<'static>) {
        self.jar.add(cookie);
    }

    /// Remove a cookie from the jar.
    pub fn remove(&mut self, cookie: Cookie<'static>) {
        self.jar.remove(cookie);
    }
}

impl Default for Cookies {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> FromRequestParts<S> for Cookies {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let mut jar = CookieJar::new();
        if let Some(cookie_header) = parts.headers.get(hyper::header::COOKIE)
            && let Ok(cookie_str) = cookie_header.to_str()
        {
            for c in Cookie::split_parse_encoded(cookie_str).flatten() {
                jar.add_original(c.into_owned());
            }
        }
        Ok(Self { jar })
    }
}

impl<S> FromRequest<S> for hyper::Request<Bytes> {
    type Rejection = Infallible;

    fn from_request(req: hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req)
    }
}

/// Extractor for host header or authority.
#[derive(Debug, Clone)]
pub struct Host(pub String);

impl<S> FromRequestParts<S> for Host {
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        if let Some(host) = parts
            .headers
            .get(hyper::header::HOST)
            .and_then(|h| h.to_str().ok())
        {
            Ok(Self(host.to_string()))
        } else if let Some(host) = parts.uri.host() {
            Ok(Self(host.to_string()))
        } else {
            Err(Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: "Missing Host header or authority in URI".to_string(),
            })
        }
    }
}

/// Extractor for the original URI.
#[derive(Debug, Clone)]
pub struct OriginalUri(pub Uri);

impl<S> FromRequestParts<S> for OriginalUri {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let uri = CURRENT_REQUEST_INFO.try_with(|info| info.original_uri.clone())
            .ok()
            .or_else(|| parts.extensions.get::<Self>().map(|ou| ou.0.clone()))
            .unwrap_or_else(|| parts.uri.clone());
        Ok(Self(uri))
    }
}

/// Extractor for network connection info.
#[derive(Debug, Clone, Copy)]
pub struct ConnectInfo<T>(pub T);

impl<S, T> FromRequestParts<S> for ConnectInfo<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request_parts(
        parts: &mut hyper::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        if std::any::TypeId::of::<T>() == std::any::TypeId::of::<std::net::SocketAddr>()
            && let Ok(peer) = CURRENT_REQUEST_INFO.try_with(|info| info.peer_addr) {
                let peer_any: &dyn std::any::Any = &peer;
                if let Some(val) = peer_any.downcast_ref::<T>() {
                    return Ok(Self(val.clone()));
                }
            }
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!(
                    "Missing ConnectInfo<{}> extension",
                    std::any::type_name::<T>()
                ),
            })
    }
}

impl<S, T> FromRequest<S> for ConnectInfo<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, _) = req.into_parts();
        Self::from_request_parts(&mut parts, state)
    }
}

macro_rules! impl_from_request_via_parts {
    ($ty:ty) => {
        impl<S> FromRequest<S> for $ty {
            type Rejection = <Self as FromRequestParts<S>>::Rejection;

            fn from_request(
                req: hyper::Request<Bytes>,
                state: &S,
            ) -> Result<Self, Self::Rejection> {
                let (mut parts, _) = req.into_parts();
                <Self as FromRequestParts<S>>::from_request_parts(&mut parts, state)
            }
        }
    };
}

impl_from_request_via_parts!(HeaderMap);
impl_from_request_via_parts!(Method);
impl_from_request_via_parts!(Uri);
impl_from_request_via_parts!(Cookies);
impl_from_request_via_parts!(Host);
impl_from_request_via_parts!(OriginalUri);

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use hyper::http::Request;
    use serde::Deserialize;

    #[derive(Deserialize, Debug)]
    #[allow(clippy::struct_excessive_bools)]
    struct BigCoerce {
        a: u16,
        b: u64,
        c: i8,
        d: i16,
        e: i32,
        f: i64,
        g: f32,
        h: f64,
        i: bool,
        j: bool,
        k: bool,
        l: bool,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)]
    struct BoolTest {
        val: bool,
    }

    #[derive(Deserialize, PartialEq, Debug)]
    enum Color {
        Red,
        Blue,
    }

    #[derive(Deserialize)]
    struct EnumTest {
        val: Color,
    }

    #[test]
    fn test_coercing_cow_deserializer() {
        let query_str = "a=12&b=34&c=5&d=6&e=7&f=8&g=1.2&h=3.4&i=true&j=1&k=false&l=0";
        let iter = QueryIter { input: query_str };
        let map_de = serde::de::value::MapDeserializer::new(iter);
        let data = BigCoerce::deserialize(map_de).unwrap();
        assert_eq!(data.a, 12);
        assert_eq!(data.b, 34);
        assert_eq!(data.c, 5);
        assert_eq!(data.d, 6);
        assert_eq!(data.e, 7);
        assert_eq!(data.f, 8);
        assert!((data.g - 1.2).abs() < 0.001);
        assert!((data.h - 3.4).abs() < 0.001);
        assert!(data.i);
        assert!(data.j);
        assert!(!data.k);
        assert!(!data.l);

        // Test bool parse error
        let iter = QueryIter {
            input: "val=not_bool",
        };
        let map_de = serde::de::value::MapDeserializer::new(iter);
        assert!(BoolTest::deserialize(map_de).is_err());

        // Test enum deserialization
        let iter = QueryIter { input: "val=Red" };
        let map_de = serde::de::value::MapDeserializer::new(iter);
        let et = EnumTest::deserialize(map_de).unwrap();
        assert_eq!(et.val, Color::Red);
    }

    #[test]
    fn test_query_iter_edge_cases() {
        // Empty pair and key without value
        let query_str = "&&foo&&bar=baz";
        let mut iter = QueryIter { input: query_str };
        let first = iter.next().unwrap();
        assert_eq!(first.0, "foo");
        assert_eq!(first.1.val, "");
        let second = iter.next().unwrap();
        assert_eq!(second.0, "bar");
        assert_eq!(second.1.val, "baz");

        // Invalid percent decoding in query param
        let query_str2 = "foo=bar%xy&baz=%";
        let mut iter2 = QueryIter { input: query_str2 };
        let first2 = iter2.next().unwrap();
        assert_eq!(first2.0, "foo");
        assert_eq!(first2.1.val, "bar%xy");
        let second2 = iter2.next().unwrap();
        assert_eq!(second2.0, "baz");
        assert_eq!(second2.1.val, "%");
    }

    #[test]
    fn test_extractors_direct() {
        let req = Request::builder()
            .method("POST")
            .uri("/path?q=1")
            .header("x-test", "hello")
            .body(Bytes::from("body_bytes"))
            .unwrap();
        let (mut parts, body) = req.into_parts();

        // HeaderMap
        let headers = HeaderMap::from_request_parts(&mut parts, &()).unwrap();
        assert_eq!(headers.get("x-test").unwrap(), "hello");

        // Method
        let method = Method::from_request_parts(&mut parts, &()).unwrap();
        assert_eq!(method, "POST");

        // Uri
        let uri = Uri::from_request_parts(&mut parts, &()).unwrap();
        assert_eq!(uri.path(), "/path");

        // Bytes
        let req_bytes = Request::from_parts(parts.clone(), body.clone());
        let bytes = Bytes::from_request(req_bytes, &()).unwrap();
        assert_eq!(bytes.as_ref(), b"body_bytes");

        // Request<Bytes>
        let req_full = Request::from_parts(parts, body);
        let extracted_req = Request::<Bytes>::from_request(req_full, &()).unwrap();
        assert_eq!(extracted_req.uri().path(), "/path");
    }

    #[test]
    fn test_cookies_remove() {
        use cookie::Cookie;
        let mut cookies = Cookies::new();
        cookies.add(Cookie::new("foo", "bar"));
        assert_eq!(cookies.get("foo").unwrap().value(), "bar");
        cookies.remove(Cookie::new("foo", ""));
        assert!(cookies.get("foo").is_none());
    }

    #[test]
    fn test_host_missing() {
        let mut parts = Request::builder().uri("/").body(()).unwrap().into_parts().0;
        let res = Host::from_request_parts(&mut parts, &());
        assert!(res.is_err());
    }

    #[test]
    fn test_connect_info_missing() {
        let mut parts = Request::builder().uri("/").body(()).unwrap().into_parts().0;
        let res = ConnectInfo::<std::net::SocketAddr>::from_request_parts(&mut parts, &());
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_form_errors() {
        #[derive(Deserialize, Debug)]
        #[allow(dead_code)]
        struct FormPayload {
            foo: String,
        }

        // Invalid content type
        let req = Request::builder()
            .header(hyper::header::CONTENT_TYPE, "text/plain")
            .body(Bytes::from("foo=bar"))
            .unwrap();
        let res = Form::<FormPayload>::from_request(req, &());
        assert!(res.is_err());

        // Invalid UTF-8
        let utf8_req = Request::builder()
            .header(
                hyper::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(Bytes::from(vec![0xff, 0xff]))
            .unwrap();
        let utf8_result = Form::<FormPayload>::from_request(utf8_req, &());
        assert!(utf8_result.is_err());

        // Invalid payload
        let payload_req = Request::builder()
            .header(
                hyper::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(Bytes::from("not_valid"))
            .unwrap();
        let payload_result = Form::<FormPayload>::from_request(payload_req, &());
        assert!(payload_result.is_err());
    }
}
