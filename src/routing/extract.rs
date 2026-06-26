//! Type-safe request extractors.

use crate::http::error::Error;
use bytes::Bytes;
use hyper::header::HeaderMap;
use hyper::{Method, StatusCode, Uri};
use serde::de::DeserializeOwned;
use std::convert::Infallible;
use cookie::{Cookie, CookieJar};

/// Trait for extracting data from a request synchronously.
pub trait FromRequest<S>: Sized + Send {
    /// The rejection type returned if extraction fails.
    type Rejection: crate::http::response::IntoResponse + Send + 'static;

    /// Extract this type from the request and state.
    fn from_request(req: &mut hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection>;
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

impl<S, T> FromRequest<S> for State<T>
where
    T: FromRef<S> + Send + Sync + 'static,
{
    type Rejection = Infallible;

    fn from_request(_req: &mut hyper::Request<Bytes>, state: &S) -> Result<Self, Self::Rejection> {
        Ok(State(T::from_ref(state)))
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
        let n = self.val.parse::<u8>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u8(n)
    }

    fn deserialize_u16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<u16>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u16(n)
    }

    fn deserialize_u32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<u32>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u32(n)
    }

    fn deserialize_u64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<u64>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_u64(n)
    }

    fn deserialize_i8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<i8>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i8(n)
    }

    fn deserialize_i16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<i16>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i16(n)
    }

    fn deserialize_i32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<i32>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i32(n)
    }

    fn deserialize_i64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<i64>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_i64(n)
    }

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<f32>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_f32(n)
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let n = self.val.parse::<f64>().map_err(|e| serde::de::Error::custom(e.to_string()))?;
        visitor.visit_f64(n)
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        let b = match self.val.as_ref() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => self.val.parse::<bool>().map_err(|e| serde::de::Error::custom(e.to_string()))?,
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

impl<'de> serde::de::IntoDeserializer<'de, serde::de::value::Error> for CoercingCowDeserializer<'de> {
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
        let end = memchr::memchr(b'&', bytes).unwrap_or(len);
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
        let (key_raw, val_raw) = if let Some(eq_idx) = memchr::memchr(b'=', pair_bytes) {
            (&pair_str[..eq_idx], &pair_str[eq_idx + 1..])
        } else {
            (pair_str, "")
        };

        let key = decode_query_param(key_raw);
        let val = decode_query_param(val_raw);
        Some((key, CoercingCowDeserializer { val }))
    }
}

fn decode_query_param(s: &str) -> std::borrow::Cow<'_, str> {
    let bytes = s.as_bytes();
    if memchr::memchr(b'%', bytes).is_none() && memchr::memchr(b'+', bytes).is_none() {
        return std::borrow::Cow::Borrowed(s);
    }

    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        decoded.push(val);
                        i += 3;
                        continue;
                    }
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
    String::from_utf8(decoded)
        .map(std::borrow::Cow::Owned)
        .unwrap_or_else(|_| std::borrow::Cow::Borrowed(s))
}

/// Extractor for URI path parameters.
#[derive(Debug, Clone)]
pub struct Path<T>(pub T);

/// Internal path parameters container stored in request extensions.
#[derive(Debug, Clone)]
pub struct PathParams(pub Vec<(String, String)>);

impl<S, T> FromRequest<S> for Path<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let params = req
            .extensions()
            .get::<PathParams>()
            .map(|p| &p.0)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: "No path parameters found in request extensions".to_string(),
            })?;

        let map_de = serde::de::value::MapDeserializer::new(
            params.iter().map(|(k, v)| {
                (
                    std::borrow::Cow::Borrowed(k.as_str()),
                    CoercingCowDeserializer { val: std::borrow::Cow::Borrowed(v.as_str()) },
                )
            })
        );
        T::deserialize(map_de)
            .map(Path)
            .map_err(|e: serde::de::value::Error| Error::Rejection {
                status: StatusCode::BAD_REQUEST,
                message: format!("Failed to deserialize path parameters: {e}"),
            })
    }
}

/// Extractor for query parameters.
#[derive(Debug, Clone)]
pub struct Query<T>(pub T);

impl<S, T> FromRequest<S> for Query<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let query_str = req.uri().query().unwrap_or("");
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

/// Extractor for JSON payloads.
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<S, T> FromRequest<S> for Json<T>
where
    T: DeserializeOwned + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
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
        let body = std::mem::take(req.body_mut());
        let mut body_vec = body.to_vec();
        simd_json::from_slice::<T>(&mut body_vec)
            .map(Json)
            .map_err(|e| Error::Rejection {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                message: format!("Failed to deserialize JSON payload: {e}"),
            })
    }
}

impl<S> FromRequest<S> for HeaderMap {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.headers().clone())
    }
}

impl<S> FromRequest<S> for Method {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.method().clone())
    }
}

impl<S> FromRequest<S> for Uri {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(req.uri().clone())
    }
}

impl<S> FromRequest<S> for Bytes {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(std::mem::take(req.body_mut()))
    }
}

impl<S> FromRequest<S> for String {
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let body = std::mem::take(req.body_mut());
        String::from_utf8(body.to_vec()).map_err(|e| Error::Rejection {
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

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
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
        let body = std::mem::take(req.body_mut());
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

impl<S, T> FromRequest<S> for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    type Rejection = Error;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        req.extensions()
            .get::<T>()
            .cloned()
            .map(Extension)
            .ok_or_else(|| Error::Rejection {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: format!("Missing extension: {}", std::any::type_name::<T>()),
            })
    }
}

/// Extractor for reading and managing Cookies.
#[derive(Debug, Clone)]
pub struct Cookies {
    /// The internal cookie jar
    pub jar: CookieJar,
}

impl Cookies {
    /// Get a cookie by name.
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

impl<S> FromRequest<S> for Cookies {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let mut jar = CookieJar::new();
        if let Some(cookie_header) = req.headers().get(hyper::header::COOKIE) {
            if let Ok(cookie_str) = cookie_header.to_str() {
                for c in Cookie::split_parse_encoded(cookie_str).flatten() {
                    jar.add_original(c.into_owned());
                }
            }
        }
        Ok(Cookies { jar })
    }
}

impl<S> FromRequest<S> for hyper::Request<Bytes> {
    type Rejection = Infallible;

    fn from_request(req: &mut hyper::Request<Bytes>, _state: &S) -> Result<Self, Self::Rejection> {
        let mut new_req = hyper::Request::new(std::mem::take(req.body_mut()));
        *new_req.method_mut() = req.method().clone();
        *new_req.uri_mut() = req.uri().clone();
        *new_req.version_mut() = req.version();
        *new_req.headers_mut() = req.headers().clone();
        
        // Clone extensions if possible, or just copy PathParams
        if let Some(params) = req.extensions().get::<PathParams>() {
            let _ = new_req.extensions_mut().insert(params.clone());
        }
        Ok(new_req)
    }
}
