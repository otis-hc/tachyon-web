//! HTTP constructs like error types and response helpers.

pub mod error;
pub mod response;

// Re-export standard HTTP types for convenience so users don't need to depend on `hyper` or `http` directly.
pub use hyper::{Request, Response, StatusCode, Method, Uri, HeaderMap};
pub use hyper::header;
