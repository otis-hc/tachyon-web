//! Single aggregated integration-test binary.
//!
//! Cargo compiles and links each `tests/*.rs` file as its own binary. With TLS/QUIC/Tor/I2P
//! enabled these suites link heavy crypto and the Tor and I2P stacks, so keeping them as
//! modules of one binary pays that link cost once rather than once per suite.

// Relaxations for the whole test binary.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::uninlined_format_args,
    clippy::items_after_statements,
    clippy::use_self,
    clippy::semicolon_if_nothing_returned,
    clippy::similar_names,
    clippy::let_underscore_future,
    clippy::option_if_let_else
)]

mod common;

#[cfg(feature = "http1")]
mod server_tests;
// Its only test drives the server with an HTTP/1.1 client.
#[cfg(feature = "http1")]
mod static_dir_tests;

#[cfg(feature = "i2p")]
mod i2p_tests;
// Exercises P-521 and ML-DSA-65, which a `ring` build lacks.
#[cfg(all(feature = "tls", feature = "http1", not(feature = "ring")))]
mod tls_tests;
#[cfg(feature = "tor")]
mod tor_tests;
