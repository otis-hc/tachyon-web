//! Integration tests for the safe `tachyon-i2p` wrapper: persistent-address recovery across a
//! restart, and a real multi-stream round trip, both driven entirely through the safe API (no
//! `unsafe` in this file).
//!
//! Both need live I2P network egress and can take several minutes (real tunnels have to be
//! built), so this is `#[ignore]`d by default -- run explicitly with:
//! ```sh
//! cargo test -p tachyon-i2p --test i2p_wrapper_tests -- --ignored --nocapture
//! ```
//!
//! Only one [`I2pRouter`] may run per process, so both scenarios share a single
//! `#[tokio::test]` function rather than being split across two independently-run tests.

#![allow(missing_docs, clippy::expect_used, clippy::unwrap_used)]

use std::time::Duration;
use tachyon_i2p::{CryptoType, I2pRouter, SigType};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

#[tokio::test]
#[ignore = "needs live I2P network egress and can take several minutes to build real tunnels"]
async fn persistent_keys_survive_reload_and_streams_round_trip() {
    let router = I2pRouter::start("tachyon-i2p-wrapper-test")
        .await
        .expect("failed to start I2P router");

    let keys_dir = tempfile::tempdir().expect("failed to create temp dir");
    let keys_path = keys_dir.path().join("server.keys");

    // First load: file doesn't exist yet, so a fresh keypair is generated and persisted.
    let mut server_dest = router
        .destination_from_keys_file(&keys_path, true, SigType::default(), CryptoType::default())
        .await
        .expect("failed to create persistent destination");
    let first_address = server_dest.b32_address().to_string();
    let server_ident = server_dest.ident_hash();
    assert!(keys_path.exists(), "keys file was not written");

    // Second load, same path: must recover the identical address, proving persistence works.
    let reloaded_dest = router
        .destination_from_keys_file(&keys_path, true, SigType::default(), CryptoType::default())
        .await
        .expect("failed to reload persistent destination");
    assert_eq!(
        reloaded_dest.b32_address(),
        first_address,
        "reloading the same keys file produced a different .b32.i2p address"
    );
    assert_eq!(reloaded_dest.ident_hash(), server_ident);
    drop(reloaded_dest);

    // Now prove actual multi-stream I/O works end-to-end through the safe API: a transient
    // client destination connects to the persistent server destination and exchanges bytes over
    // a real I2P stream, driven entirely through `AsyncRead`/`AsyncWrite`.
    let client_dest = router
        .create_transient_destination()
        .await
        .expect("failed to create client destination");

    let accept_task = tokio::spawn(async move {
        let mut stream = server_dest.accept().await.expect("accept failed");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.expect("server read failed");
        stream
            .write_all(&buf[..n])
            .await
            .expect("server echo failed");
        stream.shutdown().await.expect("server shutdown failed");
    });

    eprintln!("connecting client -> persistent server destination (up to 180s)...");
    let mut client_stream = client_dest
        .connect(server_ident, Duration::from_secs(180))
        .await
        .expect("client failed to connect to server destination");

    let payload = b"hello over a persistent i2p destination";
    client_stream
        .write_all(payload)
        .await
        .expect("client write failed");

    let mut echoed = vec![0u8; payload.len()];
    client_stream
        .read_exact(&mut echoed)
        .await
        .expect("client failed to read echo");
    assert_eq!(&echoed, payload, "echoed bytes did not match");

    accept_task.await.expect("server task panicked");
}
