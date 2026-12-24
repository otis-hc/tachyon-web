//! A WebTransport echo: whatever a page sends on a stream or in a datagram comes back.
//!
//! Browsers open sessions only to a certificate they trust, so clicking through a warning is not
//! enough. Point `CERT` and `KEY` at PEM files from a CA the browser knows, such as a local one
//! made with [mkcert](https://github.com/FiloSottile/mkcert):
//!
//! ```sh
//! mkcert -install && mkcert -ecdsa localhost
//! CERT=localhost.pem KEY=localhost-key.pem \
//!     cargo run --example webtransport --features glomar,webtransport
//! ```
//!
//! Then open <https://localhost:8443/>. Chrome refuses a locally installed CA over QUIC unless
//! started with `--webtransport-developer-mode`.

use axum::response::{Html, Response};
use axum::{
    Router,
    routing::{any, get},
};
use tachyon_web::Server;
use tachyon_web::tls::Tls;
use tachyon_web::webtransport::{Session, WebTransportUpgrade};

const PAGE: &str = r#"<!doctype html>
<title>WebTransport echo</title>
<pre id="log"></pre>
<script type="module">
const print = line => log.append(line + "\n");
try {
  const session = new WebTransport(location.origin + "/echo");
  await session.ready;
  print("session open");

  const stream = await session.createBidirectionalStream();
  const writer = stream.writable.getWriter();
  await writer.write(new TextEncoder().encode("hello over a stream"));
  await writer.close();
  print(await new Response(stream.readable).text());

  await session.datagrams.writable.getWriter()
    .write(new TextEncoder().encode("hello in a datagram"));
  const { value } = await session.datagrams.readable.getReader().read();
  print(new TextDecoder().decode(value));

  session.close({ closeCode: 0, reason: "done" });
} catch (e) { print(e); }
</script>"#;

/// Accepts sessions from this server's own pages; `allow_origins` admits others.
async fn echo(upgrade: WebTransportUpgrade) -> Response {
    upgrade.on_session(|session| async move {
        tokio::join!(echo_streams(&session), echo_datagrams(&session));
        println!("closed: {:?}", session.closed().await);
    })
}

async fn echo_streams(session: &Session) {
    while let Some((mut send, mut recv)) = session.accept_bi().await {
        tokio::spawn(async move {
            if tokio::io::copy(&mut recv, &mut send).await.is_ok() {
                let _ = send.finish();
            }
        });
    }
}

async fn echo_datagrams(session: &Session) {
    while let Some(data) = session.recv_datagram().await {
        let _ = session.send_datagram(data);
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/echo", any(echo));
    let tls = Tls::new().pem_files(std::env::var("CERT")?, std::env::var("KEY")?);

    Server::new(app)
        .https("127.0.0.1:8443", tls)
        .serve()
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
