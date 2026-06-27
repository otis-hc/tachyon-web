#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use tachyon_web::{Router, Server};

#[tokio::main]
async fn main() {
    let router = Router::<()>::new()
        .serve_static("benches/static/public")
        .compile()
        .unwrap();

    println!("Tachyon static server on 127.0.0.1:8080");
    Server::new(router).start_http("127.0.0.1:8080").await.unwrap();
}
