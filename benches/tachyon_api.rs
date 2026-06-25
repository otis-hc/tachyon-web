#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::net::TcpListener;

use tachyon_web::routing::{get, post, put, Router};
use tachyon_web::http::response::{IntoResponse, Json};
use tachyon_web::server::Server;

#[derive(Deserialize)]
struct IdParam {
    id: u64,
}

#[derive(Deserialize)]
struct UserQuery {
    fields: Option<String>,
}

#[derive(Serialize)]
struct UserProfile {
    id: u64,
    name: String,
    email: String,
    fields: Option<String>,
}

#[derive(Deserialize)]
struct CreateUserRequest {
    name: String,
    email: String,
    age: u8,
    tags: Vec<String>,
    active: bool,
}

#[derive(Serialize)]
struct UserResponse {
    id: u64,
    name: String,
    email: String,
    age: u8,
    tags: Vec<String>,
    active: bool,
    created_at: String,
}

#[derive(Deserialize)]
struct StatusQuery {
    active: bool,
}

#[derive(Serialize)]
struct StatusResponse {
    id: u64,
    active: bool,
    updated: bool,
}

async fn get_user(
    tachyon_web::routing::extract::Path(id_param): tachyon_web::routing::extract::Path<IdParam>,
    tachyon_web::routing::extract::Query(query): tachyon_web::routing::extract::Query<UserQuery>,
) -> impl IntoResponse {
    Json(UserProfile {
        id: id_param.id,
        name: format!("User {}", id_param.id),
        email: format!("user{}@example.com", id_param.id),
        fields: query.fields,
    })
}

async fn create_user(
    tachyon_web::routing::extract::Json(req): tachyon_web::routing::extract::Json<CreateUserRequest>,
) -> impl IntoResponse {
    Json(UserResponse {
        id: 9999,
        name: req.name,
        email: req.email,
        age: req.age,
        tags: req.tags,
        active: req.active,
        created_at: "2026-06-24T10:00:00Z".to_string(),
    })
}

async fn update_status(
    tachyon_web::routing::extract::Path(id_param): tachyon_web::routing::extract::Path<IdParam>,
    tachyon_web::routing::extract::Query(query): tachyon_web::routing::extract::Query<StatusQuery>,
) -> impl IntoResponse {
    Json(StatusResponse {
        id: id_param.id,
        active: query.active,
        updated: true,
    })
}

#[tokio::main]
async fn main() {
    let router = Router::<()>::new()
        .route("/api/users/:id", get(get_user))
        .route("/api/users", post(create_user))
        .route("/api/users/:id/status", put(update_status))
        .compile()
        .unwrap();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Tachyon API server listening on {}", addr);

    let server = Server::new(router);
    server.serve_http(listener).await.unwrap();
}
