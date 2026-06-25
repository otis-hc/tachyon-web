#![allow(missing_docs)]
#![allow(clippy::unwrap_used)]

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tokio::net::TcpListener;

use axum::routing::{get, post, put};
use axum::{Json, Router};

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
    axum::extract::Path(id_param): axum::extract::Path<IdParam>,
    axum::extract::Query(query): axum::extract::Query<UserQuery>,
) -> Json<UserProfile> {
    Json(UserProfile {
        id: id_param.id,
        name: format!("User {}", id_param.id),
        email: format!("user{}@example.com", id_param.id),
        fields: query.fields,
    })
}

async fn create_user(
    Json(req): Json<CreateUserRequest>,
) -> Json<UserResponse> {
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
    axum::extract::Path(id_param): axum::extract::Path<IdParam>,
    axum::extract::Query(query): axum::extract::Query<StatusQuery>,
) -> Json<StatusResponse> {
    Json(StatusResponse {
        id: id_param.id,
        active: query.active,
        updated: true,
    })
}

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/api/users/{id}", get(get_user))
        .route("/api/users", post(create_user))
        .route("/api/users/{id}/status", put(update_status));

    let addr = SocketAddr::from(([127, 0, 0, 1], 8081));
    let listener = TcpListener::bind(addr).await.unwrap();
    println!("Axum API server listening on {}", addr);

    axum::serve(listener, app).await.unwrap();
}
