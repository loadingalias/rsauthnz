//! The quickstart of `docs/content/quickstart.md` on `http://localhost:8080`. The store is in memory, so a restart
//! loses each account. The site secret is in the directory `secrets`.

use axum::body::{Body, Bytes};
use axum::http::{Request, request::Parts};
use axum::{Router, response::Html, routing::get};
use core::time::Duration;
use rsasync::clock::PhysicalClock;
use rsauthnz::{auth::Auth, custody::FileCustody, custody::Isolation};
use rsauthnz_conformance::memory::{Memory, Schedule};
use rsauthnz_http::Routes;

#[tokio::main]
async fn main() -> Result<(), Box<dyn core::error::Error>> {
    let clock = PhysicalClock::new()?.with_bound(Duration::from_secs(1));
    let custody = FileCustody::open("secrets", Isolation::User)?;
    let auth = Auth::builder("http://localhost:8080", "Quickstart")
        .build(Memory::new(Schedule::None), &custody, move || clock.read())
        .await?;
    let routes = Routes::new(auth)?;
    let app = Router::new()
        .route("/", get(Html(include_str!("../index.html"))))
        .fallback(async move |parts: Parts, body: Bytes| {
            routes.serve(Request::from_parts(parts, body)).await.map(Body::from)
        });
    axum::serve(tokio::net::TcpListener::bind("localhost:8080").await?, app).await?;
    Ok(())
}
