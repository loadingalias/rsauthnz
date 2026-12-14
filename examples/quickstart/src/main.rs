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
    // A route of the application: the name of the account of the session. A clone of `routes` serves the same `Auth`.
    let me = routes.clone();
    let app = Router::new()
        .route("/", get(Html(include_str!("../index.html"))))
        .route(
            "/me",
            get(async move |request: Request<Body>| match me.session(&request).await {
                Ok((_, account)) => Ok(account.name().as_str().to_owned()),
                Err(problem) => Err(problem.response(me.site()).map(Body::from)),
            }),
        )
        .fallback(async move |parts: Parts, body: Bytes| {
            routes.serve(Request::from_parts(parts, body)).await.map(Body::from)
        });
    let listener = tokio::net::TcpListener::bind((core::net::Ipv4Addr::LOCALHOST, 8080)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
