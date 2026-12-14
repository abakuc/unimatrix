use crate::{Error, MAX_PACKET, Packet, storage::Store};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde::Deserialize;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use unimatrix_core::PackageId;
#[derive(Clone)]
struct App {
    store: Store,
    work: Arc<Semaphore>,
}
fn fail(error: Error) -> Response {
    let status = match error.0 {
        "registration_disabled" | "store_busy" | "server_busy" => StatusCode::SERVICE_UNAVAILABLE,
        "registration_conflict" => StatusCode::CONFLICT,
        "registration_quota" | "registration_review_limit" => StatusCode::INSUFFICIENT_STORAGE,
        "invalid_registration_request"
        | "registration_limit"
        | "invalid_registration_text"
        | "invalid_registration_id"
        | "invalid_registration_licence"
        | "invalid_registration_reference"
        | "invalid_registration_methods"
        | "registration_parent_required"
        | "registration_run_required" => StatusCode::BAD_REQUEST,
        "package_not_found" => StatusCode::NOT_FOUND,
        "quota_exhausted" | "staging_limit" => StatusCode::INSUFFICIENT_STORAGE,
        "storage_io"
        | "invalid_record"
        | "invalid_store_config"
        | "unexpected_store_entry"
        | "unsafe_store_file"
        | "unsafe_store_directory"
        | "unsafe_store_permissions" => StatusCode::INTERNAL_SERVER_ERROR,
        "invalid_packet" | "unsupported_packet" | "invalid_base64" | "packet_limit"
        | "encoded_limit" | "invalid_identifier" | "invalid_cursor" => StatusCode::BAD_REQUEST,
        _ => StatusCode::FORBIDDEN,
    };
    (status, axum::Json(serde_json::json!({"error":error.0}))).into_response()
}
async fn work<F>(state: App, f: F) -> Response
where
    F: FnOnce(Store) -> Result<Response, Error> + Send + 'static,
{
    let permit = match state.work.try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return fail(Error("server_busy")),
    };
    // The permit belongs to the actual blocking task, not the disconnected client.
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f(state.store)
    })
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => fail(e),
        Err(_) => fail(Error("storage_io")),
    }
}
async fn capabilities(State(state): State<App>) -> Response {
    work(state, |s| Ok(axum::Json(s.capabilities()?).into_response())).await
}
async fn retrieve(State(state): State<App>, Path(id): Path<String>) -> Response {
    let id = match id.parse::<PackageId>() {
        Ok(id) => id,
        Err(_) => return fail(Error("invalid_identifier")),
    };
    work(state, move |s| {
        Ok((
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
                (
                    header::HeaderName::from_static("x-content-type-options"),
                    "nosniff",
                ),
            ],
            s.get(id)?,
        )
            .into_response())
    })
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: Option<String>,
}
async fn discover(State(state): State<App>, Query(query): Query<Cursor>) -> Response {
    let after = match query.after.map(|s| s.parse::<PackageId>()).transpose() {
        Ok(v) => v,
        Err(_) => return fail(Error("invalid_cursor")),
    };
    work(state,move|s|{let ids=s.discovery(after)?;let next=if ids.len()==16{ids.last().copied()}else{None};Ok(axum::Json(serde_json::json!({"schema":"unimatrix.discovery-page.v1","packages":ids,"after":next,"scope":"public package identities; no mathematical endorsement"})).into_response())}).await
}
async fn publish(State(state): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        )
            .into_response();
    }
    work(state, move |s| {
        let packet = Packet::parse(&body)?;
        let result = s.publish(packet)?;
        let status = if result["publication"] == "created" {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        Ok((status, axum::Json(result)).into_response())
    })
    .await
}

async fn registration_schema() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/schema+json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        include_str!("../../../schemas/registration-proposal.json"),
    )
        .into_response()
}
async fn registration(
    State(state): State<App>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(error) => {
            return (
                error.status(),
                axum::Json(serde_json::json!({"error":"registration_limit"})),
            )
                .into_response();
        }
    };
    let mut response = if headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        != Some("application/json")
    {
        (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        )
            .into_response()
    } else if uri.query().is_some() {
        fail(Error("invalid_registration_request"))
    } else {
        let route = uri.path().to_string();
        work(state, move |s| {
            let packet = unimatrix_attestation::registration::Packet::parse(&body)?;
            Ok(axum::Json(s.registration(packet, &route)?).into_response())
        })
        .await
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        axum::http::HeaderValue::from_static("nosniff"),
    );
    response
}

pub async fn serve(store: Store, address: SocketAddr, seconds: u64) -> Result<(), Error> {
    if !address.ip().is_loopback() || !(1..=30).contains(&seconds) {
        return Err(Error("unsupported_listener"));
    }
    let _server_lock = store.server_lock()?;
    let app = Router::new()
        .route("/registrations/schema", get(registration_schema))
        .route(
            "/registrations",
            axum::routing::post(registration).layer(DefaultBodyLimit::max(
                unimatrix_attestation::registration::MAX_REQUEST,
            )),
        )
        .route(
            "/registrations/{id}/query",
            axum::routing::post(registration).layer(DefaultBodyLimit::max(
                unimatrix_attestation::registration::MAX_REQUEST,
            )),
        )
        .route(
            "/registrations/{id}/revisions",
            axum::routing::post(registration).layer(DefaultBodyLimit::max(
                unimatrix_attestation::registration::MAX_REQUEST,
            )),
        )
        .route(
            "/registrations/{id}/reviews",
            axum::routing::post(registration).layer(DefaultBodyLimit::max(
                unimatrix_attestation::registration::MAX_REQUEST,
            )),
        )
        .route("/capabilities", get(capabilities))
        .route("/packages", axum::routing::post(publish))
        .route("/packages/{id}", get(retrieve))
        .route("/discovery", get(discover))
        .layer(DefaultBodyLimit::max(MAX_PACKET))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("no-store"),
                );
                response
            },
        ))
        .with_state(App {
            store,
            work: Arc::new(Semaphore::new(4)),
        });
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!(
        "{}",
        serde_json::json!({"schema":"unimatrix.registry-listener.v1","address":listener.local_addr()?.to_string(),"proof_execution":false,"connection_seconds":seconds})
    );
    let slots = Arc::new(Semaphore::new(16));
    loop {
        let permit = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error("server_busy"))?;
        let (stream, _) = listener.accept().await?;
        let service = TowerToHyperService::new(app.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .keep_alive(false)
                .max_buf_size(32768)
                .max_headers(64);
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(Duration::from_secs(seconds), connection).await;
        });
    }
}
