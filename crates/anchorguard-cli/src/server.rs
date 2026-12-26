use crate::mcp::process_jsonrpc_value;
use anchorguard_core::{
    all_rules, all_samples, find_rule, find_sample, scan_source, to_sarif, TOOL_NAME, TOOL_VERSION,
};
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderValue, Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub web_dir: Arc<PathBuf>,
}

#[derive(Debug, Deserialize)]
pub struct ScanPostBody {
    pub source: Option<String>,
    pub sample: Option<String>,
    pub file_name: Option<String>,
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ScanGetQuery {
    pub source: Option<String>,
    pub sample: Option<String>,
    pub file_name: Option<String>,
    pub format: Option<String>,
}

pub fn resolve_web_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    let cwd_web = PathBuf::from("web");
    if cwd_web.join("agent-manifest.json").is_file() {
        return cwd_web;
    }
    if let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") {
        let manifest_web = PathBuf::from(manifest_dir)
            .join("..")
            .join("..")
            .join("web");
        if manifest_web.join("agent-manifest.json").is_file() {
            return manifest_web;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join("web");
            if candidate.join("agent-manifest.json").is_file() {
                return candidate;
            }
        }
    }
    cwd_web
}

const INSTALL_SH: &str = include_str!("../../../install.sh");

pub fn build_router(web_dir: PathBuf) -> Router {
    let state = AppState {
        web_dir: Arc::new(web_dir),
    };

    Router::new()
        .route("/api/health", get(api_health))
        .route("/api/rules", get(api_list_rules))
        .route("/api/rules/{id}", get(api_get_rule))
        .route("/api/samples", get(api_list_samples))
        .route("/api/scan", get(api_scan_get).post(api_scan_post))
        .route("/mcp", post(api_mcp_post).get(api_mcp_info))
        .route("/install.sh", get(serve_install_sh))
        .route("/", get(serve_index))
        .route("/{*path}", get(serve_static))
        .layer(middleware::from_fn(cors_middleware))
        .with_state(state)
}

async fn serve_install_sh() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(Body::from(INSTALL_SH))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn cors_middleware(req: Request<Body>, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut());
        return resp;
    }
    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut());
    resp
}

fn apply_cors_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization, Accept, Mcp-Session-Id"),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
}

async fn api_health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "rules": all_rules().len(),
        "samples": all_samples().len()
    }))
}

async fn api_list_rules() -> Json<Value> {
    let rules = all_rules();
    Json(json!({
        "count": rules.len(),
        "rules": rules
    }))
}

async fn api_get_rule(AxumPath(id): AxumPath<String>) -> Response {
    match find_rule(&id) {
        Some(rule) => (StatusCode::OK, Json(json!(rule))).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": format!("Unknown rule '{id}'. Valid IDs: AG001-AG012.")
            })),
        )
            .into_response(),
    }
}

async fn api_list_samples() -> Json<Value> {
    let samples = all_samples();
    Json(json!({
        "count": samples.len(),
        "samples": samples
    }))
}

async fn api_scan_get(Query(query): Query<ScanGetQuery>) -> Response {
    // Query strings end up in proxy and access logs, so source is only read from a POST body.
    if query.source.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Send `source` in a POST /api/scan body. GET only accepts `sample`."
            })),
        )
            .into_response();
    }
    execute_scan_request(None, query.sample, query.file_name, query.format)
}

async fn api_scan_post(Json(body): Json<ScanPostBody>) -> Response {
    execute_scan_request(body.source, body.sample, body.file_name, body.format)
}

fn execute_scan_request(
    source: Option<String>,
    sample: Option<String>,
    file_name: Option<String>,
    format: Option<String>,
) -> Response {
    let (code, resolved_file) = if let Some(src) = source.filter(|s| !s.trim().is_empty()) {
        let name = file_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "programs/src/lib.rs".to_string());
        (src, name)
    } else if let Some(sample_id) = sample.filter(|s| !s.trim().is_empty()) {
        match find_sample(&sample_id) {
            Some(s) => (s.source.to_string(), s.file_name.to_string()),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(json!({
                        "ok": false,
                        "error": format!("Unknown sample '{sample_id}'.")
                    })),
                )
                    .into_response();
            }
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Provide either `source` (Rust code) or `sample` (sample ID)."
            })),
        )
            .into_response();
    };

    let report = scan_source(&code, &resolved_file);
    match format.as_deref().unwrap_or("json") {
        "sarif" => (StatusCode::OK, Json(to_sarif(&report))).into_response(),
        _ => (StatusCode::OK, Json(json!(report))).into_response(),
    }
}

async fn api_mcp_info() -> Json<Value> {
    Json(json!({
        "protocol": "mcp-jsonrpc-2.0",
        "server": TOOL_NAME.to_ascii_lowercase(),
        "version": TOOL_VERSION,
        "transport": "streamable-http",
        "endpoint": "/mcp",
        "tools": ["scan_source", "list_rules", "explain_rule"]
    }))
}

async fn api_mcp_post(Json(payload): Json<Value>) -> Response {
    match process_jsonrpc_value(payload) {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn serve_index(State(state): State<AppState>) -> Response {
    serve_file_from_root(&state.web_dir, "index.html").await
}

async fn serve_static(State(state): State<AppState>, AxumPath(path): AxumPath<String>) -> Response {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return serve_file_from_root(&state.web_dir, "index.html").await;
    }
    // Support Open Agentic Web network URL `/anchorguard` pointing cleanly at index or network JSON
    if trimmed == "anchorguard" {
        return serve_file_from_root(&state.web_dir, "anchorguard.network.json").await;
    }
    serve_file_from_root(&state.web_dir, trimmed).await
}

async fn serve_file_from_root(root: &Path, rel_path: &str) -> Response {
    let rel = Path::new(rel_path);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Invalid path." })),
                )
                    .into_response();
            }
        }
    }

    let mut full = root.join(rel);
    if full.is_dir() {
        full = full.join("index.html");
    }

    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = content_type_for(&full);
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime);

            // Spec §2.2 / §5: sandbox-worker.js benefits from strict CSP when served
            if rel_path.ends_with("sandbox-worker.js") {
                resp = resp.header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; script-src 'self'",
                );
            }

            resp.body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": format!("Not found: /{rel_path}")
            })),
        )
            .into_response(),
    }
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("txt" | "hocon") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

pub async fn serve(host: &str, port: u16, web_dir: PathBuf) -> std::io::Result<()> {
    let app = build_router(web_dir.clone());
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!(
        "AnchorGuard v{TOOL_VERSION} Open Agentic Website listening on http://{addr}/ (web root: {})",
        web_dir.display()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
