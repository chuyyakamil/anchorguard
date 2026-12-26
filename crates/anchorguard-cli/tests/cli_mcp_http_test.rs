use anchorguard_cli::mcp::process_jsonrpc_value;
use anchorguard_cli::server::{build_router, resolve_web_dir};
use anchorguard_core::all_samples;
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
use tower::ServiceExt;

async fn body_to_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("valid json body")
}

// ============================================================================
// MCP JSON-RPC 2.0 Tests (Unit + Real Stdio Subprocess)
// ============================================================================

#[test]
fn mcp_jsonrpc_lifecycle_and_tools() {
    let init = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0.0" }
        }
    }))
    .expect("initialize response");
    assert_eq!(init["result"]["serverInfo"]["name"], "anchorguard");
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");

    // Notification returns None
    assert!(process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }))
    .is_none());

    let list = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    }))
    .expect("tools/list response");
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["scan_source", "list_rules", "explain_rule"]);

    let rules_call = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "list_rules", "arguments": {} }
    }))
    .unwrap();
    assert_eq!(rules_call["result"]["isError"], false);
    assert_eq!(rules_call["result"]["structuredContent"]["count"], 12);

    let explain = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": "explain_rule", "arguments": { "rule_id": "AG004" } }
    }))
    .unwrap();
    assert_eq!(explain["result"]["isError"], false);
    assert_eq!(explain["result"]["structuredContent"]["id"], "AG004");

    let scan = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "scan_source",
            "arguments": {
                "source": all_samples()[0].source,
                "file_name": "programs/vault/src/lib.rs",
                "format": "json"
            }
        }
    }))
    .unwrap();
    assert_eq!(scan["result"]["isError"], false);
    assert!(
        scan["result"]["structuredContent"]["summary"]["total"]
            .as_u64()
            .unwrap()
            >= 5
    );

    let unknown = process_jsonrpc_value(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": { "name": "explain_rule", "arguments": { "rule_id": "AG999" } }
    }))
    .unwrap();
    assert_eq!(unknown["result"]["isError"], true);
}

#[test]
fn cli_binary_scan_rules_and_stdio_mcp() {
    let bin = env!("CARGO_BIN_EXE_anchorguard");

    // 1. `anchorguard rules --format json`
    let rules_out = Command::new(bin)
        .args(["rules", "--format", "json"])
        .output()
        .expect("run rules");
    assert!(rules_out.status.success());
    let rules_json: Value = serde_json::from_slice(&rules_out.stdout).unwrap();
    assert_eq!(rules_json.as_array().unwrap().len(), 12);

    // 2. `anchorguard scan` on temp vulnerable & safe files with `--fail-on high`
    let dir = std::env::temp_dir().join(format!("anchorguard-cli-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let vuln_file = dir.join("vuln.rs");
    let safe_file = dir.join("safe.rs");
    std::fs::write(&vuln_file, all_samples()[0].source).unwrap();
    std::fs::write(&safe_file, all_samples()[0].patched_source).unwrap();

    let vuln_sarif = Command::new(bin)
        .args([
            "scan",
            vuln_file.to_str().unwrap(),
            "--format",
            "sarif",
            "--fail-on",
            "high",
        ])
        .output()
        .expect("run scan vuln");
    assert_eq!(vuln_sarif.status.code(), Some(1));
    let sarif: Value = serde_json::from_slice(&vuln_sarif.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());

    let safe_scan = Command::new(bin)
        .args([
            "scan",
            safe_file.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "low",
        ])
        .output()
        .expect("run scan safe");
    assert!(safe_scan.status.success());
    let safe_report: Value = serde_json::from_slice(&safe_scan.stdout).unwrap();
    assert_eq!(safe_report["summary"]["total"], 0);

    let _ = std::fs::remove_dir_all(&dir);

    // 3. `anchorguard mcp` stdio JSON-RPC round-trip
    let mut child = Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":10,"method":"initialize","params":{}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":11,"method":"tools/list"})
        )
        .unwrap();
    }
    let output = child.wait_with_output().expect("mcp output");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r1["id"], 10);
    assert_eq!(r2["id"], 11);
    assert_eq!(r2["result"]["tools"].as_array().unwrap().len(), 3);
}

// ============================================================================
// HTTP & Open Agentic Web Conformance Endpoint Tests
// ============================================================================

#[tokio::test]
async fn http_open_agentic_web_artifacts_and_cors() {
    let app = build_router(resolve_web_dir(None));

    // CORS preflight
    let preflight = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/agent-manifest.json")
                .header(header::ORIGIN, "https://caller.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );

    // agent-manifest.json
    let manifest_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/agent-manifest.json")
                .header(header::ORIGIN, "https://caller.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manifest_resp.status(), StatusCode::OK);
    assert_eq!(
        manifest_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "*"
    );
    let manifest = body_to_json(manifest_resp).await;
    assert_eq!(manifest["networks"][0]["name"], "anchorguard");
    assert_eq!(manifest["networks"][0]["front_man"], "anchorguard_triage");
    assert_eq!(
        manifest["networks"][0]["hocon"],
        "./anchorguard.network.json"
    );

    // anchorguard.network.json
    let net_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/anchorguard.network.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(net_resp.status(), StatusCode::OK);
    let net = body_to_json(net_resp).await;
    assert!(net["tools"].as_array().unwrap().len() >= 8);

    // /.well-known/agent-card.json & /.well-known/nsdeploy.json & /links.json
    for path in [
        "/.well-known/agent-card.json",
        "/.well-known/nsdeploy.json",
        "/.well-known/nsdeploy-agent.json",
        "/links.json",
        "/bridge/agent-manifest.json",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path {path} should be 200");
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
    }

    // sandbox-worker.js serves CSP header
    let worker_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/runtime/sandbox-worker.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(worker_resp.status(), StatusCode::OK);
    assert!(worker_resp
        .headers()
        .contains_key(header::CONTENT_SECURITY_POLICY));
}

#[tokio::test]
async fn http_api_scan_rules_samples_and_mcp() {
    let app = build_router(resolve_web_dir(None));

    // GET /api/rules
    let rules_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/rules")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rules_resp.status(), StatusCode::OK);
    let rules = body_to_json(rules_resp).await;
    assert_eq!(rules["count"], 12);

    // GET /install.sh serves POSIX installer script with 200 OK
    let install_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/install.sh")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(install_resp.status(), StatusCode::OK);
    let install_ct = install_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(install_ct.contains("shellscript"));
    let install_bytes = install_resp.into_body().collect().await.unwrap().to_bytes();
    let install_body = String::from_utf8(install_bytes.to_vec()).unwrap();
    assert!(install_body.starts_with("#!/bin/sh"));
    assert!(install_body.contains("chuyyakamil/anchorguard"));

    // GET /api/rules/AG011 & AG012
    for rid in ["AG011", "AG012"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/rules/{rid}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let rj = body_to_json(r).await;
        assert_eq!(rj["id"], rid);
    }

    // GET /api/scan?sample=vault-cpi (read-only GET used by Open Agentic Web site actions)
    let scan_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?sample=vault-cpi")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_get.status(), StatusCode::OK);
    let report = body_to_json(scan_get).await;
    assert!(report["summary"]["critical"].as_u64().unwrap() >= 2);

    // Source in a query string would land in access logs.
    let source_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/scan?source=fn%20main()%20%7B%7D")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(source_get.status(), StatusCode::BAD_REQUEST);

    // POST /api/scan SARIF 2.1.0
    let scan_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/scan")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "source": all_samples()[2].source,
                        "file_name": "programs/t22/src/lib.rs",
                        "format": "sarif"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_post.status(), StatusCode::OK);
    let sarif = body_to_json(scan_post).await;
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "AG010");

    // POST /mcp JSON-RPC
    let mcp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mcp")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 99,
                        "method": "tools/call",
                        "params": {
                            "name": "explain_rule",
                            "arguments": { "rule_id": "AG010" }
                        }
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mcp_json = body_to_json(mcp_resp).await;
    assert_eq!(mcp_json["id"], 99);
    assert_eq!(mcp_json["result"]["structuredContent"]["id"], "AG010");
}
