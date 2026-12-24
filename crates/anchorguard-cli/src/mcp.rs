use anchorguard_core::{
    all_rules, find_rule, format_text_report, scan_source, to_sarif, TOOL_NAME, TOOL_VERSION,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "scan_source",
            "description": "Scan Solana / Anchor Rust source code using AnchorGuard's deterministic syn-AST security analyzer (rules AG001-AG010). Returns structured findings with exact file:line:col, severity, CWE, explanation, and patch hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {
                        "type": "string",
                        "description": "Rust source code of the Anchor/Solana program to analyze."
                    },
                    "file_name": {
                        "type": "string",
                        "description": "Logical filename used in diagnostics and SARIF output (default: programs/src/lib.rs)."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "sarif", "text"],
                        "description": "Output format for the scan report (default: json)."
                    }
                },
                "required": ["source"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_rules",
            "description": "List all AnchorGuard static security detectors (AG001-AG010) with severity, CWE, Anchor vulnerability class, and summary.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "explain_rule",
            "description": "Return detailed explanation, CWE mapping, vulnerable pattern, safe Anchor 0.30+ pattern, and remediation guidance for an AnchorGuard rule (AG001-AG010).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Rule identifier (e.g. AG001 through AG010) or rule slug."
                    }
                },
                "required": ["rule_id"],
                "additionalProperties": false
            }
        }
    ])
}

/// Processes a single JSON-RPC 2.0 MCP message and returns an optional JSON-RPC response.
/// Notifications (messages without an `id`) return `None`.
pub fn process_jsonrpc_value(req: Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let req_id = id.unwrap_or(Value::Null);

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": TOOL_NAME.to_ascii_lowercase(),
                    "version": TOOL_VERSION
                }
            }
        })),
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": tool_definitions()
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Some(handle_tool_call(req_id, tool_name, &args))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        })),
    }
}

fn handle_tool_call(id: Value, tool_name: &str, args: &Value) -> Value {
    match tool_name {
        "scan_source" => {
            let Some(source) = args.get("source").and_then(Value::as_str) else {
                return mcp_tool_error(
                    id,
                    "Missing required argument `source` (Rust source string).",
                );
            };
            let file_name = args
                .get("file_name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("programs/src/lib.rs");
            let format = args.get("format").and_then(Value::as_str).unwrap_or("json");

            let report = scan_source(source, file_name);
            let (text, structured) = match format {
                "sarif" => {
                    let sarif = to_sarif(&report);
                    let s = serde_json::to_string_pretty(&sarif).unwrap_or_default();
                    (s, sarif)
                }
                "text" => {
                    let s = format_text_report(&report);
                    let v = serde_json::to_value(&report).unwrap_or(Value::Null);
                    (s, v)
                }
                _ => {
                    let v = serde_json::to_value(&report).unwrap_or(Value::Null);
                    let s = serde_json::to_string_pretty(&v).unwrap_or_default();
                    (s, v)
                }
            };

            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": structured,
                    "isError": false
                }
            })
        }
        "list_rules" => {
            let rules: Vec<Value> = all_rules()
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "slug": r.slug,
                        "title": r.title,
                        "severity": r.severity.as_str(),
                        "cwe": r.cwe,
                        "anchor_class": r.anchor_class,
                        "summary": r.summary
                    })
                })
                .collect();
            let structured = json!({ "count": rules.len(), "rules": rules });
            let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": structured,
                    "isError": false
                }
            })
        }
        "explain_rule" => {
            let Some(rule_id) = args.get("rule_id").and_then(Value::as_str) else {
                return mcp_tool_error(id, "Missing required argument `rule_id`.");
            };
            match find_rule(rule_id) {
                Some(rule) => {
                    let structured = serde_json::to_value(rule).unwrap_or(Value::Null);
                    let text = serde_json::to_string_pretty(&structured).unwrap_or_default();
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": structured,
                            "isError": false
                        }
                    })
                }
                None => mcp_tool_error(
                    id,
                    &format!("Unknown rule '{rule_id}'. Valid rule IDs are AG001 through AG010."),
                ),
            }
        }
        unknown => mcp_tool_error(id, &format!("Unknown tool '{unknown}'.")),
    }
}

fn mcp_tool_error(id: Value, msg: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": msg }],
            "isError": true
        }
    })
}

/// Runs AnchorGuard as a line-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
pub fn run_stdio_mcp() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => process_jsonrpc_value(val),
            Err(err) => Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32700,
                    "message": format!("Parse error: {err}")
                }
            })),
        };
        if let Some(resp) = response {
            serde_json::to_writer(&mut out, &resp)?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
    }
    Ok(())
}
