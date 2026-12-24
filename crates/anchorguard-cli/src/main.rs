use anchorguard_cli::mcp::run_stdio_mcp;
use anchorguard_cli::server::{resolve_web_dir, serve};
use anchorguard_core::{
    all_rules, format_text_report, scan_path, to_sarif, Severity, TOOL_VERSION,
};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "anchorguard",
    version = TOOL_VERSION,
    about = "Deterministic Rust syn-AST static security analyzer, MCP server, and Open Agentic Web workbench for Solana/Anchor 0.30+ programs"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a Rust file or Anchor program directory for security vulnerabilities (AG001-AG012)
    Scan {
        /// File or directory path to scan
        path: PathBuf,
        /// Diagnostic output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Exit with non-zero code if any finding meets or exceeds this severity
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
    },
    /// List all security detectors (AG001-AG012) with severity and descriptions
    Rules {
        /// Output format (text or json)
        #[arg(long, value_enum, default_value_t = RulesFormat::Text)]
        format: RulesFormat,
    },
    /// Run a stdio JSON-RPC 2.0 MCP server exposing scan_source, list_rules, and explain_rule
    Mcp,
    /// Serve the Open Agentic Website, REST API, /.well-known manifests, and HTTP MCP endpoint
    Serve {
        /// Host address to bind
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port to listen on
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// Optional path to the static web/ directory
        #[arg(long)]
        web_dir: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SeverityArg {
    Critical,
    High,
    Medium,
    Low,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Critical => Severity::Critical,
            SeverityArg::High => Severity::High,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::Low => Severity::Low,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            fail_on,
        } => {
            let report = match scan_path(&path) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };

            match format {
                OutputFormat::Text => print!("{}", format_text_report(&report)),
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                }
                OutputFormat::Sarif => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&to_sarif(&report)).unwrap_or_default()
                    );
                }
            }

            if let Some(threshold) = fail_on {
                if report.has_at_least(threshold.into()) {
                    return ExitCode::from(1);
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Rules { format } => {
            let rules = all_rules();
            match format {
                RulesFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(rules).unwrap_or_default()
                    );
                }
                RulesFormat::Text => {
                    println!(
                        "AnchorGuard v{TOOL_VERSION} — Rule Catalog ({} rules)\n",
                        rules.len()
                    );
                    for r in rules {
                        println!(
                            "  {}  [{:<8}]  {:<8}  {} ({})",
                            r.id,
                            r.severity.as_str().to_uppercase(),
                            r.cwe,
                            r.title,
                            r.slug
                        );
                        println!("         {}", r.summary);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Mcp => {
            if let Err(err) = run_stdio_mcp() {
                eprintln!("mcp error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Commands::Serve {
            host,
            port,
            web_dir,
        } => {
            let resolved = resolve_web_dir(web_dir);
            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("failed to start async runtime: {err}");
                    return ExitCode::from(2);
                }
            };
            if let Err(err) = rt.block_on(serve(&host, port, resolved)) {
                eprintln!("server error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
    }
}
