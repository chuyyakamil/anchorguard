# AnchorGuard

**Live Open Agentic Web Workbench:** [https://anchorguard.kamilsolutions.live](https://anchorguard.kamilsolutions.live) · **Repository:** [https://github.com/chuyyakamil/anchorguard](https://github.com/chuyyakamil/anchorguard)

Deterministic Rust `syn`-AST static security analyzer, GitHub Code Scanning SARIF generator, Model Context Protocol (MCP) server, and **Open Agentic Web** interactive security workbench for **Solana & Anchor 0.30+** smart contracts.

AnchorGuard parses Solana/Anchor Rust programs into full `syn` syntax trees (`proc_macro2` with exact `line:col` spans) to catch high-severity smart contract vulnerabilities before deployment—with zero regex heuristics, sub-millisecond scans, concrete defensive patch hints, and native agent interoperability across both **MCP** and the **[Open Agentic Web](https://github.com/cognizant-ai-labs/agentic-web)** protocol.

---

## Architecture

```text
anchorguard/
├── crates/
│   ├── anchorguard-core/         # Pure Rust syn-AST analyzer (AG001–AG012)
│   │   ├── src/ast_utils.rs      # Anchor #[derive(Accounts)] & #[account(...)] token parser
│   │   ├── src/detectors/        # Modular AST detectors (accounts, arithmetic, cpi, token2022)
│   │   ├── src/sarif.rs          # SARIF 2.1.0 serializer for GitHub Code Scanning
│   │   ├── src/format.rs         # Annotated human-readable terminal diagnostics
│   │   ├── src/samples.rs        # 4 built-in real-world vulnerable + patched Anchor fixtures
│   │   └── tests/detectors_test.rs  # Comprehensive TP + TN unit tests across AG001–AG012 + SARIF
│   └── anchorguard-cli/          # Single `anchorguard` binary: scan | rules | mcp | serve
│       ├── src/mcp.rs            # Stdio & HTTP JSON-RPC 2.0 MCP server
│       ├── src/server.rs         # Axum Open Agentic Web + REST API + /install.sh + CORS server
│       └── tests/cli_mcp_http_test.rs  # CLI, stdio MCP, HTTP/CORS, Agentic Web tests
├── action.yml                    # Reusable GitHub Action (`uses: chuyyakamil/anchorguard@v0.2.0`)
├── install.sh                    # Verified POSIX SHA-256 one-line installer (`GET /install.sh`)
├── web/                          # Open Agentic Website (dark interactive security workbench)
│   ├── agent-manifest.json       # Open Agentic Web site manifest
│   ├── anchorguard.network.json  # 2-agent network (anchorguard_triage + anchorguard_patch_advisor)
│   ├── links.json                # Peer link declarations
│   ├── .well-known/              # agent-card.json (A2A), nsdeploy.json, nsdeploy-agent.json
│   ├── bridge/                   # Cross-origin iframe action bridge
│   └── runtime/                  # Unmodified Open Agentic Web reference browser runtime (Apache-2.0)
└── .github/workflows/
    ├── anchorguard-example.yml   # Example consumer workflow using `chuyyakamil/anchorguard@v0.2.0`
    └── release.yml               # Static Linux musl + macOS builds + SHA256SUMS GitHub Releases
```

---

## Quickstart

### Install One-Liner (Linux & macOS, SHA-256 Verified)

```sh
curl -fsSL https://anchorguard.kamilsolutions.live/install.sh | sh
```

### Build & Run Tests

```bash
cargo build --release --package anchorguard-cli
cargo test --workspace
```

### 1. Scan an Anchor Program or Workspace

```bash
# Annotated terminal diagnostics
cargo run -p anchorguard-cli -- scan ./programs

# Structured JSON output
cargo run -p anchorguard-cli -- scan ./programs --format json

# SARIF 2.1.0 for GitHub Code Scanning + fail CI on High/Critical findings
cargo run -p anchorguard-cli -- scan ./programs --format sarif --fail-on high > anchorguard.sarif
```

### 2. List All Security Rules

```bash
cargo run -p anchorguard-cli -- rules
```

### 3. Launch the Interactive Open Agentic Web Workbench

```bash
cargo run -p anchorguard-cli -- serve --host 127.0.0.1 --port 8787
```

Open `http://127.0.0.1:8787/` (or live at `https://anchorguard.kamilsolutions.live/`) in a browser to:
- Load any of 4 built-in real-world vulnerable Anchor programs (**Vault CPI & Signer Bypass**, **Unvalidated `remaining_accounts` & Account Revival**, **Token-2022 Transfer Fee Hazard**, **Unsafe Realloc & Duplicate Mutable Accounts**) or paste custom Rust/Anchor source.
- Run instant `syn`-AST scans via `/api/scan`, inspect line-by-line annotated findings, view unified defensive patch diffs, and export SARIF 2.1.0.
- Chat directly with the embedded Open Agentic Web two-agent network (`anchorguard_triage` + `anchorguard_patch_advisor`) using your own BYOK LLM router key, with mandatory human confirmation dialogs before any irreversible editor patch (`apply_security_patch`).

### 4. Run as an MCP Server (Stdio or HTTP)

**Stdio JSON-RPC 2.0 (for Claude Code, Cursor, Codex, or custom coding agents):**

```json
{
  "mcpServers": {
    "anchorguard": {
      "command": "/path/to/anchorguard",
      "args": ["mcp"]
    }
  }
}
```

**Exposed MCP Tools:**
- `scan_source` — Analyze raw Anchor/Solana Rust source code and return structured JSON findings or SARIF 2.1.0.
- `list_rules` — Return the complete `AG001`–`AG012` rule catalog with severity, CWE, and remediation guidance.
- `explain_rule` — Return detailed vulnerability mechanics and safe Anchor 0.30+ patterns for a specific rule ID (e.g., `AG004`).

The same JSON-RPC 2.0 MCP handler is also available over HTTP at `POST /mcp` when running `anchorguard serve` (manifest published at `/agent-mcp.json`).

---

## Security Rule Catalog (`AG001`–`AG012`)

Every detector operates directly on `syn` Rust AST items, Anchor `#[derive(Accounts)]` attribute token streams, and intra-procedural instruction handler visitors—never regex matching.

| Rule | Severity | CWE | Failure Class | What the AST Analyzer Detects |
| :--- | :--- | :--- | :--- | :--- |
| **`AG001`** | CRITICAL | CWE-285 | Missing Signer Check | Privileged authority/admin/owner field uses raw `AccountInfo` or `UncheckedAccount` without `Signer<'info>`, `#[account(signer)]`, or explicit `is_signer` verification. |
| **`AG002`** | HIGH | CWE-863 | Unchecked Account Owner | Raw `AccountInfo`/`UncheckedAccount` lacks typed `Account<'info, T>`, `owner`/`address` constraint, explicit `.owner` check in handler, and `/// CHECK:` justification. |
| **`AG003`** | HIGH | CWE-190 | Unchecked Arithmetic / Cast | Raw `+`, `-`, `*`, `/` binary/compound operations or narrowing `as u8/u16/u32/u64/i64/usize` casts on amounts/balances inside instruction handlers instead of `checked_*` / `try_from`. |
| **`AG004`** | HIGH | CWE-662 | Missing `.reload()` After CPI | Intra-procedural statement tracker flags reads of a deserialized Anchor account's fields after a CPI (`invoke`, `invoke_signed`, `token::*`, `token_2022::*`, `transfer*`) without an intervening `.reload()?`. |
| **`AG005`** | HIGH | CWE-20 | Unvalidated `remaining_accounts` | Traversal or indexing of `ctx.remaining_accounts` without checking account `.owner`, `.key`/PDA derivation, or Anchor discriminator. |
| **`AG006`** | HIGH | CWE-345 | PDA Canonical Bump / `init_if_needed` | Non-canonical `Pubkey::create_program_address`, `seeds` without canonical `bump`, or `init_if_needed` lacking re-initialization guards. |
| **`AG007`** | HIGH | CWE-863 | Missing `has_one` / Relationship | Mutable state/vault account paired with an authority or mint in `#[derive(Accounts)]` without `has_one`, `constraint`, PDA `seeds` binding, or runtime key verification. |
| **`AG008`** | CRITICAL | CWE-829 | Arbitrary CPI Target Program | Unvalidated `AccountInfo`/`UncheckedAccount` passed as the target program to `CpiContext::new`, `CpiContext::new_with_signer`, `invoke`, or `invoke_signed` instead of `Program<'info, T>` / `Interface<'info, T>`. |
| **`AG009`** | HIGH | CWE-416 | Insecure Account Close / Revival | Manual lamport draining (`**lamports.borrow_mut() = 0`, `try_borrow_mut_lamports()`, `-=`, or `sub_lamports`) without zeroing data, writing `CLOSED_ACCOUNT_DISCRIMINATOR`, and reassigning owner to System Program—instead of Anchor `#[account(close = ...)]`. |
| **`AG010`** | HIGH | CWE-682 | Token-2022 Extension Hazards | Legacy `transfer` used alongside `TokenInterface` / `token_2022` instead of `transfer_checked`, or crediting a nominal transfer amount without measuring actual post-transfer balance delta (`after - before`) for transfer-fee mints. |
| **`AG011`** | HIGH | CWE-789 | Unsafe Account `realloc` | `#[account(realloc = ...)]` missing `realloc::zero = true`, missing a mutable signer `realloc::payer`, using unbounded caller-supplied length, or calling raw `AccountInfo::realloc(_, false)`. |
| **`AG012`** | HIGH | CWE-362 | Duplicate Mutable Accounts | Two `#[account(mut)]` typed Anchor state accounts of the same struct type without a `!=` key inequality constraint or distinct PDA seeds, allowing exit-serialization overwrite (self-transfer / double-credit aliasing). |

---

## GitHub Actions & SARIF 2.1.0

Drop AnchorGuard straight into any Solana / Anchor repository using the reusable GitHub Action (`action.yml`):

```yaml
- name: Run AnchorGuard AST Security Scan
  uses: chuyyakamil/anchorguard@v0.2.0
  with:
    path: ./programs
    fail-on: high
    sarif-file: anchorguard.sarif.json
    upload-sarif: "true"
```

See [`.github/workflows/anchorguard-example.yml`](.github/workflows/anchorguard-example.yml) for a complete workflow and [`.github/workflows/release.yml`](.github/workflows/release.yml) for static Linux musl + macOS release packaging with `SHA256SUMS`.

---

## Open Agentic Web Conformance

AnchorGuard publishes a fully conformant **[Open Agentic Web](https://github.com/cognizant-ai-labs/agentic-web)** site with CORS (`Access-Control-Allow-Origin: *`), discovery manifests, an A2A Agent Card, and a two-agent network backed by grounded site actions:

### Published Protocol Endpoints

| Endpoint | Purpose |
| :--- | :--- |
| `/agent-manifest.json` | Open Agentic Web site manifest (`front_man: anchorguard_triage`, router config, `actions.agentTools`) |
| `/anchorguard.network.json` | Two-agent network (`anchorguard_triage` -> `anchorguard_patch_advisor`) with 6 grounded tools |
| `/links.json` | Peer links registry |
| `/.well-known/agent-card.json` | A2A Agent Card declaring `scan_anchor_program`, `explain_security_rule`, and `propose_defensive_patch` skills |
| `/.well-known/nsdeploy.json` & `nsdeploy-agent.json` | Neuro-SAN / Open Agentic Web deployment descriptors |
| `/bridge/action-bridge.html` & `/bridge/agent-manifest.json` | Cross-origin action bridge for external agent callers |
| `/api/scan`, `/api/rules`, `/api/samples`, `/api/health` | Deterministic REST endpoints (`GET` for read-only grounded agent calls, `POST` for workbench submissions) |
| `/mcp` & `/agent-mcp.json` | HTTP JSON-RPC 2.0 MCP server and capability manifest |

### Verified Stage 1 Conformance Results

Tested live against `anchorguard serve --host 127.0.0.1 --port 8787` using the official `cognizant-ai-labs/agentic-web` Stage 1 conformance runner (`node conformance/check_site.mjs http://127.0.0.1:8787/ --local-site --scripted-only`):

- **Published Files & Network (`S1`, `M1`–`M5`, `L1`, `N1`–`N12`, `F1`, `R1`)**: **21/21 PASS** (`S2 site.https` reports local-test `WARN` on `127.0.0.1`, satisfied automatically under HTTPS deployment).
- **Live Headless Chromium Page Checks (`P1`, `P3`, `P4`, `P5`, `P6`)**: **5/5 PASS** (`P2 page.model` skipped under `--scripted-only`):
  - `P1 page.runs`: **PASS** — 11 model requests executed across both `anchorguard_triage` and `anchorguard_patch_advisor` via the reference runtime layout.
  - `P3 page.grounded`: **PASS** — Grounded site actions (`website_get_workbench_state`, `website_list_rules`, `website_explain_rule`, `website_scan_source`, `website_load_sample`) invoked and returned live Rust AST results.
  - `P4 page.asks`: **PASS** — `website_apply_security_patch` (marked `effect: "irreversible"`) opened the accessible `<dialog class="assistant-review">` confirmation prompt displaying all arguments; declining blocked execution with zero network writes.
  - `P5 page.partner`: **PASS** — Deny-by-default peer policy enforced.
  - `P6 page.key`: **PASS** — Visitor BYOK router key transmitted strictly to the declared model router (`api.otari.ai`), zero leaks to site endpoints.
- **Overall Stage 1 Verdict**: **`Result: PASS. The files and the page meet the Stage 1 criteria.`**

---

## Development & Verification

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.

`web/runtime/` contains the unmodified Open Agentic Web browser runtime from `cognizant-ai-labs/agentic-web` under the Apache-2.0 license (see [`web/runtime/LICENSE.txt`](web/runtime/LICENSE.txt)).
