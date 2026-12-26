# AnchorGuard

AnchorGuard is a static analyzer for Solana programs written with Anchor. It parses Rust with `syn`, checks 12 account, CPI and arithmetic patterns, and reports each match with file, line, column and a suggested fix. Output is text, JSON or SARIF 2.1.0.

It works from syntax, with no compiler type information, so it is a first pass before review and not a replacement for an audit. On mature mainnet code expect findings that need no action. The numbers are below.

Try it in the browser at [anchorguard.kamilsolutions.live](https://anchorguard.kamilsolutions.live).

## Install

```sh
curl -fsSL https://anchorguard.kamilsolutions.live/install.sh | sh
```

The script downloads a release binary for Linux or macOS (x86_64 or arm64) and checks it against the published SHA-256 sums. On other targets, build from source:

```sh
cargo install --git https://github.com/chuyyakamil/anchorguard anchorguard-cli
```

## Use

```sh
anchorguard scan ./programs                       # annotated text
anchorguard scan ./programs --format json
anchorguard scan ./programs --format sarif --fail-on critical > anchorguard.sarif
anchorguard rules
```

`scan` exits 0 when no finding reaches the `--fail-on` severity, 1 when one does, and 2 on an error. On an existing codebase, start with `--fail-on critical`: `high` includes AG003, which flags raw arithmetic and narrowing casts.

To accept a finding, put a comment on the line above it. The report counts what was suppressed:

```rust
// anchorguard:allow(AG001) the relayer pays, the user signs off-chain
pub authority: UncheckedAccount<'info>,
```

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: chuyyakamil/anchorguard@v0.3.0
    with:
      path: ./programs
      fail-on: critical
      sarif-file: anchorguard.sarif.json
      upload-sarif: "true"
```

A complete workflow is in [`.github/workflows/anchorguard-example.yml`](.github/workflows/anchorguard-example.yml).

### MCP

`anchorguard mcp` speaks JSON-RPC 2.0 over stdio and offers `scan_source`, `list_rules` and `explain_rule`:

```json
{ "mcpServers": { "anchorguard": { "command": "anchorguard", "args": ["mcp"] } } }
```

`anchorguard serve --host 127.0.0.1 --port 8787` runs the web page and the same MCP handler at `POST /mcp`.

## Rules

| Rule | Severity | CWE | Reports |
| :--- | :--- | :--- | :--- |
| AG001 | critical | CWE-285 | An authority, admin or owner account typed as raw `AccountInfo` or `UncheckedAccount`, with no `Signer`, `#[account(signer)]` or `is_signer` check |
| AG002 | high | CWE-863 | A raw account with no `owner` or `address` constraint, no owner check in the handler and no `/// CHECK:` comment, or raw data decoded without a discriminator check |
| AG003 | high | CWE-190 | Raw `+ - *` without `overflow-checks`, division by a variable, or an `as` cast that can lose data |
| AG004 | high | CWE-662 | An account field read after a CPI without `.reload()` |
| AG005 | high | CWE-20 | `ctx.remaining_accounts` used without an owner, key or discriminator check |
| AG006 | high | CWE-345 | `create_program_address`, `seeds` without `bump`, or `init_if_needed` without a guard |
| AG007 | high | CWE-863 | A mutable state account next to an authority or mint with no `has_one`, `constraint`, `seeds` or key check |
| AG008 | critical | CWE-829 | An unvalidated account passed as the program of a CPI |
| AG009 | high | CWE-416 | Lamports drained by hand without clearing data and reassigning the owner |
| AG010 | high | CWE-682 | `transfer` on a Token-2022 interface, or a credit that ignores the transfer fee |
| AG011 | high | CWE-789 | `realloc` without `zero = true`, without a signing payer, or with an unbounded length |
| AG012 | high | CWE-362 | Two mutable accounts of the same type with no check that they differ |

`anchorguard rules --format json` prints the catalog with vulnerable and safe examples.

## Benchmark

13 public repositories at pinned commits, i9-14900KF, median of 5 runs:

| Repository | Commit | .rs files | Lines | ms | Critical | High |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| coral-xyz/anchor | `bcc23b3` | 363 | 99,780 | 392 | 56 | 123 |
| drift-labs/protocol-v2 | `13e8e9b` | 187 | 152,968 | 647 | 37 | 187 |
| helium/helium-program-library | `abf491d` | 347 | 46,740 | 278 | 18 | 119 |
| igneous-labs/S | `66de438` | 468 | 44,366 | 188 | 0 | 1 |
| jito-foundation/jito-programs | `71221ce` | 25 | 7,917 | 41 | 2 | 2 |
| jito-foundation/restaking | `3ca6718` | 282 | 66,896 | 274 | 0 | 3 |
| Kamino-Finance/klend | `412225a` | 177 | 40,492 | 158 | 9 | 37 |
| marinade-finance/liquid-staking-program | `ee498aa` | 52 | 7,896 | 35 | 0 | 16 |
| metaplex-foundation/mpl-bubblegum | `5f9a947` | 113 | 39,257 | 174 | 18 | 19 |
| mrgnlabs/marginfi-v2 | `a0b0805` | 356 | 149,299 | 705 | 5 | 75 |
| orca-so/whirlpools | `044d082` | 383 | 111,072 | 413 | 5 | 14 |
| raydium-io/raydium-cp-swap | `4de1349` | 48 | 8,062 | 35 | 6 | 5 |
| Squads-Protocol/v4 | `8c41b25` | 68 | 11,725 | 85 | 0 | 14 |
| **Total** | | 2,869 | 786,470 | 3,425 | 156 | 615 |

Version 0.2.0 reported 2,685 findings on the same commits. An automated LLM review read 115 of them against the source (no human auditor has verified those verdicts yet): 107 needed no action and none was a confirmed exploitable bug. 0.3.0 drops 75 of those 107 and keeps 6 of the 8 worth a reviewer's time.

On the 13 insecure programs in coral-xyz/sealevel-attacks, the matching rule fires on 9 (6 in 0.2.0). [BENCHMARK.md](BENCHMARK.md) has the method, the known misses and the steps to reproduce.

## Limits

- Checks are followed by name within one crate: helper functions, `#[access_control]` and `impl` methods. Other crates are not read.
- Macros are not expanded. Types are known only for parameters and annotated locals.
- PDA sharing and duplicate accounts without `mut` are not detected.
- `#[cfg(test)]` modules are skipped, but `tests/` and `examples/` directories are not. Pass `./programs` to leave them out.
- A `.rs` file that does not parse or is not UTF-8 is listed under `parse_errors` and the scan goes on.
- Native Solana programs parse fine, but the account rules assume Anchor.

Out of scope: proving a program safe, economic or oracle design, bytecode, and automatic fixes to your files.

## Web page and Open Agentic Web

The page has an optional assistant that drives the scanner with a visitor's own model key. It follows the [Open Agentic Web](https://github.com/cognizant-ai-labs/agentic-web) Stage 1 spec: the manifest is at `/agent-manifest.json`, the agent network at `/anchorguard.network.json` and the A2A card at `/.well-known/agent-card.json`. Replacing the editor contents always asks the visitor first.

To check conformance, run this from a checkout of that repository against a local `anchorguard serve`:

```sh
node conformance/check_site.mjs http://127.0.0.1:8787/ --local-site --scripted-only
```

The scripted run stands in for a model, so it does not confirm that a real model accepts the page's requests.

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`crates/anchorguard-core` holds the parser helpers, detectors and SARIF writer. `crates/anchorguard-cli` holds the CLI, the MCP server and the HTTP server.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. `web/runtime/` is the unmodified Open Agentic Web browser runtime under [Apache-2.0](web/runtime/LICENSE.txt).
