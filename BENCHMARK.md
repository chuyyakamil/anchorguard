# AnchorGuard benchmark

AnchorGuard 0.2.0 scanned 13 public Solana repositories at pinned commits: 2,869 Rust files, 786,470 lines, 2,685 findings, no parse errors. Scan times add up to 5.8 seconds.

115 of those findings were then read against the source. None was a confirmed exploitable bug, and 8 were worth a reviewer's time. The scanner is noisy on mature code, and the reasons are listed below.

## Method

- Binary: static musl release build, `cargo build --release -p anchorguard-cli --target x86_64-unknown-linux-musl`. The shipped `v0.2.0` release binary (7.8 MiB, symbols stripped and source paths remapped with `--remap-path-prefix`) has SHA-256 `9dd56ecfd063563e38113a766c37694779e0a3e84e91decf8e3b4f6401314575` (tarball `882f7cf3b84bc1794eb4f85d21b82f1d8c7d3f05f5a687287ddf9d46ec97aceb`).
- Machine: KVM guest, 12 vCPU, Intel Core i9-14900KF, Ubuntu 24.04.
- Each repository is a shallow clone, scanned from its root with `anchorguard scan <repo> --format json`.
- Time is wall clock for the whole process, median of 5 runs, warm page cache.
- `target`, `.git`, `node_modules` and `.anchor` are skipped. Tests and examples are scanned and counted. The "Non-test" column leaves out paths containing `test`, `tests`, `example`, `examples`, `benches`, `fuzz`, `mock`, `mocks` or `fixtures`.
- `tensor-foundation/marketplace` was planned as a 14th repository. The clone failed, so it is not included.

## Results

| Repository | Commit | .rs files | Lines | ms | Critical | High | Non-test | Top rules |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| [coral-xyz/anchor](https://github.com/coral-xyz/anchor) | `bcc23b3` | 363 | 99,780 | 754 | 209 | 964 | 842 | AG002 802, AG001 203, AG003 92 |
| [drift-labs/protocol-v2](https://github.com/drift-labs/protocol-v2) | `13e8e9b` | 187 | 152,968 | 1,032 | 49 | 352 | 401 | AG003 134, AG005 83, AG007 76 |
| [helium/helium-program-library](https://github.com/helium/helium-program-library) | `abf491d` | 347 | 46,740 | 358 | 26 | 390 | 416 | AG003 230, AG004 85, AG005 27 |
| [igneous-labs/S](https://github.com/igneous-labs/S) | `66de438` | 468 | 44,366 | 374 | 0 | 85 | 85 | AG004 84, AG003 1 |
| [jito-foundation/jito-programs](https://github.com/jito-foundation/jito-programs) | `71221ce` | 25 | 7,917 | 58 | 2 | 12 | 14 | AG007 10, AG001 2, AG006 2 |
| [jito-foundation/restaking](https://github.com/jito-foundation/restaking) | `3ca6718` | 282 | 66,896 | 534 | 2 | 20 | 22 | AG003 19, AG001 2, AG009 1 |
| [Kamino-Finance/klend](https://github.com/Kamino-Finance/klend) | `412225a` | 177 | 40,492 | 269 | 38 | 61 | 99 | AG001 38, AG003 21, AG005 21 |
| [marinade-finance/liquid-staking-program](https://github.com/marinade-finance/liquid-staking-program) | `ee498aa` | 52 | 7,896 | 56 | 0 | 22 | 22 | AG007 18, AG011 2, AG005 1 |
| [metaplex-foundation/mpl-bubblegum](https://github.com/metaplex-foundation/mpl-bubblegum) | `5f9a947` | 113 | 39,257 | 345 | 28 | 21 | 49 | AG001 28, AG005 15, AG007 4 |
| [mrgnlabs/marginfi-v2](https://github.com/mrgnlabs/marginfi-v2) | `a0b0805` | 356 | 149,299 | 1,056 | 19 | 286 | 301 | AG003 154, AG005 93, AG002 27 |
| [orca-so/whirlpools](https://github.com/orca-so/whirlpools) | `044d082` | 383 | 111,072 | 822 | 15 | 45 | 60 | AG007 22, AG003 16, AG001 15 |
| [raydium-io/raydium-cp-swap](https://github.com/raydium-io/raydium-cp-swap) | `4de1349` | 48 | 8,062 | 75 | 17 | 16 | 33 | AG001 17, AG007 9, AG005 5 |
| [Squads-Protocol/v4](https://github.com/Squads-Protocol/v4) | `8c41b25` | 68 | 11,725 | 96 | 1 | 5 | 6 | AG003 2, AG001 1, AG007 1 |
| **Total** | | 2,869 | 786,470 | 5,828 | 406 | 2,279 | 2,350 | |

Medium and low are always 0 because no rule has those severities.

Findings by rule: AG002 835, AG003 673, AG001 394, AG005 260, AG004 212, AG007 179, AG006 43, AG012 36, AG011 26, AG008 12, AG009 9, AG010 6.

## What the findings were worth

Every finding in raydium-cp-swap, Squads v4, jito-programs and marinade was read (75). For klend, drift, whirlpools, marginfi and restaking, eight non-test findings each were drawn at random with a fixed seed (40). Each one got one of three verdicts:

- **Guarded elsewhere** (65): the check exists, in a place the scanner does not look.
- **No guard needed** (42): the pattern is there but harmless, for example a widening cast or an instruction open to any signer.
- **Worth review** (8): a reviewer would want to look, though nothing here was shown to be exploitable.

| Rule | Read | Guarded elsewhere | No guard needed | Worth review |
| :--- | ---: | ---: | ---: | ---: |
| AG001 | 29 | 20 | 9 | 0 |
| AG002 | 1 | 0 | 0 | 1 |
| AG003 | 21 | 0 | 20 | 1 |
| AG004 | 1 | 0 | 1 | 0 |
| AG005 | 9 | 6 | 1 | 2 |
| AG006 | 2 | 0 | 0 | 2 |
| AG007 | 45 | 35 | 10 | 0 |
| AG009 | 2 | 2 | 0 | 0 |
| AG011 | 3 | 0 | 1 | 2 |
| AG012 | 2 | 2 | 0 | 0 |

That is 107 of 115 (93%) that needed no action. The four fully read repositories are small, and eight findings per repository is a small sample, so treat the percentage as indicative and not as a precision figure for the corpus. AG008 and AG010 did not come up in the sample at all.

The reading was done by an LLM agent working from the source at the pinned commits. No second reviewer has checked it. Every verdict, with file, line and reason, is in [`bench/triage.csv`](bench/triage.csv).

### Worth review

- raydium-cp-swap: `update_config` reads a new owner key from `remaining_accounts` with `unwrap` and no check (2 findings, admin-only).
- jito-programs: `init_if_needed` overwrites existing state on a second call in the jito-protecc example (2).
- marinade: `realloc::zero = false`, bounded by the stake and validator counts (2).
- marginfi: a plain subtraction that `overflow-checks` turns into an abort, and a missing `/// CHECK:` comment in a mock crate (2).

### Where the false positives come from

- **AG007** reads each field's own constraints. It misses a relation declared on the neighbouring account (`address = pool.authority`), and checks in `validate()` or `auth()` methods.
- **AG001** goes by field name and type. It ignores `address =` and `constraint =`, and flags parameters of CPI helper functions whose signature the called program checks.
- **AG003** has no type information. It flags every integer cast, including `u8` to `usize`, and arithmetic on constants. It does not read `overflow-checks` from Cargo.toml: 11 of the 13 repositories set it in at least one manifest, and none was found in drift protocol-v2 or whirlpools.
- **AG004** recognises CPIs by function name, so a local function called `validate_settlement_amount` counted as one. On native programs such as igneous-labs/S it fires on code that has no Anchor accounts.

### What it misses

This benchmark measures noise and speed. It does not measure recall: there is no labelled set of known-vulnerable programs here. Known gaps:

- Analysis stays inside one file and one function.
- Handlers written as methods on an `impl` block are not visited. Squads v4 is written that way, which is part of why it has only 6 findings.
- Code produced by macros is not expanded.
- One `.rs` file that is not valid UTF-8 aborts the scan.

## Notes per repository

- **coral-xyz/anchor**: The framework itself. CPI wrapper structs in spl/ and generated SDKs under ts/packages are raw AccountInfo by design. Not triaged.
- **drift-labs/protocol-v2**: 8 sampled, none needed action. AG004 mistook a local validation function for a CPI.
- **helium/helium-program-library**: Not triaged. AG003 and AG004 make up most of it.
- **igneous-labs/S**: Native Solana programs, not Anchor. 84 of 85 hits are AG004, which assumes Anchor accounts. Not triaged.
- **jito-foundation/jito-programs**: All 14 read. Authorization sits in auth() methods the scanner does not follow. Two init_if_needed uses are worth a look.
- **jito-foundation/restaking**: 8 sampled, none needed action. Mostly size_of casts. Not an Anchor program, so the account rules barely apply.
- **Kamino-Finance/klend**: 8 sampled, none needed action. Token transfer helpers dominate AG001.
- **marinade-finance/liquid-staking-program**: All 22 read. Relations are declared on the authority field, not on the state field. Two realloc::zero = false uses are reported correctly.
- **metaplex-foundation/mpl-bubblegum**: Not triaged.
- **mrgnlabs/marginfi-v2**: 8 sampled. One unchecked subtraction covered by overflow-checks, one missing CHECK comment in a mock crate.
- **orca-so/whirlpools**: 8 sampled, none needed action. Relations are enforced from the neighbouring account field.
- **raydium-io/raydium-cp-swap**: All 33 read. Mostly CPI helper parameters named authority or payer. Two admin-only remaining_accounts reads are worth a look.
- **Squads-Protocol/v4**: All 6 read, no action needed. Handlers are methods on impl blocks, which the handler rules do not visit, so the low count also reflects missed coverage.

## Reproduce

Clone each repository into a directory named `owner__name` and check out the commit below. The runner only needs Python 3 and the binary.

```sh
mkdir repos && cd repos
git init -q Squads-Protocol__v4 && cd Squads-Protocol__v4
git fetch -q --depth 1 https://github.com/Squads-Protocol/v4 <full commit SHA>
git checkout -q FETCH_HEAD && cd ../..

python3 bench/run_corpus.py target/release/anchorguard repos out.json 5
```

```text
coral-xyz/anchor                           bcc23b3d53cddae86db1a5aebe1d4ff758199cfc
drift-labs/protocol-v2                     13e8e9b8d614f3b62e3a65a8c372c819e6529aeb
helium/helium-program-library              abf491d032c769bc94779b41d17cd9923527c479
igneous-labs/S                             66de438b9e049aacc193b5795d26ac055d86d770
jito-foundation/jito-programs              71221ce5cf7c798fdccbd9cf0d62792253291d3f
jito-foundation/restaking                  3ca67182bc6294edf996dc13508555a80bc1fbe1
Kamino-Finance/klend                       412225a7feb01dde9eca7bb282279b21228ae595
marinade-finance/liquid-staking-program    ee498aa559e9def323ea87d8f84c2e7a3b5ccca2
metaplex-foundation/mpl-bubblegum          5f9a94763eb2aab88d7cfdbbad326f9a24968ba0
mrgnlabs/marginfi-v2                       a0b0805315605651c8480d43442f68a1e56f20dd
orca-so/whirlpools                         044d08286c12eff1948b78f8cb692bb9e05ebdcd
raydium-io/raydium-cp-swap                 4de13496fb3d80a69265cc9765f497f13a877908
Squads-Protocol/v4                         8c41b259aea113d2160f2581498262e32c440dba
```

`out.json` has the per-repository numbers. `out.findings.json`, written next to it, has every finding. The page at [anchorguard.kamilsolutions.live](https://anchorguard.kamilsolutions.live/#corpus) reads the same numbers from [`web/benchmark-data.json`](web/benchmark-data.json).
