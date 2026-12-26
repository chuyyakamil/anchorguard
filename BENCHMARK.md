# AnchorGuard benchmark

AnchorGuard 0.3.0 scanned 13 public Solana repositories at pinned commits: 2,869 Rust files, 786,470 lines, 771 findings, no parse errors. Scan times add up to 3.4 seconds. Version 0.2.0 reported 2,685 findings on the same commits.

On [coral-xyz/sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks), a set of small programs with one known bug each, the matching rule fires on 9 of 13 insecure variants (6 in 0.2.0).

## Method

- Binary: `cargo build --release -p anchorguard-cli`, x86_64 glibc.
- Machine: Intel Core i9-14900KF, 32 threads, Fedora Linux 45. The 0.2.0 binary takes 2.8 seconds in total on this machine, so 0.3.0 is about 20% slower: it indexes each crate before running the rules.
- Each repository is a shallow clone, scanned from its root with `anchorguard scan <repo> --format json`.
- Time is wall clock for the whole process, median of 5 runs, warm page cache.
- `target`, `.git`, `node_modules` and `.anchor` are skipped. Tests and examples are scanned and counted. The "Non-test" column leaves out paths containing `test`, `tests`, `example`, `examples`, `benches`, `fuzz`, `mock`, `mocks` or `fixtures`.
- `tensor-foundation/marketplace` was planned as a 14th repository. The clone failed, so it is not included.

## Results

| Repository | Commit | .rs files | Lines | ms | Critical | High | Non-test | Total in 0.2.0 | Top rules |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| [coral-xyz/anchor](https://github.com/coral-xyz/anchor) | `bcc23b3` | 363 | 99,780 | 392 | 56 | 123 | 19 | 1,173 | AG002 57, AG001 50, AG006 25 |
| [drift-labs/protocol-v2](https://github.com/drift-labs/protocol-v2) | `13e8e9b` | 187 | 152,968 | 647 | 37 | 187 | 224 | 401 | AG003 104, AG001 37, AG007 31 |
| [helium/helium-program-library](https://github.com/helium/helium-program-library) | `abf491d` | 347 | 46,740 | 278 | 18 | 119 | 137 | 416 | AG003 71, AG006 27, AG001 12 |
| [igneous-labs/S](https://github.com/igneous-labs/S) | `66de438` | 468 | 44,366 | 188 | 0 | 1 | 1 | 85 | AG003 1 |
| [jito-foundation/jito-programs](https://github.com/jito-foundation/jito-programs) | `71221ce` | 25 | 7,917 | 41 | 2 | 2 | 4 | 14 | AG001 2, AG006 2 |
| [jito-foundation/restaking](https://github.com/jito-foundation/restaking) | `3ca6718` | 282 | 66,896 | 274 | 0 | 3 | 3 | 22 | AG003 2, AG009 1 |
| [Kamino-Finance/klend](https://github.com/Kamino-Finance/klend) | `412225a` | 177 | 40,492 | 158 | 9 | 37 | 46 | 99 | AG005 14, AG001 9, AG002 6 |
| [marinade-finance/liquid-staking-program](https://github.com/marinade-finance/liquid-staking-program) | `ee498aa` | 52 | 7,896 | 35 | 0 | 16 | 16 | 22 | AG007 7, AG006 4, AG011 2 |
| [metaplex-foundation/mpl-bubblegum](https://github.com/metaplex-foundation/mpl-bubblegum) | `5f9a947` | 113 | 39,257 | 174 | 18 | 19 | 37 | 49 | AG001 18, AG005 14, AG007 4 |
| [mrgnlabs/marginfi-v2](https://github.com/mrgnlabs/marginfi-v2) | `a0b0805` | 356 | 149,299 | 705 | 5 | 75 | 72 | 305 | AG005 37, AG003 34, AG008 3 |
| [orca-so/whirlpools](https://github.com/orca-so/whirlpools) | `044d082` | 383 | 111,072 | 413 | 5 | 14 | 19 | 60 | AG003 8, AG005 6, AG001 5 |
| [raydium-io/raydium-cp-swap](https://github.com/raydium-io/raydium-cp-swap) | `4de1349` | 48 | 8,062 | 35 | 6 | 5 | 11 | 33 | AG001 6, AG005 5 |
| [Squads-Protocol/v4](https://github.com/Squads-Protocol/v4) | `8c41b25` | 68 | 11,725 | 85 | 0 | 14 | 14 | 6 | AG005 6, AG006 3, AG003 2 |
| **Total** | | 2,869 | 786,470 | 3,425 | 156 | 615 | 603 | 2,685 | |

Medium and low are always 0 because no rule has those severities.

| Rule | 0.2.0 | 0.3.0 |
| :--- | ---: | ---: |
| AG001 | 394 | 141 |
| AG002 | 835 | 63 |
| AG003 | 673 | 243 |
| AG004 | 212 | 6 |
| AG005 | 260 | 106 |
| AG006 | 43 | 61 |
| AG007 | 179 | 57 |
| AG008 | 12 | 15 |
| AG009 | 9 | 10 |
| AG010 | 6 | 6 |
| AG011 | 26 | 27 |
| AG012 | 36 | 36 |

AG006, AG008 and AG009 went up because impl methods are now scanned.

### What changed in 0.3.0

- All files of a crate are indexed together. A check in another file, an `#[access_control]` method or an `impl` method of the accounts struct now counts, and so does a relation declared on the neighbouring account (`address = pool.authority`).
- CPI account structs and crates whose instructions are all empty `Ok(())` stubs are skipped. This removes most of the AG002 count in the anchor repository.
- AG001 skips an authority that is handed to a CPI, unless the program being called is itself unverified.
- AG003 knows the types of parameters and annotated locals, skips casts that cannot lose data and constant arithmetic, and reads `overflow-checks` from the workspace manifest. Division and narrowing casts are still reported.
- AG004 needs a real `CpiContext` or a known CPI call, and ignores instruction arguments.
- AG005 follows `remaining_accounts` into helper functions.

## Labelled programs

`bench/run_labelled.py` scans sealevel-attacks at commit `24555d0`.

| | 0.2.0 | 0.3.0 |
| :--- | ---: | ---: |
| Insecure variants flagged by the matching rule | 6 of 13 | 9 of 13 |
| Insecure variants with any finding | 9 of 13 | 11 of 13 |
| Fixed variants with a finding | 6 of 22 | 5 of 22 |

New in 0.3.0: owner checks, type cosplay and arbitrary CPI. Still missed: duplicate accounts without `mut`, and PDA sharing. Account data matching and reinitialization are flagged only because the account is raw, so they do not count as matched. The set is small and public, and the rules were changed with it in view, so this is a regression check and not an estimate of recall on unseen programs.

## What the findings were worth

This reading was done on the 0.2.0 output. Every finding in raydium-cp-swap, Squads v4, jito-programs and marinade was read (75). For klend, drift, whirlpools, marginfi and restaking, eight non-test findings each were drawn at random with a fixed seed (40). Each one got one of three verdicts:

- **Guarded elsewhere** (65): the check exists, in a place 0.2.0 did not look. 0.3.0 still reports 19.
- **No guard needed** (42): the pattern is there but harmless. 0.3.0 still reports 13.
- **Worth review** (8): a reviewer would want to look, though nothing here was shown to be exploitable. 0.3.0 still reports 6.

| Rule | Read | Guarded elsewhere | No guard needed | Worth review | Still in 0.3.0 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| AG001 | 29 | 20 | 9 | 0 | 9 |
| AG002 | 1 | 0 | 0 | 1 | 0 |
| AG003 | 21 | 0 | 20 | 1 | 6 |
| AG004 | 1 | 0 | 1 | 0 | 0 |
| AG005 | 9 | 6 | 1 | 2 | 6 |
| AG006 | 2 | 0 | 0 | 2 | 2 |
| AG007 | 45 | 35 | 10 | 0 | 8 |
| AG009 | 2 | 2 | 0 | 0 | 2 |
| AG011 | 3 | 0 | 1 | 2 | 3 |
| AG012 | 2 | 2 | 0 | 0 | 2 |

The 0.3.0 changes were designed from these verdicts, so the drop from 107 to 32 no-action findings overstates what to expect on other code. The 0.3.0 output has not had a fresh reading.

The reading was done by an LLM agent working from the source at the pinned commits. No second reviewer has checked it. Every verdict, with file, line and reason, is in [`bench/triage.csv`](bench/triage.csv).

### Worth review

- raydium-cp-swap: `update_config` reads a new owner key from `remaining_accounts` with `unwrap` and no check (2 findings, admin-only).
- jito-programs: `init_if_needed` overwrites existing state on a second call in the jito-protecc example (2).
- marinade: `realloc::zero = false`, bounded by the stake and validator counts (2).
- marginfi: a plain subtraction that `overflow-checks` turns into an abort, and a missing `/// CHECK:` comment in a mock crate (2).

The two marginfi findings are the ones 0.3.0 no longer reports: `overflow-checks` is now read, and the mock crate's struct is a CPI account list.

### What it misses

- Types are resolved only for parameters and annotated locals. Helpers are followed by name within one crate, not across crates.
- Code produced by macros is not expanded.
- PDA sharing, and duplicate accounts that are not marked `mut`.

## Notes per repository

- **coral-xyz/anchor**: The framework itself. CPI account structs in spl/ and generated IDL stubs under ts/packages are skipped since 0.3.0. Not triaged.
- **drift-labs/protocol-v2**: 8 sampled, none needed action. overflow-checks is not set, so raw arithmetic still counts.
- **helium/helium-program-library**: Not triaged. AG003 makes up most of it.
- **igneous-labs/S**: Native Solana programs, not Anchor. Not triaged.
- **jito-foundation/jito-programs**: All 14 findings from 0.2.0 read. The auth() methods are followed since 0.3.0. Two init_if_needed uses are worth a look.
- **jito-foundation/restaking**: 8 sampled, none needed action. Not an Anchor program, so the account rules barely apply.
- **Kamino-Finance/klend**: 8 sampled, none needed action. Token transfer helpers no longer count as missing signers.
- **marinade-finance/liquid-staking-program**: All 22 findings from 0.2.0 read. Two realloc::zero = false uses are reported correctly.
- **metaplex-foundation/mpl-bubblegum**: Not triaged.
- **mrgnlabs/marginfi-v2**: 8 sampled, two worth a look: a plain subtraction and a missing CHECK comment in a mock crate.
- **orca-so/whirlpools**: 8 sampled, none needed action. overflow-checks is not set in the manifest.
- **raydium-io/raydium-cp-swap**: All 33 findings from 0.2.0 read. Two admin-only remaining_accounts reads are worth a look.
- **Squads-Protocol/v4**: All 6 findings from 0.2.0 read, no action needed. 0.3.0 also scans impl-method handlers; those new findings are unread.

## Reproduce

Clone each repository into a directory named `owner__name` and check out the commit below. The runner only needs Python 3 and the binary.

```sh
mkdir repos && cd repos
git init -q Squads-Protocol__v4 && cd Squads-Protocol__v4
git fetch -q --depth 1 https://github.com/Squads-Protocol/v4 <full commit SHA>
git checkout -q FETCH_HEAD && cd ../..

python3 bench/run_corpus.py target/release/anchorguard repos out.json 5
python3 bench/run_labelled.py target/release/anchorguard sealevel-attacks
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
