use anchorguard_core::{scan_path, scan_source};
use std::fs;
use std::path::PathBuf;

struct TempCrate(PathBuf);

impl TempCrate {
    fn new(name: &str, files: &[(&str, &[u8])]) -> Self {
        let dir = std::env::temp_dir().join(format!("anchorguard-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for (path, body) in files {
            let path = dir.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        TempCrate(dir)
    }

    fn rules(&self) -> Vec<String> {
        let report = scan_path(&self.0).unwrap();
        report.findings.into_iter().map(|f| f.rule_id).collect()
    }
}

impl Drop for TempCrate {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rules(source: &str) -> Vec<String> {
    let report = scan_source(source, "lib.rs");
    assert!(report.parse_errors.is_empty(), "{:?}", report.parse_errors);
    report.findings.into_iter().map(|f| f.rule_id).collect()
}

fn has(rules: &[String], id: &str) -> bool {
    rules.iter().any(|r| r == id)
}

const MANIFEST: &[u8] = b"[package]\nname = \"p\"\n";

const ENTRY: &[u8] = br#"
#[program]
pub mod p {
    use super::*;
    pub fn set_fee(ctx: Context<SetFee>, fee: u64) -> Result<()> {
        instructions::set_fee::handler(ctx, fee)
    }
}
"#;

fn set_fee(check: &str) -> String {
    format!(
        r#"
#[derive(Accounts)]
pub struct SetFee<'info> {{
    #[account(mut)]
    pub pool: Account<'info, Pool>,
    pub admin: Signer<'info>,
}}
pub fn handler(ctx: Context<SetFee>, fee: u64) -> Result<()> {{
    {check}
    ctx.accounts.pool.fee = fee;
    Ok(())
}}
"#
    )
}

#[test]
fn dispatcher_in_lib_rs_does_not_hide_or_fake_a_check() {
    let guarded = set_fee("require_keys_eq!(ctx.accounts.pool.admin, ctx.accounts.admin.key());");
    let ok = TempCrate::new(
        "dispatch-ok",
        &[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", ENTRY),
            ("src/instructions/set_fee.rs", guarded.as_bytes()),
        ],
    );
    assert!(!has(&ok.rules(), "AG007"));

    let bare = set_fee("");
    let bad = TempCrate::new(
        "dispatch-bad",
        &[
            ("Cargo.toml", MANIFEST),
            ("src/lib.rs", ENTRY),
            ("src/instructions/set_fee.rs", bare.as_bytes()),
        ],
    );
    assert!(has(&bad.rules(), "AG007"));
}

#[test]
fn check_in_another_crate_does_not_count() {
    let guarded = set_fee("require_keys_eq!(ctx.accounts.pool.admin, ctx.accounts.admin.key());");
    let bare = set_fee("");
    let ws = TempCrate::new(
        "two-crates",
        &[
            ("Cargo.toml", b"[workspace]\nmembers = [\"a\", \"b\"]\n"),
            ("a/Cargo.toml", MANIFEST),
            ("a/src/lib.rs", guarded.as_bytes()),
            ("b/Cargo.toml", MANIFEST),
            ("b/src/lib.rs", bare.as_bytes()),
        ],
    );
    let report = scan_path(&ws.0).unwrap();
    let files: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AG007")
        .map(|f| f.file.as_str())
        .collect();
    assert_eq!(files, ["b/src/lib.rs"]);
}

fn access_control(validate: &str) -> String {
    format!(
        r#"
#[program]
pub mod p {{
    #[access_control(ctx.accounts.validate())]
    pub fn close(ctx: Context<Close>) -> Result<()> {{
        ctx.accounts.vault.open = false;
        Ok(())
    }}
}}
#[derive(Accounts)]
pub struct Close<'info> {{
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub owner: Signer<'info>,
}}
impl<'info> Close<'info> {{
    fn validate(&self) -> Result<()> {{
        {validate}
        Ok(())
    }}
}}
"#
    )
}

#[test]
fn access_control_method_is_followed_and_its_body_matters() {
    let ok = access_control("require_keys_eq!(self.vault.owner, self.owner.key());");
    assert!(!has(&rules(&ok), "AG007"));
    assert!(has(&rules(&access_control("")), "AG007"));
}

#[test]
fn relation_declared_on_the_neighbour_counts() {
    let src = |attr: &str| {
        format!(
            r#"
#[program]
pub mod p {{
    pub fn set(ctx: Context<Set>) -> Result<()> {{ ctx.accounts.pool.x = 1; Ok(()) }}
}}
#[derive(Accounts)]
pub struct Set<'info> {{
    #[account(mut)]
    pub pool: Account<'info, Pool>,
    {attr}
    pub authority: Signer<'info>,
}}
"#
        )
    };
    assert!(!has(
        &rules(&src("#[account(address = pool.authority)]")),
        "AG007"
    ));
    assert!(has(&rules(&src("")), "AG007"));
}

fn impl_method(stmt: &str) -> String {
    format!(
        r#"
#[derive(Accounts)]
pub struct Pay<'info> {{
    #[account(mut, has_one = owner)]
    pub vault: Account<'info, TokenAccount>,
    pub owner: Signer<'info>,
}}
impl<'info> Pay<'info> {{
    pub fn process(&mut self, amount: u64) -> Result<()> {{
        token::transfer(CpiContext::new(self.program(), Transfer {{ from: self.vault.to_account_info() }}), amount)?;
        {stmt}
        msg!("{{}}", self.vault.amount);
        Ok(())
    }}
}}
"#
    )
}

#[test]
fn handlers_written_as_impl_methods_are_scanned() {
    assert!(has(&rules(&impl_method("")), "AG004"));
    assert!(!has(&rules(&impl_method("self.vault.reload()?;")), "AG004"));
}

#[test]
fn instruction_arguments_are_not_stale_accounts() {
    let src = r#"
#[program]
pub mod p {
    pub fn init(ctx: Context<Init>, args: Args) -> Result<()> {
        token::mint_to(CpiContext::new(ctx.accounts.p.key(), MintTo { mint: ctx.accounts.mint.to_account_info() }), 1)?;
        ctx.accounts.config.set_inner(Config { rate: args.rate });
        Ok(())
    }
}
"#;
    assert!(!has(&rules(src), "AG004"));
}

fn token_owner(check: &str) -> String {
    format!(
        r#"
#[program]
pub mod p {{
    pub fn log(ctx: Context<Log>) -> Result<()> {{
        let token = SplAccount::unpack(&ctx.accounts.token.data.borrow())?;
        {check}
        if ctx.accounts.authority.key != &token.owner {{ return Err(E.into()); }}
        Ok(())
    }}
}}
#[derive(Accounts)]
pub struct Log<'info> {{
    pub token: AccountInfo<'info>,
    pub authority: Signer<'info>,
}}
"#
    )
}

#[test]
fn owner_field_of_decoded_data_is_not_an_owner_check() {
    assert!(has(&rules(&token_owner("")), "AG002"));
    let checked =
        token_owner("if ctx.accounts.token.owner != &spl_token::ID { return Err(E.into()); }");
    assert!(!has(&rules(&checked), "AG002"));
}

#[test]
fn type_cosplay_needs_a_discriminator() {
    let src = |check: &str| {
        format!(
            r#"
#[program]
pub mod p {{
    pub fn update(ctx: Context<Update>) -> Result<()> {{
        let user = User::try_from_slice(&ctx.accounts.user.data.borrow())?;
        if ctx.accounts.user.owner != ctx.program_id {{ return Err(E.into()); }}
        {check}
        Ok(())
    }}
}}
#[derive(Accounts)]
pub struct Update<'info> {{
    /// CHECK: decoded in the handler
    pub user: AccountInfo<'info>,
}}
"#
        )
    };
    assert!(has(&rules(&src("")), "AG002"));
    assert!(!has(
        &rules(&src(
            "if user.discriminant != Kind::User { return Err(E.into()); }"
        )),
        "AG002"
    ));
}

fn spl_invoke(check: &str) -> String {
    format!(
        r#"
#[program]
pub mod p {{
    pub fn cpi(ctx: Context<Cpi>, amount: u64) -> Result<()> {{
        {check}
        invoke(
            &spl_token::instruction::transfer(ctx.accounts.token_program.key, ctx.accounts.source.key, ctx.accounts.destination.key, ctx.accounts.authority.key, &[], amount)?,
            &[ctx.accounts.source.clone(), ctx.accounts.destination.clone(), ctx.accounts.authority.clone()],
        )?;
        Ok(())
    }}
}}
#[derive(Accounts)]
pub struct Cpi<'info> {{
    /// CHECK: token program checks it
    pub source: AccountInfo<'info>,
    /// CHECK: token program checks it
    pub destination: AccountInfo<'info>,
    /// CHECK: token program checks it
    pub authority: AccountInfo<'info>,
    /// CHECK: see handler
    pub token_program: AccountInfo<'info>,
}}
"#
    )
}

#[test]
fn spl_instruction_builder_with_an_unverified_program() {
    let open = rules(&spl_invoke(""));
    // The fake program can also ignore a missing authority signature
    assert!(has(&open, "AG008") && has(&open, "AG001"), "{open:?}");
    let pinned = rules(&spl_invoke(
        "if &spl_token::ID != ctx.accounts.token_program.key { return Err(E.into()); }",
    ));
    assert!(
        !has(&pinned, "AG008") && !has(&pinned, "AG001"),
        "{pinned:?}"
    );
}

const ARITH: &[u8] = br#"
pub fn handler(ctx: Context<A>, amount: u64, bps: u16) -> Result<()> {
    let fee = amount * ctx.accounts.pool.fee;
    let share = amount / ctx.accounts.pool.shares;
    let wide = bps as u64;
    let narrow = amount as u32;
    let half = amount / 2;
    Ok(())
}
"#;

fn ag003_lines(krate: &TempCrate) -> Vec<usize> {
    let report = scan_path(&krate.0).unwrap();
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AG003")
        .map(|f| f.line)
        .collect()
}

#[test]
fn overflow_checks_cover_mul_but_not_div_or_casts() {
    let plain = TempCrate::new(
        "ovf-off",
        &[("Cargo.toml", MANIFEST), ("src/lib.rs", ARITH)],
    );
    assert_eq!(ag003_lines(&plain), [3, 4, 6]);

    let checked = TempCrate::new(
        "ovf-on",
        &[
            (
                "Cargo.toml",
                b"[workspace]\n[profile.release]\noverflow-checks = true\n",
            ),
            ("p/Cargo.toml", MANIFEST),
            ("p/src/lib.rs", ARITH),
        ],
    );
    assert_eq!(ag003_lines(&checked), [4, 6]);
}

#[test]
fn remaining_accounts_helper_is_followed_across_files() {
    let lib: &[u8] = br#"
pub fn handler(ctx: Context<A>) -> Result<()> {
    let maps = load_maps(ctx.remaining_accounts)?;
    Ok(())
}
"#;
    let good: &[u8] = br#"
pub fn load_maps(accounts: &[AccountInfo]) -> Result<Maps> {
    for a in accounts {
        if a.owner != &crate::ID { return Err(E.into()); }
    }
    Ok(Maps)
}
"#;
    let bad: &[u8] = br#"
pub fn load_maps(accounts: &[AccountInfo]) -> Result<Maps> {
    Ok(Maps { first: accounts[0].key() })
}
"#;
    for (name, helper, expected) in [("rem-ok", good, false), ("rem-bad", bad, true)] {
        let krate = TempCrate::new(
            name,
            &[
                ("Cargo.toml", MANIFEST),
                ("src/lib.rs", lib),
                ("src/maps.rs", helper),
            ],
        );
        assert_eq!(has(&krate.rules(), "AG005"), expected, "{name}");
    }
}

#[test]
fn non_utf8_file_is_reported_and_the_scan_continues() {
    let krate = TempCrate::new(
        "utf8",
        &[
            ("Cargo.toml", MANIFEST),
            ("src/bad.rs", b"// caf\xe9\nfn a() {}\n"),
            ("src/lib.rs", set_fee("").as_bytes()),
        ],
    );
    let report = scan_path(&krate.0).unwrap();
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.parse_errors.len(), 1);
    assert_eq!(report.parse_errors[0].file, "src/bad.rs");
    assert!(report.findings.iter().any(|f| f.rule_id == "AG007"));
}

#[test]
fn allow_comment_drops_only_the_named_rule_and_is_counted() {
    let src = |comment: &str| {
        format!(
            r#"
#[derive(Accounts)]
pub struct Set<'info> {{
    {comment}
    #[account(mut)]
    pub authority: UncheckedAccount<'info>,
}}
"#
        )
    };
    let base = scan_source(&src(""), "lib.rs");
    assert!(base.findings.iter().any(|f| f.rule_id == "AG001"));
    assert_eq!(base.suppressed, 0);

    let allowed = scan_source(
        &src("// anchorguard:allow(AG001) paid by a relayer"),
        "lib.rs",
    );
    assert!(allowed.findings.iter().all(|f| f.rule_id != "AG001"));
    assert_eq!(allowed.suppressed, 1);
    assert_eq!(allowed.summary.total, base.summary.total - 1);

    let other = scan_source(&src("// anchorguard:allow(AG009)"), "lib.rs");
    assert_eq!(other.summary.total, base.summary.total);
}

#[test]
fn suggested_fixes_never_seed_a_pda_with_its_own_address() {
    let self_seeded = "acc.key.as_ref()]";
    for rule in anchorguard_core::all_rules() {
        assert!(!rule.safe_example.contains(self_seeded), "{}", rule.id);
    }
    for sample in anchorguard_core::all_samples() {
        assert!(
            !sample.patched_source.contains(self_seeded),
            "{}",
            sample.id
        );
        for f in scan_source(sample.source, sample.file_name).findings {
            assert!(!f.patch_hint.contains(self_seeded), "{}", f.rule_id);
        }
    }
}

#[test]
fn raw_program_account_gets_an_address_fix() {
    let src = "#[derive(Accounts)]\npub struct A<'info> {\n    pub token_program: AccountInfo<'info>,\n    pub config: AccountInfo<'info>,\n}\n";
    let hints: Vec<String> = scan_source(src, "lib.rs")
        .findings
        .into_iter()
        .filter(|f| f.rule_id == "AG002")
        .map(|f| f.patch_hint.to_string())
        .collect();
    assert_eq!(hints.len(), 2);
    assert!(hints[0].contains("address = EXPECTED_PROGRAM_ID"));
    assert!(hints[1].contains("owner = EXPECTED_PROGRAM_ID"));
}
