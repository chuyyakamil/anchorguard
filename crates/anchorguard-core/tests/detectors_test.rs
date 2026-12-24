use anchorguard_core::{
    all_rules, all_samples, find_rule, format_text_report, scan_path, scan_source, to_sarif,
    Severity,
};

fn has_rule(source: &str, rule_id: &str) -> bool {
    let report = scan_source(source, "lib.rs");
    assert!(
        report.parse_errors.is_empty(),
        "unexpected parse errors: {:?}",
        report.parse_errors
    );
    report.findings.iter().any(|f| f.rule_id == rule_id)
}

#[test]
fn catalog_has_all_12_rules() {
    assert_eq!(all_rules().len(), 12);
    for i in 1..=12 {
        let id = format!("AG{i:03}");
        assert!(find_rule(&id).is_some(), "missing rule {id}");
    }
}

// ============================================================================
// AG001: Missing Signer constraint / raw AccountInfo authority
// ============================================================================

#[test]
fn ag001_tp_missing_signer_on_authority() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_sub(amount).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: AccountInfo<'info>,
}
"#;
    assert!(has_rule(src, "AG001"), "expected AG001 TP");
}

#[test]
fn ag001_tn_typed_signer_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod vault {
    use super::*;
    pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        ctx.accounts.vault.balance = ctx.accounts.vault.balance.checked_sub(amount).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"#;
    assert!(!has_rule(src, "AG001"), "unexpected AG001 FP");
}

// ============================================================================
// AG002: Missing owner check / /// CHECK: on UncheckedAccount / AccountInfo
// ============================================================================

#[test]
fn ag002_tp_unchecked_account_without_owner_or_check() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod oracle {
    use super::*;
    pub fn read_price(_ctx: Context<ReadPrice>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ReadPrice<'info> {
    pub price_feed: UncheckedAccount<'info>,
}
"#;
    assert!(has_rule(src, "AG002"), "expected AG002 TP");
}

#[test]
fn ag002_tn_checked_owner_and_comment_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod oracle {
    use super::*;
    pub fn read_price(_ctx: Context<ReadPrice>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ReadPrice<'info> {
    /// CHECK: Verified by Anchor owner constraint against Pyth program ID.
    #[account(owner = PYTH_PROGRAM_ID)]
    pub price_feed: UncheckedAccount<'info>,
}
"#;
    assert!(!has_rule(src, "AG002"), "unexpected AG002 FP");
}

// ============================================================================
// AG003: Unchecked arithmetic & unsafe narrowing casts
// ============================================================================

#[test]
fn ag003_tp_unchecked_math_and_cast() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod math_prog {
    use super::*;
    pub fn accrue(ctx: Context<Accrue>, amount: u128, fee_bps: u128) -> Result<()> {
        let fee = (amount * fee_bps) / 10_000;
        let truncated = fee as u64;
        ctx.accounts.vault.balance += truncated;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Accrue<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"#;
    let report = scan_source(src, "lib.rs");
    let ag003_count = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AG003")
        .count();
    assert!(
        ag003_count >= 3,
        "expected multiple AG003 findings, got {ag003_count}"
    );
}

#[test]
fn ag003_tn_checked_math_and_try_from_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod math_prog {
    use super::*;
    pub fn accrue(ctx: Context<Accrue>, amount: u128, fee_bps: u128) -> Result<()> {
        let fee = amount
            .checked_mul(fee_bps)
            .ok_or(MyError::MathOverflow)?
            .checked_div(10_000)
            .ok_or(MyError::MathOverflow)?;
        let safe_fee = u64::try_from(fee).map_err(|_| MyError::MathOverflow)?;
        ctx.accounts.vault.balance = ctx
            .accounts
            .vault
            .balance
            .checked_add(safe_fee)
            .ok_or(MyError::MathOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Accrue<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"#;
    assert!(!has_rule(src, "AG003"), "unexpected AG003 FP");
}

// ============================================================================
// AG004: Missing .reload()? after CPI before reading deserialized state
// ============================================================================

#[test]
fn ag004_tp_stale_read_after_token_cpi() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

#[program]
pub mod vault_cpi {
    use super::*;
    pub fn pull(ctx: Context<Pull>, amount: u64) -> Result<()> {
        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_token.to_account_info(),
            to: ctx.accounts.user_token.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        token::transfer(cpi_ctx, amount)?;
        let stale_bal = ctx.accounts.vault_token.amount;
        ctx.accounts.vault.recorded = stale_bal;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Pull<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
"#;
    assert!(has_rule(src, "AG004"), "expected AG004 TP");
}

#[test]
fn ag004_tn_reload_after_cpi_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

#[program]
pub mod vault_cpi {
    use super::*;
    pub fn pull(ctx: Context<Pull>, amount: u64) -> Result<()> {
        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_token.to_account_info(),
            to: ctx.accounts.user_token.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        token::transfer(cpi_ctx, amount)?;
        ctx.accounts.vault_token.reload()?;
        let fresh_bal = ctx.accounts.vault_token.amount;
        ctx.accounts.vault.recorded = fresh_bal;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Pull<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
"#;
    assert!(!has_rule(src, "AG004"), "unexpected AG004 FP");
}

// ============================================================================
// AG005: Unvalidated ctx.remaining_accounts traversal
// ============================================================================

#[test]
fn ag005_tp_unvalidated_remaining_accounts() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod rewards {
    use super::*;
    pub fn settle(ctx: Context<Settle>) -> Result<()> {
        for acc in ctx.remaining_accounts.iter() {
            let mut data = acc.try_borrow_mut_data()?;
            data[0] = 1;
        }
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Settle<'info> {
    pub authority: Signer<'info>,
}
"#;
    assert!(has_rule(src, "AG005"), "expected AG005 TP");
}

#[test]
fn ag005_tn_validated_remaining_accounts_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod rewards {
    use super::*;
    pub fn settle(ctx: Context<Settle>) -> Result<()> {
        for acc in ctx.remaining_accounts.iter() {
            require_keys_eq!(*acc.owner, crate::ID, MyError::InvalidOwner);
            let (expected, _) = Pubkey::find_program_address(&[b"user", acc.key.as_ref()], ctx.program_id);
            require_keys_eq!(acc.key(), expected, MyError::InvalidPda);
            let mut data = acc.try_borrow_mut_data()?;
            data[0] = 1;
        }
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Settle<'info> {
    pub authority: Signer<'info>,
}
"#;
    assert!(!has_rule(src, "AG005"), "unexpected AG005 FP");
}

// ============================================================================
// AG006: PDA bump / canonical seed pitfall & unguarded init_if_needed
// ============================================================================

#[test]
fn ag006_tp_init_if_needed_and_create_program_address() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod pda_prog {
    use super::*;
    pub fn setup(ctx: Context<Setup>, user_bump: u8) -> Result<()> {
        let _derived = Pubkey::create_program_address(
            &[b"vault", ctx.accounts.user.key.as_ref(), &[user_bump]],
            ctx.program_id,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Setup<'info> {
    #[account(init_if_needed, payer = user, space = 8 + 64)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user: Signer<'info>,
    pub system_program: Program<'info, System>,
}
"#;
    let report = scan_source(src, "lib.rs");
    let count = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "AG006")
        .count();
    assert_eq!(
        count, 2,
        "expected 2 AG006 findings (init_if_needed + create_program_address), got {count}"
    );
}

#[test]
fn ag006_tn_canonical_init_seeds_bump_and_find_pda_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod pda_prog {
    use super::*;
    pub fn setup(ctx: Context<Setup>) -> Result<()> {
        let (_derived, _canonical_bump) = Pubkey::find_program_address(
            &[b"vault", ctx.accounts.user.key.as_ref()],
            ctx.program_id,
        );
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Setup<'info> {
    #[account(init, payer = user, space = 8 + 64, seeds = [b"vault", user.key().as_ref()], bump)]
    pub vault: Account<'info, Vault>,
    #[account(mut)]
    pub user: Signer<'info>,
    pub system_program: Program<'info, System>,
}
"#;
    assert!(!has_rule(src, "AG006"), "unexpected AG006 FP");
}

// ============================================================================
// AG007: Missing has_one / constraint relationship between state and authority
// ============================================================================

#[test]
fn ag007_tp_missing_has_one_on_mutable_vault() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod vault_prog {
    use super::*;
    pub fn pause(ctx: Context<Pause>) -> Result<()> {
        ctx.accounts.vault.paused = true;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Pause<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"#;
    assert!(has_rule(src, "AG007"), "expected AG007 TP");
}

#[test]
fn ag007_tn_has_one_constraint_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod vault_prog {
    use super::*;
    pub fn pause(ctx: Context<Pause>) -> Result<()> {
        ctx.accounts.vault.paused = true;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Pause<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}
"#;
    assert!(!has_rule(src, "AG007"), "unexpected AG007 FP");
}

// ============================================================================
// AG008: Arbitrary CPI target program via raw AccountInfo
// ============================================================================

#[test]
fn ag008_tp_unvalidated_cpi_target_program() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token::{self, TokenAccount, Transfer};

#[program]
pub mod arb_cpi {
    use super::*;
    pub fn send(ctx: Context<Send>, amount: u64) -> Result<()> {
        let cpi_accounts = Transfer {
            from: ctx.accounts.from.to_account_info(),
            to: ctx.accounts.to.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        token::transfer(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Send<'info> {
    #[account(mut)]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: AccountInfo<'info>,
}
"#;
    assert!(has_rule(src, "AG008"), "expected AG008 TP");
}

#[test]
fn ag008_tn_typed_program_cpi_target_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

#[program]
pub mod arb_cpi {
    use super::*;
    pub fn send(ctx: Context<Send>, amount: u64) -> Result<()> {
        let cpi_accounts = Transfer {
            from: ctx.accounts.from.to_account_info(),
            to: ctx.accounts.to.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(ctx.accounts.token_program.to_account_info(), cpi_accounts);
        token::transfer(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Send<'info> {
    #[account(mut)]
    pub from: Account<'info, TokenAccount>,
    #[account(mut)]
    pub to: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}
"#;
    assert!(!has_rule(src, "AG008"), "unexpected AG008 FP");
}

// ============================================================================
// AG009: Insecure manual account close / revival pitfall
// ============================================================================

#[test]
fn ag009_tp_manual_lamport_drain_without_zeroing() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod close_prog {
    use super::*;
    pub fn close_vault(ctx: Context<CloseVault>) -> Result<()> {
        let lamports = ctx.accounts.vault.to_account_info().lamports();
        **ctx.accounts.destination.try_borrow_mut_lamports()? = ctx
            .accounts
            .destination
            .lamports()
            .checked_add(lamports)
            .unwrap();
        **ctx.accounts.vault.to_account_info().try_borrow_mut_lamports()? = 0;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    /// CHECK: Rent destination.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
"#;
    assert!(has_rule(src, "AG009"), "expected AG009 TP");
}

#[test]
fn ag009_tn_anchor_close_constraint_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod close_prog {
    use super::*;
    pub fn close_vault(_ctx: Context<CloseVault>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct CloseVault<'info> {
    #[account(mut, has_one = authority, close = destination)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    /// CHECK: Rent destination via Anchor close.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
"#;
    assert!(!has_rule(src, "AG009"), "unexpected AG009 FP");
}

#[test]
fn ag009_tp_lamports_borrow_mut_zero_missing_closed_discriminator() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod close_prog {
    use super::*;
    pub fn drain_without_disc(ctx: Context<DrainVault>) -> Result<()> {
        let info = ctx.accounts.vault.to_account_info();
        let lamports = info.lamports();
        **ctx.accounts.destination.lamports.borrow_mut() = ctx
            .accounts
            .destination
            .lamports()
            .checked_add(lamports)
            .unwrap();
        **info.lamports.borrow_mut() = 0;
        info.try_borrow_mut_data()?.fill(0);
        info.assign(&system_program::ID);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct DrainVault<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    /// CHECK: Destination receives reclaimed lamports.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
"#;
    assert!(
        has_rule(src, "AG009"),
        "expected AG009 TP when CLOSED_ACCOUNT_DISCRIMINATOR is omitted"
    );
}

#[test]
fn ag009_tn_complete_manual_close_with_closed_discriminator_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_lang::__private::CLOSED_ACCOUNT_DISCRIMINATOR;

#[program]
pub mod close_prog {
    use super::*;
    pub fn close_manually(ctx: Context<DrainVault>) -> Result<()> {
        let info = ctx.accounts.vault.to_account_info();
        let lamports = info.lamports();
        **ctx.accounts.destination.lamports.borrow_mut() = ctx
            .accounts
            .destination
            .lamports()
            .checked_add(lamports)
            .unwrap();
        **info.lamports.borrow_mut() = 0;
        let mut data = info.try_borrow_mut_data()?;
        data.fill(0);
        data[..8].copy_from_slice(&CLOSED_ACCOUNT_DISCRIMINATOR);
        drop(data);
        info.assign(&system_program::ID);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct DrainVault<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    /// CHECK: Destination receives reclaimed lamports.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}
"#;
    assert!(!has_rule(src, "AG009"), "unexpected AG009 FP");
}

// ============================================================================
// AG010: Token-2022 extension hazards (unchecked transfer & transfer-fee delta)
// ============================================================================

#[test]
fn ag010_tp_token2022_unchecked_transfer_and_nominal_credit() {
    let src_unchecked = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, Transfer};

#[program]
pub mod t22 {
    use super::*;
    pub fn move_tokens(ctx: Context<MoveTokens>, amount: u64) -> Result<()> {
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.from.to_account_info(),
                to: ctx.accounts.to.to_account_info(),
                authority: ctx.accounts.user.to_account_info(),
            },
        );
        token_interface::transfer(cpi_ctx, amount)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct MoveTokens<'info> {
    #[account(mut)]
    pub from: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub to: InterfaceAccount<'info, TokenAccount>,
    pub mint: InterfaceAccount<'info, Mint>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
"#;
    assert!(
        has_rule(src_unchecked, "AG010"),
        "expected AG010 TP on unchecked transfer"
    );

    let src_fee = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

#[program]
pub mod t22 {
    use super::*;
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            TransferChecked {
                from: ctx.accounts.user_token.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.vault_token.to_account_info(),
                authority: ctx.accounts.user.to_account_info(),
            },
        );
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;
        ctx.accounts.vault.total = ctx.accounts.vault.total.checked_add(amount).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, has_one = mint)]
    pub vault: Account<'info, Vault>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub vault_token: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: InterfaceAccount<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
"#;
    assert!(
        has_rule(src_fee, "AG010"),
        "expected AG010 TP on fee-on-transfer nominal credit"
    );
}

#[test]
fn ag010_tn_token2022_transfer_checked_with_delta_is_safe() {
    let src = r#"
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

#[program]
pub mod t22 {
    use super::*;
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let before = ctx.accounts.vault_token.amount;
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            TransferChecked {
                from: ctx.accounts.user_token.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.vault_token.to_account_info(),
                authority: ctx.accounts.user.to_account_info(),
            },
        );
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;
        ctx.accounts.vault_token.reload()?;
        let received = ctx.accounts.vault_token.amount.checked_sub(before).unwrap();
        ctx.accounts.vault.total = ctx.accounts.vault.total.checked_add(received).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut, has_one = mint)]
    pub vault: Account<'info, Vault>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub vault_token: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: InterfaceAccount<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
"#;
    assert!(!has_rule(src, "AG010"), "unexpected AG010 FP");
}

// ============================================================================
// AG011: Unsafe Account realloc (missing realloc::zero = true, payer, or bound)
// ============================================================================

#[test]
fn ag011_tp_unsafe_realloc_zero_false_missing_payer_and_unbounded() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod note_prog {
    use super::*;
    pub fn resize(ctx: Context<Resize>, new_len: usize) -> Result<()> {
        ctx.accounts.note.len = new_len;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(new_len: usize)]
pub struct Resize<'info> {
    #[account(mut, has_one = authority, realloc = 8 + 40 + new_len, realloc::zero = false)]
    pub note: Account<'info, Note>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}
"#;
    let report = scan_source(src, "lib.rs");
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "AG011")
        .expect("expected AG011 TP");
    assert!(finding.message.contains("realloc::zero = false"));
    assert!(finding.message.contains("realloc::payer"));
    assert!(finding.message.contains("unbounded"));
}

#[test]
fn ag011_tp_raw_account_info_realloc_zero_false() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod raw_realloc {
    use super::*;
    pub fn grow(ctx: Context<Grow>, new_len: usize) -> Result<()> {
        require!(new_len <= 1024, Err::TooBig);
        ctx.accounts.note.to_account_info().realloc(new_len, false)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Grow<'info> {
    #[account(mut, has_one = authority)]
    pub note: Account<'info, Note>,
    pub authority: Signer<'info>,
}
"#;
    assert!(
        has_rule(src, "AG011"),
        "expected AG011 TP on raw AccountInfo::realloc(_, false)"
    );
}

#[test]
fn ag011_tp_non_mut_realloc_payer_flagged() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod note_prog {
    use super::*;
    pub fn resize(ctx: Context<Resize>, new_len: usize) -> Result<()> {
        require!(new_len <= 512, NoteErr::TooLarge);
        ctx.accounts.note.len = new_len;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(new_len: usize)]
pub struct Resize<'info> {
    #[account(
        mut,
        has_one = authority,
        realloc = 8 + 40 + new_len,
        realloc::payer = authority,
        realloc::zero = true
    )]
    pub note: Account<'info, Note>,
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}
"#;
    let report = scan_source(src, "lib.rs");
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "AG011")
        .expect("expected AG011 TP when realloc::payer is not mut");
    assert!(finding.message.contains("realloc::payer = authority"));
}

#[test]
fn ag011_tn_bounded_realloc_with_mut_signer_payer_and_zero_true() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod note_prog {
    use super::*;
    pub fn resize(ctx: Context<Resize>, new_len: usize) -> Result<()> {
        require!(new_len <= 2048, NoteErr::TooLarge);
        ctx.accounts.note.len = new_len;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(new_len: usize)]
pub struct Resize<'info> {
    #[account(
        mut,
        has_one = authority,
        realloc = 8 + 40 + new_len,
        realloc::payer = authority,
        realloc::zero = true
    )]
    pub note: Account<'info, Note>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}
"#;
    assert!(!has_rule(src, "AG011"), "unexpected AG011 FP");
}

// ============================================================================
// AG012: Duplicate mutable Anchor state accounts without key inequality check
// ============================================================================

#[test]
fn ag012_tp_duplicate_mutable_state_accounts() {
    let src = r#"
use anchor_lang::prelude::*;

#[program]
pub mod ledger {
    use super::*;
    pub fn transfer(ctx: Context<Transfer>, amount: u64) -> Result<()> {
        ctx.accounts.from.balance = ctx.accounts.from.balance.checked_sub(amount).unwrap();
        ctx.accounts.to.balance = ctx.accounts.to.balance.checked_add(amount).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut, has_one = authority)]
    pub from: Account<'info, Ledger>,
    #[account(mut, constraint = to.is_active)]
    pub to: Account<'info, Ledger>,
    pub authority: Signer<'info>,
}
"#;
    assert!(has_rule(src, "AG012"), "expected AG012 TP");
}

#[test]
fn ag012_tn_key_inequality_constraint_and_distinct_seeds_are_safe() {
    let src_constraint = r#"
use anchor_lang::prelude::*;

#[program]
pub mod ledger {
    use super::*;
    pub fn transfer(ctx: Context<Transfer>, amount: u64) -> Result<()> {
        ctx.accounts.from.balance = ctx.accounts.from.balance.checked_sub(amount).unwrap();
        ctx.accounts.to.balance = ctx.accounts.to.balance.checked_add(amount).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Transfer<'info> {
    #[account(mut, has_one = authority)]
    pub from: Account<'info, Ledger>,
    #[account(mut, constraint = from.key() != to.key() @ Err::DuplicateAccount)]
    pub to: Account<'info, Ledger>,
    pub authority: Signer<'info>,
}
"#;
    assert!(
        !has_rule(src_constraint, "AG012"),
        "unexpected AG012 FP with != constraint"
    );

    let src_seeds = r#"
use anchor_lang::prelude::*;

#[program]
pub mod ledger {
    use super::*;
    pub fn settle(ctx: Context<Settle>) -> Result<()> {
        ctx.accounts.primary.balance = ctx.accounts.primary.balance.checked_add(1).unwrap();
        ctx.accounts.reserve.balance = ctx.accounts.reserve.balance.checked_add(1).unwrap();
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Settle<'info> {
    #[account(mut, seeds = [b"primary", authority.key().as_ref()], bump)]
    pub primary: Account<'info, Ledger>,
    #[account(mut, seeds = [b"reserve", authority.key().as_ref()], bump)]
    pub reserve: Account<'info, Ledger>,
    pub authority: Signer<'info>,
}
"#;
    assert!(
        !has_rule(src_seeds, "AG012"),
        "unexpected AG012 FP with distinct PDA seeds"
    );
}

// ============================================================================
// Built-in Samples, SARIF 2.1.0 Schema, Text Formatter & Directory Scan Tests
// ============================================================================

#[test]
fn builtin_samples_trigger_targeted_rules_and_patches_scan_clean() {
    assert_eq!(all_samples().len(), 4);
    let mut covered_rules = std::collections::HashSet::new();
    for sample in all_samples() {
        let vuln_report = scan_source(sample.source, sample.file_name);
        assert!(
            vuln_report.parse_errors.is_empty(),
            "parse errors in sample {}: {:?}",
            sample.id,
            vuln_report.parse_errors
        );
        for expected in sample.rules_targeted {
            covered_rules.insert(*expected);
            assert!(
                vuln_report.findings.iter().any(|f| f.rule_id == *expected),
                "sample {} expected rule {}, found {:?}",
                sample.id,
                expected,
                vuln_report
                    .findings
                    .iter()
                    .map(|f| &f.rule_id)
                    .collect::<Vec<_>>()
            );
        }

        let safe_report = scan_source(sample.patched_source, sample.file_name);
        assert!(
            safe_report.parse_errors.is_empty(),
            "parse errors in patched sample {}: {:?}",
            sample.id,
            safe_report.parse_errors
        );
        assert!(
            safe_report.findings.is_empty(),
            "patched sample {} should have 0 findings, got {:?}",
            sample.id,
            safe_report.findings
        );
    }
    assert_eq!(
        covered_rules.len(),
        12,
        "built-in samples should cover all 12 rules AG001-AG012"
    );
}

#[test]
fn sarif_2_1_0_schema_structure_is_valid() {
    let sample = &all_samples()[0];
    let report = scan_source(sample.source, sample.file_name);
    let sarif = to_sarif(&report);

    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    let runs = sarif["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let driver = &runs[0]["tool"]["driver"];
    assert_eq!(driver["name"], "AnchorGuard");
    assert_eq!(driver["rules"].as_array().unwrap().len(), 12);

    let results = runs[0]["results"].as_array().expect("results array");
    assert_eq!(results.len(), report.findings.len());
    for res in results {
        assert!(res["ruleId"].as_str().unwrap().starts_with("AG0"));
        let loc = &res["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], sample.file_name);
        assert!(loc["region"]["startLine"].as_u64().unwrap() >= 1);
        assert!(loc["region"]["startColumn"].as_u64().unwrap() >= 1);
    }
}

#[test]
fn text_report_and_threshold_checks_work() {
    let sample = &all_samples()[0];
    let report = scan_source(sample.source, sample.file_name);
    assert!(report.has_at_least(Severity::Critical));
    assert!(report.has_at_least(Severity::High));
    let text = format_text_report(&report);
    assert!(text.contains("AnchorGuard"));
    assert!(text.contains("AG001"));
    assert!(text.contains(sample.file_name));
}

#[test]
fn scan_path_handles_missing_and_temp_dir() {
    assert!(scan_path(std::path::Path::new("/nonexistent/path/anchorguard_test")).is_err());

    let dir = std::env::temp_dir().join(format!("anchorguard-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join("prog.rs");
    std::fs::write(&file, all_samples()[2].source).unwrap();

    let report = scan_path(&dir).expect("scan_path dir");
    assert_eq!(report.files_scanned, 1);
    assert!(report.findings.iter().any(|f| f.rule_id == "AG010"));

    let _ = std::fs::remove_dir_all(&dir);
}
