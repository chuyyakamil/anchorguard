use crate::model::SampleProgram;

pub const SAMPLES: &[SampleProgram] = &[
    SampleProgram {
        id: "vault-cpi",
        name: "Vault CPI & Authority Bug",
        subtitle: "Missing Signer, arbitrary CPI program ID, stale post-CPI balance read, and unchecked arithmetic",
        file_name: "programs/vault/src/lib.rs",
        rules_targeted: &["AG001", "AG003", "AG004", "AG007", "AG008"],
        source: r#"use anchor_lang::prelude::*;
use anchor_spl::token::{self, TokenAccount, Transfer};

declare_id!("Vau1t11111111111111111111111111111111111111");

#[program]
pub mod vault_protocol {
    use super::*;

    pub fn withdraw_rewards(ctx: Context<WithdrawRewards>, amount: u64, fee_bps: u64) -> Result<()> {
        let fee = (amount * fee_bps) / 10_000;
        let net_amount = amount - fee;

        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_token.to_account_info(),
            to: ctx.accounts.user_token.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
        );
        token::transfer(cpi_ctx, net_amount)?;

        // BUG: Reading vault_token.amount without calling reload()? returns stale pre-CPI state!
        let remaining_balance = ctx.accounts.vault_token.amount;
        ctx.accounts.vault.last_observed_balance = remaining_balance;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct WithdrawRewards<'info> {
    #[account(mut)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: Account<'info, TokenAccount>,
    pub authority: AccountInfo<'info>,
    pub token_program: AccountInfo<'info>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub last_observed_balance: u64,
}
"#,
        patched_source: r#"use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("Vau1t11111111111111111111111111111111111111");

#[program]
pub mod vault_protocol {
    use super::*;

    pub fn withdraw_rewards(ctx: Context<WithdrawRewards>, amount: u64, fee_bps: u64) -> Result<()> {
        let fee = amount
            .checked_mul(fee_bps)
            .ok_or(VaultError::MathOverflow)?
            .checked_div(10_000)
            .ok_or(VaultError::MathOverflow)?;
        let net_amount = amount.checked_sub(fee).ok_or(VaultError::MathOverflow)?;

        let cpi_accounts = Transfer {
            from: ctx.accounts.vault_token.to_account_info(),
            to: ctx.accounts.user_token.to_account_info(),
            authority: ctx.accounts.authority.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
        );
        token::transfer(cpi_ctx, net_amount)?;

        ctx.accounts.vault_token.reload()?;
        let remaining_balance = ctx.accounts.vault_token.amount;
        ctx.accounts.vault.last_observed_balance = remaining_balance;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct WithdrawRewards<'info> {
    #[account(mut, has_one = authority)]
    pub vault: Account<'info, VaultState>,
    #[account(mut)]
    pub vault_token: Account<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: Account<'info, TokenAccount>,
    pub authority: Signer<'info>,
    pub token_program: Program<'info, Token>,
}

#[account]
pub struct VaultState {
    pub authority: Pubkey,
    pub last_observed_balance: u64,
}

#[error_code]
pub enum VaultError {
    #[msg("Arithmetic overflow")]
    MathOverflow,
}
"#,
    },
    SampleProgram {
        id: "remaining-accounts",
        name: "Unvalidated Remaining Accounts & Revival",
        subtitle: "Remaining accounts injection, unguarded init_if_needed, and manual account close revival",
        file_name: "programs/distributor/src/lib.rs",
        rules_targeted: &["AG002", "AG005", "AG006", "AG009"],
        source: r#"use anchor_lang::prelude::*;

declare_id!("Dist111111111111111111111111111111111111111");

#[program]
pub mod reward_distributor {
    use super::*;

    pub fn batch_credit(ctx: Context<BatchCredit>, reward_lamports: u64) -> Result<()> {
        for acc in ctx.remaining_accounts.iter() {
            let mut data = acc.try_borrow_mut_data()?;
            data[0] = reward_lamports.to_le_bytes()[0];
        }
        Ok(())
    }

    pub fn force_close(ctx: Context<ForceClose>) -> Result<()> {
        let lamports = ctx.accounts.pool.to_account_info().lamports();
        **ctx.accounts.destination.try_borrow_mut_lamports()? = ctx
            .accounts
            .destination
            .lamports()
            .checked_add(lamports)
            .ok_or(DistError::MathOverflow)?;
        **ctx.accounts.pool.to_account_info().try_borrow_mut_lamports()? = 0;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct BatchCredit<'info> {
    #[account(init_if_needed, payer = admin, space = 8 + 64)]
    pub pool: Account<'info, PoolState>,
    pub oracle_config: UncheckedAccount<'info>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ForceClose<'info> {
    #[account(mut, has_one = admin)]
    pub pool: Account<'info, PoolState>,
    pub admin: Signer<'info>,
    /// CHECK: Destination receives reclaimed rent lamports.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}

#[account]
pub struct PoolState {
    pub admin: Pubkey,
    pub total_distributed: u64,
}

#[error_code]
pub enum DistError {
    #[msg("Math overflow")]
    MathOverflow,
}
"#,
        patched_source: r#"use anchor_lang::prelude::*;

declare_id!("Dist111111111111111111111111111111111111111");

// Placeholder. Use the program ID of your oracle.
pub const ORACLE_PROGRAM_ID: Pubkey = pubkey!("7agCjD9to2f1NGvpGRHGq19H5LM8GDm23sn3xtpXeDYN");

#[program]
pub mod reward_distributor {
    use super::*;

    pub fn batch_credit<'info>(
        ctx: Context<'_, '_, 'info, 'info, BatchCredit<'info>>,
        reward_lamports: u64,
    ) -> Result<()> {
        let mut seen: Vec<Pubkey> = Vec::new();
        for acc in ctx.remaining_accounts.iter() {
            // Checks the owner and the discriminator.
            let mut recipient: Account<RecipientState> = Account::try_from(acc)?;
            let (expected_pda, _) = Pubkey::find_program_address(
                &[b"recipient", recipient.wallet.as_ref()],
                ctx.program_id,
            );
            require_keys_eq!(acc.key(), expected_pda, DistError::InvalidPda);
            require!(!seen.contains(acc.key), DistError::DuplicateRecipient);
            seen.push(acc.key());
            recipient.pending = recipient
                .pending
                .checked_add(reward_lamports)
                .ok_or(DistError::MathOverflow)?;
            recipient.exit(ctx.program_id)?;
        }
        Ok(())
    }

    pub fn force_close(_ctx: Context<ForceClose>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct BatchCredit<'info> {
    #[account(init, payer = admin, space = 8 + 64, seeds = [b"pool", admin.key().as_ref()], bump)]
    pub pool: Account<'info, PoolState>,
    /// CHECK: Verified oracle owner constraint enforced by Anchor.
    #[account(owner = ORACLE_PROGRAM_ID)]
    pub oracle_config: UncheckedAccount<'info>,
    #[account(mut)]
    pub admin: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ForceClose<'info> {
    #[account(mut, has_one = admin, close = destination)]
    pub pool: Account<'info, PoolState>,
    pub admin: Signer<'info>,
    /// CHECK: Destination receives reclaimed rent lamports via Anchor close.
    #[account(mut)]
    pub destination: AccountInfo<'info>,
}

#[account]
pub struct PoolState {
    pub admin: Pubkey,
    pub total_distributed: u64,
}

#[account]
pub struct RecipientState {
    pub wallet: Pubkey,
    pub pending: u64,
}

#[error_code]
pub enum DistError {
    #[msg("Math overflow")]
    MathOverflow,
    #[msg("Recipient listed twice")]
    DuplicateRecipient,
    #[msg("Invalid PDA")]
    InvalidPda,
}
"#,
    },
    SampleProgram {
        id: "token2022-fee",
        name: "Token-2022 Transfer Fee & Unchecked Transfer",
        subtitle: "Token-2022 fee-on-transfer accounting insolvency and legacy unchecked transfer on TokenInterface",
        file_name: "programs/t22-vault/src/lib.rs",
        rules_targeted: &["AG010"],
        source: r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

declare_id!("T22Vau1t11111111111111111111111111111111111");

#[program]
pub mod token2022_vault {
    use super::*;

    pub fn deposit_tokens(ctx: Context<DepositTokens>, amount: u64) -> Result<()> {
        let cpi_accounts = TransferChecked {
            from: ctx.accounts.user_token.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.vault_token.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
        );
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;

        // BUG: Token-2022 transfer fee deducts a fee on transfer; crediting nominal `amount`
        // over-credits the depositor and makes the vault insolvent!
        ctx.accounts.vault.total_deposited = ctx
            .accounts
            .vault
            .total_deposited
            .checked_add(amount)
            .ok_or(T22Error::MathOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct DepositTokens<'info> {
    #[account(mut, has_one = mint)]
    pub vault: Account<'info, T22Vault>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub vault_token: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: InterfaceAccount<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[account]
pub struct T22Vault {
    pub mint: Pubkey,
    pub total_deposited: u64,
}

#[error_code]
pub enum T22Error {
    #[msg("Math overflow")]
    MathOverflow,
}
"#,
        patched_source: r#"use anchor_lang::prelude::*;
use anchor_spl::token_interface::{self, Mint, TokenAccount, TokenInterface, TransferChecked};

declare_id!("T22Vau1t11111111111111111111111111111111111");

#[program]
pub mod token2022_vault {
    use super::*;

    pub fn deposit_tokens(ctx: Context<DepositTokens>, amount: u64) -> Result<()> {
        let balance_before = ctx.accounts.vault_token.amount;
        let cpi_accounts = TransferChecked {
            from: ctx.accounts.user_token.to_account_info(),
            mint: ctx.accounts.mint.to_account_info(),
            to: ctx.accounts.vault_token.to_account_info(),
            authority: ctx.accounts.user.to_account_info(),
        };
        let cpi_ctx = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            cpi_accounts,
        );
        token_interface::transfer_checked(cpi_ctx, amount, ctx.accounts.mint.decimals)?;

        ctx.accounts.vault_token.reload()?;
        let received = ctx
            .accounts
            .vault_token
            .amount
            .checked_sub(balance_before)
            .ok_or(T22Error::MathOverflow)?;
        ctx.accounts.vault.total_deposited = ctx
            .accounts
            .vault
            .total_deposited
            .checked_add(received)
            .ok_or(T22Error::MathOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct DepositTokens<'info> {
    #[account(mut, has_one = mint)]
    pub vault: Account<'info, T22Vault>,
    pub mint: InterfaceAccount<'info, Mint>,
    #[account(mut)]
    pub vault_token: InterfaceAccount<'info, TokenAccount>,
    #[account(mut)]
    pub user_token: InterfaceAccount<'info, TokenAccount>,
    pub user: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

#[account]
pub struct T22Vault {
    pub mint: Pubkey,
    pub total_deposited: u64,
}

#[error_code]
pub enum T22Error {
    #[msg("Math overflow")]
    MathOverflow,
}
"#,
    },
    SampleProgram {
        id: "realloc-alias",
        name: "Unsafe Realloc & Duplicate Mutable Accounts",
        subtitle: "Unbounded realloc with realloc::zero = false and duplicate mutable Anchor state aliasing",
        file_name: "programs/ledger/src/lib.rs",
        rules_targeted: &["AG011", "AG012"],
        source: r#"use anchor_lang::prelude::*;

declare_id!("Ledg111111111111111111111111111111111111111");

#[program]
pub mod ledger_protocol {
    use super::*;

    pub fn resize_note(ctx: Context<ResizeNote>, new_len: usize) -> Result<()> {
        ctx.accounts.note.body_len = new_len;
        Ok(())
    }

    pub fn transfer_credits(ctx: Context<TransferCredits>, amount: u64) -> Result<()> {
        let from = &mut ctx.accounts.from_ledger;
        let to = &mut ctx.accounts.to_ledger;
        from.credits = from
            .credits
            .checked_sub(amount)
            .ok_or(LedgerError::InsufficientCredits)?;
        to.credits = to
            .credits
            .checked_add(amount)
            .ok_or(LedgerError::MathOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(new_len: usize)]
pub struct ResizeNote<'info> {
    #[account(mut, has_one = authority, realloc = 8 + 40 + new_len, realloc::zero = false)]
    pub note: Account<'info, NoteAccount>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferCredits<'info> {
    #[account(mut, has_one = authority)]
    pub from_ledger: Account<'info, UserLedger>,
    #[account(mut, constraint = to_ledger.is_active)]
    pub to_ledger: Account<'info, UserLedger>,
    pub authority: Signer<'info>,
}

#[account]
pub struct NoteAccount {
    pub authority: Pubkey,
    pub body_len: usize,
}

#[account]
pub struct UserLedger {
    pub authority: Pubkey,
    pub credits: u64,
    pub is_active: bool,
}

#[error_code]
pub enum LedgerError {
    #[msg("Insufficient credits")]
    InsufficientCredits,
    #[msg("Math overflow")]
    MathOverflow,
}
"#,
        patched_source: r#"use anchor_lang::prelude::*;

declare_id!("Ledg111111111111111111111111111111111111111");

pub const MAX_NOTE_LEN: usize = 2048;

#[program]
pub mod ledger_protocol {
    use super::*;

    pub fn resize_note(ctx: Context<ResizeNote>, new_len: usize) -> Result<()> {
        require!(new_len <= MAX_NOTE_LEN, LedgerError::NoteTooLarge);
        ctx.accounts.note.body_len = new_len;
        Ok(())
    }

    pub fn transfer_credits(ctx: Context<TransferCredits>, amount: u64) -> Result<()> {
        let from = &mut ctx.accounts.from_ledger;
        let to = &mut ctx.accounts.to_ledger;
        from.credits = from
            .credits
            .checked_sub(amount)
            .ok_or(LedgerError::InsufficientCredits)?;
        to.credits = to
            .credits
            .checked_add(amount)
            .ok_or(LedgerError::MathOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(new_len: usize)]
pub struct ResizeNote<'info> {
    #[account(
        mut,
        has_one = authority,
        realloc = 8 + 40 + new_len,
        realloc::payer = authority,
        realloc::zero = true
    )]
    pub note: Account<'info, NoteAccount>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct TransferCredits<'info> {
    #[account(mut, has_one = authority)]
    pub from_ledger: Account<'info, UserLedger>,
    #[account(
        mut,
        constraint = to_ledger.is_active,
        constraint = from_ledger.key() != to_ledger.key() @ LedgerError::DuplicateAccount
    )]
    pub to_ledger: Account<'info, UserLedger>,
    pub authority: Signer<'info>,
}

#[account]
pub struct NoteAccount {
    pub authority: Pubkey,
    pub body_len: usize,
}

#[account]
pub struct UserLedger {
    pub authority: Pubkey,
    pub credits: u64,
    pub is_active: bool,
}

#[error_code]
pub enum LedgerError {
    #[msg("Insufficient credits")]
    InsufficientCredits,
    #[msg("Math overflow")]
    MathOverflow,
    #[msg("Note exceeds maximum permitted length")]
    NoteTooLarge,
    #[msg("Source and destination ledger accounts must differ")]
    DuplicateAccount,
}
"#,
    },
];

pub fn all_samples() -> &'static [SampleProgram] {
    SAMPLES
}

pub fn find_sample(id: &str) -> Option<&'static SampleProgram> {
    let needle = id.trim();
    SAMPLES.iter().find(|s| s.id.eq_ignore_ascii_case(needle))
}
