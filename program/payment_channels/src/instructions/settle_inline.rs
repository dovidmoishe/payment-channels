use pinocchio::{
    AccountView, Address, ProgramResult,
    error::ProgramError,
    sysvars::{Sysvar, clock::Clock},
};

#[cfg(feature = "idl")]
use codama::CodamaType;

use crate::errors::PaymentChannelsError;
use crate::instructions::VoucherArgs;
use crate::instructions::helpers::voucher::verify_inline_voucher;
use crate::state::channel::{Channel, ChannelStatus};
use crate::state::{Transmutable, load};

/// Instruction discriminator byte for `settle_inline`.
pub const DISCRIMINATOR: u8 = 15;

/// Inline settlement payload: `voucher (50) || signature (64)` = 114 bytes.
///
/// The public key is NOT sent on the wire — verification runs directly against
/// [`Channel::authorized_signer`](crate::Channel::authorized_signer), which
/// removes the signer-mismatch surface and drops the Instructions sysvar and
/// Ed25519 precompile instruction entirely.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "idl", derive(CodamaType))]
pub struct SettleInlineArgs {
    pub voucher: VoucherArgs,
    pub signature: [u8; 64],
}

pub const SETTLE_INLINE_ARGS_SIZE: usize = core::mem::size_of::<SettleInlineArgs>();

const _: () = {
    assert!(SETTLE_INLINE_ARGS_SIZE == 50 + 64);
    assert!(core::mem::offset_of!(SettleInlineArgs, voucher) == 0);
    assert!(core::mem::offset_of!(SettleInlineArgs, signature) == 50);
};

unsafe impl Transmutable for SettleInlineArgs {
    const LEN: usize = SETTLE_INLINE_ARGS_SIZE;
}

impl SettleInlineArgs {
    pub fn load(data: &[u8]) -> Result<&Self, ProgramError> {
        // SAFETY: `SettleInlineArgs` is `repr(C)` over byte arrays only.
        unsafe { load::<Self>(data) }.map_err(|_| ProgramError::InvalidInstructionData)
    }
}

pub struct SettleInlineAccounts<'a> {
    /// [`settled`](crate::Channel::settled) is advanced in place.
    pub channel: &'a mut AccountView,
}

impl<'a> TryFrom<&'a mut [AccountView]> for SettleInlineAccounts<'a> {
    type Error = ProgramError;

    fn try_from(accounts: &'a mut [AccountView]) -> Result<Self, Self::Error> {
        let [channel] = accounts else {
            return Err(ProgramError::NotEnoughAccountKeys);
        };
        Ok(Self { channel })
    }
}

/// Permissionless crank (inline Ed25519 prototype, Issue #85): advances
/// [`Channel::settled`](crate::Channel::settled) in `OPEN` only by verifying
/// the voucher signature directly inside the program against
/// `channel.authorized_signer`.
///
/// Requires only 1 account (`channel`, writable) and no Ed25519 precompile ix.
pub fn process(
    _program_id: &Address,
    accounts: &mut [AccountView],
    args: &SettleInlineArgs,
) -> ProgramResult {
    let accs = SettleInlineAccounts::try_from(accounts)?;

    let channel_address = *accs.channel.address();
    let now = Clock::get()?.unix_timestamp;

    let mut ch = Channel::from_account_mut(accs.channel)?;

    if ch.status != ChannelStatus::Open as u8 {
        return Err(PaymentChannelsError::InvalidChannelStatus.into());
    }

    let new_watermark =
        verify_inline_voucher(&channel_address, &ch, &args.voucher, &args.signature, now)?;

    ch.set_settled(new_watermark);
    Ok(())
}
