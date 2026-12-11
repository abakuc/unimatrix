//! Independently authored research example, not a production ledger.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amount(u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferError {
    InsufficientFunds,
    CreditOverflow,
}

impl Balance {
    pub fn new(value: u64) -> Self {
        Self(value)
    }
    pub fn value(self) -> u64 {
        self.0
    }
}
impl Amount {
    pub fn new(value: u64) -> Self {
        Self(value)
    }
}

pub fn transfer(
    debit: Balance,
    credit: Balance,
    amount: Amount,
) -> Result<(Balance, Balance), TransferError> {
    let new_debit = match debit.0.checked_sub(amount.0) {
        Some(value) => value,
        None => return Err(TransferError::InsufficientFunds),
    };
    let new_credit = match credit.0.checked_add(amount.0) {
        Some(value) => value,
        None => return Err(TransferError::CreditOverflow),
    };
    Ok((Balance(new_debit), Balance(new_credit)))
}
