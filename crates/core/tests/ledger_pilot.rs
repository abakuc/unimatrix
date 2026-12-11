// Exercise the same source extracted by Charon; no copied implementation.
#[path = "../../../verification/aeneas/pilot/src/lib.rs"]
mod ledger;
use ledger::{Amount, Balance, TransferError, transfer};
use proptest::prelude::*;

proptest! {
    #[test]
    fn bounded_transfer_matches_integer_contract(debit: u64, credit: u64, amount: u64) {
        let debit_balance = Balance::new(debit);
        let credit_balance = Balance::new(credit);
        let actual = transfer(debit_balance, credit_balance, Amount::new(amount));
        if amount > debit {
            prop_assert_eq!(actual, Err(TransferError::InsufficientFunds));
        } else if u128::from(credit) + u128::from(amount) > u128::from(u64::MAX) {
            prop_assert_eq!(actual, Err(TransferError::CreditOverflow));
        } else {
            let (new_debit, new_credit) = actual.unwrap();
            prop_assert_eq!(u128::from(new_debit.value()) + u128::from(new_credit.value()), u128::from(debit) + u128::from(credit));
            prop_assert_eq!(new_debit.value(), debit - amount);
            prop_assert_eq!(new_credit.value(), credit + amount);
        }
        prop_assert_eq!(debit_balance.value(), debit);
        prop_assert_eq!(credit_balance.value(), credit);
    }
}
#[test]
fn boundary_and_zero_transfers() {
    for (debit, credit) in [(0, 0), (0, u64::MAX), (u64::MAX, 0), (u64::MAX, u64::MAX)] {
        assert_eq!(
            transfer(Balance::new(debit), Balance::new(credit), Amount::new(0)),
            Ok((Balance::new(debit), Balance::new(credit)))
        );
    }
    assert_eq!(
        transfer(Balance::new(0), Balance::new(0), Amount::new(1)),
        Err(TransferError::InsufficientFunds)
    );
    assert_eq!(
        transfer(Balance::new(1), Balance::new(u64::MAX), Amount::new(1)),
        Err(TransferError::CreditOverflow)
    );
    assert_eq!(
        transfer(
            Balance::new(u64::MAX),
            Balance::new(0),
            Amount::new(u64::MAX)
        ),
        Ok((Balance::new(0), Balance::new(u64::MAX)))
    );
}
