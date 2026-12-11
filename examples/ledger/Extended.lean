import Std

theorem transfer_preserves_balance (debit credit amount : Int) :
    (debit - amount) + (credit + amount) = debit + credit := by
  omega

theorem transfer_preserves_non_negative
    (balance amount : Int)
    (hAmount : 0 ≤ amount)
    (hFunds : amount ≤ balance) :
    0 ≤ balance - amount := by
  omega
