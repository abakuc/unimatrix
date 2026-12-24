import Finance

namespace Market

-- A payment is allowed only when the payer can cover all of it.
theorem move (payer recipient units : Nat) (fits : units ≤ payer) :
    (payer - units) + (recipient + units) = payer + recipient := by
  have h := release_preserves_exposure payer units fits
  omega

theorem bounded (payer recipient other units : Nat)
    (total : payer + recipient + other ≤ 4000000000)
    (fits : units ≤ payer) :
    payer - units + (recipient + units) + other ≤ 4000000000 := by
  rw [move payer recipient units fits]
  exact total

theorem issue : (4 : Nat) * (100 * 10^7) = 4000000000 := by decide
theorem purchase : (1000000000 : Nat) - 30 * 10^7 = 700000000 := by decide
theorem rent : (700000000 : Nat) - 5 * 10^7 = 650000000 := by decide
theorem gross_bound (n : Nat) (events : n ≤ 10004) :
    n * 1000000000 < 9223372036854775807 := by omega

end Market
