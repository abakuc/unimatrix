import Finance

namespace Latinum

-- A partial capture settles the captured amount and returns the remainder.
theorem partial_capture (free held capture : Nat) (fits : capture ≤ held) :
    free + (held - capture) + capture = free + held := by
  rw [Nat.add_assoc, release_preserves_exposure held capture fits]

-- After capture, distinct outstanding reservations must still fit.
theorem after_capture (limit spent other request total capture : Nat)
    (admitted : reserveBudget limit spent other request = some total)
    (fits : capture ≤ request) :
    spent + capture + other ≤ limit ∧ total - request = other := by
  obtain ⟨size, bound⟩ :=
    accepted_reservation_preserves_limit limit spent other request total admitted
  omega

example : 70 - 25 = (45 : Nat) ∧ 45 + 25 = (70 : Nat) := by decide
example : reserveBudget 12 0 0 12 = some 12 := by decide
example : reserveBudget 12 0 0 13 = none := by decide
example : ¬ ((70 : Nat) - 71 + 71 = 70) := by decide

-- One currency in integer units. A refund reduces only the beneficiary leg.
theorem residual_correction (beneficiary fee refund : Nat) (fits : refund ≤ beneficiary) :
    refund + ((beneficiary - refund) + fee) = beneficiary + fee ∧
    (beneficiary - refund) + fee ≤ beneficiary + fee := by
  omega

-- Refunding twice or returning the original gross would over-credit escrow.
theorem full_after_refund_exceeds_gross (gross refund : Nat) (positive : 0 < refund) :
    gross < refund + gross := by
  omega

-- The EUR split purchase, partial refund and residual correction in ledger 202.
example : (1000 : Nat) + (97999000 + 2000000) = 100000000 := by decide
example : (1000 : Nat) + (98000000 + 2000000) ≠ 100000000 := by decide

end Latinum
