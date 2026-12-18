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

end Latinum
