import Ledger

/- Generic natural-number allocation. No currency conversion, tax policy,
   machine-integer implementation, database or provider-truth claim. -/
structure ReceiptAllocation where
  applied : Nat
  credit : Nat
  remaining : Nat
  deriving DecidableEq

def allocateReceipt (received outstanding : Nat) : ReceiptAllocation :=
  let applied := min received outstanding
  ⟨applied, received - applied, outstanding - applied⟩

theorem receipt_preserves_funds (received outstanding : Nat) :
    (allocateReceipt received outstanding).applied +
      (allocateReceipt received outstanding).credit = received ∧
    (allocateReceipt received outstanding).applied +
      (allocateReceipt received outstanding).remaining = outstanding := by
  simp only [allocateReceipt]
  exact ⟨Nat.add_sub_of_le (Nat.min_le_left received outstanding),
    Nat.add_sub_of_le (Nat.min_le_right received outstanding)⟩

theorem receipt_never_overallocates (received outstanding : Nat) :
    (allocateReceipt received outstanding).applied ≤ received ∧
    (allocateReceipt received outstanding).applied ≤ outstanding := by
  exact ⟨Nat.min_le_left received outstanding, Nat.min_le_right received outstanding⟩

theorem receipt_after_payment_becomes_credit (received : Nat) :
    allocateReceipt received 0 = ⟨0, received, 0⟩ := by
  simp [allocateReceipt]

def reserveBudget (limit spent held requested : Nat) : Option Nat :=
  if spent + held + requested ≤ limit then some (held + requested) else none

theorem accepted_reservation_preserves_limit (limit spent held requested result : Nat)
    (accepted : reserveBudget limit spent held requested = some result) :
    result = held + requested ∧ spent + result ≤ limit := by
  unfold reserveBudget at accepted
  split at accepted
  next admissible =>
    simp only [Option.some.injEq] at accepted
    constructor
    · exact accepted.symm
    · rw [← accepted]
      simpa only [Nat.add_assoc] using admissible
  next => simp_all

theorem release_preserves_exposure (held released : Nat) (valid : released ≤ held) :
    held - released + released = held := by
  exact Nat.sub_add_cancel valid

-- Integer ledger conservation is reused from the existing public ledger source.
theorem receipt_transfer_preserves_balance (debit credit : Int) (received outstanding : Nat) :
    (debit - Int.ofNat (allocateReceipt received outstanding).applied) +
      (credit + Int.ofNat (allocateReceipt received outstanding).applied) = debit + credit := by
  exact transfer_preserves_balance debit credit (Int.ofNat (allocateReceipt received outstanding).applied)

-- Conservation alone is insufficient: applying all received funds can exceed debt.
theorem unbounded_allocation_counterexample : ¬ (11 : Nat) ≤ 10 := by decide
