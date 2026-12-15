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

/- Version 0.2 candidate additions. Generic mathematics only; no business policy. -/
def floorShares (products : List Nat) (denominator : Nat) : Nat :=
  (products.map (fun p => p / denominator)).sum

theorem floor_shares_product_bound (products : List Nat) (denominator : Nat) :
    floorShares products denominator * denominator ≤ products.sum := by
  induction products with
  | nil => simp [floorShares]
  | cons p ps ih =>
    simp only [floorShares, List.map_cons, List.sum_cons, Nat.add_mul] at *
    exact Nat.add_le_add (Nat.div_mul_le_self p denominator) ih

theorem weighted_products_sum (weights : List Nat) (total : Nat) :
    (weights.map (fun w => total * w)).sum = total * weights.sum := by
  induction weights with
  | nil => simp
  | cons w ws ih => simp [ih, Nat.mul_add]

theorem proportional_floor_sum_bounded (weights : List Nat) (total : Nat)
    (positive : 0 < weights.sum) :
    floorShares (weights.map (fun w => total * w)) weights.sum ≤ total := by
  have bound := floor_shares_product_bound (weights.map (fun w => total * w)) weights.sum
  rw [weighted_products_sum] at bound
  by_cases h : floorShares (weights.map (fun w => total * w)) weights.sum ≤ total
  · exact h
  · have greater := Nat.lt_of_not_ge h
    have contradiction := Nat.mul_lt_mul_of_pos_right greater positive
    exact (Nat.not_lt_of_ge bound contradiction).elim

-- The implementation must award exactly this many single-unit remainder bonuses.
-- Ordering ties by recipient identity affects fairness/determinism, not conservation.
theorem proportional_remainder_conservation (weights : List Nat) (total : Nat)
    (positive : 0 < weights.sum) :
    let assigned := floorShares (weights.map (fun w => total * w)) weights.sum
    assigned + (total - assigned) = total := by
  exact Nat.add_sub_of_le (proportional_floor_sum_bounded weights total positive)

def invoiceRound (amount unit : Nat) : Nat :=
  (amount / unit + if amount % unit = 0 then 0 else 1) * unit

theorem invoice_rounding_bounds (amount unit : Nat) (positive : 0 < unit) :
    amount ≤ invoiceRound amount unit ∧ invoiceRound amount unit - amount < unit := by
  have division := Nat.mod_add_div amount unit
  rw [Nat.mul_comm unit (amount / unit)] at division
  have remainder := Nat.mod_lt amount positive
  unfold invoiceRound
  split
  next exact =>
    simp only [exact, Nat.zero_add] at division
    simp only [Nat.add_zero, division, Nat.sub_self]
    exact ⟨Nat.le_refl amount, positive⟩
  next inexact =>
    simp only [Nat.add_mul, Nat.one_mul]
    have decomposition : amount / unit * unit + amount % unit = amount := by
      simpa only [Nat.add_comm] using division
    constructor
    · calc
        amount = amount / unit * unit + amount % unit := decomposition.symm
        _ ≤ amount / unit * unit + unit := Nat.add_le_add_left (Nat.le_of_lt remainder) _
    · calc
        (amount / unit * unit + unit) - amount =
            (amount / unit * unit + unit) - (amount / unit * unit + amount % unit) :=
          congrArg (fun n => (amount / unit * unit + unit) - n) decomposition.symm
        _ = unit - amount % unit := Nat.add_sub_add_left _ _ _
        _ < unit := Nat.sub_lt positive (Nat.pos_of_ne_zero inexact)

-- Every category is retained independently; tax values must already have evidence
-- and policy authority. This theorem does not select or approve a tax rate.
theorem whole_invoice_conservation (net tax : List Nat) (unit : Nat)
    (positive : 0 < unit) :
    let subtotal := net.sum + tax.sum
    let payable := invoiceRound subtotal unit
    payable = net.sum + tax.sum + (payable - subtotal) ∧ payable - subtotal < unit := by
  dsimp
  have bounds := invoice_rounding_bounds (net.sum + tax.sum) unit positive
  constructor
  · exact (Nat.add_sub_of_le bounds.1).symm
  · exact bounds.2

theorem commission_conservation (received rate denominator : Nat)
    (positive : 0 < denominator) (within : rate ≤ denominator) :
    let commission := received * rate / denominator
    commission + (received - commission) = received := by
  dsimp
  have productBound := Nat.div_mul_le_self (received * rate) denominator
  have rateBound := Nat.mul_le_mul_left received within
  have shareBound : received * rate / denominator ≤ received := by
    by_cases h : received * rate / denominator ≤ received
    · exact h
    · have greater := Nat.lt_of_not_ge h
      have contradiction := Nat.mul_lt_mul_of_pos_right greater positive
      exact (Nat.not_lt_of_ge (Nat.le_trans productBound rateBound) contradiction).elim
  exact Nat.add_sub_of_le shareBound

-- Conservation alone is insufficient: applying all received funds can exceed debt.
theorem unbounded_allocation_counterexample : ¬ (11 : Nat) ≤ 10 := by decide
