import Std

/- Version 0.2 candidate additions. Generic mathematics only; no business policy. -/
theorem quotient_product_bounded (amount unit : Nat) : amount / unit * unit ≤ amount := by
  calc
    amount / unit * unit = unit * (amount / unit) := Nat.mul_comm _ _
    _ ≤ amount % unit + unit * (amount / unit) := Nat.le_add_left _ _
    _ = amount := Nat.mod_add_div amount unit

def floorShares (products : List Nat) (denominator : Nat) : Nat :=
  (products.map (fun p => p / denominator)).sum

theorem floor_shares_product_bound (products : List Nat) (denominator : Nat) :
    floorShares products denominator * denominator ≤ products.sum := by
  induction products with
  | nil => simp [floorShares]
  | cons p ps ih =>
    simp only [floorShares, List.map_cons, List.sum_cons, Nat.add_mul] at *
    exact Nat.add_le_add (quotient_product_bounded p denominator) ih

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
  have productBound := quotient_product_bounded (received * rate) denominator
  have rateBound := Nat.mul_le_mul_left received within
  have shareBound : received * rate / denominator ≤ received := by
    by_cases h : received * rate / denominator ≤ received
    · exact h
    · have greater := Nat.lt_of_not_ge h
      have contradiction := Nat.mul_lt_mul_of_pos_right greater positive
      exact (Nat.not_lt_of_ge (Nat.le_trans productBound rateBound) contradiction).elim
  exact Nat.add_sub_of_le shareBound


-- Shared false-statement control, unrelated to any application approval.
theorem unbounded_allocation_counterexample : ¬ (11 : Nat) ≤ 10 := by decide
