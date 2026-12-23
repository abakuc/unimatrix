import Std

-- MIT, Abakuc. Abstract serial history for one log. No digest or signature theorem.
namespace Unimatrix.Feed

-- Natural numbers stand for distinct canonical package identities. The partial
-- map is a view of the log. No stored index is assumed trustworthy.
structure History where
  count : Nat
  slot : Nat → Option Nat

def emptyHistory : History := ⟨0, fun _ => none⟩

structure Valid (s : History) : Prop where
  bounded : s.count ≤ 128
  inside : ∀ k i, s.slot k = some i → i < s.count
  unique : ∀ a b i, s.slot a = some i → s.slot b = some i → a = b
  full : ∀ i, i < s.count → ∃ k, s.slot k = some i

def Extends (s t : History) : Prop :=
  s.count ≤ t.count ∧ ∀ k i, s.slot k = some i → t.slot k = some i

-- Commit one fresh, admitted request at the serialization point. All
-- preconditions other than freshness and capacity belong to the host.
private def grow (s : History) (k : Nat) : History :=
  ⟨s.count + 1, fun x => if x = k then some s.count else s.slot x⟩

def record (s : History) (k : Nat) : History :=
  if s.slot k = none ∧ s.count < 128 then grow s k else s

theorem empty_valid : Valid emptyHistory := by
  constructor
  · exact Nat.zero_le _
  · intro k i h
    cases h
  · intro a b i ha hb
    cases ha
  · intro i h
    exact False.elim (Nat.not_lt_zero i h)

theorem fresh_slot (s : History) (k : Nat) (fresh : s.slot k = none)
    (space : s.count < 128) :
    (record s k).slot k = some s.count ∧ (record s k).count = s.count + 1 := by
  unfold record
  have allowed : s.slot k = none ∧ s.count < 128 := ⟨fresh, space⟩
  rw [ite_eq_left allowed]
  simp [grow]

theorem duplicate (s : History) (k i : Nat) (seen : s.slot k = some i) :
    record s k = s := by
  simp [record, seen]

theorem saturated (s : History) (k : Nat) (limit : 128 ≤ s.count) :
    record s k = s := by
  unfold record
  exact ite_eq_right fun h => Nat.not_lt_of_ge limit h.2

theorem idempotent (s : History) (k : Nat) :
    record (record s k) k = record s k := by
  by_cases h : s.slot k = none ∧ s.count < 128
  · exact duplicate _ _ _ (fresh_slot s k h.1 h.2).1
  · have unchanged : record s k = s := ite_eq_right h
    rw [unchanged, unchanged]

private theorem preserve (s : History) (k : Nat) (fresh : s.slot k = none) :
    Extends s (grow s k) := by
  refine ⟨Nat.le_succ _, ?_⟩
  intro x i assigned
  have different : x ≠ k := by
    intro equal
    subst x
    rw [fresh] at assigned
    cases assigned
  simp [grow, different, assigned]

private theorem grow_valid {s : History} (valid : Valid s) (k : Nat)
    (fresh : s.slot k = none) (space : s.count < 128) : Valid (grow s k) := by
  constructor
  · exact space
  · intro x i h
    change (if x = k then some s.count else s.slot x) = some i at h
    change i < s.count + 1
    split at h
    · have eq := Option.some.inj h
      omega
    · exact Nat.lt_succ_of_lt (valid.inside x i h)
  · intro a b i ha hb
    change (if a = k then some s.count else s.slot a) = some i at ha
    change (if b = k then some s.count else s.slot b) = some i at hb
    by_cases first : a = k
    · rw [ite_eq_left first] at ha
      by_cases second : b = k
      · exact first.trans second.symm
      · rw [ite_eq_right second] at hb
        have bound := valid.inside b i hb
        have eq := Option.some.inj ha
        omega
    · rw [ite_eq_right first] at ha
      by_cases second : b = k
      · rw [ite_eq_left second] at hb
        have bound := valid.inside a i ha
        have eq := Option.some.inj hb
        omega
      · rw [ite_eq_right second] at hb
        exact valid.unique a b i ha hb
  · intro i lt
    change i < s.count + 1 at lt
    by_cases last : i = s.count
    · subst i
      exact ⟨k, by simp [grow]⟩
    · obtain ⟨x, assigned⟩ := valid.full i (by omega)
      exact ⟨x, (preserve s k fresh).2 x i assigned⟩

theorem step {s : History} (valid : Valid s) (k : Nat) :
    Valid (record s k) ∧ Extends s (record s k) := by
  unfold record
  split
  · rename_i h
    exact ⟨grow_valid valid k h.1 h.2, preserve s k h.1⟩
  · exact ⟨valid, Nat.le_refl _, fun _ _ h => h⟩

def replay (s : History) : List Nat → History
  | [] => s
  | k :: rest => replay (record s k) rest

theorem trace {s : History} (valid : Valid s) (events : List Nat) :
    Valid (replay s events) ∧ Extends s (replay s events) := by
  induction events generalizing s with
  | nil => exact ⟨valid, Nat.le_refl _, fun _ _ h => h⟩
  | cons k rest ih =>
    have first := step valid k
    have later := ih first.1
    exact ⟨later.1, Nat.le_trans first.2.1 later.2.1,
      fun x i old => later.2.2 x i (first.2.2 x i old)⟩

theorem retry_after_suffix {s : History} (valid : Valid s)
    (k i : Nat) (old : s.slot k = some i) (events : List Nat) :
    record (replay s events) k = replay s events := by
  exact duplicate _ _ i ((trace valid events).2.2 k i old)

-- Concrete checks include replay after another identity and the two possible
-- serial orders. A single ordered history does not force replicas to agree.
example : (replay emptyHistory [7, 9, 7]).slot 7 = some 0 := by decide
example : (replay emptyHistory [7, 9, 7]).count = 2 := by decide
example : (replay emptyHistory [9, 7, 7]).slot 7 = some 1 := by decide

end Unimatrix.Feed
