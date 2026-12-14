import Std

-- MIT, Abakuc. Abstract snapshots; not a proof of a browser or Go program.
structure Snapshot (α : Type) where
  version : Nat
  payload : α

def applySnapshot {α : Type} (view incoming : Snapshot α) : Snapshot α :=
  if view.version ≤ incoming.version then incoming else view

def replaySnapshots {α : Type} (view : Snapshot α) : List (Snapshot α) → Snapshot α
  | [] => view
  | incoming :: rest => replaySnapshots (applySnapshot view incoming) rest

theorem apply_monotone {α : Type} (view incoming : Snapshot α) :
    view.version ≤ (applySnapshot view incoming).version := by
  unfold applySnapshot
  split
  · assumption
  · exact Nat.le_refl _

theorem replay_monotone {α : Type} (view : Snapshot α) (events : List (Snapshot α)) :
    view.version ≤ (replaySnapshots view events).version := by
  induction events generalizing view with
  | nil => exact Nat.le_refl _
  | cons incoming rest ih =>
    exact Nat.le_trans (apply_monotone view incoming) (ih (applySnapshot view incoming))

theorem current_stable {α : Type} (current incoming : Snapshot α)
    (bounded : incoming.version ≤ current.version)
    (consistent : incoming.version = current.version → incoming = current) :
    applySnapshot current incoming = current := by
  unfold applySnapshot
  split
  · rename_i accepted
    exact consistent (Nat.le_antisymm bounded accepted)
  · rfl

theorem replay_current {α : Type} (current : Snapshot α) (events : List (Snapshot α)) :
    (∀ incoming ∈ events, incoming.version ≤ current.version ∧
      (incoming.version = current.version → incoming = current)) →
    replaySnapshots current events = current := by
  induction events with
  | nil => intro _; rfl
  | cons incoming rest ih =>
    intro compatible
    have facts := compatible incoming (List.Mem.head rest)
    change replaySnapshots (applySnapshot current incoming) rest = current
    rw [current_stable current incoming facts.1 facts.2]
    apply ih
    intro event member
    exact compatible event (List.Mem.tail incoming member)

-- Concrete counterexamples make the omitted assumptions observable.
theorem dropped_final_counterexample :
    replaySnapshots ({version := 0, payload := 0} : Snapshot Nat) [] ≠
      ({version := 1, payload := 1} : Snapshot Nat) := by
  intro equal
  have impossible := congrArg Snapshot.version equal
  exact Nat.noConfusion impossible

theorem equal_version_conflict_counterexample :
    applySnapshot ({version := 1, payload := 0} : Snapshot Nat)
      {version := 1, payload := 1} ≠ {version := 1, payload := 0} := by
  intro equal
  have impossible := congrArg Snapshot.payload equal
  exact Nat.noConfusion impossible

theorem future_version_counterexample :
    applySnapshot ({version := 1, payload := 1} : Snapshot Nat)
      {version := 2, payload := 2} ≠ {version := 1, payload := 1} := by
  intro equal
  have impossible := congrArg Snapshot.version equal
  exact Nat.noConfusion (Nat.succ.inj impossible)

-- A final snapshot is actually delivered; all following messages are compatible.
-- This finite-trace result assumes delivery, it does not prove network fairness.
theorem rehydration_converges {α : Type} (view current : Snapshot α)
    (events : List (Snapshot α)) (not_ahead : view.version ≤ current.version)
    (compatible : ∀ incoming ∈ events, incoming.version ≤ current.version ∧
      (incoming.version = current.version → incoming = current)) :
    replaySnapshots (applySnapshot view current) events = current := by
  have hydrated : applySnapshot view current = current := by
    exact if_pos not_ahead
  rw [hydrated]
  exact replay_current current events compatible
