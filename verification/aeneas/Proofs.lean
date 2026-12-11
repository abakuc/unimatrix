import Ledger
open Aeneas Aeneas.Std
open unimatrix_ledger_pilot
set_option pp.width 1000

-- This theorem concerns the generated function, not a manually rewritten model.
theorem transfer_conserves
    (debit credit amount newDebit newCredit : Aeneas.Std.U64)
    (accepted : transfer debit credit amount =
      .ok (.Ok (newDebit, newCredit))) :
    newDebit.val + newCredit.val = debit.val + credit.val := by
  have hs := U64.checked_sub_bv_spec debit amount
  have ha := U64.checked_add_bv_spec credit amount
  cases hsub : U64.checked_sub debit amount <;>
    cases hadd : U64.checked_add credit amount <;>
    simp_all [transfer, lift] <;> omega

-- Error results are distinguished from accepted transfers.
theorem insufficient_funds_rejected
    (debit credit amount : Aeneas.Std.U64)
    (insufficient : debit.val < amount.val) :
    transfer debit credit amount = .ok (.Err .InsufficientFunds) := by
  have hs := U64.checked_sub_bv_spec debit amount
  cases hsub : U64.checked_sub debit amount <;>
    simp_all [transfer, lift] <;> omega

#print axioms transfer_conserves
#print axioms insufficient_funds_rejected
