/-
CIRISLock: a part alone says nothing.

This file proves the first constraint of README.md in the form the lock uses.
Shares live in any finite commutative group `G` (bytes under XOR are one such group;
so are strings of bytes). A secret `s` is split into `n + 1` shares: `n` random ones,
`r : Fin n → G`, and a last one, `s - ∑ r`.

  * `join_split`       all the shares add back to the secret;
  * `last_share_bij`   for any `s`, `x ↦ s - x` runs over the whole group exactly once.
                       Read `s` as the secret less every random share but one, all of them
                       FIXED, and `x` as that one: the last share is then uniform, whatever
                       the secret. That reading is not a statement of this file;
  * `views_equinumerous`  hide one RANDOM share `j`. For two secrets `s` and `s'` there is
                       a bijection of the random choices (`shiftEquiv`) under which every
                       other share, the last included, is unchanged.
  * `view_count_eq`    the counting statement, for a FINITE group: with random share `j`
                       hidden, each possible view arises from exactly as many random
                       choices under `s` as under `s'`. When the random shares are drawn
                       uniformly, that is: the view has the same distribution for every
                       secret.
  * `view_all_count_eq` the same count with ANY one of the `n + 1` shares hidden, the last
                       included (`viewAll_last`: with the last hidden, what is left is the
                       random shares, the same for every secret).

What is NOT in this file. No probability measure is defined: "same distribution" is stated
as equal counts under uniform choice, which is the same thing for a finite uniform space.
The group is not instantiated as bytes under XOR, and nothing here refers to the Rust
reference; `n` here is the number of RANDOM shares, one fewer than the number of shares.
No bound on the outsider's computing appears, because none is needed.

How to check: `lake env lean Lock.lean` in a project with Mathlib. No `sorry`, no new axiom.
AI-assisted, stated openly.
-/
import Mathlib.Algebra.BigOperators.Fin
import Mathlib.Algebra.Group.Basic
import Mathlib.Logic.Equiv.Basic
import Mathlib.Tactic.Abel
import Mathlib.Data.Fintype.Pi
import Mathlib.Data.Fintype.Prod
import Mathlib.Data.Fintype.Card
import Mathlib.Data.Fin.Tuple.Basic

open Finset BigOperators

namespace CIRISLock

variable {G : Type*} [AddCommGroup G]

/-- The last share: the secret minus all the random shares. -/
def last {n : ℕ} (s : G) (r : Fin n → G) : G := s - ∑ i, r i

/-- All the shares add back to the secret. -/
theorem join_split {n : ℕ} (s : G) (r : Fin n → G) : (∑ i, r i) + last s r = s := by
  simp [last]

/-- Hiding with one uniform share: `x ↦ s - x` is a bijection of the group, for every
    secret. So the last of two shares is uniform when the first is. -/
def lastEquiv (s : G) : G ≃ G where
  toFun x := s - x
  invFun y := s - y
  left_inv x := by simp
  right_inv y := by simp

theorem last_share_bij (s : G) : Function.Bijective (fun x : G => s - x) :=
  (lastEquiv s).bijective

/-- Move the difference between two secrets into one chosen random share. -/
def shift {n : ℕ} (j : Fin n) (d : G) (r : Fin n → G) : Fin n → G :=
  Function.update r j (r j + d)

/-- Shifting share `j` by `d` and back is the identity: the shift is a bijection of the
    random choices. -/
def shiftEquiv {n : ℕ} (j : Fin n) (d : G) : (Fin n → G) ≃ (Fin n → G) where
  toFun := shift j d
  invFun := shift j (-d)
  left_inv r := by
    funext i; by_cases h : i = j <;> simp [shift, Function.update, h]
  right_inv r := by
    funext i; by_cases h : i = j <;> simp [shift, Function.update, h]

/-- The sum of the random shares moves by exactly `d`. -/
theorem sum_shift {n : ℕ} (j : Fin n) (d : G) (r : Fin n → G) :
    ∑ i, shift j d r i = (∑ i, r i) + d := by
  classical
  unfold shift
  rw [Finset.sum_update_of_mem (Finset.mem_univ j)]
  have h := Finset.add_sum_erase Finset.univ r (Finset.mem_univ j)
  -- ∑ r = r j + ∑_{i ≠ j} r i
  have : ∑ x ∈ Finset.univ \ {j}, r x = ∑ x ∈ Finset.univ.erase j, r x := by
    rw [Finset.sdiff_singleton_eq_erase]
  rw [this, ← h]; abel

/-- **A part alone says nothing.** Hide share `j`. For secrets `s` and `s'` there is a
    bijection of the random choices under which every OTHER random share is unchanged and
    the last share is unchanged. So the view of all the shares but `j` under `s` is, case
    for case, the view under `s'`. -/
theorem views_equinumerous {n : ℕ} (j : Fin n) (s s' : G) (r : Fin n → G) :
    (∀ i, i ≠ j → shift j (s' - s) r i = r i) ∧ last s' (shift j (s' - s) r) = last s r := by
  constructor
  · intro i hi; simp [shift, Function.update, hi]
  · simp only [last, sum_shift]; abel

/-- What an outsider sees when random share `j` is hidden: the other random shares (with
    the hidden place blanked) and the last share. -/
def view {n : ℕ} (j : Fin n) (s : G) (r : Fin n → G) : (Fin n → G) × G :=
  (Function.update r j 0, last s r)

/-- Under the shift, the view for `s'` is the view for `s`. -/
theorem view_shift {n : ℕ} (j : Fin n) (s s' : G) (r : Fin n → G) :
    view j s' (shift j (s' - s) r) = view j s r := by
  have h := views_equinumerous j s s' r
  unfold view
  refine Prod.ext ?_ h.2
  funext i
  by_cases hi : i = j
  · subst hi; simp [Function.update]
  · simp [shift, Function.update, hi]

/-- **Equal counts.** In a finite group, with random share `j` hidden, every view arises from
    exactly as many random choices under one secret as under any other. -/
theorem view_count_eq [Fintype G] [DecidableEq G] {n : ℕ} (j : Fin n) (s s' : G)
    (v : (Fin n → G) × G) :
    Fintype.card {r : Fin n → G // view j s r = v} =
      Fintype.card {r : Fin n → G // view j s' r = v} :=
  Fintype.card_congr
    ((shiftEquiv j (s' - s)).subtypeEquiv (fun r => by
      show view j s r = v ↔ view j s' (shift j (s' - s) r) = v
      rw [view_shift]))

/-- Every share in place order: the random shares, then the last. -/
def shares {n : ℕ} (s : G) (r : Fin n → G) : Fin (n + 1) → G := Fin.snoc r (last s r)

/-- What an outsider sees when ONE share of all `n + 1` is hidden, the last included: every
    share, with the hidden place blanked. -/
def viewAll {n : ℕ} (j : Fin (n + 1)) (s : G) (r : Fin n → G) : Fin (n + 1) → G :=
  Function.update (shares s r) j 0

/-- Hide the LAST share: what is left is the random shares, the same for every secret. -/
theorem viewAll_last {n : ℕ} (s s' : G) (r : Fin n → G) :
    viewAll (Fin.last n) s r = viewAll (Fin.last n) s' r := by
  funext i
  refine Fin.lastCases ?_ (fun k => ?_) i
  · simp [viewAll]
  · simp [viewAll, shares, Function.update, (Fin.castSucc_lt_last k).ne]

/-- Hide a RANDOM share: under the shift, the view for `s'` is the view for `s`. -/
theorem viewAll_shift {n : ℕ} (j : Fin n) (s s' : G) (r : Fin n → G) :
    viewAll (Fin.castSucc j) s' (shift j (s' - s) r) = viewAll (Fin.castSucc j) s r := by
  have h := views_equinumerous j s s' r
  funext i
  refine Fin.lastCases ?_ (fun k => ?_) i
  · simp [viewAll, shares, Function.update, (Fin.castSucc_lt_last j).ne', h.2]
  · by_cases hk : k = j
    · subst hk; simp [viewAll]
    · have hne : Fin.castSucc k ≠ Fin.castSucc j := fun e => hk (Fin.castSucc_injective n e)
      simp [viewAll, shares, Function.update, hne, h.1 k hk]

/-- **Equal counts, whichever share is hidden.** In a finite group, hide any ONE of the
    `n + 1` shares. Every view arises from exactly as many random choices under one secret as
    under any other. -/
theorem view_all_count_eq [Fintype G] [DecidableEq G] {n : ℕ} (j : Fin (n + 1)) (s s' : G)
    (v : Fin (n + 1) → G) :
    Fintype.card {r : Fin n → G // viewAll j s r = v} =
      Fintype.card {r : Fin n → G // viewAll j s' r = v} := by
  refine Fin.lastCases ?_ (fun k => ?_) j
  · exact Fintype.card_congr ((Equiv.refl _).subtypeEquiv (fun r => by
      show viewAll (Fin.last n) s r = v ↔ viewAll (Fin.last n) s' r = v
      rw [viewAll_last s s' r]))
  · exact Fintype.card_congr ((shiftEquiv k (s' - s)).subtypeEquiv (fun r => by
      show viewAll (Fin.castSucc k) s r = v ↔
        viewAll (Fin.castSucc k) s' (shift k (s' - s) r) = v
      rw [viewAll_shift]))

end CIRISLock
