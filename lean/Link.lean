/-
Lost messages never part two ends: the step rule and the round rule of `cirislink.rs`, for any
number of sessions.

No `sorry`, no axiom of our own, and no import: this file needs only Lean's core.

WHAT IS MODELLED. A secret's value is one of a chain v0, v1, v2, ... where each is a one-way
function of the one before. An end is the index of the value it holds, and whether it has
confirmed the attempt it is in. A proof is the index of the value it was made under. An end
that looks at a proof (`accept`):
  - confirms and stays, if the proof was made under its own value;
  - moves to the proof's value and confirms, if that value is at most `search` after its own;
  - otherwise changes nothing.
An end that has confirmed changes no more. When the attempt ends, an end that confirmed and was
not interrupted moves one further (`settle`).

WHO DELIVERS. In one attempt each end makes a proof under the value it opened with, and another
under the value it moved to if it moved. `Run` lets the network give either end any of the far
end's proofs, any number of times, in any order, or none. A proof from another attempt, and
anything made without the secret, matches no value and changes nothing; that is the hash's work
and is assumed, not proved, here.

ROUNDS are the second half of this file. The model covers any number of rounds, one after
another. One end may mix a round's value in while the other has not. A new round is taken only by
an end that has finished a confirmed session since it last mixed one in. The same theorem is
proved of that model (`never_parted_with_rounds`), with the rule for dropping a round
(`drop_is_safe`), the rule for taking one (`settled_means_followed`), and that two ends which
both confirmed one session hold one value (`confirmed_agree_with_rounds`).

WHAT IS NOT MODELLED.
  - The hash itself. "One key" is proved as "one value"; one key also needs one exchange output
    and one transcript, which is the caller's.
  - Storage. Every change of state, a round taken or held included, is taken as kept, and no
    older state is ever loaded.
  - A round taken while another is still held. The reference refuses it, and the model's `hold`
    step requires that none is held.
  - Which round an end holds. A round has no name in the model: whenever both ends hold a
    round, its confirmation may confirm. In the reference two ends that hold different values
    never confirm one, which is the hash's work. So the model has every history the reference
    has, and more.
  - A first round as such: its value is a chain's start like any other.
  - The limit on bad proofs in one attempt, which acts as a loss.
  - The reference never saves the flag that lets a round be dropped; here it is kept.
-/

namespace Link

/-- How many values past its own an end tries. -/
def search : Nat := 4

/-- One end in an attempt. -/
structure End where
  ix : Nat
  ok : Bool

/-- What an end does with a proof made under the value at index `p`. -/
def accept (e : End) (p : Nat) : End :=
  if e.ok then e
  else if p = e.ix then ⟨e.ix, true⟩
  else if e.ix < p ∧ p ≤ e.ix + search then ⟨p, true⟩
  else e

/-- Where an end is after the attempt. `finished` is false when it gave up or was interrupted. -/
def settle (e : End) (finished : Bool) : Nat :=
  if e.ok ∧ finished then e.ix + 1 else e.ix

/-- Everything a network can make of one attempt between an end at `a0` and an end at `b0`. -/
inductive Run (a0 b0 : Nat) : End → End → Prop
  | start : Run a0 b0 ⟨a0, false⟩ ⟨b0, false⟩
  | toA_first {A B : End} : Run a0 b0 A B → Run a0 b0 (accept A b0) B
  | toA_later {A B : End} : Run a0 b0 A B → Run a0 b0 (accept A B.ix) B
  | toB_first {A B : End} : Run a0 b0 A B → Run a0 b0 A (accept B a0)
  | toB_later {A B : End} : Run a0 b0 A B → Run a0 b0 A (accept B A.ix)

/-- Two ends are near when their values are the same or one step apart. -/
def Near (a b : Nat) : Prop := a ≤ b + 1 ∧ b ≤ a + 1

/-- What every reachable state of an attempt between near ends looks like. -/
def Inv (a0 b0 : Nat) (A B : End) : Prop :=
  (a0 = b0 ∧ A.ix = a0 ∧ B.ix = b0) ∨
  (b0 = a0 + 1 ∧ B.ix = b0 ∧ ((A.ix = a0 ∧ A.ok = false ∧ B.ok = false) ∨ (A.ix = b0 ∧ A.ok = true))) ∨
  (a0 = b0 + 1 ∧ A.ix = a0 ∧ ((B.ix = b0 ∧ B.ok = false ∧ A.ok = false) ∨ (B.ix = a0 ∧ B.ok = true)))

theorem accept_ix_ok (e : End) (p : Nat) :
    (e.ok = true → accept e p = e) ∧
    (e.ok = false → p = e.ix → (accept e p).ix = e.ix ∧ (accept e p).ok = true) ∧
    (e.ok = false → e.ix < p → p ≤ e.ix + search → (accept e p).ix = p ∧ (accept e p).ok = true) ∧
    (e.ok = false → p < e.ix → accept e p = e) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro h; simp [accept, h]
  · intro h hp; simp [accept, h, hp]
  · intro h h1 h2
    have hne : p ≠ e.ix := by omega
    simp [accept, h, hne, h1, h2]
  · intro h h1
    have hne : p ≠ e.ix := by omega
    have hnl : ¬ e.ix < p := by omega
    simp [accept, h, hne, hnl]

theorem inv_of_run {a0 b0 : Nat} (near : Near a0 b0) {A B : End} (r : Run a0 b0 A B) :
    Inv a0 b0 A B := by
  unfold Near at near
  induction r with
  | start =>
    unfold Inv
    have : a0 = b0 ∨ b0 = a0 + 1 ∨ a0 = b0 + 1 := by omega
    rcases this with h | h | h
    · exact Or.inl ⟨h, rfl, rfl⟩
    · exact Or.inr (Or.inl ⟨h, rfl, Or.inl ⟨rfl, rfl, rfl⟩⟩)
    · exact Or.inr (Or.inr ⟨h, rfl, Or.inl ⟨rfl, rfl, rfl⟩⟩)
  | @toA_first A B _ ih =>
    obtain ⟨h1, h2, h3, h4⟩ := accept_ix_ok A b0
    unfold Inv at ih ⊢
    cases hok : A.ok with
    | true => rw [h1 hok]; exact ih
    | false =>
      rcases ih with ⟨e, ha, hb⟩ | ⟨e, hb, hc⟩ | ⟨e, ha, hc⟩
      · have := h2 hok (by omega)
        exact Or.inl ⟨e, by omega, hb⟩
      · rcases hc with ⟨ha, _, _⟩ | ⟨_, hk⟩
        · have := h3 hok (by omega) (by unfold search; omega)
          exact Or.inr (Or.inl ⟨e, hb, Or.inr ⟨this.1, this.2⟩⟩)
        · rw [hok] at hk; cases hk
      · rw [h4 hok (by omega)]
        exact Or.inr (Or.inr ⟨e, ha, hc⟩)
  | @toA_later A B _ ih =>
    obtain ⟨h1, h2, h3, h4⟩ := accept_ix_ok A B.ix
    unfold Inv at ih ⊢
    cases hok : A.ok with
    | true => rw [h1 hok]; exact ih
    | false =>
      rcases ih with ⟨e, ha, hb⟩ | ⟨e, hb, hc⟩ | ⟨e, ha, hc⟩
      · have := h2 hok (by omega)
        exact Or.inl ⟨e, by omega, hb⟩
      · rcases hc with ⟨ha, _, _⟩ | ⟨_, hk⟩
        · have := h3 hok (by omega) (by unfold search; omega)
          exact Or.inr (Or.inl ⟨e, hb, Or.inr ⟨by omega, this.2⟩⟩)
        · rw [hok] at hk; cases hk
      · rcases hc with ⟨hb, hbk, _⟩ | ⟨hb, hbk⟩
        · rw [h4 hok (by omega)]
          exact Or.inr (Or.inr ⟨e, ha, Or.inl ⟨hb, hbk, hok⟩⟩)
        · have := h2 hok (by omega)
          exact Or.inr (Or.inr ⟨e, by omega, Or.inr ⟨hb, hbk⟩⟩)
  | @toB_first A B _ ih =>
    obtain ⟨h1, h2, h3, h4⟩ := accept_ix_ok B a0
    unfold Inv at ih ⊢
    cases hok : B.ok with
    | true => rw [h1 hok]; exact ih
    | false =>
      rcases ih with ⟨e, ha, hb⟩ | ⟨e, hb, hc⟩ | ⟨e, ha, hc⟩
      · have := h2 hok (by omega)
        exact Or.inl ⟨e, ha, by omega⟩
      · rw [h4 hok (by omega)]
        exact Or.inr (Or.inl ⟨e, hb, hc⟩)
      · rcases hc with ⟨hb, _, _⟩ | ⟨_, hk⟩
        · have := h3 hok (by omega) (by unfold search; omega)
          exact Or.inr (Or.inr ⟨e, ha, Or.inr ⟨this.1, this.2⟩⟩)
        · rw [hok] at hk; cases hk
  | @toB_later A B _ ih =>
    obtain ⟨h1, h2, h3, h4⟩ := accept_ix_ok B A.ix
    unfold Inv at ih ⊢
    cases hok : B.ok with
    | true => rw [h1 hok]; exact ih
    | false =>
      rcases ih with ⟨e, ha, hb⟩ | ⟨e, hb, hc⟩ | ⟨e, ha, hc⟩
      · have := h2 hok (by omega)
        exact Or.inl ⟨e, ha, by omega⟩
      · rcases hc with ⟨ha, hak, _⟩ | ⟨ha, hak⟩
        · rw [h4 hok (by omega)]
          exact Or.inr (Or.inl ⟨e, hb, Or.inl ⟨ha, hak, hok⟩⟩)
        · have := h2 hok (by omega)
          exact Or.inr (Or.inl ⟨e, by omega, Or.inr ⟨ha, hak⟩⟩)
      · rcases hc with ⟨hb, _, _⟩ | ⟨_, hk⟩
        · have := h3 hok (by omega) (by unfold search; omega)
          exact Or.inr (Or.inr ⟨e, ha, Or.inr ⟨by omega, this.2⟩⟩)
        · rw [hok] at hk; cases hk

/-- **Two ends that both confirmed hold one value**, so one session key. -/
theorem confirmed_agree {a0 b0 : Nat} (near : Near a0 b0) {A B : End} (r : Run a0 b0 A B)
    (ha : A.ok = true) (hb : B.ok = true) : A.ix = B.ix := by
  have h := inv_of_run near r
  unfold Inv at h
  rcases h with ⟨e, h1, h2⟩ | ⟨_, h2, h3⟩ | ⟨_, h2, h3⟩
  · omega
  · rcases h3 with ⟨_, hk, _⟩ | ⟨h4, _⟩
    · rw [ha] at hk; cases hk
    · omega
  · rcases h3 with ⟨_, hk, _⟩ | ⟨h4, _⟩
    · rw [hb] at hk; cases hk
    · omega

/-- **Near ends stay near**, whatever was delivered and whichever end was interrupted. -/
theorem stay_near {a0 b0 : Nat} (near : Near a0 b0) {A B : End} (r : Run a0 b0 A B)
    (fa fb : Bool) : Near (settle A fa) (settle B fb) := by
  have h := inv_of_run near r
  unfold Inv at h
  unfold Near settle
  rcases h with ⟨e, h1, h2⟩ | ⟨e, h2, h3⟩ | ⟨e, h2, h3⟩
  · constructor <;> split <;> split <;> omega
  · rcases h3 with ⟨h4, hk, hk'⟩ | ⟨h4, hk⟩
    · simp [hk, hk']; omega
    · constructor <;> split <;> split <;> omega
  · rcases h3 with ⟨h4, hk, hk'⟩ | ⟨h4, hk⟩
    · simp [hk, hk']; omega
    · constructor <;> split <;> split <;> omega

/-- No end ever moves back. -/
theorem never_back {a0 b0 : Nat} (near : Near a0 b0) {A B : End} (r : Run a0 b0 A B) :
    a0 ≤ A.ix ∧ b0 ≤ B.ix := by
  have h := inv_of_run near r
  unfold Inv at h
  rcases h with ⟨_, h1, h2⟩ | ⟨_, h2, h3⟩ | ⟨_, h2, h3⟩
  · omega
  · rcases h3 with ⟨_, _, _⟩ | ⟨_, _⟩ <;> omega
  · rcases h3 with ⟨_, _, _⟩ | ⟨_, _⟩ <;> omega

/-- **One attempt with nothing lost confirms both ends at one value.** The order is the wire's:
the responder's proof, the initiator's proof, the responder's proof again. -/
theorem clean_confirms {i r : Nat} (near : Near i r) :
    let I1 := accept ⟨i, false⟩ r
    let R1 := accept ⟨r, false⟩ I1.ix
    let I2 := accept I1 R1.ix
    I2.ok = true ∧ R1.ok = true ∧ settle I2 true = settle R1 true := by
  unfold Near at near
  have h : i = r ∨ r = i + 1 ∨ i = r + 1 := by omega
  rcases h with h | h | h
  · subst h; simp [accept, settle]
  · subst h; simp [accept, settle, search]
  · subst h
    have h1 : ¬ (r + 1 < r) := by omega
    simp [accept, settle, search, h1]

/-- The clean attempt is one of the runs, so the theorems above speak of it too. -/
theorem clean_is_run (i r : Nat) :
    Run i r (accept (accept ⟨i, false⟩ r) (accept ⟨r, false⟩ (accept ⟨i, false⟩ r).ix).ix)
      (accept ⟨r, false⟩ (accept ⟨i, false⟩ r).ix) :=
  Run.toA_later (Run.toB_later (Run.toA_first Run.start))

/-- **Any number of sessions.** A history is a list of attempts; each starts where the last one
settled. If the two ends started near, they are near after every history. -/
inductive Reach : Nat → Nat → Prop
  | traded (v : Nat) : Reach v v
  | attempt {a b : Nat} {A B : End} (fa fb : Bool) :
      Reach a b → Run a b A B → Reach (settle A fa) (settle B fb)

theorem always_near {a b : Nat} (h : Reach a b) : Near a b := by
  induction h with
  | traded v => unfold Near; omega
  | attempt fa fb _ r ih => exact stay_near ih r fa fb

/-- **Lost messages never part two ends for good.** After any history at all, one attempt with
nothing lost confirms both ends and leaves them at one value. -/
theorem never_parted {a b : Nat} (h : Reach a b) :
    let I1 := accept ⟨a, false⟩ b
    let R1 := accept ⟨b, false⟩ I1.ix
    let I2 := accept I1 R1.ix
    I2.ok = true ∧ R1.ok = true ∧ settle I2 true = settle R1 true :=
  clean_confirms (always_near h)


/-! ## Rounds

A later round's value is held by both ends, confirmed under the secret they hold, and then mixed
in. One end may mix and the other not. The model below adds that to the step rule and proves the
same thing of it: after any history, one session with nothing lost confirms both ends at one value.

The model covers any number of rounds, one after another. A value is a place on a chain: the
chain the two ends started on, or a chain that begins where a round was mixed in. A chain is
named by the places at which each round was mixed in, newest first. An end also knows whether it
holds a round, whether it may drop it, and whether it is settled. A new round is taken only by an
end that has finished a confirmed session since it last mixed one in. -/

/-- Where a value is: the chain it is on, named by the places at which each round was mixed in
(newest first), and how many steps along that chain. -/
structure Pos where
  chain : List Nat
  ix : Nat
deriving DecidableEq

/-- One end, with what it knows of the round. `settled`: it has finished a confirmed session
since it last mixed a round in, or has mixed none. -/
structure REnd where
  pos : Pos
  held : Bool
  clear : Bool
  settled : Bool
  ok : Bool

/-- A list is never itself with one more element in front. -/
theorem cons_ne_self (b : Nat) (c : List Nat) : b :: c ≠ c := by
  intro h
  have := congrArg List.length h
  simp at this

/-- Whether `q` is a value the far end would hold had it mixed the round at `p`'s value or later
on `p`'s chain and stepped, `search` moves in all. -/
def crosses (p q : Pos) : Bool :=
  match q.chain with
  | b :: c => decide (c = p.chain ∧ p.ix ≤ b ∧ (b - p.ix) + q.ix ≤ search)
  | [] => false

/-- What an end does with a proof made under the value at `q`. `session` is false in a round's
own confirmation. An end that holds a round also tries the values the far end would hold had
it mixed the round at this end's value or later and stepped, `search` moves in all. -/
def raccept (session : Bool) (e : REnd) (q : Pos) : REnd :=
  if e.ok then e
  else if q.chain = e.pos.chain then
    if q.ix = e.pos.ix then { e with ok := true }
    else if e.pos.ix < q.ix ∧ q.ix ≤ e.pos.ix + search then
      { e with pos := ⟨e.pos.chain, q.ix⟩, ok := true }
    else e
  else if session = true ∧ e.held = true ∧ crosses e.pos q = true then
    ⟨q, false, false, false, true⟩
  else e

/-- Where an end is after the attempt. A session moves it one step, settles it, and lets it drop
a round it still holds. A round's confirmation moves it to the start of a new chain, mixed in at
its value, and leaves it unsettled. -/
def rsettle (session : Bool) (e : REnd) (finished : Bool) : REnd :=
  if e.ok = true ∧ finished = true then
    if session = true then ⟨⟨e.pos.chain, e.pos.ix + 1⟩, e.held, e.held, true, false⟩
    else ⟨⟨e.pos.ix :: e.pos.chain, 0⟩, false, false, false, false⟩
  else ⟨e.pos, e.held, e.clear, e.settled, false⟩

/-- Everything a network can make of one attempt. -/
inductive RRun (s : Bool) (a0 b0 : REnd) : REnd → REnd → Prop
  | start : RRun s a0 b0 ⟨a0.pos, a0.held, a0.clear, a0.settled, false⟩
      ⟨b0.pos, b0.held, b0.clear, b0.settled, false⟩
  | toA_first {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 (raccept s A b0.pos) B
  | toA_later {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 (raccept s A B.pos) B
  | toB_first {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 A (raccept s B a0.pos)
  | toB_later {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 A (raccept s B A.pos)

/-- Every history: sessions, confirmations of a round, an end taking a round, an end opening
a confirmation alone, an end dropping a round when it may. -/
inductive RReach : REnd → REnd → Prop
  | traded (v : Nat) : RReach ⟨⟨[], v⟩, false, false, true, false⟩ ⟨⟨[], v⟩, false, false, true, false⟩
  | session {A B A' B' : REnd} (fa fb : Bool) :
      RReach A B → RRun true A B A' B' → RReach (rsettle true A' fa) (rsettle true B' fb)
  | round {A B A' B' : REnd} (fa fb : Bool) :
      RReach A B → A.held = true → B.held = true →
      RRun false ⟨A.pos, A.held, false, A.settled, A.ok⟩ ⟨B.pos, B.held, false, B.settled, B.ok⟩ A' B' →
      RReach (rsettle false A' fa) (rsettle false B' fb)
  | holdA {A B : REnd} : RReach A B → A.settled = true → A.held = false →
      RReach ⟨A.pos, true, false, A.settled, A.ok⟩ B
  | holdB {A B : REnd} : RReach A B → B.settled = true → B.held = false →
      RReach A ⟨B.pos, true, false, B.settled, B.ok⟩
  | openA {A B : REnd} : RReach A B → A.held = true →
      RReach ⟨A.pos, A.held, false, A.settled, A.ok⟩ B
  | openB {A B : REnd} : RReach A B → B.held = true →
      RReach A ⟨B.pos, B.held, false, B.settled, B.ok⟩
  | voidA {A B : REnd} : RReach A B → A.held = true → A.clear = true →
      RReach ⟨A.pos, false, false, A.settled, A.ok⟩ B
  | voidB {A B : REnd} : RReach A B → B.held = true → B.clear = true →
      RReach A ⟨B.pos, false, false, B.settled, B.ok⟩

/-- On one chain, `raccept` is `accept` on the indices and touches nothing else. -/
theorem raccept_same (s : Bool) (e : REnd) (q : Pos) (hc : e.pos.chain = q.chain) :
    (raccept s e q).pos.chain = e.pos.chain ∧ (raccept s e q).held = e.held ∧
    (raccept s e q).clear = e.clear ∧ (raccept s e q).settled = e.settled ∧
    (raccept s e q).pos.ix = (accept ⟨e.pos.ix, e.ok⟩ q.ix).ix ∧
    (raccept s e q).ok = (accept ⟨e.pos.ix, e.ok⟩ q.ix).ok := by
  unfold raccept accept
  cases hok : e.ok with
  | true => simp [hok]
  | false =>
    by_cases h1 : q.ix = e.pos.ix
    · simp [hok, hc, h1]
    · by_cases h2 : e.pos.ix < q.ix ∧ q.ix ≤ e.pos.ix + search
      · simp [hok, hc, h1, h2]
      · simp [hok, hc, h1, h2]

/-- An attempt between two ends on one chain is a `Run` on their indices. -/
theorem run_of_rrun {s : Bool} {a0 b0 A B : REnd}
    (hc : a0.pos.chain = b0.pos.chain) (r : RRun s a0 b0 A B) :
    A.pos.chain = a0.pos.chain ∧ A.held = a0.held ∧ A.clear = a0.clear ∧ A.settled = a0.settled ∧
    B.pos.chain = b0.pos.chain ∧ B.held = b0.held ∧ B.clear = b0.clear ∧ B.settled = b0.settled ∧
    Run a0.pos.ix b0.pos.ix ⟨A.pos.ix, A.ok⟩ ⟨B.pos.ix, B.ok⟩ := by
  induction r with
  | start => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Run.start⟩
  | @toA_first A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s A b0.pos (by rw [a1, hc])
    refine ⟨by rw [c1, a1], by rw [c2, a2], by rw [c3, a3], by rw [c4, a4], b1, b2, b3, b4, ?_⟩
    have := Run.toA_first run
    rw [c5, c6]; exact this
  | @toA_later A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s A B.pos (by rw [a1, b1, hc])
    refine ⟨by rw [c1, a1], by rw [c2, a2], by rw [c3, a3], by rw [c4, a4], b1, b2, b3, b4, ?_⟩
    have := Run.toA_later run
    rw [c5, c6]; exact this
  | @toB_first A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s B a0.pos (by rw [b1, hc])
    refine ⟨a1, a2, a3, a4, by rw [c1, b1], by rw [c2, b2], by rw [c3, b3], by rw [c4, b4], ?_⟩
    have := Run.toB_first run
    rw [c5, c6]; exact this
  | @toB_later A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s B A.pos (by rw [b1, a1, hc])
    refine ⟨a1, a2, a3, a4, by rw [c1, b1], by rw [c2, b2], by rw [c3, b3], by rw [c4, b4], ?_⟩
    have := Run.toB_later run
    rw [c5, c6]; exact this

/-- An end that confirmed is where the far end is. -/
theorem there_if_confirmed {a0 b0 : Nat} (near : Near a0 b0) {A B : End} (r : Run a0 b0 A B) :
    (A.ok = true → B.ix = A.ix) ∧ (B.ok = true → A.ix = B.ix) := by
  have h := inv_of_run near r
  unfold Inv at h
  rcases h with ⟨e, h1, h2⟩ | ⟨e, h2, h3⟩ | ⟨e, h2, h3⟩
  · constructor <;> intro _ <;> omega
  · rcases h3 with ⟨h4, hk, hk'⟩ | ⟨h4, hk⟩
    · constructor
      · intro h; rw [h] at hk; cases hk
      · intro h; rw [h] at hk'; cases hk'
    · constructor <;> intro _ <;> omega
  · rcases h3 with ⟨h4, hk, hk'⟩ | ⟨h4, hk⟩
    · constructor
      · intro h; rw [h] at hk'; cases hk'
      · intro h; rw [h] at hk; cases hk
    · constructor <;> intro _ <;> omega

/-- What every reachable pair looks like, between attempts. Both on one chain and near; or one
end mixed the last round alone, is at the start of the new chain, holds no round and is not
settled, and the other is where it mixed, holds the round and may not drop it. -/
def J (A B : REnd) : Prop :=
  (A.pos.chain = B.pos.chain ∧ Near A.pos.ix B.pos.ix) ∨
  (A.pos.chain = B.pos.ix :: B.pos.chain ∧ A.pos.ix = 0 ∧ A.held = false ∧ A.settled = false ∧
    B.held = true ∧ B.clear = false) ∨
  (B.pos.chain = A.pos.ix :: A.pos.chain ∧ B.pos.ix = 0 ∧ B.held = false ∧ B.settled = false ∧
    A.held = true ∧ A.clear = false)

theorem J_symm {A B : REnd} (h : J A B) : J B A := by
  unfold J at h ⊢
  unfold Near at h ⊢
  rcases h with ⟨h1, h2, h3⟩ | h | h
  · exact Or.inl ⟨h1.symm, h3, h2⟩
  · exact Or.inr (Or.inr h)
  · exact Or.inr (Or.inl h)

/-- `rsettle` after a session is `settle` on the index. -/
theorem rsettle_session (e : REnd) (f : Bool) :
    (rsettle true e f).pos.chain = e.pos.chain ∧
    (rsettle true e f).pos.ix = settle ⟨e.pos.ix, e.ok⟩ f ∧ (rsettle true e f).held = e.held := by
  unfold rsettle settle
  by_cases h : e.ok = true ∧ f = true
  · simp [h]
  · simp [h]

theorem rsettle_no (s : Bool) (e : REnd) (f : Bool) (h : ¬ (e.ok = true ∧ f = true)) :
    rsettle s e f = ⟨e.pos, e.held, e.clear, e.settled, false⟩ := by
  unfold rsettle; rw [if_neg h]

theorem rsettle_round (e : REnd) (f : Bool) (h : e.ok = true ∧ f = true) :
    rsettle false e f = ⟨⟨e.pos.ix :: e.pos.chain, 0⟩, false, false, false, false⟩ := by
  unfold rsettle; rw [if_pos h]; rfl

/-- A session keeps `J` when both ends are on one chain. -/
theorem J_session_same {A B A' B' : REnd} (fa fb : Bool)
    (hc : A.pos.chain = B.pos.chain) (near : Near A.pos.ix B.pos.ix)
    (r : RRun true A B A' B') : J (rsettle true A' fa) (rsettle true B' fb) := by
  obtain ⟨a1, _, _, _, b1, _, _, _, run⟩ := run_of_rrun hc r
  have sn := stay_near near run fa fb
  obtain ⟨p1, p2, _⟩ := rsettle_session A' fa
  obtain ⟨q1, q2, _⟩ := rsettle_session B' fb
  refine Or.inl ⟨by rw [p1, q1, a1, b1, hc], ?_⟩
  rw [p2, q2]; exact sn

theorem raccept_ok (s : Bool) (e : REnd) (q : Pos) (h : e.ok = true) : raccept s e q = e := by
  unfold raccept; simp [h]

/-- An end that holds no round makes nothing of a proof from another chain. -/
theorem raccept_back (s : Bool) (e : REnd) (q : Pos) (h1 : q.chain ≠ e.pos.chain)
    (h2 : e.held = false) : raccept s e q = e := by
  unfold raccept
  cases hok : e.ok with
  | true => simp
  | false => simp [h1, h2]

/-- A proof made under an end's own value confirms it and moves nothing. -/
theorem raccept_here (s : Bool) (e : REnd) (q : Pos) (h : q = e.pos) :
    (raccept s e q).pos = e.pos ∧ (raccept s e q).held = e.held ∧
    (raccept s e q).settled = e.settled ∧ (raccept s e q).ok = true := by
  subst h
  unfold raccept
  cases hok : e.ok with
  | true => simp [hok]
  | false => simp

/-- An end that holds a round, shown a proof from the start of the chain that the round makes
at its own value, moves there, no longer holds the round, and is not settled. -/
theorem raccept_cross (e : REnd) (q : Pos) (hok : e.ok = false) (hh : e.held = true)
    (hc : q.chain = e.pos.ix :: e.pos.chain) (hq0 : q.ix = 0) :
    raccept true e q = ⟨q, false, false, false, true⟩ := by
  have hne : q.chain ≠ e.pos.chain := by rw [hc]; exact cons_ne_self _ _
  have hx : crosses e.pos q = true := by
    unfold crosses; rw [hc, hq0]; simp [search]
  unfold raccept
  simp [hok, hne, hh, hx]

theorem rrun_symm {s : Bool} {a0 b0 A B : REnd} (r : RRun s a0 b0 A B) : RRun s b0 a0 B A := by
  induction r with
  | start => exact RRun.start
  | toA_first _ ih => exact RRun.toB_first ih
  | toA_later _ ih => exact RRun.toB_later ih
  | toB_first _ ih => exact RRun.toA_first ih
  | toB_later _ ih => exact RRun.toA_later ih

/-- A session when one end has mixed alone: the other either stays, or moves to it. -/
theorem session_one_mixed {A B A' B' : REnd}
    (a1 : A.pos.chain = B.pos.ix :: B.pos.chain) (a2 : A.pos.ix = 0) (a3 : A.held = false)
    (b3 : B.held = true) (b4 : B.clear = false)
    (r : RRun true A B A' B') :
    A'.pos = A.pos ∧ A'.held = false ∧ A'.settled = A.settled ∧
    ((B'.pos = B.pos ∧ B'.held = true ∧ B'.clear = false ∧ B'.ok = false ∧ A'.ok = false) ∨
     (B'.pos = A.pos ∧ B'.held = false ∧ B'.ok = true)) := by
  have ne : B.pos.chain ≠ A.pos.chain := by
    rw [a1]; exact fun h => cons_ne_self _ _ h.symm
  induction r with
  | start => exact ⟨rfl, a3, rfl, Or.inl ⟨rfl, b3, b4, rfl, rfl⟩⟩
  | @toA_first A' B' _ ih =>
    obtain ⟨p1, p2, p3, p4⟩ := ih
    rw [raccept_back true A' B.pos (by rw [p1]; exact ne) p2]
    exact ⟨p1, p2, p3, p4⟩
  | @toA_later A' B' _ ih =>
    obtain ⟨p1, p2, p3, p4⟩ := ih
    rcases p4 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [raccept_back true A' B'.pos (by rw [p1, q1]; exact ne) p2]
      exact ⟨p1, p2, p3, Or.inl ⟨q1, q2, q3, q4, q5⟩⟩
    · obtain ⟨c1, c2, c3, _⟩ := raccept_here true A' B'.pos (by rw [q1, p1])
      exact ⟨by rw [c1, p1], by rw [c2, p2], by rw [c3, p3], Or.inr ⟨q1, q2, q3⟩⟩
  | @toB_first A' B' _ ih =>
    obtain ⟨p1, p2, p3, p4⟩ := ih
    rcases p4 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [raccept_cross B' A.pos q4 q2 (by rw [q1]; exact a1) a2]
      exact ⟨p1, p2, p3, Or.inr ⟨rfl, rfl, rfl⟩⟩
    · rw [raccept_ok true B' A.pos q3]
      exact ⟨p1, p2, p3, Or.inr ⟨q1, q2, q3⟩⟩
  | @toB_later A' B' _ ih =>
    obtain ⟨p1, p2, p3, p4⟩ := ih
    rcases p4 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [p1, raccept_cross B' A.pos q4 q2 (by rw [q1]; exact a1) a2]
      exact ⟨rfl, p2, p3, Or.inr ⟨rfl, rfl, rfl⟩⟩
    · rw [raccept_ok true B' A'.pos q3]
      exact ⟨p1, p2, p3, Or.inr ⟨q1, q2, q3⟩⟩

theorem J_session_one_mixed {A B A' B' : REnd} (fa fb : Bool)
    (a1 : A.pos.chain = B.pos.ix :: B.pos.chain) (a2 : A.pos.ix = 0) (a3 : A.held = false)
    (a4 : A.settled = false) (b3 : B.held = true) (b4 : B.clear = false)
    (r : RRun true A B A' B') : J (rsettle true A' fa) (rsettle true B' fb) := by
  obtain ⟨p1, p2, p3, p4⟩ := session_one_mixed a1 a2 a3 b3 b4 r
  rcases p4 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
  · rw [rsettle_no true A' fa (by rw [q5]; simp), rsettle_no true B' fb (by rw [q4]; simp)]
    refine Or.inr (Or.inl ⟨?_, ?_, p2, ?_, q2, q3⟩)
    · show A'.pos.chain = B'.pos.ix :: B'.pos.chain
      rw [p1, q1]; exact a1
    · show A'.pos.ix = 0
      rw [p1]; exact a2
    · show A'.settled = false
      rw [p3]; exact a4
  · obtain ⟨s1, s2, _⟩ := rsettle_session A' fa
    obtain ⟨t1, t2, _⟩ := rsettle_session B' fb
    refine Or.inl ⟨by rw [s1, t1, p1, q1], ?_⟩
    rw [s2, t2, p1, q1, a2]
    have h0 : ∀ (o f : Bool), settle ⟨0, o⟩ f ≤ 1 := by
      intro o f; unfold settle; split <;> simp
    have ha := h0 A'.ok fa
    have hb := h0 B'.ok fb
    unfold Near; omega

/-- A round's confirmation between two ends on one chain that both hold the round. -/
theorem J_round {A B A' B' : REnd} (fa fb : Bool)
    (hc : A.pos.chain = B.pos.chain) (near : Near A.pos.ix B.pos.ix)
    (ha : A.held = true) (hbh : B.held = true)
    (r : RRun false ⟨A.pos, A.held, false, A.settled, A.ok⟩ ⟨B.pos, B.held, false, B.settled, B.ok⟩
      A' B') :
    J (rsettle false A' fa) (rsettle false B' fb) := by
  obtain ⟨a1, a2, a3, _, b1, b2, b3, _, run⟩ :=
    run_of_rrun (a0 := ⟨A.pos, A.held, false, A.settled, A.ok⟩)
      (b0 := ⟨B.pos, B.held, false, B.settled, B.ok⟩) hc r
  dsimp only at a1 a2 a3 b1 b2 b3 run
  have agree := confirmed_agree near run
  obtain ⟨th1, th2⟩ := there_if_confirmed near run
  have sn := stay_near near run false false
  simp [settle] at sn
  dsimp only at agree th1 th2
  by_cases hA : A'.ok = true ∧ fa = true
  · by_cases hB : B'.ok = true ∧ fb = true
    · rw [rsettle_round A' fa hA, rsettle_round B' fb hB]
      refine Or.inl ⟨?_, ?_⟩
      · show A'.pos.ix :: A'.pos.chain = B'.pos.ix :: B'.pos.chain
        rw [agree hA.1 hB.1, a1, b1, hc]
      · show Near 0 0
        unfold Near; omega
    · rw [rsettle_round A' fa hA, rsettle_no false B' fb hB]
      refine Or.inr (Or.inl ⟨?_, rfl, rfl, rfl, b2.trans hbh, b3⟩)
      show A'.pos.ix :: A'.pos.chain = B'.pos.ix :: B'.pos.chain
      rw [th1 hA.1, a1, b1, hc]
  · by_cases hB : B'.ok = true ∧ fb = true
    · rw [rsettle_no false A' fa hA, rsettle_round B' fb hB]
      refine Or.inr (Or.inr ⟨?_, rfl, rfl, rfl, a2.trans ha, a3⟩)
      show B'.pos.ix :: B'.pos.chain = A'.pos.ix :: A'.pos.chain
      rw [th2 hB.1, a1, b1, hc]
    · rw [rsettle_no false A' fa hA, rsettle_no false B' fb hB]
      refine Or.inl ⟨?_, sn⟩
      show A'.pos.chain = B'.pos.chain
      rw [a1, b1, hc]

/-- **Every reachable pair is one of the three shapes.** -/
theorem J_of_reach {A B : REnd} (h : RReach A B) : J A B := by
  induction h with
  | traded v => exact Or.inl ⟨rfl, by unfold Near; omega⟩
  | @session A B A' B' fa fb _ r ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact J_session_same fa fb h1 h2 r
    · exact J_session_one_mixed fa fb h1 h2 h3 h4 h5 h6 r
    · exact J_symm (J_session_one_mixed fb fa h1 h2 h3 h4 h5 h6 (rrun_symm r))
  | @round A B A' B' fa fb _ ha hb r ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact J_round fa fb h1 h2 ha hb r
    · rw [h3] at ha; cases ha
    · rw [h3] at hb; cases hb
  | @holdA A B _ hs hh ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · rw [h4] at hs; cases hs
    · rw [h5] at hh; cases hh
  | @holdB A B _ hs hh ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · rw [h5] at hh; cases hh
    · rw [h4] at hs; cases hs
  | @openA A B _ hh ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · rw [h3] at hh; cases hh
    · exact Or.inr (Or.inr ⟨h1, h2, h3, h4, h5, rfl⟩)
  | @openB A B _ hh ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · exact Or.inr (Or.inl ⟨h1, h2, h3, h4, h5, rfl⟩)
    · rw [h3] at hh; cases hh
  | @voidA A B _ hh hc ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · rw [h3] at hh; cases hh
    · rw [h6] at hc; cases hc
  | @voidB A B _ hh hc ih =>
    rcases ih with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2⟩
    · rw [h6] at hc; cases hc
    · rw [h3] at hh; cases hh

/-- One session with nothing lost, in the wire's order, `A` the initiator: both ends confirm and
settle at one value. -/
def Clean (A B : REnd) : Prop :=
  (raccept true (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).pos).ok = true ∧
  (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).ok = true ∧
  (rsettle true (raccept true (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).pos) true).pos =
  (rsettle true (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos) true).pos

theorem pos_eq {p q : Pos} (h1 : p.chain = q.chain) (h2 : p.ix = q.ix) : p = q := by
  cases p; cases q; simp at h1 h2; simp [h1, h2]

theorem clean_same {A B : REnd} (hc : A.pos.chain = B.pos.chain)
    (near : Near A.pos.ix B.pos.ix) : Clean A B := by
  have cc := clean_confirms near
  obtain ⟨c1, _, _, _, c5, c6⟩ :=
    raccept_same true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos hc
  obtain ⟨d1, _, _, _, d5, d6⟩ := raccept_same true ⟨B.pos, B.held, B.clear, B.settled, false⟩
    (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos
    (by rw [c1]; exact hc.symm)
  obtain ⟨e1, _, _, _, e5, e6⟩ :=
    raccept_same true (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).pos
      (by rw [c1, d1]; exact hc)
  simp only [] at cc
  simp only [c5, c6] at d5 d6 e5 e6
  simp only [d5] at e5 e6
  obtain ⟨k1, k2, k3⟩ := cc
  have okI : (raccept true (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).pos).ok = true := by
    rw [e6]; exact k1
  have okR : (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).ok = true := by
    rw [d6]; exact k2
  refine ⟨okI, okR, ?_⟩
  obtain ⟨s1, s2, _⟩ := rsettle_session
    (raccept true (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos).pos) true
  obtain ⟨t1, t2, _⟩ := rsettle_session (raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos).pos) true
  apply pos_eq
  · rw [s1, t1, e1, c1, d1]; exact hc
  · rw [s2, t2, e5, e6, d5, d6]; exact k3

theorem clean_one_mixed_A {A B : REnd}
    (a1 : A.pos.chain = B.pos.ix :: B.pos.chain) (a2 : A.pos.ix = 0) (a3 : A.held = false)
    (b3 : B.held = true) : Clean A B := by
  have i1 : raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos =
      ⟨A.pos, A.held, A.clear, A.settled, false⟩ :=
    raccept_back true _ _ (by show B.pos.chain ≠ A.pos.chain
                              rw [a1]; exact fun h => cons_ne_self _ _ h.symm) a3
  have r1 : raccept true ⟨B.pos, B.held, B.clear, B.settled, false⟩ A.pos =
      ⟨A.pos, false, false, false, true⟩ :=
    raccept_cross _ _ rfl b3 a1 a2
  unfold Clean
  rw [i1]
  simp only []
  rw [r1]
  obtain ⟨c1, _, _, c4⟩ := raccept_here true ⟨A.pos, A.held, A.clear, A.settled, false⟩ A.pos rfl
  refine ⟨c4, rfl, ?_⟩
  unfold rsettle
  simp [c1, c4]

theorem clean_one_mixed_B {A B : REnd}
    (b1 : B.pos.chain = A.pos.ix :: A.pos.chain) (b2 : B.pos.ix = 0)
    (a3 : A.held = true) : Clean A B := by
  have i1 : raccept true ⟨A.pos, A.held, A.clear, A.settled, false⟩ B.pos =
      ⟨B.pos, false, false, false, true⟩ :=
    raccept_cross _ _ rfl a3 b1 b2
  unfold Clean
  rw [i1]
  simp only []
  obtain ⟨c1, _, _, c4⟩ := raccept_here true ⟨B.pos, B.held, B.clear, B.settled, false⟩ B.pos rfl
  rw [raccept_ok true ⟨B.pos, false, false, false, true⟩ _ rfl]
  refine ⟨rfl, c4, ?_⟩
  unfold rsettle
  simp [c1, c4]

/-- **With rounds too, lost messages never part two ends for good.** After any history of
sessions, confirmations of rounds, rounds taken and rounds dropped, for any number of rounds,
one session with nothing lost confirms both ends and leaves them at one value, whichever end
begins. -/
theorem never_parted_with_rounds {A B : REnd} (h : RReach A B) : Clean A B ∧ Clean B A := by
  have both : ∀ {A B : REnd}, J A B → Clean A B := by
    intro A B j
    rcases j with ⟨h1, h2⟩ | ⟨h1, h2, h3, _, h5, _⟩ | ⟨h1, h2, _, _, h5, _⟩
    · exact clean_same h1 h2
    · exact clean_one_mixed_A h1 h2 h3 h5
    · exact clean_one_mixed_B h1 h2 h5
  have j := J_of_reach h
  exact ⟨both j, both (J_symm j)⟩

/-- **A round is dropped only when the far end cannot have mixed it.** If one end may drop the
round it holds, the other is on the same chain. -/
theorem drop_is_safe {A B : REnd} (h : RReach A B) :
    (A.held = true → A.clear = true → B.pos.chain = A.pos.chain) ∧
    (B.held = true → B.clear = true → A.pos.chain = B.pos.chain) := by
  rcases J_of_reach h with ⟨h1, _⟩ | ⟨_, _, h3, _, _, h6⟩ | ⟨_, _, h3, _, _, h6⟩
  · exact ⟨fun _ _ => h1.symm, fun _ _ => h1⟩
  · exact ⟨fun ha _ => (by rw [h3] at ha; cases ha), fun _ hc => (by rw [h6] at hc; cases hc)⟩
  · exact ⟨fun _ hc => (by rw [h6] at hc; cases hc), fun hb _ => (by rw [h3] at hb; cases hb)⟩

/-- **A new round is taken only when the far end has followed the last one.** An end that is
settled, and so may take a round, is on the far end's chain, or the far end mixed a round in at
its value and it has not followed yet; the far end is never behind it on an older chain. -/
theorem settled_means_followed {A B : REnd} (h : RReach A B) :
    (A.settled = true → A.pos.chain = B.pos.chain ∨ B.pos.chain = A.pos.ix :: A.pos.chain) ∧
    (B.settled = true → B.pos.chain = A.pos.chain ∨ A.pos.chain = B.pos.ix :: B.pos.chain) := by
  rcases J_of_reach h with ⟨h1, _⟩ | ⟨h1, _, _, h4, _, _⟩ | ⟨h1, _, _, h4, _, _⟩
  · exact ⟨fun _ => Or.inl h1, fun _ => Or.inl h1.symm⟩
  · exact ⟨fun hs => (by rw [h4] at hs; cases hs), fun _ => Or.inr h1⟩
  · exact ⟨fun _ => Or.inr h1, fun hs => (by rw [h4] at hs; cases hs)⟩

/-- The same, said as the far end not being behind: a settled end's chain is never the far end's
with one more round in front. -/
theorem settled_not_ahead {A B : REnd} (h : RReach A B) :
    (A.settled = true → ∀ b, A.pos.chain ≠ b :: B.pos.chain) ∧
    (B.settled = true → ∀ b, B.pos.chain ≠ b :: A.pos.chain) := by
  obtain ⟨sa, sb⟩ := settled_means_followed h
  constructor
  · intro hs b he
    rcases sa hs with h1 | h1
    · rw [h1] at he; exact cons_ne_self _ _ he.symm
    · have := congrArg List.length (h1.trans (congrArg (A.pos.ix :: ·) he))
      simp at this; omega
  · intro hs b he
    rcases sb hs with h1 | h1
    · rw [h1] at he; exact cons_ne_self _ _ he.symm
    · have := congrArg List.length (h1.trans (congrArg (B.pos.ix :: ·) he))
      simp at this; omega

/-- A history in which both ends have mixed two rounds in, one after another. -/
example : ∃ A B : REnd, RReach A B ∧ A.pos.chain.length = 2 ∧ B.pos.chain.length = 2 := by
  have h3 := RReach.round true true
    (RReach.holdB (RReach.holdA (RReach.traded 0) rfl rfl) rfl rfl) rfl rfl
    (RRun.toA_later (RRun.toB_later (RRun.toA_first RRun.start)))
  have h4 := RReach.session true true h3
    (RRun.toA_later (RRun.toB_later (RRun.toA_first RRun.start)))
  have h7 := RReach.round true true (RReach.holdB (RReach.holdA h4 rfl rfl) rfl rfl) rfl rfl
    (RRun.toA_later (RRun.toB_later (RRun.toA_first RRun.start)))
  exact ⟨_, _, h7, rfl, rfl⟩

/-- A history in which one end mixes a round alone, the other follows by its next session, and
then the other mixes the next round alone. -/
example : ∃ A B : REnd, RReach A B ∧ A.pos.chain.length = 2 ∧ B.pos.chain.length = 2 := by
  have h1 := RReach.holdB (RReach.holdA (RReach.traded 0) rfl rfl) rfl rfl
  -- round 1: only A sees B's proof, so only A mixes
  have h2 := RReach.round true true h1 rfl rfl (RRun.toA_first RRun.start)
  -- a session: B sees A's opening proof (on the new chain) and crosses; A sees nothing
  have h3 := RReach.session true true h2 (RRun.toB_first RRun.start)
  -- a clean session settles A
  have h4 := RReach.session true true h3 (RRun.toA_later (RRun.toB_later (RRun.toA_first RRun.start)))
  -- round 2: only B mixes
  have h5 := RReach.round true true (RReach.holdB (RReach.holdA h4 rfl rfl) rfl rfl) rfl rfl
    (RRun.toB_first RRun.start)
  have h6 := RReach.session true true h5 (RRun.toA_first RRun.start)
  exact ⟨_, _, h6, rfl, rfl⟩

/-- **With rounds too, two ends that both confirmed one session hold one value**, so one session
key, after any history. -/
theorem confirmed_agree_with_rounds {A B A' B' : REnd} (h : RReach A B) (r : RRun true A B A' B')
    (ha : A'.ok = true) (hb : B'.ok = true) : A'.pos = B'.pos := by
  rcases J_of_reach h with ⟨h1, h2⟩ | ⟨h1, h2, h3, h4, h5, h6⟩ | ⟨h1, h2, h3, h4, h5, h6⟩
  · obtain ⟨a1, _, _, _, b1, _, _, _, run⟩ := run_of_rrun h1 r
    exact pos_eq (by rw [a1, b1, h1]) (confirmed_agree h2 run ha hb)
  · obtain ⟨p1, _, _, p4⟩ := session_one_mixed h1 h2 h3 h5 h6 r
    rcases p4 with ⟨_, _, _, q4, _⟩ | ⟨q1, _, _⟩
    · rw [hb] at q4; cases q4
    · rw [p1, q1]
  · obtain ⟨p1, _, _, p4⟩ := session_one_mixed h1 h2 h3 h5 h6 (rrun_symm r)
    rcases p4 with ⟨_, _, _, q4, _⟩ | ⟨q1, _, _⟩
    · rw [ha] at q4; cases q4
    · rw [p1, q1]

end Link
