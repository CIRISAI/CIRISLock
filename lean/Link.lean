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

ROUNDS are the second half of this file: one end may mix a round's value in while the other
has not, and the same theorem is proved of that model (`never_parted_with_rounds`), with the
rule for dropping a round (`drop_is_safe`).

WHAT IS NOT MODELLED. A state restored from an older save, two ends that hold different values
for one round (their proofs never match, which is the hash's work), a second round begun before
the first is settled, and the hash itself.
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

A value is now a place on one of two chains: the chain the two ends started on, or the chain
that begins where the round was mixed in. An end also knows whether it holds the round and
whether it may drop it. One round is modelled; a second begins the same model again. -/

/-- Where a value is. `mixed = false`: `ix` steps along the first chain. `mixed = true`: on the
chain that begins where the round was mixed in after `base` steps, `ix` steps along it. -/
structure Pos where
  mixed : Bool
  base : Nat
  ix : Nat
deriving DecidableEq

/-- One end, with what it knows of the round. -/
structure REnd where
  pos : Pos
  held : Bool
  clear : Bool
  ok : Bool

/-- What an end does with a proof made under the value at `q`. `session` is false in a round's
own confirmation. An end that holds the round also tries the values the far end would hold had
it mixed the round at this end's value or later and stepped, `search` moves in all. -/
def raccept (session : Bool) (e : REnd) (q : Pos) : REnd :=
  if e.ok then e
  else if e.pos.mixed = q.mixed ∧ e.pos.base = q.base then
    if q.ix = e.pos.ix then { e with ok := true }
    else if e.pos.ix < q.ix ∧ q.ix ≤ e.pos.ix + search then
      { e with pos := ⟨e.pos.mixed, e.pos.base, q.ix⟩, ok := true }
    else e
  else if session = true ∧ e.held = true ∧ e.pos.mixed = false ∧ q.mixed = true
      ∧ e.pos.ix ≤ q.base ∧ (q.base - e.pos.ix) + q.ix ≤ search then
    ⟨q, false, false, true⟩
  else e

/-- Where an end is after the attempt. A session moves it one step and lets it drop a round it
still holds. A round's confirmation moves it to the start of the mixed chain. -/
def rsettle (session : Bool) (e : REnd) (finished : Bool) : REnd :=
  if e.ok = true ∧ finished = true then
    if session = true then ⟨⟨e.pos.mixed, e.pos.base, e.pos.ix + 1⟩, e.held, e.held, false⟩
    else ⟨⟨true, e.pos.ix, 0⟩, false, false, false⟩
  else ⟨e.pos, e.held, e.clear, false⟩

/-- Everything a network can make of one attempt. -/
inductive RRun (s : Bool) (a0 b0 : REnd) : REnd → REnd → Prop
  | start : RRun s a0 b0 ⟨a0.pos, a0.held, a0.clear, false⟩ ⟨b0.pos, b0.held, b0.clear, false⟩
  | toA_first {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 (raccept s A b0.pos) B
  | toA_later {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 (raccept s A B.pos) B
  | toB_first {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 A (raccept s B a0.pos)
  | toB_later {A B : REnd} : RRun s a0 b0 A B → RRun s a0 b0 A (raccept s B A.pos)

/-- Every history: sessions, confirmations of the round, an end taking the round, an end opening
a confirmation alone, an end dropping the round when it may. -/
inductive RReach : REnd → REnd → Prop
  | traded (v : Nat) : RReach ⟨⟨false, 0, v⟩, false, false, false⟩ ⟨⟨false, 0, v⟩, false, false, false⟩
  | session {A B A' B' : REnd} (fa fb : Bool) :
      RReach A B → RRun true A B A' B' → RReach (rsettle true A' fa) (rsettle true B' fb)
  | round {A B A' B' : REnd} (fa fb : Bool) :
      RReach A B → A.held = true → B.held = true →
      RRun false ⟨A.pos, A.held, false, A.ok⟩ ⟨B.pos, B.held, false, B.ok⟩ A' B' →
      RReach (rsettle false A' fa) (rsettle false B' fb)
  | holdA {A B : REnd} : RReach A B → A.pos.mixed = false → A.held = false →
      RReach ⟨A.pos, true, false, A.ok⟩ B
  | holdB {A B : REnd} : RReach A B → B.pos.mixed = false → B.held = false →
      RReach A ⟨B.pos, true, false, B.ok⟩
  | openA {A B : REnd} : RReach A B → A.held = true → RReach ⟨A.pos, A.held, false, A.ok⟩ B
  | openB {A B : REnd} : RReach A B → B.held = true → RReach A ⟨B.pos, B.held, false, B.ok⟩
  | voidA {A B : REnd} : RReach A B → A.held = true → A.clear = true →
      RReach ⟨A.pos, false, false, A.ok⟩ B
  | voidB {A B : REnd} : RReach A B → B.held = true → B.clear = true →
      RReach A ⟨B.pos, false, false, B.ok⟩

/-- On one chain, `raccept` is `accept` on the indices and touches nothing else. -/
theorem raccept_same (s : Bool) (e : REnd) (q : Pos)
    (hm : e.pos.mixed = q.mixed) (hb : e.pos.base = q.base) :
    (raccept s e q).pos.mixed = e.pos.mixed ∧ (raccept s e q).pos.base = e.pos.base ∧
    (raccept s e q).held = e.held ∧ (raccept s e q).clear = e.clear ∧
    (raccept s e q).pos.ix = (accept ⟨e.pos.ix, e.ok⟩ q.ix).ix ∧
    (raccept s e q).ok = (accept ⟨e.pos.ix, e.ok⟩ q.ix).ok := by
  unfold raccept accept
  cases hok : e.ok with
  | true => simp [hok]
  | false =>
    by_cases h1 : q.ix = e.pos.ix
    · simp [hok, hm, hb, h1]
    · by_cases h2 : e.pos.ix < q.ix ∧ q.ix ≤ e.pos.ix + search
      · simp [hok, hm, hb, h1, h2]
      · simp [hok, hm, hb, h1, h2]

/-- An attempt between two ends on one chain is a `Run` on their indices. -/
theorem run_of_rrun {s : Bool} {a0 b0 A B : REnd}
    (hm : a0.pos.mixed = b0.pos.mixed) (hb : a0.pos.base = b0.pos.base) (r : RRun s a0 b0 A B) :
    A.pos.mixed = a0.pos.mixed ∧ A.pos.base = a0.pos.base ∧ A.held = a0.held ∧ A.clear = a0.clear ∧
    B.pos.mixed = b0.pos.mixed ∧ B.pos.base = b0.pos.base ∧ B.held = b0.held ∧ B.clear = b0.clear ∧
    Run a0.pos.ix b0.pos.ix ⟨A.pos.ix, A.ok⟩ ⟨B.pos.ix, B.ok⟩ := by
  induction r with
  | start => exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, Run.start⟩
  | @toA_first A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s A b0.pos (by rw [a1, hm]) (by rw [a2, hb])
    refine ⟨by rw [c1, a1], by rw [c2, a2], by rw [c3, a3], by rw [c4, a4], b1, b2, b3, b4, ?_⟩
    have := Run.toA_first run
    rw [c5, c6]; exact this
  | @toA_later A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s A B.pos (by rw [a1, b1, hm]) (by rw [a2, b2, hb])
    refine ⟨by rw [c1, a1], by rw [c2, a2], by rw [c3, a3], by rw [c4, a4], b1, b2, b3, b4, ?_⟩
    have := Run.toA_later run
    rw [c5, c6]; exact this
  | @toB_first A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s B a0.pos (by rw [b1, hm]) (by rw [b2, hb])
    refine ⟨a1, a2, a3, a4, by rw [c1, b1], by rw [c2, b2], by rw [c3, b3], by rw [c4, b4], ?_⟩
    have := Run.toB_first run
    rw [c5, c6]; exact this
  | @toB_later A B _ ih =>
    obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ := ih
    obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same s B A.pos (by rw [b1, a1, hm]) (by rw [b2, a2, hb])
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

/-- What every reachable pair looks like, between attempts. Both on the first chain and near; or
one end mixed alone and the other is where it mixed, holds the round and may not drop it; or
both on the mixed chain and near. -/
def J (A B : REnd) : Prop :=
  (A.pos.mixed = false ∧ B.pos.mixed = false ∧ A.pos.base = B.pos.base ∧ Near A.pos.ix B.pos.ix) ∨
  (A.pos.mixed = true ∧ A.pos.ix = 0 ∧ A.held = false ∧
    B.pos.mixed = false ∧ B.pos.ix = A.pos.base ∧ B.held = true ∧ B.clear = false) ∨
  (B.pos.mixed = true ∧ B.pos.ix = 0 ∧ B.held = false ∧
    A.pos.mixed = false ∧ A.pos.ix = B.pos.base ∧ A.held = true ∧ A.clear = false) ∨
  (A.pos.mixed = true ∧ B.pos.mixed = true ∧ A.pos.base = B.pos.base ∧ Near A.pos.ix B.pos.ix ∧
    A.held = false ∧ B.held = false)


theorem J_symm {A B : REnd} (h : J A B) : J B A := by
  unfold J at h ⊢
  unfold Near at h ⊢
  rcases h with ⟨h1, h2, h3, h4, h5⟩ | h | h | ⟨h1, h2, h3, ⟨h4, h5⟩, h6, h7⟩
  · exact Or.inl ⟨h2, h1, h3.symm, h5, h4⟩
  · exact Or.inr (Or.inr (Or.inl h))
  · exact Or.inr (Or.inl h)
  · exact Or.inr (Or.inr (Or.inr ⟨h2, h1, h3.symm, ⟨h5, h4⟩, h7, h6⟩))

/-- `rsettle` on one chain is `settle` on the index. -/
theorem rsettle_session (e : REnd) (f : Bool) :
    (rsettle true e f).pos.mixed = e.pos.mixed ∧ (rsettle true e f).pos.base = e.pos.base ∧
    (rsettle true e f).pos.ix = settle ⟨e.pos.ix, e.ok⟩ f ∧ (rsettle true e f).held = e.held := by
  unfold rsettle settle
  by_cases h : e.ok = true ∧ f = true
  · simp [h]
  · simp [h]

/-- A session keeps `J` when both ends are on one chain. -/
theorem J_session_same {A B A' B' : REnd} (fa fb : Bool)
    (hm : A.pos.mixed = B.pos.mixed) (hb : A.pos.base = B.pos.base)
    (near : Near A.pos.ix B.pos.ix) (hh : A.pos.mixed = true → A.held = false ∧ B.held = false)
    (r : RRun true A B A' B') : J (rsettle true A' fa) (rsettle true B' fb) := by
  obtain ⟨a1, a2, a3, _, b1, b2, b3, _, run⟩ := run_of_rrun hm hb r
  have sn := stay_near near run fa fb
  obtain ⟨p1, p2, p3, p4⟩ := rsettle_session A' fa
  obtain ⟨q1, q2, q3, q4⟩ := rsettle_session B' fb
  unfold J
  cases hmix : A.pos.mixed with
  | false =>
    refine Or.inl ⟨by rw [p1, a1, hmix], by rw [q1, b1, ← hm, hmix], by rw [p2, q2, a2, b2, hb], ?_⟩
    rw [p3, q3]; exact sn
  | true =>
    obtain ⟨ha, hbh⟩ := hh hmix
    refine Or.inr (Or.inr (Or.inr ⟨by rw [p1, a1, hmix], by rw [q1, b1, ← hm, hmix],
      by rw [p2, q2, a2, b2, hb], ?_, by rw [p4, a3, ha], by rw [q4, b3, hbh]⟩))
    rw [p3, q3]; exact sn


theorem raccept_ok (s : Bool) (e : REnd) (q : Pos) (h : e.ok = true) : raccept s e q = e := by
  unfold raccept; simp [h]

/-- An end on the mixed chain makes nothing of a proof from the first chain. -/
theorem raccept_back (s : Bool) (e : REnd) (q : Pos) (h1 : e.pos.mixed = true) (h2 : q.mixed = false) :
    raccept s e q = e := by
  unfold raccept
  cases hok : e.ok with
  | true => simp
  | false => simp [h1, h2]

/-- A proof made under an end's own value confirms it and moves nothing. -/
theorem raccept_here (s : Bool) (e : REnd) (q : Pos) (h : q = e.pos) :
    (raccept s e q).pos = e.pos ∧ (raccept s e q).held = e.held ∧ (raccept s e q).ok = true := by
  unfold raccept
  cases hok : e.ok with
  | true => simp [hok]
  | false => simp [h]

/-- An end that holds the round, shown a proof from the start of the mixed chain at its own
step, moves there and no longer holds the round. -/
theorem raccept_cross (e : REnd) (q : Pos) (hok : e.ok = false) (hm : e.pos.mixed = false)
    (hq : q.mixed = true) (hh : e.held = true) (hix : e.pos.ix = q.base) (hq0 : q.ix = 0) :
    raccept true e q = ⟨q, false, false, true⟩ := by
  unfold raccept
  simp [hok, hm, hq, hh, hix, hq0]

theorem rrun_symm {s : Bool} {a0 b0 A B : REnd} (r : RRun s a0 b0 A B) : RRun s b0 a0 B A := by
  induction r with
  | start => exact RRun.start
  | toA_first _ ih => exact RRun.toB_first ih
  | toA_later _ ih => exact RRun.toB_later ih
  | toB_first _ ih => exact RRun.toA_first ih
  | toB_later _ ih => exact RRun.toA_later ih

/-- A session when one end has mixed alone: the other either stays, or moves to it. -/
theorem session_one_mixed {A B A' B' : REnd}
    (a1 : A.pos.mixed = true) (a2 : A.pos.ix = 0) (a3 : A.held = false)
    (b1 : B.pos.mixed = false) (b2 : B.pos.ix = A.pos.base) (b3 : B.held = true) (b4 : B.clear = false)
    (r : RRun true A B A' B') :
    A'.pos = A.pos ∧ A'.held = false ∧
    ((B'.pos = B.pos ∧ B'.held = true ∧ B'.clear = false ∧ B'.ok = false ∧ A'.ok = false) ∨
     (B'.pos = A.pos ∧ B'.held = false ∧ B'.ok = true)) := by
  induction r with
  | start => exact ⟨rfl, a3, Or.inl ⟨rfl, b3, b4, rfl, rfl⟩⟩
  | @toA_first A' B' _ ih =>
    obtain ⟨p1, p2, p3⟩ := ih
    rw [raccept_back true A' B.pos (by rw [p1, a1]) b1]
    exact ⟨p1, p2, p3⟩
  | @toA_later A' B' _ ih =>
    obtain ⟨p1, p2, p3⟩ := ih
    rcases p3 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [raccept_back true A' B'.pos (by rw [p1, a1]) (by rw [q1, b1])]
      exact ⟨p1, p2, Or.inl ⟨q1, q2, q3, q4, q5⟩⟩
    · obtain ⟨c1, c2, _⟩ := raccept_here true A' B'.pos (by rw [q1, p1])
      exact ⟨by rw [c1, p1], by rw [c2, p2], Or.inr ⟨q1, q2, q3⟩⟩
  | @toB_first A' B' _ ih =>
    obtain ⟨p1, p2, p3⟩ := ih
    rcases p3 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [raccept_cross B' A.pos q4 (by rw [q1, b1]) a1 q2 (by rw [q1, b2]) a2]
      exact ⟨p1, p2, Or.inr ⟨rfl, rfl, rfl⟩⟩
    · rw [raccept_ok true B' A.pos q3]
      exact ⟨p1, p2, Or.inr ⟨q1, q2, q3⟩⟩
  | @toB_later A' B' _ ih =>
    obtain ⟨p1, p2, p3⟩ := ih
    rcases p3 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
    · rw [p1, raccept_cross B' A.pos q4 (by rw [q1, b1]) a1 q2 (by rw [q1, b2]) a2]
      exact ⟨rfl, p2, Or.inr ⟨rfl, rfl, rfl⟩⟩
    · rw [raccept_ok true B' A'.pos q3]
      exact ⟨p1, p2, Or.inr ⟨q1, q2, q3⟩⟩

theorem J_session_one_mixed {A B A' B' : REnd} (fa fb : Bool)
    (a1 : A.pos.mixed = true) (a2 : A.pos.ix = 0) (a3 : A.held = false)
    (b1 : B.pos.mixed = false) (b2 : B.pos.ix = A.pos.base) (b3 : B.held = true) (b4 : B.clear = false)
    (r : RRun true A B A' B') : J (rsettle true A' fa) (rsettle true B' fb) := by
  obtain ⟨p1, p2, p3⟩ := session_one_mixed a1 a2 a3 b1 b2 b3 b4 r
  obtain ⟨s1, s2, s3, s4⟩ := rsettle_session A' fa
  obtain ⟨t1, t2, t3, t4⟩ := rsettle_session B' fb
  unfold J
  rcases p3 with ⟨q1, q2, q3, q4, q5⟩ | ⟨q1, q2, q3⟩
  · have ea : rsettle true A' fa = ⟨A'.pos, A'.held, A'.clear, false⟩ := by unfold rsettle; simp [q5]
    have eb : rsettle true B' fb = ⟨B'.pos, B'.held, B'.clear, false⟩ := by unfold rsettle; simp [q4]
    rw [ea, eb]
    exact Or.inr (Or.inl ⟨by simp [p1, a1], by simp [p1, a2], by simp [p2],
      by simp [q1, b1], by simp [q1, p1, b2], by simp [q2], by simp [q3]⟩)
  · refine Or.inr (Or.inr (Or.inr ⟨by rw [s1, p1, a1], by rw [t1, q1, a1], by rw [s2, t2, p1, q1], ?_,
      by rw [s4, p2], by rw [t4, q2]⟩))
    rw [s3, t3, p1, q1, a2]
    have h0 : ∀ (o f : Bool), settle ⟨0, o⟩ f ≤ 1 := by
      intro o f; unfold settle; split <;> simp
    have ha := h0 A'.ok fa
    have hb := h0 B'.ok fb
    unfold Near; omega

/-- A round's confirmation between two ends on the first chain that both hold the round. -/
theorem J_round {A B A' B' : REnd} (fa fb : Bool)
    (hma : A.pos.mixed = false) (hmb : B.pos.mixed = false) (hb : A.pos.base = B.pos.base)
    (near : Near A.pos.ix B.pos.ix) (ha : A.held = true) (hbh : B.held = true)
    (r : RRun false ⟨A.pos, A.held, false, A.ok⟩ ⟨B.pos, B.held, false, B.ok⟩ A' B') :
    J (rsettle false A' fa) (rsettle false B' fb) := by
  obtain ⟨a1, a2, a3, a4, b1, b2, b3, b4, run⟩ :=
    run_of_rrun (a0 := ⟨A.pos, A.held, false, A.ok⟩) (b0 := ⟨B.pos, B.held, false, B.ok⟩)
      (by simp [hma, hmb]) (by simp [hb]) r
  simp at a1 a2 a3 a4 b1 b2 b3 b4 run
  have agree := confirmed_agree near run
  obtain ⟨th1, th2⟩ := there_if_confirmed near run
  have sn := stay_near near run false false
  simp [settle] at sn agree th1 th2
  unfold J rsettle
  by_cases hA : A'.ok = true ∧ fa = true
  · by_cases hB : B'.ok = true ∧ fb = true
    · simp [hA, hB]
      exact ⟨agree hA.1 hB.1, by unfold Near; omega⟩
    · simp [hA, hB]
      exact Or.inl ⟨b1.trans hmb, th1 hA.1, b3.trans hbh, b4⟩
  · by_cases hB : B'.ok = true ∧ fb = true
    · simp [hA, hB]
      exact Or.inl ⟨a1.trans hma, th2 hB.1, a3.trans ha, a4⟩
    · simp [hA, hB]
      exact Or.inl ⟨a1.trans hma, b1.trans hmb, by rw [a2, b2, hb], sn⟩


/-- **Every reachable pair is one of the three shapes.** -/
theorem J_of_reach {A B : REnd} (h : RReach A B) : J A B := by
  induction h with
  | traded v => exact Or.inl ⟨rfl, rfl, rfl, by unfold Near; omega⟩
  | @session A B A' B' fa fb _ r ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact J_session_same fa fb (by rw [h1, h2]) h3 h4 (by intro h; rw [h1] at h; cases h) r
    · exact J_session_one_mixed fa fb h1 h2 h3 h4 h5 h6 h7 r
    · exact J_symm (J_session_one_mixed fb fa h1 h2 h3 h4 h5 h6 h7 (rrun_symm r))
    · exact J_session_same fa fb (by rw [h1, h2]) h3 h4 (fun _ => ⟨h5, h6⟩) r
  | @round A B A' B' fa fb _ ha hb r ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact J_round fa fb h1 h2 h3 h4 ha hb r
    · rw [h3] at ha; cases ha
    · rw [h3] at hb; cases hb
    · rw [h5] at ha; cases ha
  | @holdA A B _ hm hh ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · rw [h1] at hm; cases hm
    · rw [h6] at hh; cases hh
    · rw [h1] at hm; cases hm
  | @holdB A B _ hm hh ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · rw [h6] at hh; cases hh
    · rw [h1] at hm; cases hm
    · rw [h2] at hm; cases hm
  | @openA A B _ hh ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · rw [h3] at hh; cases hh
    · exact Or.inr (Or.inr (Or.inl ⟨h1, h2, h3, h4, h5, h6, rfl⟩))
    · rw [h5] at hh; cases hh
  | @openB A B _ hh ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · exact Or.inr (Or.inl ⟨h1, h2, h3, h4, h5, h6, rfl⟩)
    · rw [h3] at hh; cases hh
    · rw [h6] at hh; cases hh
  | @voidA A B _ hh hc ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · rw [h3] at hh; cases hh
    · rw [h7] at hc; cases hc
    · rw [h5] at hh; cases hh
  | @voidB A B _ hh hc ih =>
    rcases ih with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ | ⟨h1, h2, h3, h4, h5, h6, h7⟩ |
      ⟨h1, h2, h3, h4, h5, h6⟩
    · exact Or.inl ⟨h1, h2, h3, h4⟩
    · rw [h7] at hc; cases hc
    · rw [h3] at hh; cases hh
    · rw [h6] at hh; cases hh

/-- One session with nothing lost, in the wire's order, `A` the initiator: both ends confirm and
settle at one value. -/
def Clean (A B : REnd) : Prop :=
  (raccept true (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).pos).ok = true ∧
  (raccept true ⟨B.pos, B.held, B.clear, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).ok = true ∧
  (rsettle true (raccept true (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).pos) true).pos =
  (rsettle true (raccept true ⟨B.pos, B.held, B.clear, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos) true).pos

theorem pos_eq {p q : Pos} (h1 : p.mixed = q.mixed) (h2 : p.base = q.base) (h3 : p.ix = q.ix) : p = q := by
  cases p; cases q; simp at h1 h2 h3; simp [h1, h2, h3]

theorem clean_same {A B : REnd} (hm : A.pos.mixed = B.pos.mixed) (hb : A.pos.base = B.pos.base)
    (near : Near A.pos.ix B.pos.ix) : Clean A B := by
  have run := run_of_rrun (s := true) hm hb
    (RRun.toA_later (RRun.toB_later (RRun.toA_first (RRun.start (s := true) (a0 := A) (b0 := B)))))
  obtain ⟨a1, a2, _, _, b1, b2, _, _, run⟩ := run
  have agree := confirmed_agree near run
  have cc := clean_confirms near
  obtain ⟨c1, c2, c3, c4, c5, c6⟩ := raccept_same true ⟨A.pos, A.held, A.clear, false⟩ B.pos hm hb
  obtain ⟨d1, d2, d3, d4, d5, d6⟩ := raccept_same true ⟨B.pos, B.held, B.clear, false⟩
    (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos (by rw [c1]; exact hm.symm) (by rw [c2]; exact hb.symm)
  obtain ⟨e1, e2, e3, e4, e5, e6⟩ := raccept_same true (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos)
    (raccept true ⟨B.pos, B.held, B.clear, false⟩ (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).pos
    (by rw [c1, d1]; exact hm) (by rw [c2, d2]; exact hb)
  simp only [] at cc
  simp only [c5, c6] at d5 d6 e5 e6
  simp only [d5] at e5 e6
  obtain ⟨k1, k2, k3⟩ := cc
  have okI : (raccept true (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).pos).ok = true := by rw [e6]; exact k1
  have okR : (raccept true ⟨B.pos, B.held, B.clear, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).ok = true := by rw [d6]; exact k2
  refine ⟨okI, okR, ?_⟩
  obtain ⟨s1, s2, s3, _⟩ := rsettle_session (raccept true (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos)
      (raccept true ⟨B.pos, B.held, B.clear, false⟩
        (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos).pos) true
  obtain ⟨t1, t2, t3, _⟩ := rsettle_session (raccept true ⟨B.pos, B.held, B.clear, false⟩
      (raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos).pos) true
  apply pos_eq
  · rw [s1, t1, e1, c1, d1]; exact hm
  · rw [s2, t2, e2, c2, d2]; exact hb
  · rw [s3, t3, e5, e6, d5, d6]; exact k3

theorem clean_one_mixed_A {A B : REnd}
    (a1 : A.pos.mixed = true) (a2 : A.pos.ix = 0)
    (b1 : B.pos.mixed = false) (b2 : B.pos.ix = A.pos.base) (b3 : B.held = true) : Clean A B := by
  have i1 : raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos = ⟨A.pos, A.held, A.clear, false⟩ :=
    raccept_back true _ _ a1 b1
  have r1 : raccept true ⟨B.pos, B.held, B.clear, false⟩ A.pos = ⟨A.pos, false, false, true⟩ :=
    raccept_cross _ _ rfl b1 a1 b3 b2 a2
  unfold Clean
  rw [i1]
  simp only []
  rw [r1]
  obtain ⟨c1, c2, c3⟩ := raccept_here true ⟨A.pos, A.held, A.clear, false⟩ A.pos rfl
  refine ⟨c3, rfl, ?_⟩
  unfold rsettle
  simp [c1, c3]

theorem clean_one_mixed_B {A B : REnd}
    (b1 : B.pos.mixed = true) (b2 : B.pos.ix = 0)
    (a1 : A.pos.mixed = false) (a2 : A.pos.ix = B.pos.base) (a3 : A.held = true) : Clean A B := by
  have i1 : raccept true ⟨A.pos, A.held, A.clear, false⟩ B.pos = ⟨B.pos, false, false, true⟩ :=
    raccept_cross _ _ rfl a1 b1 a3 a2 b2
  unfold Clean
  rw [i1]
  simp only []
  obtain ⟨c1, c2, c3⟩ := raccept_here true ⟨B.pos, B.held, B.clear, false⟩ B.pos rfl
  rw [raccept_ok true ⟨B.pos, false, false, true⟩ _ rfl]
  refine ⟨rfl, c3, ?_⟩
  unfold rsettle
  simp [c1, c3]

/-- **With rounds too, lost messages never part two ends for good.** After any history of
sessions, confirmations of a round, rounds taken and rounds dropped, one session with nothing
lost confirms both ends and leaves them at one value, whichever end begins. -/
theorem never_parted_with_rounds {A B : REnd} (h : RReach A B) : Clean A B ∧ Clean B A := by
  have j := J_of_reach h
  constructor
  · rcases j with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, _, h4, h5, h6, _⟩ | ⟨h1, h2, _, h4, h5, h6, _⟩ |
      ⟨h1, h2, h3, h4, _, _⟩
    · exact clean_same (by rw [h1, h2]) h3 h4
    · exact clean_one_mixed_A h1 h2 h4 h5 h6
    · exact clean_one_mixed_B h1 h2 h4 h5 h6
    · exact clean_same (by rw [h1, h2]) h3 h4
  · rcases J_symm j with ⟨h1, h2, h3, h4⟩ | ⟨h1, h2, _, h4, h5, h6, _⟩ | ⟨h1, h2, _, h4, h5, h6, _⟩ |
      ⟨h1, h2, h3, h4, _, _⟩
    · exact clean_same (by rw [h1, h2]) h3 h4
    · exact clean_one_mixed_A h1 h2 h4 h5 h6
    · exact clean_one_mixed_B h1 h2 h4 h5 h6
    · exact clean_same (by rw [h1, h2]) h3 h4

/-- **A round is dropped only when the far end cannot have mixed it.** If one end may drop the
round, the other is not on the mixed chain. -/
theorem drop_is_safe {A B : REnd} (h : RReach A B) :
    (A.held = true → A.clear = true → B.pos.mixed = false) ∧
    (B.held = true → B.clear = true → A.pos.mixed = false) := by
  have j := J_of_reach h
  rcases j with ⟨h1, h2, _, _⟩ | ⟨_, _, h3, h4, _, _, h7⟩ | ⟨_, _, h3, h4, _, _, h7⟩ | ⟨_, _, _, _, h5, h6⟩
  · exact ⟨fun _ _ => h2, fun _ _ => h1⟩
  · exact ⟨fun ha _ => (by rw [h3] at ha; cases ha), fun _ hc => (by rw [h7] at hc; cases hc)⟩
  · exact ⟨fun _ hc => (by rw [h7] at hc; cases hc), fun hb _ => (by rw [h3] at hb; cases hb)⟩
  · exact ⟨fun ha _ => (by rw [h5] at ha; cases ha), fun hb _ => (by rw [h6] at hb; cases hb)⟩

end Link
