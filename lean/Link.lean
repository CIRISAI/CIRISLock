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

HALVES AT DIFFERENT TIMES are the third part. Above, both halves of an attempt start from one
joint state. There (`Act`, `AReach`) each end opens its half at its own time: the initiator's half
opens with its fresh bytes before it knows the responder's, the responder answers any id it is
shown with fresh bytes of its own, an end may drop a half and open another, and the network may
give any proof ever made, at any time, to any half of the other role with the same pair and kind.
An end has at most one half open and, while it has one, does nothing else. When neither end has a
half open, the two ends are a pair the second part's model reaches (`async_quiet_reach`), so they
are in one of its shapes (`async_quiet_J`) and one clean session confirms them at one value
(`async_never_parted`); and two halves of one session that both confirmed hold one value
(`async_confirmed_agree`).

THE CLEAR is the fourth part (`namespace Clear`, at the end), a model of its own: two ends of a
first round's value, three messages that stay deliverable for ever, and an end that may become
proven at any step while it holds the value and is not frozen. It proves that no end drops a
value the far end has proven (`never_drops_a_proven_value`), or one the far end could still
prove (`never_proven_after`), and that from any state a frozen end can be thawed or dropped
within two steps, the far end's answer and its hearing of it (`clear_ends`): such a schedule
exists. What it leaves out
is said at its head.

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
    has, and more. What the proofs say of the reference also rests on one fact this file does
    not state: at one value an end makes proofs for at most one round, and once it has made one
    it holds that round until it leaves that value. A proof for a round clears the mark that
    lets it be dropped; only a finished session sets the mark, that finish steps the value, and
    a load clears it. So where one end is behind by a round, the round it holds is the one the
    other mixed.
  - A first round as such: its value is a chain's start like any other.
  - The limit on bad proofs in one attempt, which acts as a loss.
  - The reference never saves the flag that lets a round be dropped; here it is kept.
  - Unguessable bytes. In the third part fresh bytes are a counter, and an end is shown only
    bytes that were already made: a made-up value that hits bytes made later is a guess of fresh
    random bytes, and is the randomness's work, assumed here. A made-up value that hits nothing
    is in the model: it is a pair no half of the other end ever has.
  - Other peers. The third part has two ends; "does nothing else" is with this peer.
  - The flag that says a secret was traded at contact. It changes nothing in the machine.
  - Role order in the first part: `never_parted` gives the clean session with one end as the
    initiator; `never_parted_with_rounds` gives it in both orders.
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

/-! ## Halves that open at different times

In the model above both halves of an attempt start from one joint state. Here each end opens its
half of an attempt at its own time, may drop it and open others, and the network may give any
proof ever made, at any time, to any half it fits. An end has at most one half open, and while it
has one it does nothing else. The initiator's half opens with its fresh bytes (an offer) and is
completed when it is shown any responder's bytes; the responder answers any id it is shown that
was ever made, with fresh bytes of its own. A half accepts only a proof made for its own pair, of
its own kind, by the other role. -/

/-- One end's half of an attempt. `id` is the initiator's fresh bytes, `rid` the responder's once
known (`none`: an offer not yet completed), `round` a round's confirmation rather than a session. -/
structure Half where
  id : Nat
  rid : Option Nat
  init : Bool
  round : Bool
deriving DecidableEq

/-- A proof: the pair it was made for, the role and kind it was made in, and the value it was made
under. -/
structure Proof where
  id : Nat
  rid : Nat
  fromInit : Bool
  round : Bool
  pos : Pos
deriving DecidableEq

/-- An end and the half it has open, if any. -/
structure AEnd where
  e : REnd
  half : Option Half

/-- The whole state: both ends, every proof ever made, and the next fresh number. The proofs are
kept in two lists, those end `A` made and those end `B` made; no step reads which list a proof is
in (a half takes a proof from either), the split is there only for the proof of the theorems. -/
structure AState where
  a : AEnd
  b : AEnd
  pa : List Proof
  pb : List Proof
  ctr : Nat

/-- What one end can do. `c` is the next fresh number, `far` the proofs the other end made, `px`
those this end made. -/
inductive Act (c : Nat) (far : List Proof) : AEnd → List Proof → AEnd → List Proof → Nat → Prop
  /-- Open an initiator's half with fresh bytes `c`. It makes no proof. -/
  | offer {X : AEnd} {px : List Proof} (r : Bool) :
      X.half = none → (r = true → X.e.held = true) →
      Act c far X px ⟨⟨X.e.pos, X.e.held, X.e.clear, X.e.settled, false⟩, some ⟨c, none, true, r⟩⟩
        px (c + 1)
  /-- Answer any id ever made with fresh bytes `c`, and make the responder's proof at once. -/
  | answer {X : AEnd} {px : List Proof} (n : Nat) (r : Bool) :
      X.half = none → n < c → (r = true → X.e.held = true) →
      Act c far X px
        ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, false⟩, some ⟨n, some c, false, r⟩⟩
        (⟨n, c, false, r, X.e.pos⟩ :: px) (c + 1)
  /-- Complete an offer with any responder bytes ever made, and make the initiator's proof. -/
  | complete {X : AEnd} {px : List Proof} (n m : Nat) (r : Bool) :
      X.half = some ⟨n, none, true, r⟩ → m < c →
      Act c far X px
        ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, X.e.ok⟩, some ⟨n, some m, true, r⟩⟩
        (⟨n, m, true, r, X.e.pos⟩ :: px) c
  /-- Look at any proof ever made that fits the half, and make a proof under the value the end
  then holds. -/
  | accept {X : AEnd} {px : List Proof} (p : Proof) (n m : Nat) (i r : Bool) :
      (p ∈ px ∨ p ∈ far) → X.half = some ⟨n, some m, i, r⟩ →
      p.id = n → p.rid = m → p.fromInit = !i → p.round = r →
      Act c far X px ⟨raccept (!r) X.e p.pos, X.half⟩
        (⟨n, m, i, r, (raccept (!r) X.e p.pos).pos⟩ :: px) c
  /-- End a completed, confirmed half. -/
  | finish {X : AEnd} {px : List Proof} (n m : Nat) (i r : Bool) :
      X.half = some ⟨n, some m, i, r⟩ → X.e.ok = true →
      Act c far X px ⟨rsettle (!r) X.e true, none⟩ px c
  /-- Give up a half. -/
  | drop {X : AEnd} {px : List Proof} (h : Half) :
      X.half = some h → Act c far X px ⟨rsettle (!h.round) X.e false, none⟩ px c
  /-- Take a round. -/
  | hold {X : AEnd} {px : List Proof} :
      X.half = none → X.e.settled = true → X.e.held = false →
      Act c far X px ⟨⟨X.e.pos, true, false, X.e.settled, X.e.ok⟩, none⟩ px c
  /-- Drop a round when it may. -/
  | void {X : AEnd} {px : List Proof} :
      X.half = none → X.e.held = true → X.e.clear = true →
      Act c far X px ⟨⟨X.e.pos, false, false, X.e.settled, X.e.ok⟩, none⟩ px c

/-- Every history of the two ends, steps of either end in any order. -/
inductive AReach : AState → Prop
  | start (v : Nat) :
      AReach ⟨⟨⟨⟨[], v⟩, false, false, true, false⟩, none⟩, ⟨⟨⟨[], v⟩, false, false, true, false⟩, none⟩,
        [], [], 0⟩
  | stepA {s : AState} {a' : AEnd} {pa' : List Proof} {c' : Nat} :
      AReach s → Act s.ctr s.pb s.a s.pa a' pa' c' → AReach ⟨a', s.b, pa', s.pb, c'⟩
  | stepB {s : AState} {b' : AEnd} {pb' : List Proof} {c' : Nat} :
      AReach s → Act s.ctr s.pa s.b s.pb b' pb' c' → AReach ⟨s.a, b', s.pa, pb', c'⟩

/-! ### Facts about the synchronous model used below -/

theorem rreach_symm {A B : REnd} (h : RReach A B) : RReach B A := by
  induction h with
  | traded v => exact RReach.traded v
  | session fa fb _ r ih => exact RReach.session fb fa ih (rrun_symm r)
  | round fa fb _ ha hb r ih => exact RReach.round fb fa ih hb ha (rrun_symm r)
  | holdA _ hs hh ih => exact RReach.holdB ih hs hh
  | holdB _ hs hh ih => exact RReach.holdA ih hs hh
  | openA _ hh ih => exact RReach.openB ih hh
  | openB _ hh ih => exact RReach.openA ih hh
  | voidA _ hh hc ih => exact RReach.voidB ih hh hc
  | voidB _ hh hc ih => exact RReach.voidA ih hh hc

/-- What an end that is not in an attempt can do to itself: take a round, open a round's
confirmation (which stops it dropping the round), drop a round when it may. -/
inductive Flags : REnd → REnd → Prop
  | refl (e : REnd) : Flags e e
  | hold {e e1 : REnd} : Flags e e1 → e1.settled = true → e1.held = false →
      Flags e ⟨e1.pos, true, false, e1.settled, e1.ok⟩
  | opn {e e1 : REnd} : Flags e e1 → e1.held = true →
      Flags e ⟨e1.pos, e1.held, false, e1.settled, e1.ok⟩
  | void {e e1 : REnd} : Flags e e1 → e1.held = true → e1.clear = true →
      Flags e ⟨e1.pos, false, false, e1.settled, e1.ok⟩

theorem flags_pos_ok {e e' : REnd} (h : Flags e e') : e'.pos = e.pos ∧ e'.ok = e.ok := by
  induction h with
  | refl => exact ⟨rfl, rfl⟩
  | hold _ _ _ ih => exact ih
  | opn _ _ ih => exact ih
  | void _ _ _ ih => exact ih

theorem reach_flags_r {A B B' : REnd} (r : RReach A B) (h : Flags B B') : RReach A B' := by
  induction h with
  | refl => exact r
  | hold _ hs hh ih => exact RReach.holdB ih hs hh
  | opn _ hh ih => exact RReach.openB ih hh
  | void _ hh hc ih => exact RReach.voidB ih hh hc

theorem reach_flags_l {A A' B : REnd} (r : RReach A B) (h : Flags A A') : RReach A' B :=
  rreach_symm (reach_flags_r (rreach_symm r) h)

theorem flags_trans {a b c : REnd} (h1 : Flags a b) (h2 : Flags b c) : Flags a c := by
  induction h2 with
  | refl => exact h1
  | hold _ hs hh ih => exact Flags.hold ih hs hh
  | opn _ hh ih => exact Flags.opn ih hh
  | void _ hh hc ih => exact Flags.void ih hh hc

theorem reach_after_run {s : Bool} {P0 P1 A' B' : REnd} (fa fb : Bool) (r : RReach P0 P1)
    (hr : s = false → P0.held = true ∧ P1.held = true ∧ P0.clear = false ∧ P1.clear = false)
    (run : RRun s P0 P1 A' B') : RReach (rsettle s A' fa) (rsettle s B' fb) := by
  cases s with
  | true => exact RReach.session fa fb r run
  | false =>
    obtain ⟨h1, h2, h3, h4⟩ := hr rfl
    have e0 : (⟨P0.pos, P0.held, false, P0.settled, P0.ok⟩ : REnd) = P0 := by
      cases P0; simp at h3; simp [h3]
    have e1 : (⟨P1.pos, P1.held, false, P1.settled, P1.ok⟩ : REnd) = P1 := by
      cases P1; simp at h4; simp [h4]
    exact RReach.round fa fb r h1 h2 (by rw [e0, e1]; exact run)

theorem raccept_cases (s : Bool) (e : REnd) (q : Pos) :
    raccept s e q = e ∨ (raccept s e q).ok = true := by
  unfold raccept
  by_cases h0 : e.ok = true
  · simp [h0]
  · by_cases h1 : q.chain = e.pos.chain
    · by_cases h2 : q.ix = e.pos.ix
      · simp [h0, h1, h2]
      · by_cases h3 : e.pos.ix < q.ix ∧ q.ix ≤ e.pos.ix + search
        · simp [h0, h1, h2, h3]
        · simp [h0, h1, h2, h3]
    · by_cases h4 : s = true ∧ e.held = true ∧ crosses e.pos q = true
      · simp [h0, h1, h4]
      · simp only [h0, h1, h4]; simp

/-- In an attempt an end moves only when it confirms. -/
theorem rrun_notok {s : Bool} {a0 b0 A B : REnd} (r : RRun s a0 b0 A B) :
    (A.ok = false → A.pos = a0.pos) ∧ (B.ok = false → B.pos = b0.pos) := by
  induction r with
  | start => exact ⟨fun _ => rfl, fun _ => rfl⟩
  | @toA_first A B _ ih =>
    refine ⟨?_, ih.2⟩
    rcases raccept_cases s A b0.pos with h | h
    · rw [h]; exact ih.1
    · intro h'; rw [h] at h'; cases h'
  | @toA_later A B _ ih =>
    refine ⟨?_, ih.2⟩
    rcases raccept_cases s A B.pos with h | h
    · rw [h]; exact ih.1
    · intro h'; rw [h] at h'; cases h'
  | @toB_first A B _ ih =>
    refine ⟨ih.1, ?_⟩
    rcases raccept_cases s B a0.pos with h | h
    · rw [h]; exact ih.2
    · intro h'; rw [h] at h'; cases h'
  | @toB_later A B _ ih =>
    refine ⟨ih.1, ?_⟩
    rcases raccept_cases s B A.pos with h | h
    · rw [h]; exact ih.2
    · intro h'; rw [h] at h'; cases h'

theorem rsettle_ok (s : Bool) (e : REnd) (f : Bool) : (rsettle s e f).ok = false := by
  unfold rsettle; split
  · split <;> rfl
  · rfl

theorem rsettle_idle (s : Bool) (e : REnd) (h : e.ok = false) : rsettle s e false = e := by
  rw [rsettle_no s e false (by simp [h])]
  cases e; simp at h; simp [h]

theorem eta_ok (e : REnd) (h : e.ok = false) :
    (⟨e.pos, e.held, e.clear, e.settled, false⟩ : REnd) = e := by
  cases e; simp at h; simp [h]

/-! ### The invariant -/

/-- Every number in a half is below the counter. -/
def HFresh (h : Option Half) (c : Nat) : Prop :=
  ∀ x, h = some x → x.id < c ∧ ∀ m, x.rid = some m → m < c

/-- Every number in a proof is below the counter. -/
def PFresh (l : List Proof) (c : Nat) : Prop := ∀ p ∈ l, p.id < c ∧ p.rid < c

def Fresh (X Y : AEnd) (px py : List Proof) (c : Nat) : Prop :=
  HFresh X.half c ∧ HFresh Y.half c ∧ PFresh px c ∧ PFresh py c

/-- An offer `n` of end `X`: `X` made nothing for `n`; whatever the far end made for `n` it made
as the responder, under its value now, and, if a round's, while holding the round and unable to
drop it. -/
def OffC (n : Nat) (r : Bool) (e fe : REnd) (px py : List Proof) : Prop :=
  (∀ p ∈ px, p.id ≠ n) ∧
  (∀ p ∈ py, p.id = n → p.fromInit = false ∧ p.pos = fe.pos ∧
    (p.round = true → fe.held = true ∧ fe.clear = false)) ∧
  (r = true → e.held = true)

/-- A responder's half `(n, m)` that nothing can reach: no initiator's proof for it, from either
end, and its own proof is made. -/
def RespC (n m : Nat) (r : Bool) (px py : List Proof) : Prop :=
  (∀ p ∈ py, ¬ (p.id = n ∧ p.rid = m ∧ p.fromInit = true ∧ p.round = r)) ∧
  (∀ p ∈ px, ¬ (p.id = n ∧ p.rid = m ∧ p.fromInit = true)) ∧
  (∃ p ∈ px, p.id = n ∧ p.rid = m ∧ p.fromInit = false ∧ p.round = r)

/-- A completed initiator's half `(n, m)` that nothing can reach. -/
def CompC (n m : Nat) (r : Bool) (fh : Option Half) (px py : List Proof) : Prop :=
  (∀ p ∈ py, ¬ (p.id = n ∧ p.rid = m ∧ p.fromInit = false ∧ p.round = r)) ∧
  (∀ p ∈ px, p.id = n → p.fromInit = true) ∧
  fh ≠ some ⟨n, some m, false, r⟩

/-- End `X`'s half, if any, is not in an attempt with the far end `Y`: an offer, or a half that
nothing can reach. -/
def Quiet (X Y : AEnd) (px py : List Proof) : Prop :=
  (∀ n r, X.half = some ⟨n, none, true, r⟩ → OffC n r X.e Y.e px py) ∧
  (∀ n m r, X.half = some ⟨n, some m, false, r⟩ → RespC n m r px py) ∧
  (∀ n m r, X.half = some ⟨n, some m, true, r⟩ → CompC n m r Y.half px py) ∧
  (∀ n r, X.half ≠ some ⟨n, none, false, r⟩)

/-- Two initiators' halves have different ids; of two offers, the later has nothing from the end
that made the earlier. -/
def Apart (X Y : AEnd) (px py : List Proof) : Prop :=
  (∀ hx hy : Half, X.half = some hx → Y.half = some hy → hx.init = true → hy.init = true →
    hx.id ≠ hy.id) ∧
  (∀ k j : Nat, ∀ r r' : Bool, X.half = some ⟨k, none, true, r⟩ → Y.half = some ⟨j, none, true, r'⟩ →
    (k < j → ∀ p ∈ px, p.id ≠ j) ∧ (j < k → ∀ p ∈ py, p.id ≠ k))

/-- No attempt under way: the two ends are a pair the synchronous model reaches. -/
def Free (X Y : AEnd) (px py : List Proof) : Prop :=
  RReach X.e Y.e ∧ X.e.ok = false ∧ Y.e.ok = false ∧
  Quiet X Y px py ∧ Quiet Y X py px ∧ Apart X Y px py

/-- What more a half of an end that has left the attempt `(n, m)` satisfies: it is not that
attempt's, and an offer has nothing from the far end. -/
def OutX (X : AEnd) (py : List Proof) (n m : Nat) (s : Bool) : Prop :=
  (∀ k r, X.half = some ⟨k, none, true, r⟩ → k ≠ n ∧ ∀ p ∈ py, p.id ≠ k) ∧
  (∀ k j r, X.half = some ⟨k, some j, true, r⟩ → k ≠ n) ∧
  (∀ k j r, X.half = some ⟨k, some j, false, r⟩ → ¬ (k = n ∧ j = m ∧ r = !s))

/-- An attempt `(n, m)` under way, `X` the initiator and `Y` the responder: it is an attempt of
the synchronous model from a pair that model reaches; each end is in it, or has left it and since
done only what the synchronous model lets an end do alone; every proof made for it was made under
a value the synchronous attempt offers. -/
def ARun (X Y : AEnd) (px py : List Proof) (c : Nat) : Prop :=
  ∃ (s : Bool) (n m : Nat) (P0 P1 A' B' : REnd),
    n < c ∧ m < c ∧ RReach P0 P1 ∧
    (s = false → P0.held = true ∧ P1.held = true ∧ P0.clear = false ∧ P1.clear = false) ∧
    RRun s P0 P1 A' B' ∧
    ((X.half = some ⟨n, some m, true, !s⟩ ∧ X.e = A') ∨
      (∃ fa, Flags (rsettle s A' fa) X.e ∧ Quiet X Y px py ∧ OutX X py n m s)) ∧
    ((Y.half = some ⟨n, some m, false, !s⟩ ∧ Y.e = B') ∨
      (∃ fb, Flags (rsettle s B' fb) Y.e ∧ Quiet Y X py px ∧ OutX Y px n m s)) ∧
    (∀ p ∈ px, p.id = n → p.rid = m → p.fromInit = true ∧ (p.pos = P0.pos ∨ p.pos = A'.pos)) ∧
    (∀ p ∈ py, p.id = n → p.rid = m → p.fromInit = false ∧ (p.pos = P1.pos ∨ p.pos = B'.pos)) ∧
    (∀ hx hy : Half, X.half = some hx → Y.half = some hy → hx.init = true → hy.init = true →
      hx.id ≠ hy.id)

def AInv (X Y : AEnd) (px py : List Proof) (c : Nat) : Prop :=
  Fresh X Y px py c ∧ (Free X Y px py ∨ ARun X Y px py c ∨ ARun Y X py px c)

theorem apart_symm {X Y : AEnd} {px py : List Proof} (h : Apart X Y px py) : Apart Y X py px := by
  obtain ⟨h1, h2⟩ := h
  refine ⟨fun hx hy a b c d => (h1 hy hx b a d c).symm, ?_⟩
  intro k j r r' a b
  exact ⟨(h2 j k r' r b a).2, (h2 j k r' r b a).1⟩

theorem free_symm {X Y : AEnd} {px py : List Proof} (h : Free X Y px py) : Free Y X py px := by
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := h
  exact ⟨rreach_symm h1, h3, h2, h5, h4, apart_symm h6⟩

theorem fresh_symm {X Y : AEnd} {px py : List Proof} {c : Nat} (h : Fresh X Y px py c) :
    Fresh Y X py px c := ⟨h.2.1, h.1, h.2.2.2, h.2.2.1⟩

theorem inv_symm {X Y : AEnd} {px py : List Proof} {c : Nat} (h : AInv X Y px py c) :
    AInv Y X py px c := by
  obtain ⟨f, h | h | h⟩ := h
  · exact ⟨fresh_symm f, Or.inl (free_symm h)⟩
  · exact ⟨fresh_symm f, Or.inr (Or.inr h)⟩
  · exact ⟨fresh_symm f, Or.inr (Or.inl h)⟩

/-- When both ends have left the attempt, nothing is under way. -/
theorem run_collapse {X Y : AEnd} {px py : List Proof} {s : Bool} {n m : Nat}
    {P0 P1 A' B' : REnd} (r : RReach P0 P1)
    (hr : s = false → P0.held = true ∧ P1.held = true ∧ P0.clear = false ∧ P1.clear = false)
    (run : RRun s P0 P1 A' B') (fa fb : Bool)
    (fx : Flags (rsettle s A' fa) X.e) (qx : Quiet X Y px py) (ox : OutX X py n m s)
    (fy : Flags (rsettle s B' fb) Y.e) (qy : Quiet Y X py px) (oy : OutX Y px n m s)
    (ap : ∀ hx hy : Half, X.half = some hx → Y.half = some hy → hx.init = true → hy.init = true →
      hx.id ≠ hy.id) : Free X Y px py := by
  refine ⟨?_, ?_, ?_, qx, qy, ap, ?_⟩
  · exact reach_flags_r (reach_flags_l (reach_after_run fa fb r hr run) fx) fy
  · rw [(flags_pos_ok fx).2]; exact rsettle_ok _ _ _
  · rw [(flags_pos_ok fy).2]; exact rsettle_ok _ _ _
  · intro k j r1 r2 hk hj
    exact ⟨fun _ p hp => (oy.1 j r2 hj).2 p hp, fun _ p hp => (ox.1 k r1 hk).2 p hp⟩

theorem hfresh_mono {h : Option Half} {c c' : Nat} (f : HFresh h c) (le : c ≤ c') : HFresh h c' := by
  intro x hx
  obtain ⟨a, b⟩ := f x hx
  exact ⟨by omega, fun m hm => by have := b m hm; omega⟩

theorem pfresh_mono {l : List Proof} {c c' : Nat} (f : PFresh l c) (le : c ≤ c') : PFresh l c' := by
  intro p hp
  obtain ⟨a, b⟩ := f p hp
  exact ⟨by omega, by omega⟩

theorem act_fresh {c c' : Nat} {X Y X' : AEnd} {px py px' : List Proof}
    (f : Fresh X Y px py c) (st : Act c py X px X' px' c') :
    Fresh X' Y px' py c' ∧ c ≤ c' := by
  obtain ⟨fx, fy, fpx, fpy⟩ := f
  cases st with
  | offer r _ _ =>
    refine ⟨⟨?_, hfresh_mono fy (by omega), pfresh_mono fpx (by omega),
      pfresh_mono fpy (by omega)⟩, by omega⟩
    intro x hx
    simp at hx; subst hx
    exact ⟨by simp, by simp⟩
  | answer n r _ hn _ =>
    refine ⟨⟨?_, hfresh_mono fy (by omega), ?_, pfresh_mono fpy (by omega)⟩, by omega⟩
    · intro x hx
      simp at hx; subst hx
      exact ⟨by simp; omega, by simp⟩
    · intro p hp
      simp at hp
      rcases hp with rfl | hp
      · exact ⟨by simp; omega, by simp⟩
      · have := fpx p hp; omega
  | complete n m r hh hm =>
    refine ⟨⟨?_, fy, ?_, fpy⟩, by omega⟩
    · intro x hx
      simp at hx; subst hx
      exact ⟨(fx _ hh).1, by simp; omega⟩
    · intro p hp
      simp at hp
      rcases hp with rfl | hp
      · exact ⟨(fx _ hh).1, hm⟩
      · exact fpx p hp
  | accept p n m i r _ hh _ _ _ _ =>
    refine ⟨⟨fx, fy, ?_, fpy⟩, by omega⟩
    intro q hq
    simp at hq
    rcases hq with rfl | hq
    · exact ⟨(fx _ hh).1, (fx _ hh).2 m rfl⟩
    · exact fpx q hq
  | finish => exact ⟨⟨fun x hx => by simp at hx, fy, fpx, fpy⟩, by omega⟩
  | drop => exact ⟨⟨fun x hx => by simp at hx, fy, fpx, fpy⟩, by omega⟩
  | hold => exact ⟨⟨fun x hx => by simp at hx, fy, fpx, fpy⟩, by omega⟩
  | void => exact ⟨⟨fun x hx => by simp at hx, fy, fpx, fpy⟩, by omega⟩

/-! ### No attempt under way -/

theorem quiet_far {Y X X' : AEnd} {py px px' : List Proof} (q : Quiet Y X py px)
    (h1 : ∀ n r, Y.half = some ⟨n, none, true, r⟩ → OffC n r Y.e X.e py px →
      OffC n r Y.e X'.e py px')
    (h2 : ∀ n m r, Y.half = some ⟨n, some m, false, r⟩ → RespC n m r py px →
      RespC n m r py px')
    (h3 : ∀ n m r, Y.half = some ⟨n, some m, true, r⟩ → CompC n m r X.half py px →
      CompC n m r X'.half py px') :
    Quiet Y X' py px' :=
  ⟨fun n r h => h1 n r h (q.1 n r h), fun n m r h => h2 n m r h (q.2.1 n m r h),
    fun n m r h => h3 n m r h (q.2.2.1 n m r h), q.2.2.2⟩

theorem quiet_none (X Y : AEnd) (px py : List Proof) (h : X.half = none) : Quiet X Y px py := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intros <;> simp_all

theorem flags_open (e : REnd) (r : Bool) (h : r = true → e.held = true) :
    Flags e ⟨e.pos, e.held, e.clear && !r, e.settled, e.ok⟩ := by
  cases r with
  | false => simp; exact Flags.refl _
  | true => simp; exact Flags.opn (Flags.refl e) (h rfl)

/-- The far end's half, when this end gives up its half or takes or drops a round. -/
theorem quiet_far_idle {Y X X' : AEnd} {py px : List Proof} (q : Quiet Y X py px)
    (hp : X'.e.pos = X.e.pos) (hn : X'.half = none)
    (hr : ∀ p ∈ px, p.round = true → X.e.held = true ∧ X.e.clear = false →
      X'.e.held = true ∧ X'.e.clear = false) :
    Quiet Y X' py px := by
  apply quiet_far q
  · intro n r _ o
    refine ⟨o.1, ?_, o.2.2⟩
    intro p hp' hid
    obtain ⟨a, b, d⟩ := o.2.1 p hp' hid
    exact ⟨a, by rw [hp]; exact b, fun hr' => hr p hp' hr' (d hr')⟩
  · intro n m r _ o; exact o
  · intro n m r _ o; exact ⟨o.1, o.2.1, by rw [hn]; simp⟩

theorem free_offer {c : Nat} {X Y : AEnd} {px py : List Proof} (r : Bool)
    (F : Free X Y px py) (fr : Fresh X Y px py c)
    (hd : r = true → X.e.held = true) :
    Free ⟨⟨X.e.pos, X.e.held, X.e.clear, X.e.settled, false⟩, some ⟨c, none, true, r⟩⟩ Y px py := by
  obtain ⟨rr, okx, oky, qx, qy, ap1, ap2⟩ := F
  obtain ⟨fx, fy, fpx, fpy⟩ := fr
  have ee : (⟨X.e.pos, X.e.held, X.e.clear, X.e.settled, false⟩ : REnd) = X.e := eta_ok X.e okx
  rw [ee]
  refine ⟨rr, okx, oky, ?_, ?_, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_, ?_⟩
    · intro n r' h
      simp at h; obtain ⟨rfl, rfl⟩ := h
      refine ⟨fun p hp => by have := fpx p hp; omega, ?_, hd⟩
      intro p hp hid; have := fpy p hp; omega
    · intro n m r' h; simp at h
    · intro n m r' h; simp at h
    · intro n r' h; simp at h
  · apply quiet_far qy
    · intro n r' _ o; exact o
    · intro n m r' _ o; exact o
    · intro n m r' _ o; exact ⟨o.1, o.2.1, by simp⟩
  · intro hx hy h1 h2 _ _
    simp at h1; subst h1
    have := (fy hy h2).1
    simp; omega
  · intro k j r1 r2 h1 h2
    simp at h1; obtain ⟨rfl, rfl⟩ := h1
    have := (fy _ h2).1
    refine ⟨fun h => by simp at this; omega, fun _ p hp => ?_⟩
    have := fpy p hp; omega

theorem free_answer {c : Nat} {X Y : AEnd} {px py : List Proof} (n : Nat) (r : Bool)
    (F : Free X Y px py) (fr : Fresh X Y px py c)
    (hd : r = true → X.e.held = true) :
    Free ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, false⟩, some ⟨n, some c, false, r⟩⟩ Y
      (⟨n, c, false, r, X.e.pos⟩ :: px) py := by
  obtain ⟨rr, okx, oky, qx, qy, ap1, ap2⟩ := F
  obtain ⟨fx, fy, fpx, fpy⟩ := fr
  have fl := flags_open X.e r hd
  rw [okx] at fl
  refine ⟨reach_flags_l rr fl, rfl, oky, ?_, ?_, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_, ?_⟩
    · intro k r' h; simp at h
    · intro k j r' h
      simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
      refine ⟨fun p hp => ?_, fun p hp => ?_, ⟨_, List.mem_cons_self _ _, rfl, rfl, rfl, rfl⟩⟩
      · have := fpy p hp; omega
      · rcases List.mem_cons.mp hp with rfl | hp
        · simp
        · have := fpx p hp; omega
    · intro k j r' h; simp at h
    · intro k r' h; simp at h
  · apply quiet_far qy
    · intro k r' _ o
      refine ⟨o.1, ?_, o.2.2⟩
      intro p hp hid
      rcases List.mem_cons.mp hp with rfl | hp
      · refine ⟨rfl, rfl, fun hr => ?_⟩
        simp at hr; subst hr; exact ⟨hd rfl, by simp⟩
      · obtain ⟨a, b, d⟩ := o.2.1 p hp hid
        refine ⟨a, b, fun hr => ?_⟩
        obtain ⟨d1, d2⟩ := d hr
        exact ⟨d1, by simp [d2]⟩
    · intro k j r' _ o
      refine ⟨fun p hp => ?_, o.2.1, o.2.2⟩
      rcases List.mem_cons.mp hp with rfl | hp
      · simp
      · exact o.1 p hp
    · intro k j r' hy o
      have hj := (fy _ hy).2 j rfl
      refine ⟨fun p hp => ?_, o.2.1, ?_⟩
      · rcases List.mem_cons.mp hp with rfl | hp
        · simp; omega
        · exact o.1 p hp
      · simp; omega
  · intro hx hy h1 _ h3 _
    simp at h1; subst h1; simp at h3
  · intro k j r1 r2 h1; simp at h1

theorem quiet_far_complete {X Y : AEnd} {px py : List Proof} {n m : Nat} {r : Bool}
    (qy : Quiet Y X py px) (hx : X.half = some ⟨n, none, true, r⟩) (ap1 : ∀ hx hy : Half,
      X.half = some hx → Y.half = some hy → hx.init = true → hy.init = true → hx.id ≠ hy.id)
    (hne : Y.half ≠ some ⟨n, some m, false, r⟩) :
    Quiet Y ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, X.e.ok⟩, some ⟨n, some m, true, r⟩⟩
      py (⟨n, m, true, r, X.e.pos⟩ :: px) := by
  apply quiet_far qy
  · intro k r' hy o
    refine ⟨o.1, ?_, o.2.2⟩
    intro p hp hid
    rcases List.mem_cons.mp hp with rfl | hp
    · exact absurd hid (ap1 _ _ hx hy rfl rfl)
    · obtain ⟨a, b, d⟩ := o.2.1 p hp hid
      refine ⟨a, b, fun hr => ?_⟩
      obtain ⟨d1, d2⟩ := d hr
      exact ⟨d1, by simp [d2]⟩
  · intro k j r' hy o
    refine ⟨fun p hp => ?_, o.2.1, o.2.2⟩
    rcases List.mem_cons.mp hp with rfl | hp
    · rintro ⟨h1, h2, _, h4⟩
      apply hne; rw [hy]; simp at h1 h2 h4; subst h1; subst h2; subst h4; rfl
    · exact o.1 p hp
  · intro k j r' _ o
    refine ⟨fun p hp => ?_, o.2.1, by simp⟩
    rcases List.mem_cons.mp hp with rfl | hp
    · simp
    · exact o.1 p hp

theorem free_complete {c : Nat} {X Y : AEnd} {px py : List Proof} (n m : Nat) (r : Bool)
    (F : Free X Y px py) (fr : Fresh X Y px py c) (hh : X.half = some ⟨n, none, true, r⟩)
    (hm : m < c) :
    Free ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, X.e.ok⟩, some ⟨n, some m, true, r⟩⟩ Y
        (⟨n, m, true, r, X.e.pos⟩ :: px) py ∨
      ARun ⟨⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, X.e.ok⟩, some ⟨n, some m, true, r⟩⟩ Y
        (⟨n, m, true, r, X.e.pos⟩ :: px) py c := by
  obtain ⟨rr, okx, oky, qx, qy, ap1, ap2⟩ := F
  obtain ⟨fx, fy, fpx, fpy⟩ := fr
  obtain ⟨o1, o2, o3⟩ := qx.1 n r hh
  have fl := flags_open X.e r o3
  have rr' := reach_flags_l rr fl
  by_cases L : ∃ p ∈ py, p.id = n ∧ p.rid = m ∧ p.fromInit = false ∧ p.round = r
  · right
    obtain ⟨p0, hp0, e1, e2, e3, e4⟩ := L
    let E : REnd := ⟨X.e.pos, X.e.held, X.e.clear && !r, X.e.settled, X.e.ok⟩
    have okE : E.ok = false := okx
    have run : RRun (!r) E Y.e E Y.e := by
      have := @RRun.start (!r) E Y.e
      rwa [eta_ok E okE, eta_ok Y.e oky] at this
    have hn : n < c := (fx _ hh).1
    refine ⟨!r, n, m, E, Y.e, E, Y.e, hn, hm, rr', ?_, run, ?_, ?_, ?_, ?_, ?_⟩
    · intro hr
      simp at hr; subst hr
      obtain ⟨_, _, d⟩ := o2 p0 hp0 e1
      exact ⟨o3 rfl, (d e4).1, by simp, (d e4).2⟩
    · left; exact ⟨by simp, rfl⟩
    · by_cases hy : Y.half = some ⟨n, some m, false, r⟩
      · left; exact ⟨by rw [hy]; simp, rfl⟩
      · right
        refine ⟨false, by rw [rsettle_idle _ _ oky]; exact Flags.refl _,
          quiet_far_complete qy hh ap1 hy, ?_, ?_, ?_⟩
        · intro k r' hk
          have hne : k ≠ n := fun h => ap1 _ _ hh hk rfl rfl h.symm
          refine ⟨hne, fun p hp => ?_⟩
          rcases List.mem_cons.mp hp with rfl | hp
          · exact fun h => hne h.symm
          · have := ap2 n k r r' hh hk
            rcases Nat.lt_or_gt_of_ne hne with h | h
            · exact absurd e1 (this.2 h p0 hp0)
            · exact this.1 h p hp
        · intro k j r' hk h
          exact ap1 _ _ hh hk rfl rfl h.symm
        · intro k j r' hk ⟨h1, h2, h3⟩
          apply hy; rw [hk, h1, h2, h3]; simp
    · intro p hp hid hrid
      rcases List.mem_cons.mp hp with rfl | hp
      · exact ⟨rfl, Or.inl rfl⟩
      · exact absurd hid (o1 p hp)
    · intro p hp hid _
      obtain ⟨a, b, _⟩ := o2 p hp hid
      exact ⟨a, Or.inl b⟩
    · intro hx hy h1 h2 _ h4
      simp at h1; subst h1
      exact ap1 ⟨n, none, true, r⟩ hy hh h2 rfl h4
  · left
    have hne : Y.half ≠ some ⟨n, some m, false, r⟩ := by
      intro hy
      obtain ⟨_, _, p, hp, h1, h2, h3, h4⟩ := qy.2.1 n m r hy
      exact L ⟨p, hp, h1, h2, h3, h4⟩
    refine ⟨rr', okx, oky, ?_, quiet_far_complete qy hh ap1 hne, ?_, ?_⟩
    · refine ⟨?_, ?_, ?_, ?_⟩
      · intro k r' h; simp at h
      · intro k j r' h; simp at h
      · intro k j r' h
        simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
        refine ⟨fun p hp ⟨h1, h2, h3, h4⟩ => L ⟨p, hp, h1, h2, h3, h4⟩, fun p hp hid => ?_, hne⟩
        rcases List.mem_cons.mp hp with rfl | hp
        · rfl
        · exact absurd hid (o1 p hp)
      · intro k r' h; simp at h
    · intro hx hy h1 h2 _ h4
      simp at h1; subst h1
      exact ap1 ⟨n, none, true, r⟩ hy hh h2 rfl h4
    · intro k j r1 r2 h1; simp at h1

/-- With no attempt under way, no half can take any proof. -/
theorem quiet_no_accept {X Y : AEnd} {px py : List Proof} (qx : Quiet X Y px py) (p : Proof)
    (n m : Nat) (i r : Bool) (hp : p ∈ px ∨ p ∈ py) (hh : X.half = some ⟨n, some m, i, r⟩)
    (h1 : p.id = n) (h2 : p.rid = m) (h3 : p.fromInit = !i) (h4 : p.round = r) : False := by
  cases i with
  | false =>
    obtain ⟨o1, o2, _⟩ := qx.2.1 n m r hh
    rcases hp with hp | hp
    · exact o2 p hp ⟨h1, h2, h3⟩
    · exact o1 p hp ⟨h1, h2, h3, h4⟩
  | true =>
    obtain ⟨o1, o2, _⟩ := qx.2.2.1 n m r hh
    rcases hp with hp | hp
    · have := o2 p hp h1; rw [h3] at this; cases this
    · exact o1 p hp ⟨h1, h2, h3, h4⟩

theorem free_drop {X Y : AEnd} {px py : List Proof} (s : Bool) (F : Free X Y px py) :
    Free ⟨rsettle s X.e false, none⟩ Y px py := by
  obtain ⟨rr, okx, oky, _, qy, _, _⟩ := F
  rw [rsettle_idle s X.e okx]
  refine ⟨rr, okx, oky, quiet_none _ _ _ _ rfl, ?_, ?_, ?_⟩
  · exact quiet_far_idle qy rfl rfl (fun _ _ _ h => h)
  · intro hx hy h; simp at h
  · intro k j r r' h; simp at h

theorem free_hold {X Y : AEnd} {px py : List Proof} (F : Free X Y px py)
    (hs : X.e.settled = true) (hd : X.e.held = false) :
    Free ⟨⟨X.e.pos, true, false, X.e.settled, X.e.ok⟩, none⟩ Y px py := by
  obtain ⟨rr, okx, oky, _, qy, _, _⟩ := F
  refine ⟨RReach.holdA rr hs hd, okx, oky, quiet_none _ _ _ _ rfl, ?_, ?_, ?_⟩
  · exact quiet_far_idle qy rfl rfl (fun _ _ _ _ => ⟨rfl, rfl⟩)
  · intro hx hy h; simp at h
  · intro k j r r' h; simp at h

theorem free_void {X Y : AEnd} {px py : List Proof} (F : Free X Y px py)
    (hd : X.e.held = true) (hc : X.e.clear = true) :
    Free ⟨⟨X.e.pos, false, false, X.e.settled, X.e.ok⟩, none⟩ Y px py := by
  obtain ⟨rr, okx, oky, _, qy, _, _⟩ := F
  refine ⟨RReach.voidA rr hd hc, okx, oky, quiet_none _ _ _ _ rfl, ?_, ?_, ?_⟩
  · refine quiet_far_idle qy rfl rfl (fun _ _ _ h => ?_)
    rw [hc] at h; cases h.2
  · intro hx hy h; simp at h
  · intro k j r r' h; simp at h

/-- **A step of either end, with no attempt under way.** -/
theorem free_step {c c' : Nat} {X Y X' : AEnd} {px py px' : List Proof}
    (F : Free X Y px py) (fr : Fresh X Y px py c) (st : Act c py X px X' px' c') :
    Free X' Y px' py ∨ ARun X' Y px' py c' ∨ ARun Y X' py px' c' := by
  cases st with
  | offer r _ hd => exact Or.inl (free_offer r F fr hd)
  | answer n r _ _ hd => exact Or.inl (free_answer n r F fr hd)
  | complete n m r hh hm =>
    rcases free_complete n m r F fr hh hm with h | h
    · exact Or.inl h
    · exact Or.inr (Or.inl h)
  | accept p n m i r hp hh h1 h2 h3 h4 => exact (quiet_no_accept F.2.2.2.1 p n m i r hp hh h1 h2 h3 h4).elim
  | finish n m i r _ hok => rw [F.2.1] at hok; cases hok
  | drop h _ => exact Or.inl (free_drop _ F)
  | hold _ hs hd => exact Or.inl (free_hold F hs hd)
  | void _ hd hc => exact Or.inl (free_void F hd hc)

/-! ### An attempt under way -/

/-- A half of an end that has left the attempt stays unreachable while the other end makes proofs
for the attempt only. -/
theorem quiet_out_far {Z W W' : AEnd} {pz pw pw' : List Proof} {n m : Nat} {s : Bool}
    (q : Quiet Z W pz pw) (o : OutX Z pw n m s)
    (hp : ∀ p ∈ pw', p ∈ pw ∨ (p.id = n ∧ p.rid = m ∧ p.round = !s))
    (hh : ∀ k j r, Z.half = some ⟨k, some j, true, r⟩ → W'.half ≠ some ⟨k, some j, false, r⟩) :
    Quiet Z W' pz pw' ∧ OutX Z pw' n m s := by
  have off : ∀ k r, Z.half = some ⟨k, none, true, r⟩ → ∀ p ∈ pw', p.id ≠ k := by
    intro k r h p hp'
    rcases hp p hp' with hp' | ⟨h1, _, _⟩
    · exact (o.1 k r h).2 p hp'
    · rw [h1]; exact fun e => (o.1 k r h).1 e.symm
  refine ⟨quiet_far q ?_ ?_ ?_, ⟨fun k r h => ⟨(o.1 k r h).1, off k r h⟩, o.2.1, o.2.2⟩⟩
  · intro k r h oc
    exact ⟨oc.1, fun p hp' hid => absurd hid (off k r h p hp'), oc.2.2⟩
  · intro k j r h oc
    refine ⟨fun p hp' => ?_, oc.2.1, oc.2.2⟩
    rcases hp p hp' with hp' | ⟨h1, h2, h3⟩
    · exact oc.1 p hp'
    · rintro ⟨e1, e2, _, e4⟩
      exact o.2.2 k j r h ⟨e1.symm.trans h1, e2.symm.trans h2, e4.symm.trans h3⟩
  · intro k j r h oc
    refine ⟨fun p hp' => ?_, oc.2.1, hh k j r h⟩
    rcases hp p hp' with hp' | ⟨h1, _, _⟩
    · exact oc.1 p hp'
    · rintro ⟨e1, _⟩
      exact o.2.1 k j r h (e1.symm.trans h1)

/-- **A step of an end that has left the attempt**, while the other is in it: it does only what
the synchronous model lets an end do alone, and makes nothing the attempt's halves can take. -/
theorem out_step {c c' n m : Nat} {s f : Bool} {Z0 : REnd} {Z W Z' : AEnd}
    {pz pw pz' : List Proof} (fr : Fresh Z W pz pw c) (hn : n < c) (hm : m < c)
    (fl : Flags (rsettle s Z0 f) Z.e) (q : Quiet Z W pz pw) (o : OutX Z pw n m s)
    (hw : ∃ b, W.half = some ⟨n, some m, b, !s⟩) (st : Act c pw Z pz Z' pz' c') :
    Flags (rsettle s Z0 f) Z'.e ∧ Quiet Z' W pz' pw ∧ OutX Z' pw n m s ∧
    (∀ p ∈ pz', p.id = n → p.rid = m → p ∈ pz) ∧
    (∀ h, Z'.half = some h → h.init = true → h.id ≠ n) ∧ c ≤ c' := by
  obtain ⟨fz, fw, fpz, fpw⟩ := fr
  obtain ⟨b, hw⟩ := hw
  have okz : Z.e.ok = false := by rw [(flags_pos_ok fl).2]; exact rsettle_ok _ _ _
  cases st with
  | offer r hh hd =>
    rw [eta_ok Z.e okz]
    refine ⟨fl, ⟨?_, ?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, fun p hp _ _ => hp, ?_, by omega⟩
    · intro k r' h
      simp at h; obtain ⟨rfl, rfl⟩ := h
      refine ⟨fun p hp => by have := fpz p hp; omega, fun p hp hid => ?_, hd⟩
      have := fpw p hp; omega
    · intro k j r' h; simp at h
    · intro k j r' h; simp at h
    · intro k r' h; simp at h
    · intro k r' h
      simp at h; obtain ⟨rfl, rfl⟩ := h
      exact ⟨by omega, fun p hp => by have := fpw p hp; omega⟩
    · intro k j r' h; simp at h
    · intro k j r' h; simp at h
    · intro h hh' _; simp at hh'; subst hh'; simp; omega
  | answer k r hh hk hd =>
    have f2 := flags_open Z.e r hd
    rw [okz] at f2
    refine ⟨flags_trans fl f2, ⟨?_, ?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, ?_, ?_, by omega⟩
    · intro k' r' h; simp at h
    · intro k' j r' h
      simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
      refine ⟨fun p hp => ?_, fun p hp => ?_, ⟨_, List.mem_cons_self _ _, rfl, rfl, rfl, rfl⟩⟩
      · have := fpw p hp; omega
      · rcases List.mem_cons.mp hp with rfl | hp
        · simp
        · have := fpz p hp; omega
    · intro k' j r' h; simp at h
    · intro k' r' h; simp at h
    · intro k' r' h; simp at h
    · intro k' j r' h; simp at h
    · intro k' j r' h
      simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
      omega
    · intro p hp _ hr
      rcases List.mem_cons.mp hp with rfl | hp
      · simp at hr; omega
      · exact hp
    · intro h hh' _; simp at hh'; subst hh'; simp at *
  | complete k j r hh hj =>
    obtain ⟨o1, _, o3⟩ := q.1 k r hh
    obtain ⟨on, ow⟩ := o.1 k r hh
    have f2 := flags_open Z.e r o3
    refine ⟨flags_trans fl f2, ⟨?_, ?_, ?_, ?_⟩, ⟨?_, ?_, ?_⟩, ?_, ?_, by omega⟩
    · intro k' r' h; simp at h
    · intro k' j' r' h; simp at h
    · intro k' j' r' h
      simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
      refine ⟨fun p hp ⟨e1, _⟩ => ow p hp e1, fun p hp hid => ?_, ?_⟩
      · rcases List.mem_cons.mp hp with rfl | hp
        · rfl
        · exact absurd hid (o1 p hp)
      · rw [hw]; simp; intro e; exact absurd e.symm on
    · intro k' r' h; simp at h
    · intro k' r' h; simp at h
    · intro k' j' r' h
      simp at h; obtain ⟨rfl, rfl, rfl⟩ := h
      exact on
    · intro k' j' r' h; simp at h
    · intro p hp hid _
      rcases List.mem_cons.mp hp with rfl | hp
      · exact absurd hid on
      · exact hp
    · intro h hh' _; simp at hh'; subst hh'; exact on
  | accept p k j i r hp hh h1 h2 h3 h4 =>
    exact (quiet_no_accept q p k j i r hp hh h1 h2 h3 h4).elim
  | finish k j i r _ hok => rw [okz] at hok; cases hok
  | drop h _ =>
    rw [rsettle_idle _ _ okz]
    refine ⟨fl, quiet_none _ _ _ _ rfl, ⟨?_, ?_, ?_⟩, fun p hp _ _ => hp, ?_, by omega⟩ <;>
      intros <;> simp_all
  | hold hh hs hd =>
    refine ⟨Flags.hold fl hs hd, quiet_none _ _ _ _ rfl, ⟨?_, ?_, ?_⟩, fun p hp _ _ => hp, ?_,
      by omega⟩ <;> intros <;> simp_all
  | void hh hd hc =>
    refine ⟨Flags.void fl hd hc, quiet_none _ _ _ _ rfl, ⟨?_, ?_, ?_⟩, fun p hp _ _ => hp, ?_,
      by omega⟩ <;> intros <;> simp_all

theorem pos_after {s : Bool} {P0 P1 A' B' : REnd} (run : RRun s P0 P1 A' B') (q : Pos)
    (x : Pos) (hx : x = P0.pos ∨ x = A'.pos) : x = P0.pos ∨ x = (raccept s A' q).pos := by
  rcases hx with h | h
  · exact Or.inl h
  · by_cases hA : A'.ok = true
    · rw [raccept_ok s A' q hA]; exact Or.inr h
    · exact Or.inl (h.trans ((rrun_notok run).1 (by simpa using hA)))

theorem pos_after_b {s : Bool} {P0 P1 A' B' : REnd} (run : RRun s P0 P1 A' B') (q : Pos)
    (x : Pos) (hx : x = P1.pos ∨ x = B'.pos) : x = P1.pos ∨ x = (raccept s B' q).pos := by
  rcases hx with h | h
  · exact Or.inl h
  · by_cases hB : B'.ok = true
    · rw [raccept_ok s B' q hB]; exact Or.inr h
    · exact Or.inl (h.trans ((rrun_notok run).2 (by simpa using hB)))

/-- **A step of the initiator's end while an attempt is under way.** -/
theorem run_init_step {c c' : Nat} {X Y X' : AEnd} {px py px' : List Proof}
    (R : ARun X Y px py c) (fr : Fresh X Y px py c) (st : Act c py X px X' px' c') :
    Free X' Y px' py ∨ ARun X' Y px' py c' ∨ ARun Y X' py px' c' := by
  obtain ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, mx, my, r5x, r5y, ap⟩ := R
  rcases mx with ⟨hx, ex⟩ | ⟨fa, flx, qx, ox⟩
  · -- the initiator is in the attempt
    cases st with
    | offer r hh _ => rw [hx] at hh; cases hh
    | answer k r hh _ _ => rw [hx] at hh; cases hh
    | complete k j r hh _ => rw [hx] at hh; simp at hh
    | hold hh _ _ => rw [hx] at hh; cases hh
    | void hh _ _ => rw [hx] at hh; cases hh
    | accept p k j i r hp hh h1 h2 h3 h4 =>
      rw [hx] at hh; simp at hh
      obtain ⟨e1, e2, e3, e4⟩ := hh
      have hrs : r = !s := by revert e4; cases r <;> cases s <;> simp
      subst e1 e2 e3 hrs
      simp only [Bool.not_not]
      rw [ex]
      have hq : p.pos = P1.pos ∨ p.pos = B'.pos := by
        rcases hp with hp | hp
        · have := (r5x p hp h1 h2).1; rw [h3] at this; cases this
        · exact (r5y p hp h1 h2).2
      have run' : RRun s P0 P1 (raccept s A' p.pos) B' := by
        rcases hq with h | h
        · rw [h]; exact RRun.toA_first run
        · rw [h]; exact RRun.toA_later run
      right; left
      refine ⟨s, n, m, P0, P1, raccept s A' p.pos, B', hn, hm, rr, hr, run', ?_, ?_, ?_, r5y, ?_⟩
      · left; exact ⟨hx, rfl⟩
      · rcases my with ⟨hy, ey⟩ | ⟨fb, fly, qy, oy⟩
        · left; exact ⟨hy, ey⟩
        · right
          have := quiet_out_far (W' := ⟨raccept s A' p.pos, X.half⟩) qy oy
            (pw' := ⟨n, m, true, !s, (raccept s A' p.pos).pos⟩ :: px)
            (fun p hp => by
              rcases List.mem_cons.mp hp with rfl | hp
              · exact Or.inr ⟨rfl, rfl, rfl⟩
              · exact Or.inl hp)
            (fun k j r _ => by simp [hx])
          exact ⟨fb, fly, this.1, this.2⟩
      · intro q hq hid hrid
        rcases List.mem_cons.mp hq with rfl | hq
        · exact ⟨rfl, Or.inr rfl⟩
        · obtain ⟨a, b⟩ := r5x q hq hid hrid
          exact ⟨a, pos_after run p.pos q.pos b⟩
      · exact ap
    | finish k j i r hh _ =>
      rw [hx] at hh; simp at hh
      obtain ⟨_, _, _, e4⟩ := hh
      have hrs : r = !s := by revert e4; cases r <;> cases s <;> simp
      subst hrs
      simp only [Bool.not_not]
      rw [ex]
      right; left
      refine ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, ?_, ?_, r5x, r5y, ?_⟩
      · right
        exact ⟨true, Flags.refl _, quiet_none _ _ _ _ rfl, ⟨fun _ _ h => by simp at h,
          fun _ _ _ h => by simp at h, fun _ _ _ h => by simp at h⟩⟩
      · rcases my with ⟨hy, ey⟩ | ⟨fb, fly, qy, oy⟩
        · left; exact ⟨hy, ey⟩
        · right
          have := quiet_out_far (W' := ⟨rsettle s A' true, none⟩) qy oy
            (fun p hp => Or.inl hp) (fun k j r _ => by simp)
          exact ⟨fb, fly, this.1, this.2⟩
      · intro hx' hy' h; simp at h
    | drop h hh =>
      rw [hx] at hh; simp at hh
      subst hh
      try simp only [Bool.not_not]
      rw [ex]
      right; left
      refine ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, ?_, ?_, r5x, r5y, ?_⟩
      · right
        exact ⟨false, Flags.refl _, quiet_none _ _ _ _ rfl, ⟨fun _ _ h => by simp at h,
          fun _ _ _ h => by simp at h, fun _ _ _ h => by simp at h⟩⟩
      · rcases my with ⟨hy, ey⟩ | ⟨fb, fly, qy, oy⟩
        · left; exact ⟨hy, ey⟩
        · right
          have := quiet_out_far (W' := ⟨rsettle s A' false, none⟩) qy oy
            (fun p hp => Or.inl hp) (fun k j r _ => by simp)
          exact ⟨fb, fly, this.1, this.2⟩
      · intro hx' hy' h; simp at h
  · rcases my with ⟨hy, ey⟩ | ⟨fb, fly, qy, oy⟩
    · -- the initiator has left, the responder is in
      obtain ⟨fl', q', o', r5', ap5, le⟩ := out_step fr hn hm flx qx ox ⟨false, hy⟩ st
      right; left
      refine ⟨s, n, m, P0, P1, A', B', by omega, by omega, rr, hr, run, Or.inr ⟨fa, fl', q', o'⟩,
        Or.inl ⟨hy, ey⟩, fun p hp h1 h2 => r5x p (r5' p hp h1 h2) h1 h2, r5y, ?_⟩
      intro hx' hy' _ h2 _ h4
      rw [hy] at h2; simp at h2; subst h2; simp at h4
    · -- both have left: nothing is under way
      exact free_step (run_collapse rr hr run fa fb flx qx ox fly qy oy ap) fr st

/-- **A step of the responder's end while an attempt is under way.** -/
theorem run_resp_step {c c' : Nat} {X Y Y' : AEnd} {px py py' : List Proof}
    (R : ARun X Y px py c) (fr : Fresh X Y px py c) (st : Act c px Y py Y' py' c') :
    Free Y' X py' px ∨ ARun Y' X py' px c' ∨ ARun X Y' px py' c' := by
  obtain ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, mx, my, r5x, r5y, ap⟩ := R
  rcases my with ⟨hy, ey⟩ | ⟨fb, fly, qy, oy⟩
  · -- the responder is in the attempt
    cases st with
    | offer r hh _ => rw [hy] at hh; cases hh
    | answer k r hh _ _ => rw [hy] at hh; cases hh
    | complete k j r hh _ => rw [hy] at hh; simp at hh
    | hold hh _ _ => rw [hy] at hh; cases hh
    | void hh _ _ => rw [hy] at hh; cases hh
    | accept p k j i r hp hh h1 h2 h3 h4 =>
      rw [hy] at hh; simp at hh
      obtain ⟨e1, e2, e3, e4⟩ := hh
      have hrs : r = !s := by revert e4; cases r <;> cases s <;> simp
      subst e1 e2 e3 hrs
      clear e4
      simp only [Bool.not_not]
      rw [ey]
      have hq : p.pos = P0.pos ∨ p.pos = A'.pos := by
        rcases hp with hp | hp
        · have := (r5y p hp h1 h2).1; rw [h3] at this; cases this
        · exact (r5x p hp h1 h2).2
      have run' : RRun s P0 P1 A' (raccept s B' p.pos) := by
        rcases hq with h | h
        · rw [h]; exact RRun.toB_first run
        · rw [h]; exact RRun.toB_later run
      right; right
      refine ⟨s, n, m, P0, P1, A', raccept s B' p.pos, hn, hm, rr, hr, run', ?_, ?_, r5x, ?_, ?_⟩
      · rcases mx with ⟨hx, ex⟩ | ⟨fa, flx, qx, ox⟩
        · left; exact ⟨hx, ex⟩
        · right
          have := quiet_out_far (W' := ⟨raccept s B' p.pos, Y.half⟩) qx ox
            (pw' := ⟨n, m, false, !s, (raccept s B' p.pos).pos⟩ :: py)
            (fun p hp => by
              rcases List.mem_cons.mp hp with rfl | hp
              · exact Or.inr ⟨rfl, rfl, rfl⟩
              · exact Or.inl hp)
            (fun k j r hk => by
              have := ox.2.1 k j r hk
              simp [hy]; intro e; exact absurd e.symm this)
          exact ⟨fa, flx, this.1, this.2⟩
      · left; exact ⟨hy, rfl⟩
      · intro q hq hid hrid
        rcases List.mem_cons.mp hq with rfl | hq
        · exact ⟨rfl, Or.inr rfl⟩
        · obtain ⟨a, b⟩ := r5y q hq hid hrid
          exact ⟨a, pos_after_b run p.pos q.pos b⟩
      · exact ap
    | finish k j i r hh _ =>
      rw [hy] at hh; simp at hh
      obtain ⟨_, _, _, e4⟩ := hh
      have hrs : r = !s := by revert e4; cases r <;> cases s <;> simp
      subst hrs
      clear e4
      simp only [Bool.not_not]
      rw [ey]
      right; right
      refine ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, ?_, ?_, r5x, r5y, ?_⟩
      · rcases mx with ⟨hx, ex⟩ | ⟨fa, flx, qx, ox⟩
        · left; exact ⟨hx, ex⟩
        · right
          have := quiet_out_far (W' := ⟨rsettle s B' true, none⟩) qx ox
            (fun p hp => Or.inl hp) (fun k j r _ => by simp)
          exact ⟨fa, flx, this.1, this.2⟩
      · right
        exact ⟨true, Flags.refl _, quiet_none _ _ _ _ rfl, ⟨fun _ _ h => by simp at h,
          fun _ _ _ h => by simp at h, fun _ _ _ h => by simp at h⟩⟩
      · intro hx' hy' _ h; simp at h
    | drop h hh =>
      rw [hy] at hh; simp at hh
      subst hh
      simp only [Bool.not_not]
      rw [ey]
      right; right
      refine ⟨s, n, m, P0, P1, A', B', hn, hm, rr, hr, run, ?_, ?_, r5x, r5y, ?_⟩
      · rcases mx with ⟨hx, ex⟩ | ⟨fa, flx, qx, ox⟩
        · left; exact ⟨hx, ex⟩
        · right
          have := quiet_out_far (W' := ⟨rsettle s B' false, none⟩) qx ox
            (fun p hp => Or.inl hp) (fun k j r _ => by simp)
          exact ⟨fa, flx, this.1, this.2⟩
      · right
        exact ⟨false, Flags.refl _, quiet_none _ _ _ _ rfl, ⟨fun _ _ h => by simp at h,
          fun _ _ _ h => by simp at h, fun _ _ _ h => by simp at h⟩⟩
      · intro hx' hy' _ h; simp at h
  · rcases mx with ⟨hx, ex⟩ | ⟨fa, flx, qx, ox⟩
    · -- the responder has left, the initiator is in
      obtain ⟨fl', q', o', r5', ap5, le⟩ := out_step (fresh_symm fr) hn hm fly qy oy ⟨true, hx⟩ st
      right; right
      refine ⟨s, n, m, P0, P1, A', B', by omega, by omega, rr, hr, run, Or.inl ⟨hx, ex⟩,
        Or.inr ⟨fb, fl', q', o'⟩, r5x, fun p hp h1 h2 => r5y p (r5' p hp h1 h2) h1 h2, ?_⟩
      intro hx' hy' h1 h2 _ h4
      rw [hx] at h1; simp at h1; subst h1
      exact fun e => ap5 hy' h2 h4 e.symm
    · exact free_step (free_symm (run_collapse rr hr run fa fb flx qx ox fly qy oy ap))
        (fresh_symm fr) st

/-- **Every reachable state satisfies the invariant.** -/
theorem ainv_step {c c' : Nat} {X Y X' : AEnd} {px py px' : List Proof}
    (I : AInv X Y px py c) (st : Act c py X px X' px' c') : AInv X' Y px' py c' := by
  obtain ⟨fr, h⟩ := I
  refine ⟨(act_fresh fr st).1, ?_⟩
  rcases h with h | h | h
  · exact free_step h fr st
  · exact run_init_step h fr st
  · rcases run_resp_step h (fresh_symm fr) st with h' | h' | h'
    · exact Or.inl h'
    · exact Or.inr (Or.inl h')
    · exact Or.inr (Or.inr h')

theorem ainv_of_reach {st : AState} (h : AReach st) : AInv st.a st.b st.pa st.pb st.ctr := by
  induction h with
  | start v =>
    refine ⟨⟨fun x hx => by simp at hx, fun x hx => by simp at hx, fun p hp => by simp at hp,
      fun p hp => by simp at hp⟩, Or.inl ⟨RReach.traded v, rfl, rfl, quiet_none _ _ _ _ rfl,
      quiet_none _ _ _ _ rfl, fun _ _ h => by simp at h, fun _ _ _ _ h => by simp at h⟩⟩
  | stepA _ st ih => exact ainv_step ih st
  | stepB _ st ih => exact inv_symm (ainv_step (inv_symm ih) st)

/-! ### What the asynchronous model satisfies -/

theorem run_quiet_free {X Y : AEnd} {px py : List Proof} {c : Nat} (R : ARun X Y px py c)
    (hx : X.half = none) (hy : Y.half = none) : Free X Y px py := by
  obtain ⟨s, n, m, P0, P1, A', B', _, _, rr, hr, run, mx, my, _, _, ap⟩ := R
  rcases mx with ⟨h, _⟩ | ⟨fa, flx, qx, ox⟩
  · rw [hx] at h; cases h
  rcases my with ⟨h, _⟩ | ⟨fb, fly, qy, oy⟩
  · rw [hy] at h; cases h
  exact run_collapse rr hr run fa fb flx qx ox fly qy oy ap

/-- **When neither end has a half open, the two ends are a pair the synchronous model reaches**,
whatever the order in which halves were opened, dropped and finished, and whatever proofs the
network gave to which half and when. -/
theorem async_quiet_reach {st : AState} (h : AReach st) (ha : st.a.half = none)
    (hb : st.b.half = none) : RReach st.a.e st.b.e := by
  obtain ⟨_, F | R | R⟩ := ainv_of_reach h
  · exact F.1
  · exact (run_quiet_free R ha hb).1
  · exact rreach_symm (run_quiet_free R hb ha).1

/-- **When neither end has a half open, the two ends are in one of the three shapes.** -/
theorem async_quiet_J {st : AState} (h : AReach st) (ha : st.a.half = none)
    (hb : st.b.half = none) : J st.a.e st.b.e :=
  J_of_reach (async_quiet_reach h ha hb)

/-- The conclusion of `never_parted_with_rounds`, from `J` alone. -/
theorem clean_of_J {A B : REnd} (j : J A B) : Clean A B ∧ Clean B A := by
  have both : ∀ {A B : REnd}, J A B → Clean A B := by
    intro A B j
    rcases j with ⟨h1, h2⟩ | ⟨h1, h2, h3, _, h5, _⟩ | ⟨h1, h2, _, _, h5, _⟩
    · exact clean_same h1 h2
    · exact clean_one_mixed_A h1 h2 h3 h5
    · exact clean_one_mixed_B h1 h2 h5
  exact ⟨both j, both (J_symm j)⟩

/-- **Halves that open at different times never part two ends for good.** When neither end has a
half open, one session with nothing lost confirms both ends and leaves them at one value,
whichever end begins. -/
theorem async_never_parted {st : AState} (h : AReach st) (ha : st.a.half = none)
    (hb : st.b.half = none) : Clean st.a.e st.b.e ∧ Clean st.b.e st.a.e :=
  clean_of_J (async_quiet_J h ha hb)

theorem run_out_not_ok {s : Bool} {A' : REnd} {f : Bool} {e : REnd}
    (fl : Flags (rsettle s A' f) e) : e.ok = false := by
  rw [(flags_pos_ok fl).2]; exact rsettle_ok _ _ _

/-- **Two halves of one session that both confirmed hold one value**, so one session key, in any
reachable state. -/
theorem async_confirmed_agree {st : AState} (h : AReach st) {n m : Nat} {i j : Bool}
    (ha : st.a.half = some ⟨n, some m, i, false⟩) (hb : st.b.half = some ⟨n, some m, j, false⟩)
    (oa : st.a.e.ok = true) (ob : st.b.e.ok = true) : st.a.e.pos = st.b.e.pos := by
  obtain ⟨_, F | R | R⟩ := ainv_of_reach h
  · rw [F.2.1] at oa; cases oa
  · obtain ⟨s, n', m', P0, P1, A', B', _, _, rr, _, run, mx, my, _, _, _⟩ := R
    rcases mx with ⟨hx, ex⟩ | ⟨_, flx, _, _⟩
    · rcases my with ⟨_, ey⟩ | ⟨_, fly, _, _⟩
      · rw [ha] at hx; simp at hx
        have hs : s = true := by revert hx; cases s <;> simp
        subst hs
        rw [ex, ey]
        exact confirmed_agree_with_rounds rr run (by rw [← ex]; exact oa) (by rw [← ey]; exact ob)
      · rw [run_out_not_ok fly] at ob; cases ob
    · rw [run_out_not_ok flx] at oa; cases oa
  · obtain ⟨s, n', m', P0, P1, A', B', _, _, rr, _, run, mx, my, _, _, _⟩ := R
    rcases mx with ⟨hx, ex⟩ | ⟨_, flx, _, _⟩
    · rcases my with ⟨_, ey⟩ | ⟨_, fly, _, _⟩
      · rw [hb] at hx; simp at hx
        have hs : s = true := by revert hx; cases s <;> simp
        subst hs
        rw [ex, ey]
        exact (confirmed_agree_with_rounds rr run (by rw [← ex]; exact ob)
          (by rw [← ey]; exact oa)).symm
      · rw [run_out_not_ok fly] at oa; cases oa
    · rw [run_out_not_ok flx] at ob; cases ob

/-- A history in which a round is mixed in by both ends through halves opened at different
times: `A` offers, `B` answers, `A` completes, each takes the other's proof, both finish. -/
example : ∃ st : AState, AReach st ∧ st.a.half = none ∧ st.b.half = none ∧
    st.a.e.pos = ⟨[0], 0⟩ ∧ st.b.e.pos = ⟨[0], 0⟩ := by
  have h1 := AReach.stepA (AReach.start 0) (Act.hold rfl rfl rfl)
  have h2 := AReach.stepB h1 (Act.hold rfl rfl rfl)
  have h3 := AReach.stepA h2 (Act.offer true rfl (fun _ => rfl))
  have h4 := AReach.stepB h3 (Act.answer 0 true rfl (by decide) (fun _ => rfl))
  have h5 := AReach.stepA h4 (Act.complete 0 1 true rfl (by decide))
  have h6 := AReach.stepA h5 (Act.accept ⟨0, 1, false, true, ⟨[], 0⟩⟩ 0 1 true true
    (Or.inr (by decide)) rfl rfl rfl rfl rfl)
  have h7 := AReach.stepB h6 (Act.accept ⟨0, 1, true, true, ⟨[], 0⟩⟩ 0 1 false true
    (Or.inr (by decide)) rfl rfl rfl rfl rfl)
  have h8 := AReach.stepA h7 (Act.finish 0 1 true true rfl (by decide))
  have h9 := AReach.stepB h8 (Act.finish 0 1 false true rfl (by decide))
  exact ⟨_, h9, rfl, rfl, by decide, by decide⟩

/-- A history in which a proof is taken late: `B` takes `A`'s proof, mixes the round in and
finishes, then answers another id and drops that half, and only then does `A` take the proof `B`
made in the finished half; both end on the new chain. -/
example : ∃ st : AState, AReach st ∧ st.a.half = none ∧ st.b.half = none ∧
    st.a.e.pos = ⟨[0], 0⟩ ∧ st.b.e.pos = ⟨[0], 0⟩ := by
  have h1 := AReach.stepA (AReach.start 0) (Act.hold rfl rfl rfl)
  have h2 := AReach.stepB h1 (Act.hold rfl rfl rfl)
  have h3 := AReach.stepA h2 (Act.offer true rfl (fun _ => rfl))
  have h4 := AReach.stepB h3 (Act.answer 0 true rfl (by decide) (fun _ => rfl))
  have h5 := AReach.stepA h4 (Act.complete 0 1 true rfl (by decide))
  have h6 := AReach.stepB h5 (Act.accept ⟨0, 1, true, true, ⟨[], 0⟩⟩ 0 1 false true
    (Or.inr (by decide)) rfl rfl rfl rfl rfl)
  have h7 := AReach.stepB h6 (Act.finish 0 1 false true rfl (by decide))
  have h8 := AReach.stepB h7 (Act.answer 0 false rfl (by decide) (fun h => by cases h))
  have h9 := AReach.stepB h8 (Act.drop ⟨0, some 2, false, false⟩ rfl)
  have h10 := AReach.stepA h9 (Act.accept ⟨0, 1, false, true, ⟨[], 0⟩⟩ 0 1 true true
    (Or.inr (by decide)) rfl rfl rfl rfl rfl)
  have h11 := AReach.stepA h10 (Act.finish 0 1 true true rfl (by decide))
  exact ⟨_, h11, rfl, rfl, by decide, by decide⟩

end Link

/-! ## Clearing a first round that never confirmed

Two ends hold a first round's value, or what each joined of it. Either may give up on it, but
neither may drop a value the far end has proven, or could still prove: that far end would then
refuse every session without it. The clear is three messages. An end that is not proven
FREEZES: it makes no proof under the value from then on, and says so. The far end ANSWERS: if
it is proven, or traded the secret at contact, it keeps it and says so, and the frozen end
thaws; otherwise it drops the value and says so. The frozen end that hears the far end dropped
drops too.

Ends are named by `Bool`, and `!x` is the far end of `x`. A message, once sent, stays in the
network for ever and may be delivered any number of times, in any order, or never: so loss,
delay, repetition and reordering are all histories here. An end that holds the value and is
not frozen may become proven at any step: by a proof the far end made at any time, before its
freeze or after, or by one made by whoever was on every road of the round. The reference takes a
proof only in a half that was already there when it was made, and a frozen end has no half; so
this model has every history the reference has, and more. That a
message comes from the far end is the layer above's: the messages are signed by the far
device's key, and a bounded attacker forges none.

Left out: messages of another round (the round's name and splitter keep them apart); storage
(the frozen state is stored before "frozen" leaves, the proven state before "kept" leaves, the
stored state deleted before "dropped" leaves); a
secret traded at contact, which is never frozen and always kept; and a joiner that has not
finished, which is an end that holds the value and has made no proof. -/

namespace Clear

def upd (f : Bool → Bool) (x : Bool) (b : Bool) : Bool → Bool := fun z => if z = x then b else f z

structure S where
  proven  : Bool → Bool
  frozen  : Bool → Bool
  dropped : Bool → Bool
  frz     : Bool → Bool   -- `x` has sent "frozen"
  keep    : Bool → Bool   -- `x` has answered "kept"
  gone    : Bool → Bool   -- `x` has answered "dropped"

def init : S := ⟨fun _ => false, fun _ => false, fun _ => false, fun _ => false,
  fun _ => false, fun _ => false⟩

inductive Step : S → S → Prop
  /-- `y` takes a proof, and is proven: only while it holds the value and is not frozen. -/
  | take (s : S) (y : Bool) : s.dropped y = false → s.frozen y = false →
      Step s { s with proven := upd s.proven y true }
  /-- `x`, not proven, freezes and says so. -/
  | freeze (s : S) (x : Bool) : s.dropped x = false → s.proven x = false →
      Step s { s with frozen := upd s.frozen x true, frz := upd s.frz x true }
  /-- `y` hears the far end froze, and is proven: it keeps the value and says so. -/
  | keep (s : S) (y : Bool) : s.frz (!y) = true → s.dropped y = false → s.proven y = true →
      Step s { s with keep := upd s.keep y true }
  /-- `y` hears the far end froze, and is not proven: it drops the value and says so. -/
  | drop (s : S) (y : Bool) : s.frz (!y) = true → s.dropped y = false → s.proven y = false →
      Step s { s with dropped := upd s.dropped y true, gone := upd s.gone y true }
  /-- A frozen `x` hears the far end kept it, and thaws. -/
  | thaw (s : S) (x : Bool) : s.frozen x = true → s.dropped x = false → s.keep (!x) = true →
      Step s { s with frozen := upd s.frozen x false }
  /-- A frozen `x` hears the far end dropped it, and drops it too. -/
  | follow (s : S) (x : Bool) : s.frozen x = true → s.dropped x = false → s.gone (!x) = true →
      Step s { s with dropped := upd s.dropped x true }

inductive Reach : S → Prop
  | init : Reach init
  | step {s t : S} : Reach s → Step s t → Reach t

/-- What every reachable state looks like. -/
def Inv (s : S) : Prop := ∀ x : Bool,
  (s.frozen x = true → s.proven x = false) ∧
  (s.dropped x = true → s.proven x = false) ∧
  (s.keep x = true → s.proven x = true) ∧
  (s.gone x = true → s.dropped x = true) ∧
  (s.dropped x = true → s.frozen (!x) = true ∨ s.dropped (!x) = true) ∧
  (s.frz x = true → s.frozen x = true ∨ s.dropped x = true ∨ s.keep (!x) = true) ∧
  (s.dropped x = true → s.gone x = true ∨ s.dropped (!x) = true) ∧
  (s.frozen x = true → s.frz x = true)

theorem inv_init : Inv init := by
  intro x; simp [init]

theorem inv_step {s t : S} (h : Inv s) (st : Step s t) : Inv t := by
  obtain ⟨a0, b0, c0, d0, e0, f0, g0, i0⟩ := h false
  obtain ⟨a1, b1, c1, d1, e1, f1, g1, i1⟩ := h true
  cases st with
  | take y _ _ => intro z; cases y <;> cases z <;> simp_all [upd]
  | freeze x _ _ => intro z; cases x <;> cases z <;> simp_all [upd]
  | keep y _ _ _ => intro z; cases y <;> cases z <;> simp_all [upd]
  | drop y _ _ _ => intro z; cases y <;> cases z <;> simp_all [upd]
  | thaw x _ _ _ => intro z; cases x <;> cases z <;> simp_all [upd]
  | follow x _ _ _ => intro z; cases x <;> cases z <;> simp_all [upd]

theorem inv_of_reach {s : S} (r : Reach s) : Inv s := by
  induction r with
  | init => exact inv_init
  | step _ st ih => exact inv_step ih st

/-- **No end drops a value the far end has proven.** -/
theorem never_drops_a_proven_value {s : S} (r : Reach s) (x : Bool) (hd : s.dropped x = true) :
    s.proven (!x) = false := by
  have h := inv_of_reach r
  rcases (h x).2.2.2.2.1 hd with hf | hg
  · exact (h (!x)).1 hf
  · exact (h (!x)).2.1 hg

/-- A dropped value stays dropped. -/
theorem dropped_stays {s t : S} (st : Step s t) (x : Bool) (hd : s.dropped x = true) :
    t.dropped x = true := by
  cases st <;> simp_all [upd] <;> split <;> simp_all

/-- **Nor one the far end could still prove**: once an end has dropped, the far end is not
proven after the next step. `never_proven_later` states it for any number of steps. -/
theorem never_proven_after {s t : S} (r : Reach s) (st : Step s t) (x : Bool)
    (hd : s.dropped x = true) : t.proven (!x) = false :=
  never_drops_a_proven_value (Reach.step r st) x (dropped_stays st x hd)

/-- At most `n` steps. -/
inductive Within : Nat → S → S → Prop
  | refl (n : Nat) (s : S) : Within n s s
  | tail {n : Nat} {s t u : S} : Within n s t → Step t u → Within (n + 1) s u

/-- **Never after**: once an end has dropped, the far end is not proven at any step later, and
the end stays dropped. Written by the ninth blind read of the link (`reports/LINK_REPORT_9.md`).
-/
theorem never_proven_later {s t : S} {n : Nat} (r : Reach s) (w : Within n s t) (x : Bool)
    (hd : s.dropped x = true) : Reach t ∧ t.dropped x = true ∧ t.proven (!x) = false := by
  induction w with
  | refl _ _ => exact ⟨r, hd, never_drops_a_proven_value r x hd⟩
  | tail _ st ih =>
    obtain ⟨r', d', _⟩ := ih r hd
    have r'' := Reach.step r' st
    have d'' := dropped_stays st x d'
    exact ⟨r'', d'', never_drops_a_proven_value r'' x d''⟩

/-- **The clear can always end.** From any reachable state, a frozen end that has not dropped
can be thawed or dropped within two steps: the far end's answer, and its hearing of it. Such
a schedule exists; a network that delivers the two messages gives it. -/
theorem clear_ends {s : S} (r : Reach s) (x : Bool) (hf : s.frozen x = true)
    (hd : s.dropped x = false) :
    ∃ t, Within 2 s t ∧ (t.frozen x = false ∨ t.dropped x = true) := by
  have h := inv_of_reach r
  have hfrz : s.frz x = true := (h x).2.2.2.2.2.2.2 hf
  have hfrz' : s.frz (!(!x)) = true := by rw [Bool.not_not]; exact hfrz
  cases hdy : s.dropped (!x) with
  | true =>
    have hg : s.gone (!x) = true := by
      rcases (h (!x)).2.2.2.2.2.2.1 hdy with g | g
      · exact g
      · rw [Bool.not_not] at g; rw [g] at hd; cases hd
    exact ⟨_, Within.tail (Within.refl 1 s) (Step.follow s x hf hd hg), Or.inr (by simp [upd])⟩
  | false =>
    cases hpy : s.proven (!x) with
    | true =>
      have k := Step.keep s (!x) hfrz' hdy hpy
      refine ⟨_, Within.tail (Within.tail (Within.refl 0 s) k) (Step.thaw _ x ?_ ?_ ?_), Or.inl ?_⟩
      · simpa using hf
      · simpa using hd
      · simp [upd]
      · simp [upd]
    | false =>
      have k := Step.drop s (!x) hfrz' hdy hpy
      refine ⟨_, Within.tail (Within.tail (Within.refl 0 s) k) (Step.follow _ x ?_ ?_ ?_), Or.inr ?_⟩
      · simpa using hf
      · cases x <;> simp_all [upd]
      · simp [upd]
      · simp [upd]

/-- The model is not empty: an end freezes, the far end, not proven, drops, and the first end
follows. Both are clear. -/
example : ∃ s, Reach s ∧ s.dropped true = true ∧ s.dropped false = true := by
  have r1 := Reach.step Reach.init (Step.freeze init true rfl rfl)
  have r2 := Reach.step r1 (Step.drop _ false rfl rfl rfl)
  have r3 := Reach.step r2 (Step.follow _ true rfl rfl rfl)
  exact ⟨_, r3, rfl, rfl⟩

/-- And a far end that took a proof keeps the value: the frozen end thaws, both still hold it. -/
example : ∃ s, Reach s ∧ s.proven false = true ∧ s.frozen true = false ∧ s.dropped true = false := by
  have r1 := Reach.step Reach.init (Step.take init false rfl rfl)
  have r2 := Reach.step r1 (Step.freeze _ true rfl rfl)
  have r3 := Reach.step r2 (Step.keep _ false rfl rfl rfl)
  have r4 := Reach.step r3 (Step.thaw _ true rfl rfl rfl)
  exact ⟨_, r4, rfl, rfl, rfl⟩

end Clear
