# CIRISLock version 13: thirteenth hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 13, kept as
`history/cirislock_v13.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 4 tests are `reports/attack13_tests.rs` (appended to the
reference; all passed, each asserting what it names). Line numbers refer to version 13. The
report is the reviewer's own text, with the path of its working directory left out.

Verdict: **one break, of what this page said a growth round rests on. Counts: BREAK 1, FAULT 1,
OVERSTATED 2, GAP 4, DOC 3.** A round's stamp refuses a filled road only against a filler that
does not hold the stamping pad. Whoever already holds that pad, having watched every road of the
round that made it, fills every road of the next round with its own shares and stamps them, and
the far end takes them as the maker's: a weak pad someone else holds never heals.

Version 14 answers every item. What it did with each is at the end.

---

COUNTS: break 1, fault 1, overstated 2, gap 4, doc 3

I worked only in a working directory of my own and changed nothing in `given/`.

**Baseline.** `cirislock.rs` builds and passes its 59 tests. `lean/Lock.lean` checks with `rc 0` and no warnings. `#print axioms` shows `view_count_eq`, `view_all_count_eq` and `join_split` use only `propext`, `Classical.choice` and `Quot.sound`. The theorem statements match constraint 1 as the README states it.

I re-derived the stated bounds and they hold: forgery below 2^-87.6 per try and 2^-71.6 per direction; print below 2^-76.8 at 1 MiB and 2^-66.8 at the cap. The counts of 17 and 263 differences match the tests. I found no panic path in `open`, `check`, `load`, `add`, `take_stamped` or `split_round`.

My four tests are in `blind10_tests.rs`, appended to a copy of the reference as `cl_b10.rs`. All 63 tests pass. Source is at the end.

---

## B1 — BREAK (demonstrated): whoever holds the pad that stamps a round can fill that round's roads, so the stamp does not refuse a filled road

**Location.** Each of these says that, for a growth round, watching the roads is all that matters:
- README.md:213-215: "a growth round's stamp refuses a filled road, so for a round it is enough that no one party saw every road".
- README.md:117-120 and cirislock.rs:81-85: the conditions name "a pad made over roads every one of which one party saw or, for a first pad, filled".
- README.md:283-284: "the new pad is the one the end that holds the old pad drew".
- README.md:402-404: "A growth round says who drew the new pad: its stamp is under a pad already held".
- README.md:412-413: "For a first pad, filling a road counts as watching it."

**What is wrong.** The stamp refuses a filled road only against a filler who does not hold the stamping pad. Grown pads are weak, and README.md:286-287 itself says whoever saw every road of a round "holds the new pad too and can read and speak as either end under it". Such a party can make a later round under that pad: it fills every road with its own shares, sees none of the true ones, and stamps the round with its copy of A's sending half.

**Attacker and caller rules.** The attacker is the one the page names: one party that watched every road of round 1000. B keeps every rule: it holds a confirmed pad with A, so it uses `Joiner::growth`; it tries the stamp once every share has arrived; the round name's lowest bit matches A's role. A does nothing wrong. Nothing on the page forbids stamping a round under a grown pad, and "Growing the pad" is written for repeated growth.

**Evidence.** Test `blind10_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round`:
1. W watches both roads of A's round 1000, joins it with `Joiner::new`, and cuts a copy of A's halves.
2. W makes round 1002 with `split_round` and fills both roads with its own shares.
3. B's `take_stamped` accepts it and returns W's pad.
4. B and W confirm pad 1002, and W opens what B seals "for A only".

**What follows (argued, not tested).**
- Every later round stamped under pad 1000, or under any pad grown from it, is open to the same move.
- If A later makes its own round 1002, B finds stored states under that name. By README.md:334-336 it keeps W's and wipes A's.
- A's next messages under pad 1000 are lost, because W's stamp moved B past slots 1–3. The page already allows any deleter that much.

**Smallest fix.**
- Text: a round is secret, and says who drew it, only if no one party saw every road of that round and no one party other than the two ends holds the pad that stamps it. In effect, nobody saw or filled every road of any round behind the stamping pad, back to a pad traded at contact. Qualify README.md:213-215, :283-284, :402-404 and :412-413, and both condition lists.
- Design: stamp rounds only under bytes that include contact bytes (a strong pad, or a combination with one).

## O1 — OVERSTATED (demonstrated): a stamp under a pad the watcher holds reveals the share it did not see

**Location.**
- README.md:428-429: what a tag reveals "is bounded by about 2^-60".
- README.md:5-6, read for one round: "no one party saw or filled every road".

**What is wrong.** The 2^-60 bound needs the tag's key slot to be unseen. If the watcher holds the stamping pad, then a round's stamp plus the shares it saw give it Σ h_j·r^(e_j) mod (2^61−1) for each half. That is two equations, about 122 bits, on the hidden share h. This happens with nothing filled and with not every road of the round seen. The root cause is the same as B1.

**Evidence.** Test `blind10_a_stamp_under_a_held_pad_tells_which_pad_a_round_made`. A makes round 1002 honestly. W sees road 0 and the stamp, and holds pad 1000. W's check accepts the true pad and rejects a decoy. It also rejects the true pad with one bit flipped in the hidden share's part.

**Fix.** Add the condition: "when the tag's key slot is unseen by whoever reads it". Then say what a round's stamp under a held pad gives away.

## G1 — GAP (demonstrated, needs a storage accident outside the caller rules): a stored state is not tied to its peer

**Location.** README.md:257-261 (names are unique only within a pair); README.md:353-358 (the check "is there for accidents"); cirislock.rs:593-596, :633-641, :763-774. There is no public `pad_id()` or `dir()` (cirislock.rs:618-619, :746-747).

**What is wrong.** Each end names pads from its own count for the pair, with its role as the lowest bit. A device's first pads with two peers therefore routinely share a name. The check is keyed by the print alone, and `load` takes no expected pad id or peer. A whole record of P's pad returned where Q's was asked for (a store mix-up) passes the check and loads. The caller has no accessor to notice.

**Evidence.** Test `blind10_a_stored_state_binds_no_peer`. P's states load in Q's place and seal "for Q"; P opens the message. The device's own copy of P's state then seals under the same counter and mask offset (`to_q[..HEAD] == to_p[..HEAD]`), so one mask hides two messages.

**Fix.** Do one of these:
- Have `load` take the expected pad id, direction and the pair's two end names, and refuse a mismatch.
- Key the check by the print and the pair.
- At minimum, expose `pad_id()` and `dir()`, and state the rule.

## G2 — GAP (argued; one assertion demonstrated): "holds a confirmed pad" is undefined once a pad is closed or spent

**Location.** README.md:297-300: "An end that holds a confirmed pad with a peer takes that peer's shares only as a growth round… makes a first pad with that peer again only on its own person's act." README.md:432-434: closing a pad "costs the pair their pad, not their secrets". cirislock.rs:778-782.

**What is wrong.** About 3 MB of forgeries closes a receiver; the sender then closes at its next call. Read literally, the end may no longer "hold a confirmed pad", so it may make a first pad automatically of whatever arrives in that peer's name. Whoever then fills every road becomes that peer. The same applies once a pad is spent and deleted.

The code adds to the ambiguity: a receiver closed by failures keeps `confirmed() == true` while its pad is wiped. The last assertion of the F1 test shows this.

**Fix.** Write "holds or has held a confirmed pad with that peer".

## F1 — FAULT (demonstrated): an empty `seal` neither closes the sending half nor answers `Closed`

**Location.**
- README.md:381-383: the sender "is closed and wiped at its next `seal`, `stamp` or `split_round` … later calls return `Closed`".
- cirislock.rs:287-292 (the `Conflict` doc) and :674-675 (the `close` doc).
- Cause: cirislock.rs:695 checks `message.is_empty()` before `may_send` at :696.

**What is wrong.** After the end's own receiver met another print, or closed after 65,536 failures, `seal(far, b"")` returns `Malformed` and leaves the pad unwiped; `confirm()` still sends and spends. After a close, `seal(far, b"")` still answers `Malformed`, not `Closed`.

**Evidence.** Test `blind10_an_empty_seal_neither_closes_nor_answers_closed`.

**Fix.** Call `self.may_send(far)?` before the empty check in `seal`.

## G3 — GAP (argued): the cut-once rule when only one of the two states was stored

**Location.** README.md:334-339 and :327-328.

**What is wrong.** A writer saves its sender state before its print leaves, which can be before the receiver state is stored. If the device stops in between, "where they exist it keeps them and wipes the bytes" leaves the end with no receiver, and it can never seal again. If an implementer re-cuts instead and uses the new sender, that is a pad cut twice.

**Fix.** Store both states in one write before anything leaves. Or say: re-cut, and keep only the half that is missing.

## G4 — GAP (argued, liveness): giving up a round is undefined

**Location.** README.md:305-307 and :330-333.

**What is wrong.**
- Nothing says what a maker that "gives the round up" does with the stored new pad, or with states it already cut and confirmed. If it drops them after sending its print, the reader may confirm and seal into a pad no one reads.
- A maker that stops after saving but before sending its shares and stamp cannot resend them: the page keeps neither.
- While it holds what follows, a maker cannot resend its old-pad print. A reader whose copy was lost then stays `Unconfirmed` on the round's stamp until the timeout.

## O2 — OVERSTATED (argued, low)

**Location.** README.md:222-223: "A strong pad never travelled: nothing was sent, so nobody else can know it exists."

**What is wrong.** Once anything is sealed under it, its name travels in every header (README.md:424 lists the pad's name as seen). An outsider who saw no round carry that name learns that a pad not made over roads exists.

**Fix.** Add "until something is sent under it".

## D1 — DOC

README.md:5-6, :201-202 and :213-214: taken literally, "no one party saw or filled every road" is broken by the two ends themselves. The end that draws the pad fills every road and the joining end sees every road. It should say "no party other than the two ends".

## D2 — DOC

README.md:117-120 and cirislock.rs:81-85 say "Five cannot be refused by any code here". Denial attacks cannot be refused either, and they are not among the five: closing a pad with forgeries, voiding a first pad with one packet, and deleting by delay.

## D3 — DOC

Two code docs say more than the code does:
- cirislock.rs:817-818 says "A refusal spends no key slot and no mask byte". A print that opens and differs is accepted (:835) and then wiped (:841) under a `Conflict` refusal.
- cirislock.rs:722-724 says "(Conflict, then Closed)". A receiver closed by failures gives `Closed` first (:687).

---

### Test source (`blind10_tests.rs`, appended to `cirislock.rs`)

```rust
#[cfg(test)]
mod blind10 {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }
    /// A round 1000 made by A under pad 77, every road of it watched by W; A and B cut and
    /// confirm it. Returns A's and B's halves of pad 1000 and W's copy of A's halves.
    fn watched_round(seed: u64) -> ((SendPad, RecvPad), (SendPad, RecvPad), (SendPad, RecvPad)) {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(seed, 8192);
        let p1 = stream(seed + 1, 4096);
        let (sh1, st1) = a_s.split_round(&a_r, 1000, &p1, &[stream(seed + 2, 4096)]).unwrap();
        let mut w = Joiner::new(1000, 2, 4096).unwrap();             // W reads both roads
        for s in &sh1 { w.add(s.index, s).unwrap(); }
        let w_p1 = w.take().unwrap();
        let mut jb = Joiner::growth(1000, 2, 4096).unwrap();
        for s in &sh1 { jb.add(s.index, s).unwrap(); }
        let b_p1 = jb.take_stamped(&mut b_r, &st1).unwrap();
        let (mut a1s, mut a1r) = pads(1000, Role::A, p1).unwrap();
        let (mut b1s, mut b1r) = pads(1000, Role::B, b_p1).unwrap();
        let (ca, cb) = (a1s.confirm().unwrap(), b1s.confirm().unwrap());
        assert_eq!(b1r.open(&ca), Ok(vec![])); assert_eq!(a1r.open(&cb), Ok(vec![]));
        let (mut ws, mut wr) = pads(1000, Role::A, w_p1).unwrap();
        assert_eq!(ws.confirm().unwrap(), ca);                       // the bytes A sent
        assert_eq!(wr.open(&cb), Ok(vec![]));                        // B's print, read on a road
        ((a1s, a1r), (b1s, b1r), (ws, wr))
    }

    #[test]
    fn blind10_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round() {
        let ((_a1s, _a1r), (mut b1s, mut b1r), (mut ws, wr)) = watched_round(4000);
        let w_pad = stream(4010, 2048);
        let (sh2, st2) = ws.split_round(&wr, 1002, &w_pad, &[stream(4011, 2048)]).unwrap();
        let mut jb2 = Joiner::growth(1002, 2, 2048).unwrap();
        for s in &sh2 { jb2.add(s.index, s).unwrap(); }               // W's shares, first on each road
        let b_p2 = jb2.take_stamped(&mut b1r, &st2).unwrap();         // the stamp checks
        assert_eq!(b_p2, w_pad);                                      // B holds the pad W drew
        let (mut b2s, mut b2r) = pads(1002, Role::B, b_p2).unwrap();
        let (mut m2s, mut m2r) = pads(1002, Role::A, w_pad).unwrap();
        assert_eq!(b2r.open(&m2s.confirm().unwrap()), Ok(vec![]));
        assert_eq!(m2r.open(&b2s.confirm().unwrap()), Ok(vec![]));
        let to_a = b2s.seal(&b2r, b"for A only, under the round of 1002").unwrap();
        assert_eq!(m2r.open(&to_a).unwrap(), b"for A only, under the round of 1002");
        let _ = &mut b1s;
    }

    #[test]
    fn blind10_a_stamp_under_a_held_pad_tells_which_pad_a_round_made() {
        let ((mut a1s, a1r), (_b1s, mut b1r), (ws, _wr)) = watched_round(5000);
        let len = 2048;
        let truth = stream(5010, len);
        let (sh2, st2) = a1s.split_round(&a1r, 1002, &truth, &[stream(5011, len)]).unwrap();
        let seen0 = sh2[0].bytes.clone();
        let i = le(&st2[10..18]) as usize;
        let slot = ws.keys[i * KEY..(i + 1) * KEY].to_vec();
        let fits = |cand: &[u8]| -> bool {
            let other: Vec<u8> = cand.iter().zip(&seen0).map(|(x, y)| x ^ y).collect();
            let rb = round_bytes_of(1002, 2, len, [seen0.as_slice(), other.as_slice()].into_iter());
            tag(&slot, &[&st2[..HEAD], &rb[..]].concat()) == st2[HEAD..]
        };
        let decoy = stream(5012, len);
        assert!(fits(&truth));
        assert!(!fits(&decoy));
        let mut wrong = truth.clone(); wrong[1500] ^= 1;
        assert!(!fits(&wrong));
        let mut jb = Joiner::growth(1002, 2, len).unwrap(); for s in &sh2 { jb.add(s.index, s).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b1r, &st2), Ok(truth));
    }

    #[test]
    fn blind10_an_empty_seal_neither_closes_nor_answers_closed() {
        let good = stream(6000, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Malformed));     // the next seal
        assert!(!a.0.closed() && !all_zero(&a.0.keys));               // not closed, not wiped
        assert!(a.0.confirm().is_ok());                               // and it still sends and spends
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Conflict));
        assert!(a.0.closed());
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Malformed));     // a later call, not Closed
        let ((mut c_s, mut c_r), (mut d_s, _)) = pair(6001, 4096);
        let g = d_s.confirm().unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = c_r.open(&f); }
        assert_eq!(c_s.seal(&c_r, b""), Err(Refusal::Malformed));
        assert!(!c_s.closed() && !all_zero(&c_s.keys));
        assert!(c_r.confirmed());                                     // a closed receiver still says confirmed
    }

    #[test]
    fn blind10_a_stored_state_binds_no_peer() {
        let with_p = pads(0, Role::A, stream(7000, 4096)).unwrap();
        let mut p_end = pads(0, Role::B, stream(7000, 4096)).unwrap();
        let (mut d_p_s, mut d_p_r) = with_p;
        let cp = d_p_s.confirm().unwrap(); assert_eq!(p_end.1.open(&cp), Ok(vec![]));
        assert_eq!(d_p_r.open(&p_end.0.confirm().unwrap()), Ok(vec![]));
        let stored_for_p = (d_p_s.save(), d_p_r.save());
        let (mut as_q_s, as_q_r) = (SendPad::load(&stored_for_p.0).unwrap(), RecvPad::load(&stored_for_p.1).unwrap());
        let to_q = as_q_s.seal(&as_q_r, b"for Q: the meeting is at nine").unwrap();
        assert_eq!(p_end.1.open(&to_q).unwrap(), b"for Q: the meeting is at nine");
        let to_p = d_p_s.seal(&d_p_r, b"for P: the invoice is paid ok").unwrap();
        assert_eq!(&to_q[..HEAD], &to_p[..HEAD]);
    }
}
```

The reviewer's tests are `reports/attack13_tests.rs`; its working copy and logs were not kept.

---

# What version 14 did

| # | Finding | Version 14 |
|---|---|---|
| B1 | Whoever holds the pad that stamps a round can fill every road of it | What a pad rests on is that no party other than the two ends saw or filled every road of its making, nor of any round behind it back to a pad traded at contact (the head, the weak pads paragraph, both condition lists). A round's stamp refuses a filled road only against a filler that does not hold the stamping pad; a pad someone else holds stays theirs through every round grown from it, and only a pad traded at contact, or one combined with such a pad, ends that. The integrity paragraph and "what the lock makes plain" say the new pad is one an end that holds the old pad drew, the far end only where nobody else holds the old pad. `review13_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round` keeps the history. |
| O1 | A stamp under a held pad tells which pad a round made | The tag's bound holds against whoever has not seen its key slot; whoever holds the pad that stamps a round has, and gets two equations in the shares it did not see (`review13_a_stamp_under_a_held_pad_tells_which_pad_a_round_made`). |
| G1 | A stored state is not tied to its peer | Both halves give `pad_id()` and `dir()`. The node stores each state under its peer and checks both after `load`, since names are unique only within a pair (`review13_a_stored_state_names_its_pad_and_not_its_peer`). |
| G2 | "Holds a confirmed pad" after a close or a spend | "Holds, or has held, a confirmed pad with a peer". |
| F1 | An empty `seal` neither closed nor answered `Closed` | `seal` reads `may_send` before the message (`review13_an_empty_seal_closes_and_answers_closed`; the old order fails it). |
| G3 | Cut once, when only one of the two states was stored | The two states cut from a pad are stored in one write, before anything made under either leaves. |
| G4 | Giving a round up was undefined | It ends the holding back and nothing else: the maker keeps the new pad's states, so a print of it that opens later confirms it. Until then the maker keeps the round's shares and stamp, sends them again after a stop, and sends no print of the old pad, which would pass over the stamp. |
| O2 | "Nobody else can know it exists" | Nothing was sent in a strong pad's making; once used, its name in every header shows that a pad not made over roads exists. |
| D1 | "No one party saw or filled every road" is broken by the two ends | "No party other than the two ends". |
| D2 | Denials are not among the five | Said: they cost a pad or a round, never a secret, and are listed under what the lock makes plain. |
| D3 | Two code docs said more than the code | `open`'s doc names the print that opens and differs, which wipes the receiver; `split_round`'s says `Conflict`, or `Closed` where the receiver closed by failures. |

Version 14 has not been attacked.
