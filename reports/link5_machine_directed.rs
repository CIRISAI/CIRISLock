#[cfg(test)]
mod adv_directed {
    use super::advc::*;
    pub struct Kept { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
    pub fn keep(a: &Attempt) -> Kept { Kept { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
    pub fn again<'a>(s: &'a mut Secret, k: &Kept) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

    /// Condition 5 broken by the RESPONDER only: it answers an old offer again with the fresh
    /// bytes it used for it before. The initiator never reuses anything.
    #[test]
    fn d1_responder_reuse_alone_parts() {
        for reuse in [false, true] {
            let (mut a, mut b) = proven_pair();
            let r = bytes(70);
            a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
            let v = a.value;
            let fi = uniq("a-round");
            let fb = uniq("b-round");
            let off = a.offer_round(&fi).unwrap();
            let (_hb, _pb) = b.answer_round(&fi, &fb, b"t").unwrap(); // b's proof lost
            drop(_hb);
            let (ha, p_a) = off.open_round(&fb, b"t").unwrap(); // a's proof delayed
            drop(ha);
            // a session in which only a confirms (a's proof to b lost)
            let (ka, kb) = run(&mut a, &mut b, false, [false, true, true]);
            assert!(ka.is_some() && kb.is_none());
            assert_eq!(a.value, step(&v)); assert_eq!(b.value, v);
            // b answers the old round offer fi again
            let fb2 = if reuse { fb.clone() } else { uniq("b-round2") };
            let (mut h, _) = b.answer_round(&fi, &fb2, b"t").unwrap();
            let out = h.accept(&p_a);
            if reuse {
                assert_eq!(out, Ok(None));
                h.finish().unwrap(); store(&b);
                assert_eq!(b.value, mixed(&v, &r));
                assert!(parted(&a, &b), "responder reuse parted");
            } else {
                assert_eq!(out, Err(Refusal::Unconfirmed)); drop(h);
                assert!(clean_both(&a, &b));
            }
        }
    }

    /// One offer frame repeated by the network; the honest responder answers each copy (nothing
    /// on the page tells it not to). The initiator's attempt is closed by the responder's own
    /// honest proofs, and nothing confirms with nothing lost.
    #[test]
    fn d2_a_repeated_offer_frame_closes_the_initiators_attempt() {
        let (mut a, mut b) = proven_pair();
        let fi = uniq("a");
        let off = a.offer(&fi).unwrap();
        let mut replies = Vec::new();
        let mut last = None;
        for _ in 0..5 {
            last = None; // one half at a time: the previous answer is given up
            let fb = uniq("b");
            let (h, p) = b.answer(&fi, &fb, X, b"t").unwrap();
            replies.push((fb, p));
            last = Some(keep(&h)); drop(h);
        }
        // a opens on the first reply that reached it
        let (mut ha, pa) = off.open(&replies[0].0, X, b"t").unwrap();
        for (_, p) in &replies[1..] { assert_eq!(ha.accept(p), Err(Refusal::Unconfirmed)); }
        assert_eq!(ha.accept(&replies[0].1), Err(Refusal::Closed), "the matching proof finds the attempt closed");
        drop(ha);
        let mut hb = again(&mut b, last.as_ref().unwrap());
        assert_eq!(hb.accept(&pa), Err(Refusal::Unconfirmed));
        drop(hb);
        assert!(clean_both(&a, &b));
    }

    /// Condition 6 broken: the end that catches up sends its new proof before storing, and its
    /// store is then lost. Count how many times until parted.
    #[test]
    fn d3_unstored_catch_up_adds_a_step_each_time() {
        let (mut a, mut b) = proven_pair();
        // a normal loss: a one ahead
        run(&mut a, &mut b, false, [false, true, true]);
        let mut n = 0;
        loop {
            if !clean_both(&a, &b) { break; }
            let kept = b.save(); // b's stored state
            let (fi, fb) = (uniq("a"), uniq("b"));
            let (mut hb, _pb) = b.answer(&fi, &fb, X, b"t").unwrap();
            let (mut ha, pa) = a.offer(&fi).unwrap().open(&fb, X, b"t").unwrap();
            let moved = hb.accept(&pa).unwrap().expect("b is behind and moves");
            // b sends `moved` without storing
            assert_eq!(ha.accept(&moved), Ok(None));
            ha.finish().unwrap(); store(&a);
            drop(hb);
            b = Secret::load(&kept).unwrap(); // the store was lost
            n += 1;
            if n > 10 { break; }
        }
        eprintln!("d3: parted after {n} unstored catch-ups (starting one apart)");
        assert_eq!(n, 4);
    }

    /// Condition 6 broken once for a HELD ROUND: hold, save (not stored), answer the round's
    /// confirmation, the far end mixes, the store is lost.
    #[test]
    fn d3b_an_unstored_hold_parts_at_once() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(71);
        let before = a.save(); // the stored state: no round
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); let _ = a.save(); store(&b);
        let (fi, fa) = (uniq("b"), uniq("a"));
        let (_ha, pa) = a.answer_round(&fi, &fa, b"t").unwrap(); drop(_ha);
        let (mut hb, _) = b.offer_round(&fi).unwrap().open_round(&fa, b"t").unwrap();
        assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); store(&b);
        let a = Secret::load(&before).unwrap();
        assert!(parted(&a, &b), "one unstored hold parts for good");
    }

    /// Condition 5 broken by keeping two halves at once (a half kept as bytes, as the page says a
    /// caller may): a round half kept open across a session.
    #[test]
    fn d4_two_halves_at_once_parts() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(72);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        let (fi, fb) = (uniq("a"), uniq("b"));
        let off = a.offer_round(&fi).unwrap();
        let (hb, p_b) = b.answer_round(&fi, &fb, b"t").unwrap(); drop(hb); // p_b slow
        let (ha, _p_a) = off.open_round(&fb, b"t").unwrap();
        let kept = keep(&ha); drop(ha); // a keeps its round half as bytes
        // meanwhile a also runs a session (a second half) and it goes through
        let (ka, kb) = run(&mut a, &mut b, false, NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(b.void_round(), Ok(())); store(&b);
        // the kept round half takes the slow proof
        let mut h = again(&mut a, &kept);
        assert_eq!(h.accept(&p_b), Ok(None));
        h.finish().unwrap(); store(&a);
        assert_eq!(a.value, mixed(&step(&v), &r));
        assert!(parted(&a, &b));
    }

    /// The kind on the wire altered: a session offer read as a round's. Nothing confirms; the
    /// responder's round is held in place; nothing parts.
    #[test]
    fn d5_kind_flip_parts_nothing() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(73);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        run(&mut a, &mut b, false, NONE); // both clear now
        assert!(a.round_clear && b.round_clear);
        let (fi, fb) = (uniq("a"), uniq("b"));
        let off = a.offer(&fi).unwrap();
        let (mut hb, pb) = b.answer_round(&fi, &fb, b"t").unwrap();
        let (mut ha, pa) = off.open(&fb, X, b"t").unwrap();
        assert_eq!(ha.accept(&pb), Err(Refusal::Unconfirmed));
        assert_eq!(hb.accept(&pa), Err(Refusal::Unconfirmed));
        drop(ha); drop(hb);
        assert_eq!(b.void_round(), Err(Refusal::Pending));
        assert!(clean_both(&a, &b));
        // and the reverse: a round offer read as a session
        let (fi, fb) = (uniq("a"), uniq("b"));
        let off = a.offer_round(&fi).unwrap();
        let (mut hb, pb) = b.answer(&fi, &fb, X, b"t").unwrap();
        // the initiator cannot open a round offer as a session
        let (mut ha, pa) = off.open_round(&fb, b"t").unwrap();
        assert_eq!(ha.accept(&pb), Err(Refusal::Unconfirmed));
        assert_eq!(hb.accept(&pa), Err(Refusal::Unconfirmed));
        drop(ha); drop(hb);
        assert!(clean_both(&a, &b));
    }

    /// A first round: is a round's confirmation, which is not a session, enough for proven()?
    #[test]
    fn d6_proven_by_a_round_confirmation_alone() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&a); store(&b);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ka, kb) = run(&mut a, &mut b, true, NONE);
        assert_eq!((ka, kb), (Some(None), Some(None)));
        assert!(a.proven() && b.proven(), "proven with no session under the first round's value");
    }

    /// A state from before a round was taken, loaded after the far end mixed it: refused.
    #[test]
    fn d7_load_from_before_the_round() {
        let (mut a, mut b) = proven_pair();
        let old = a.save();
        let r = bytes(74);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap();
        run(&mut a, &mut b, true, NONE);
        let a2 = Secret::load(&old).unwrap();
        assert!(parted(&a2, &b));
        // one change old the other way: a state stored after hold but before the round confirmed
        let (mut a, mut b) = proven_pair();
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); let mid = a.save(); store(&b);
        run(&mut a, &mut b, true, NONE);
        let a2 = Secret::load(&mid).unwrap();
        assert!(clean_both(&a2, &b));
    }

    /// The join argument: "it cannot have moved since it made the proof this half is waiting
    /// for". The far end can have moved, by finishing this same attempt (here: mixing a round),
    /// before this half accepts its proof. Harmless, but the sentence is not so.
    #[test]
    fn d9_the_far_end_moves_before_this_half_accepts_its_proof() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(75);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        let (fi, fb) = (uniq("a"), uniq("b"));
        let off = a.offer_round(&fi).unwrap();
        let (hb, pb) = b.answer_round(&fi, &fb, b"t").unwrap();
        let kb = keep(&hb); drop(hb);
        let (mut ha, pa) = off.open_round(&fb, b"t").unwrap();
        assert_eq!(ha.accept(&pb), Ok(None)); ha.finish().unwrap(); store(&a);
        assert_eq!(a.value, mixed(&v, &r)); // a moved after making pa
        let mut hb = again(&mut b, &kb);
        assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); store(&b);
        assert_eq!(a.value, b.value);
    }

    /// A finish not yet stored (allowed: no key used yet), then a crash. Rounds.
    #[test]
    fn d10_lazy_store_after_a_round_finish() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(76);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let kept = a.save();
        let (fi, fb) = (uniq("a"), uniq("b"));
        let off = a.offer_round(&fi).unwrap();
        let (mut hb, pb) = b.answer_round(&fi, &fb, b"t").unwrap();
        let (mut ha, pa) = off.open_round(&fb, b"t").unwrap();
        assert_eq!(ha.accept(&pb), Ok(None)); ha.finish().unwrap(); // not stored
        assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); store(&b);
        let a = Secret::load(&kept).unwrap();
        assert!(a.holds_round());
        assert!(clean_both(&a, &b));
    }

    /// Two ends that offer at once and both give way: nothing confirms, nothing is harmed.
    #[test]
    fn d11_both_give_way() {
        let (mut a, mut b) = proven_pair();
        let (fa, fb) = (uniq("a"), uniq("b"));
        let oa = a.offer(&fa).unwrap(); let ob = b.offer(&fb).unwrap();
        drop(oa); drop(ob);
        let (ga, gb) = (uniq("a"), uniq("b"));
        let (mut ha, pa) = a.answer(&fb, &ga, X, b"t").unwrap();
        let (mut hb, pb) = b.answer(&fa, &gb, X, b"t").unwrap();
        assert!(ha.accept(&pb).is_err() && hb.accept(&pa).is_err());
        drop(ha); drop(hb);
        assert!(clean_both(&a, &b));
    }

    /// Reflection: an end's own offer answered by itself, its own reply opened by itself.
    #[test]
    fn d12_reflections() {
        let (mut a, b) = proven_pair();
        let v = a.value;
        let fa = uniq("a");
        let off = a.offer(&fa).unwrap(); drop(off);
        let ga = uniq("a");
        let (h, pr) = a.answer(&fa, &ga, X, b"t").unwrap(); drop(h);
        // a opens a new offer on its own reply's bytes
        let (mut h, pi) = a.offer(&uniq("a")).unwrap().open(&ga, X, b"t").unwrap();
        assert_eq!(h.accept(&pr), Err(Refusal::Unconfirmed));
        assert_eq!(h.accept(&pi), Err(Refusal::Unconfirmed));
        drop(h);
        assert_eq!(a.value, v);
        assert!(clean_both(&a, &b));
    }
}
#[cfg(test)]
mod adv_doc {
    use super::advc::*;
    #[test]
    fn x1_one_device_twice_on_one_road() {
        let road = |relays: &[(u64, u64)]| Road { relays: relays.iter().map(|(d, o)| Relay { device: *d, owner: *o }).collect(), met: vec![true; relays.len() + 1], shaped: vec![true; relays.len() + 1] };
        assert!(!exclusive(&[road(&[(1, 10), (1, 10)]), road(&[(2, 20)])]), "one device twice on ONE road is refused");
    }
}
