// The clear is safe only if no two rounds between two devices share a name. The link gives no
// means for two devices that each split rounds to keep that (the lock's v9 answer, a name that
// ends in its maker's role, has no counterpart here), and the stored state does not say which
// round made a secret. With one name used twice, a genuine, signed, replayed "dropped" from the
// first round's clear is believed for the second, and an end drops a value the far end has proven.
use super::*;
use super::tests_shim::*;

#[test]
fn review_a_name_used_twice_lets_a_replayed_dropped_part_a_proven_end() {
    let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                     Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
    // Round 7, split by A for B. A share is altered on its road: two values.
    let j1 = [0x31u8; 32]; let mut j1b = j1; j1b[0] ^= 4;
    let ctx1 = round_context(7, false, b"A", b"B", &roads);
    let (a1, mut b1) = (Secret::from_round(round_value(&j1, &ctx1)).unwrap(), Secret::from_round(round_value(&j1b, &ctx1)).unwrap());
    // B freezes and says "frozen" (round 7, A and B). A, not proven, drops and says "dropped":
    // this signed message, from A, for round 7, A and B, stays on the network.
    b1.freeze().unwrap();
    assert!(matches!(a1.answer_clear(), Clear::Dropped));
    let replayable = ("dropped", 7u64, "A", "B");
    assert!(b1.heard_dropped().is_none());
    // Round 7 again, split this time by B for A: B picked its round's name itself.
    let j2 = [0x52u8; 32];
    let ctx2 = round_context(7, false, b"B", b"A", &roads);
    let v2 = round_value(&j2, &ctx2);
    let (mut a, mut b) = (Secret::from_round(v2).unwrap(), Secret::from_round(v2).unwrap());
    store(&a); store(&b);
    // One session; A's proof is lost. A is proven, B is not.
    let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]);
    assert!(ka.is_some() && kb.is_none() && a.proven() && !b.proven());
    // B freezes and says "frozen" for round 7. Before A's "kept" arrives, the network delivers
    // the replayable "dropped" (genuinely A's, round 7, A and B). B believes it.
    b.freeze().unwrap();
    let _ = replayable;
    let b_after = b.heard_dropped();
    assert!(b_after.is_none(), "B dropped the value");
    assert!(a.proven(), "and A, the far end, has proven it: A refuses every session without it");
}
