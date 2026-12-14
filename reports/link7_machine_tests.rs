// Directed tests of a blind reviewer.
use super::*;

const FI: &[u8] = b"initiator fresh.";
const FR: &[u8] = b"responder fresh.";
const X: &[u8] = &[0x58; 32];

/// What a layer above does with "frozen" when it keeps a round's name only "beside each secret
/// that is not yet proven" (LINK.md, "The clear"), and answers "dropped" when it holds nothing
/// it can tie to the round the message names (step 2 of the clear).
fn layer_answer(name_kept: Option<u64>, frozen_names: u64, s: Secret) -> (&'static str, Option<Secret>) {
    if name_kept != Some(frozen_names) {
        // "An end that holds nothing of the round answers "dropped""
        return ("dropped", Some(s));
    }
    match s.answer_clear() { Clear::Kept(k) => ("kept", Some(k)), Clear::Unsaved(k) => ("unsaved", Some(k)), Clear::Dropped => ("dropped", None) }
}

#[test]
fn gap_a_layer_that_keeps_the_round_name_only_while_unproven_drops_a_proven_value() {
    let v = round_value(&[0x33; 32], b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    let _ = x.save(); let _ = y.save();
    // each layer keeps the round's name beside the secret while it is not proven
    let (x_name, mut y_name) = (Some(7u64), Some(7u64));
    {   // y takes x's proof and finishes; y's own proof never reaches x
        let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
        let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
        assert_eq!(ay.accept(&px), Ok(None));
        assert!(ay.finish().unwrap().is_some());
    }
    let _ = y.save();                      // stored before the key is used
    assert!(y.proven() && !x.proven());
    y_name = if y.proven() { None } else { y_name }; // the page asks for it only while not proven
    // x's timer: it freezes, stores, says "frozen" for round 7
    x.freeze().unwrap(); let _ = x.save();
    let (said, y_left) = layer_answer(y_name, 7, y);
    assert_eq!(said, "dropped");
    assert!(x_name == Some(7));
    // x believes y's "dropped" for round 7, and drops
    assert!(x.heard_dropped().is_none());
    // y still holds the value, proven: the pair is parted until the two people meet
    assert!(y_left.unwrap().proven());
}

/// The same with a layer that keeps the name for the life of the secret: "kept", and x thaws.
#[test]
fn the_same_history_with_the_name_kept_for_the_life_of_the_secret_keeps_the_value() {
    let v = round_value(&[0x33; 32], b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    let _ = x.save(); let _ = y.save();
    {   let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
        let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
        assert_eq!(ay.accept(&px), Ok(None)); ay.finish().unwrap(); }
    let _ = y.save();
    x.freeze().unwrap(); let _ = x.save();
    let (said, _y) = layer_answer(Some(7), 7, y);
    assert_eq!(said, "kept");
    x.heard_kept();
    assert!(!x.frozen());
}
