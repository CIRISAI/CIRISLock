//! CIRISLock, reference, version 16. Standard library only. No hash, no key exchange, no signature.
//!
//! Version 1 let a message choose where its authenticator key was read from (reports/ATTACK_REPORT_1.md).
//! Version 2 fixed that and was broken again (reports/ATTACK_REPORT_2.md): its tag covered the ciphertext,
//! so two ends whose pads differed (one road tampered while the pad was made) accepted altered
//! plaintext; it could not resume after a restart; its layout was a free parameter; its joiner
//! kept whichever share came first. Version 3 answered those; a third review (reports/ATTACK_REPORT_3.md)
//! found no break of the core and four faults: a counter rolled back over wiped bytes met an
//! all-zero key; stamped growth depended on arrival order; one sentence about confirmation
//! promised more than the code; and a half-loaded state was accepted. Version 4 answered them.
//! A fourth review (reports/ATTACK_REPORT_4.md) found no break of the core and three faults: a
//! writer whose MASK counter was rolled back over wiped bytes sealed with a mask of zeros, so
//! the message left in the clear; a reader that reached its failure limit kept its pad until
//! the next message came; and three copies of pad bytes were left unwiped. Version 5 answered
//! them: a spent key slot records the mask counter, and a state whose two counters do not
//! agree with it is refused when loaded.
//! A fifth review (reports/ATTACK_REPORT_5.md) found no break of the core and four faults. A
//! state stored in pieces, some from before a seal and some from after, still loaded, and the
//! next message left in the clear. An end could seal before its own receiver held the far
//! end's print, so whoever filled a first pad's every place read what was sealed at once, and
//! two ends that took one role used every byte twice. Copies of pad bytes were freed unwiped
//! where a call failed. Version 6 answered them: a stored state ends with a check keyed by the
//! pad's print; `seal` and `stamp` take this end's own receiver and refuse until it has
//! confirmed; a growth round's pad is taken only through its stamp (`Joiner::take_stamped`).
//! A sixth review (reports/ATTACK_REPORT_6.md) broke two things version 6 had added. Its page
//! said a state changed by someone who could not read it was refused: a print field of zeros
//! keyed a check that was zero for every state, and no check made from the state alone stops a
//! writer who replaces the whole of it. And a growth round was admitted by any stamp over bytes
//! of the right shape, an ordinary one over a document of an outsider's choosing included.
//! Version 7 answers them: the check is stated as what it is, a guard against accidents, and
//! has no empty key; a growth round has its own stamp (`SendPad::stamp_round`), which no call
//! makes over bytes of the caller's choosing, and a growth joiner gives its pad no other way.
//! A seventh review (reports/ATTACK_REPORT_7.md) found no break and no fault, and two places
//! where the page said more than was so. The end that made a round's stamp took the round's pad
//! from the shares it held, wherever they had come from: only the end that checked the stamp
//! was protected. And the print's argument, as written, handed the changer the far print.
//! Version 8 answers them: a growth round is made, split and stamped in one call
//! (`SendPad::split_round`) by the end that drew the new pad, so the stamping end takes no pad
//! from a road; and the print's argument is written again for what the changer sees.
//! An eighth review (reports/ATTACK_REPORT_8.md) found no break and no fault. The print's
//! argument counted one try, and there are two ends: the changer has a try at each, and makes
//! the second knowing how the first went. Its game let the changer add to a sealed print and
//! no more, where a changer may give an end any header and any body. A growth round's stamp
//! was read only after every share had been copied; a growth joiner took terms no round can
//! have; and nothing kept the two ends from giving two rounds one name. Version 9 answers
//! them: the argument is written for both ends and for any header and body, and its bound is
//! twice what it was; `take_stamped` reads the stamp's header first; `Joiner::growth` takes
//! only terms a round can have; a round's name ends in its maker's role; and a key slot passed
//! over records the mask counter as a slot used does.
//! A ninth review (reports/ATTACK_REPORT_9.md) broke one property the page stated: two pads
//! that gave the two ends opposite roles let two rounds take one name, at no cost to secrecy or
//! origin. It found that the rule to save before sending named only sealed messages; that the
//! print's bound counted one try at each end, where a try a tag refuses leaves the end open;
//! that a growth round was said to prove who speaks under the new pad; and that a stamp of
//! another kind was counted when its counter was out of range. Version 10 answers them: roles
//! are fixed for the pair and a round's name differs from every pad the pair has held; a writer
//! saves before anything it made leaves; the print's bound counts every try; and a stamp's kind
//! is read before its counter.
//! A tenth review (reports/ATTACK_REPORT_10.md) broke what the page said of a first pad: a
//! party that read every road but one and put its own share first on that one holds the pad
//! the joining end takes, and no print shows it; the page had said only someone who filled
//! every place could. It found that the print game's run counts 17 differences; that nothing
//! said which joiner a stamp is tried on, how pads and ends are named, or that a checked stamp
//! is saved for; that `Joiner::new` took any terms; and that a joiner is not stored. Version 11
//! answers them: a first pad rests on no one party having seen or filled every road, and the
//! argument below is stated for a changer that did not; `Joiner::new` refuses a length of zero
//! or above MAX_PAD; and the page says the rest.
//! An eleventh review (reports/ATTACK_REPORT_11.md) found no break and no fault. It found that
//! the count of tries in the print's argument followed one history, where a print that opens
//! and differs closes its end and the tries at the other end may be made knowing when; that
//! the lists of conditions left out a stored state someone else can read and a growth round
//! whose every road one party saw; that nothing said when an end takes shares as a first pad
//! and when as a growth round, in what order a round's pad and the states are stored, or who
//! names a pad both ends' bytes went into. Version 12 answers them: the count takes a close at
//! any try, and the bound is the larger for it; and the page says the rest.
//! A twelfth review (reports/ATTACK_REPORT_12.md) found no break and one fault: a receiver that
//! met another print answered some later calls with another refusal than `Conflict`. It found
//! that nothing said a stored pad is cut once, who holds messages back during a round, or that
//! the node keeps a round's stamp. Version 13 answers them: `open`, `check` and `take_stamped`
//! read the receiver's `Conflict` first, and the page says the rest.
//! A thirteenth review (reports/ATTACK_REPORT_13.md) broke what the page said a growth round
//! rests on: whoever holds the pad that stamps a round can fill every road of it and stamp it,
//! so a weak pad someone else holds never heals. It found one fault, an empty `seal` that
//! neither closed nor answered `Closed`. Version 14 says only contact heals a pad, `seal` reads
//! `may_send` first, and `pad_id` and `dir` let a node check a loaded state against its pair.
//! A fourteenth review (reports/ATTACK_REPORT_14.md) found no break and no fault. It found that
//! a pad's name and direction do not tell two peers' pads apart, and that a closed sender
//! handed another pad's receiver answered `NotForThisPad`. Version 15 binds a stored state to
//! its pair by the state's own check (`save_for`, `load_for`), and reads `closed` first.
//! A fifteenth read (reports/ATTACK_REPORT_15.md), by another maker's model, declined to
//! attack and found one wrong figure in a comment here. Version 16 corrects it; no code changed.
//! Every attack the reference CAN refuse is a test below. Some cannot be refused by any code
//! here and are conditions instead: random strings that are not random; a state loaded from an
//! older save; a stored state that someone else can read or write; storage that keeps what was
//! wiped; and a pad over roads every one of which one party other than the two ends saw or
//! filled, in its making or in any round behind it, back to a pad traded at contact that it
//! was grown from or combined with.
//!
//! Operations: `split`, `Joiner::{new, growth, add, take, take_stamped}`, `pads`,
//! `SendPad::{confirm, seal, stamp, split_round, close, save, save_for, load, load_for, pad_id, dir}`,
//! `RecvPad::{open, check, save, save_for, load, load_for, pad_id, dir}`.
//! Everything is XOR, arithmetic modulo the prime 2^61 - 1, and, for the print alone,
//! multiplication in the field of 2^128 elements.
//! Random bytes are an INPUT: this file never makes any.
//!
//! WHY A PART ALONE SAYS NOTHING. Fix a secret s and all the random shares but one. As the
//! remaining random share x runs over every value once, the last share s XOR (the others) XOR x
//! also runs over every value once, because XOR with a fixed value is a bijection. So whichever
//! single share is hidden, the ones that are seen take each joint value equally often for every
//! s. This needs the n - 1 random inputs to be uniform, independent and used once, and nothing
//! else. (Machine-checked for any finite commutative group in lean/Lock.lean.)
//!
//! WHY A FORGERY IS REFUSED. The tag of data d under a key slot (r1, s1, r2, s2) is, twice over
//! with independent keys, t = len * r^(b+1) + d_1 * r^b + ... + d_b * r + s (mod p), where d_1..d_b
//! are the 7-byte blocks of d and len its length. Distinct d give distinct polynomials (the
//! header has fixed length, blocks are below p, and the length is the leading coefficient).
//! Each of r and s is 61 bits of pad reduced mod p, so every residue has weight 2^-61 and zero
//! has twice that. Someone who has seen NO tag under the slot must hit t = f(r) + s with s
//! unknown: at most 2 / 2^61 per half. Someone who has seen ONE genuine (d, t) and offers
//! (d', t') succeeds exactly when f_d(r) - f_d'(r) = t - t', a nonzero polynomial of degree at
//! most b + 1 with b the larger block count, so for each t at most b + 1 values of r. Having seen
//! t, the forger knows r is likelier where s would be zero, so the count is taken over every
//! pair (r, s), grouped by the t it shows. Count each pair first at the weight of its r times
//! 2^-61, as if s were uniform: the pairs on which a forgery succeeds then weigh at most
//! p * (b + 2) / 2^122, since each t has at most b + 1 roots and the root zero counts twice. The
//! weight s = 0 carries beyond 2^-61 adds at most 2^-61 in all. The sum is below
//! (b + 3) / (2^61 - 1) per half. The halves have independent keys, so one attempt succeeds with
//! probability at most ((b + 3) / (2^61 - 1))^2. MAX_LEN caps b at 149,801, so one attempt is
//! below 2^-87, and the MAX_FAILS attempts a receiver tolerates are together below 2^-71, for
//! each direction of each pad, PROVIDED the counters and the failure count are never rolled
//! back. This holds whatever the forger's computing.
//!
//! WHY TWO PADS THAT DIFFER HAVE DIFFERENT PRINTS. Whoever changes a share on its road adds a
//! difference of its own choosing to the far end's pad, by XOR, without seeing the pad. One that
//! puts its own share first on a road adds the difference between its share and the true one,
//! and if it saw or filled every other place it holds the pad the joining end took: no print
//! refuses that, and it is a condition, not a case of this argument (README, condition 5). The
//! print is made so that XOR is its arithmetic: in the field of 2^128 elements addition IS XOR.
//! The pad's first 32 bytes are two field elements K and W, used for the print and for nothing
//! else. All the rest of the pad, used or not, is cut into 16-byte blocks D_1..D_b (a short
//! block, if any, first). The print is
//!     D_1 * K^(b+1) + D_2 * K^b + ... + D_b * K^2 + W * K.
//! Write Q for the part without W, so the print is p = Q(K) + W * K, and write p' for the far
//! end's print of the far pad. Let the far pad be the near pad plus a difference (k, w, E) that
//! is not all zero, and write d = p + p'. The prints travel sealed, and until an end has
//! confirmed, nothing else made from the pad travels at all.
//!   THE GAME. Take the changer at its strongest. It gives an end any header and any body it
//! likes, and the tag is counted as passed. The end adds to the body 16 bytes of its own mask,
//! at the offset the header names, and confirms exactly when the sum is its own print. The
//! first print that opens at an end confirms it or closes it, and a closed end opens nothing
//! again. So in this game the changer has ONE try at each end, and it makes the second knowing
//! how the first went, because an end that confirmed begins to seal and that shows. The
//! reference gives it more: a try whose tag fails is refused, counted, and decides nothing,
//! and the end waits for the next. HOW MANY TRIES is answered below.
//!   WHAT THE CHANGER HAS. It has not seen the pad: some place's share it neither saw nor
//! filled, so the shares it saw say nothing. Before it names anything it sees the sealed prints of both ends, each as often
//! as it was sent. A sealed print is a print plus 16 mask bytes used for nothing else, and a
//! tag over the print under a key slot used for nothing else. For any K but zero, as W runs
//! over every value so does p, whatever the rest of the pad: so K, p and the rest of the pad
//! are independent and uniform. The changer may choose the difference late: a print that the
//! maker of the pad sealed before the last share arrived is seen first. Such a print says
//! nothing of K: its body is hidden by its mask and its tag is over p.
//! Call a tag's WEIGHT the chance that a given tag is seen over given data: with the slot
//! uniform and unseen it lies between 2^-122 and 2^-122 * (1 + 9 / 2^61)^2 whatever the data
//! (46 bytes: 7 blocks, so each half is a polynomial of degree 8 in r), because s has weight
//! 2^-61 everywhere and twice that at zero, and at most 8 values of r put s there, which count
//! as 9 when zero is among them. In a growth round the changer also sees the round's stamp:
//! one tag, over every share, under a key slot of the OLD pad. By the same count its weight
//! lies between 2^-122 and 2^-122 * (1 + 149,803 / 2^61)^2 whatever the shares.
//!   WHAT AN END OPENS. Take the end that holds p; for the other end read p' for p and p for
//! p' throughout, and d is the same. Each mask byte the end adds is of one of two kinds. Either
//! a sealed print that the far end sent used that byte: then the changer knows it up to one
//! byte of p', as that body's byte plus the byte of p' it hid plus the difference chosen
//! there. Or no message used it: then it is uniform, and nothing the changer has seen was made
//! from it but the prints. The 16 bytes may hold bytes of both kinds, and may lie across two
//! sealed prints, each byte then against a different byte of p'. They never hold a sealed
//! print's mask together with a byte of the pad's last block: a print takes one key slot and
//! 16 mask bytes, a direction has at least 224 mask bytes for each slot, and the last block
//! lies at the far end of its mask. So the end confirms exactly when, byte for byte, p is a
//! value the changer knows plus either a byte of p', a different one for each, or a mask byte
//! that nothing used.
//!   - k = 0: with K fixed the print is linear in (W, D), so d is the print of (w, E) alone: a
//!     polynomial in K, not zero, with no constant term and degree at most b + 1, and nothing
//!     else. Given K, each sealed print's body is uniform, by its own mask bytes, and each tag
//!     has its weight: so what the changer sees is as likely under one K as under another, to
//!     within the tags' weights, and K stays uniform to within (1 + 9 / 2^61)^(2t) after t
//!     sealed prints. Put p' = p + d into what the end opens. A byte set against an unused mask
//!     byte is right with probability 2^-8, whatever else is so. Each other byte fixes one
//!     byte of d, a different one for each, at a value made from p and from what the changer
//!     knows; and p does not depend on K unless K is zero. Any one value of d comes from at
//!     most b + 1 values of K. Sum over the values d could have in the bytes left free: one
//!     try confirms with probability at most (b + 1) / 2^128, and K is zero with probability
//!     1 / 2^128.
//!   - k not 0: put W = (p + Q(K)) / K into d. Every block D_i of the pad then enters d
//!     linearly, with a factor that depends on K alone; for the pad's last block, which stands
//!     at K^2, the factor is k * (K + k), not zero unless K = k. The last block is the pad's
//!     last 16 bytes, at the end of the B-to-A mask, and no sealed print uses it. For each K
//!     that is neither 0 nor k, each p and each value of every pad byte that is neither in the
//!     last block nor the mask of a sealed print, the bodies the changer sees and d are
//!     together a one-to-one image of those masks and the last block: a near body gives its
//!     mask as body + p, a far body gives its mask as body + p + d, and d then gives the last
//!     block. So d is uniform, and independent of every body, of K, of p, of every key slot
//!     and of every other mask byte that nothing used; and given all of those the last block
//!     is uniform too, being a one-to-one image of d. A far tag is over p + d, and tags have
//!     their weights whatever the data. Where the 16 bytes hold no byte of the last block, the
//!     end asks bytes of p' = p + d and mask bytes that nothing used to be values made from p
//!     and from what the changer knows. Where they hold one, they hold no sealed print's mask,
//!     and the end asks 16 mask bytes that nothing used, the last block's among them, to be
//!     such values. Either way each byte is right with probability 2^-8 whatever the others
//!     are, and one try confirms with probability at most (1 + 9 / 2^61)^(2t) / 2^128. K is 0
//!     or k with probability 2 / 2^128, whenever k was chosen.
//! A direction of a pad at the cap has under 2^22 key slots, so t is below 2^23 and the tags'
//! weights, a round's stamp among them, move either case by less than one part in 2^30. So one
//! try confirms with probability at most (b + 4) / 2^128.
//!   HOW MANY TRIES. A try refused because its tag fails changes nothing at the end but its
//! failure count, and shows the changer only that it was refused. A try that opens and is not
//! the end's print closes the end (`Conflict`): the end takes nothing more, and the changer
//! may see that it closed, and at which try. Every other answer an end gives (`Replayed`,
//! `Malformed`, `NotForThisPad`) is fixed by the header and by counters the changer knows.
//! (`pads` refuses a pad either half of whose print reduces to zero, `Unfit`: about one pad in
//! 2^59. The argument takes the print as uniform, and that moves it by less than 2^-59.)
//! Let n be the most tries one end is given: MAX_FAILS refused, the last of which closes it,
//! one opened, and one more for each stop before a refusal or a close was stored. So
//! n = MAX_FAILS + 1 + s, for s such stops at either end. Let c be the number of those stops
//! that lost a close: that end then comes back open.
//!   Fix the changer's play. A history is the tries made so far and which of them closed an
//! end. In the history in which every try is refused, each try is a function of what the
//! changer has seen, and there are at most 2n. A try that closes its end starts another
//! history. The tries after it are functions of what the changer has seen and of that
//! history, and the history is fixed, so each is again a function of what the changer has
//! seen. A try is made after at most 1 + c closes, since two closes that were stored leave
//! no end open. A try in a history is fixed by its place among at most 2n and, for each
//! close before it, by that close's place or by there being none: so over all histories
//! there are fewer than (2n + 1)^(2 + c) tries. Whatever history the two ends are in when a
//! try confirms, that try is one of these, and the chance that a given one confirms is at
//! most the one-try figure. So when two pads have one length (the joiner fixes it before it
//! takes a share) and differ in ANY bit, the chance that EITHER end confirms is at most
//! (2n + 1)^(2 + c) (b + 4) / 2^128, which is (2n + 1)^(2 + c) (N / 16 + 4) / 2^128 for a pad
//! of N bytes: with s below 2^15 and no close lost, below 2^-76 for a pad of 1 MiB and below
//! 2^-66 at the cap, whatever the changer's computing. The tag is very likely worth more than
//! this count allows it, since a try that confirms must also pass a tag under a slot whose one
//! genuine tag was over another print; the bound does not count on that.
//! The same game is counted exactly on a field of 16 elements, over every pad, in the test
//! `review8_the_print_game_with_any_header_and_a_try_at_each_end`.
//! This needs the whole pad to be uniform and unseen by whoever chose the difference and by
//! whoever makes the tries; K and W to be used for nothing but the print; and the mask bytes
//! and key slot of each sealed print to be used for nothing else. It does not rest on what a
//! tag proves: in the game every try is counted as opened, and the count of tries allows for
//! every try a tag refuses and for a close at any try. It DOES rest on the masks and the key slots hiding the prints. Someone who held the mask of one sealed print from each end would read
//! both prints and name their difference.
//! (A stored state's check is keyed by p. It never travels: it is in the store, which this
//! argument does not reach.) An end that never opens the far print at all, because its key
//! slots differ, never confirms either: it counts forgeries and closes at the limit.

/// The prime 2^61 - 1.
const P: u128 = (1u128 << 61) - 1;
/// Bytes of authenticator key per message.
pub const KEY: usize = 32;
/// Header: pad id (8) | direction (1) | kind (1) | counter (8) | mask offset (8) | length (4).
pub const HEAD: usize = 30;
pub const TAG: usize = 16;
/// Failed opens a receive pad tolerates before it closes for good.
pub const MAX_FAILS: u32 = 1 << 16;
/// Longest message or stamped data, in bytes.
pub const MAX_LEN: usize = 1 << 20;
/// The layout is a function of the pad's length alone: one key slot for every 256 bytes of each
/// direction's half. Neither end chooses it, so the ends cannot disagree.
pub const SLOT_EVERY: usize = 256;
/// Shortest joined pad, in bytes: the print's 32, and two key slots with their mask each way.
pub const MIN_PAD: usize = KEY + 4 * SLOT_EVERY;
/// Longest joined pad, in bytes. The print's bound grows with the pad: at this cap, when two
/// pads differ in any bit, either end confirms with probability below 2^-66, counting every
/// try an end is given and a close at any of them (the print's argument, above).
pub const MAX_PAD: usize = 1 << 30;

const SEALED: u8 = 0;
const STAMP: u8 = 1;
const CONFIRM: u8 = 2;
/// The one stamp that admits a growth round. No public call stamps bytes of the caller's
/// choosing with this kind, and `check` refuses it.
const ROUND: u8 = 3;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Refusal {
    /// not enough pad left
    PadSpent,
    /// a counter already passed: a replay, or a message that arrived after a later one
    Replayed,
    /// the authenticator does not match (also returned for a counter or offset out of range)
    Forged,
    /// the bytes do not have the shape of a message, a share or a round; a message to seal is
    /// empty; or a saved state is not well formed
    Malformed,
    /// for another pad or the other direction
    NotForThisPad,
    /// this half of the pad is closed for good: too many forged messages were received, this
    /// end's own receiver closed, the caller closed it, or an earlier call found this end's
    /// own receiver holding a different pad (that call returned `Conflict`). A receiver that
    /// itself met a different print answers `Conflict`, not this, from then on
    Closed,
    /// two different shares for one place; a joiner whose pad was already taken; a print that
    /// opened and is not this end's own, and every later `open`, `check` and `take_stamped`
    /// on that receiver, before any other check of the call; or the first `seal`, `stamp` or
    /// `split_round` after
    /// this end's own receiver met such a print, which closes the sending half as well
    Conflict,
    /// the pad has not been confirmed yet
    Unconfirmed,
    /// not every share has arrived yet
    NotReady,
    /// a stored state whose check fails: stored in pieces, or damaged where no length it is
    /// read by was hit (damage to such a length is `Malformed`, refused as well)
    Damaged,
    /// a first pad is taken with `take`; a growth round's pad only with its stamp
    WrongTake,
    /// a share that arrived by a road other than the one its place names
    WrongRoad,
    /// a pad whose print would key an empty check for its stored state (about one pad in
    /// 2^59). Nothing is wrong with the bytes offered: make the round again with a new pad
    Unfit,
}

fn wipe(b: &mut [u8]) { for x in b.iter_mut() { *x = 0; } std::hint::black_box(&b); }
/// True when every byte is zero, without stopping at the first that is not.
fn all_zero(b: &[u8]) -> bool { let mut d = 0u8; for x in b { d |= x; } std::hint::black_box(d) == 0 }
/// A key slot's first MARK bytes are all zero only if it was wiped (a real slot's are, with
/// probability 2^-192, and such a slot is then refused as spent, which is safe), so such a slot
/// is a spent slot. Its last 8 bytes then hold the mask
/// counter as it stood when the slot was spent, which is public: it travels in every header.
const MARK: usize = KEY - 8;
fn spent(slot: &[u8]) -> bool { all_zero(&slot[..MARK]) }
fn spend(slot: &mut [u8], mask_counter: usize) { wipe(slot); slot[MARK..].copy_from_slice(&(mask_counter as u64).to_le_bytes()); }

// ---------------------------------------------------------------- shares

/// Bytes a growth round's stamp covers beyond the shares: the pad's name, the count and the length.
pub const ROUND_HEAD: usize = 18;

/// One share of a pad. `index` runs 0..n. A share travels on one road.
#[derive(Clone, Debug, PartialEq)]
pub struct Share { pub pad_id: u64, pub index: u16, pub n: u16, pub bytes: Vec<u8> }

/// Split `secret` into `random.len() + 1` shares. `random` MUST be uniform, independent and
/// never used before. This function cannot check that and does not try: a check that redraws
/// would itself bias the shares.
pub fn split(pad_id: u64, secret: &[u8], random: &[Vec<u8>]) -> Result<Vec<Share>, Refusal> {
    if random.is_empty() || random.len() >= u16::MAX as usize { return Err(Refusal::Malformed); }
    let n = (random.len() + 1) as u16;
    let mut last = secret.to_vec();
    for r in random {
        if r.len() != secret.len() { wipe(&mut last); return Err(Refusal::Malformed); }
        for (l, x) in last.iter_mut().zip(r) { *l ^= x; }
    }
    let mut out: Vec<Share> = random.iter().enumerate()
        .map(|(i, r)| Share { pad_id, index: i as u16, n, bytes: r.clone() }).collect();
    out.push(Share { pad_id, index: n - 1, n, bytes: last });
    Ok(out)
}

/// What a growth round's stamp covers: the round's name, count and length, then every share in
/// place order.
fn round_bytes_of<'a>(pad_id: u64, n: u16, len: usize, shares: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut v = Vec::with_capacity(ROUND_HEAD + n as usize * len);
    v.extend_from_slice(&pad_id.to_le_bytes()); v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&(len as u64).to_le_bytes());
    for h in shares { v.extend_from_slice(h); }
    v
}

/// Collects the shares of ONE pad: at most one share per index, and each only from its own
/// road. `road` is the road a share ARRIVED by, which the caller knows from the device that
/// handed it over: share `i` goes by road `i`, and a share that names another place is refused
/// (`WrongRoad`) and changes nothing. So whoever is on one road can fill one place, or spoil
/// it, and no other. The same share twice changes
/// nothing. Two DIFFERENT shares for one index poison the joiner for good, whichever came first,
/// so the outcome does not depend on the order in which shares arrive BEFORE `take`: the round
/// is void and must be run again. A second share that arrives after `take` is too late to void
/// it: if the first was the false one, the pad taken differs from the far end's, and it is the
/// print that shows it (`pads`).
pub struct Joiner { pad_id: u64, n: u16, len: usize, held: Vec<Option<Vec<u8>>>, poisoned: bool, growth: bool }

impl Joiner {
    /// A joiner for a FIRST pad: nothing stands behind it but its roads, and `take` gives it.
    /// It takes any count from 2 and any length from 1 to MAX_PAD (the link joins 32 bytes
    /// with it), and holds only the shares that arrive; the layer above bounds what it is
    /// offered. A joiner is not stored: after a stop the caller adds again the shares it kept.
    pub fn new(pad_id: u64, n: u16, len: usize) -> Result<Self, Refusal> {
        if n < 2 || len == 0 || len > MAX_PAD { return Err(Refusal::Malformed); }
        Ok(Joiner { pad_id, n, len, held: vec![None; n as usize], poisoned: false, growth: false })
    }
    /// A joiner for a GROWTH round, under a pad already held: for the end that did NOT make
    /// the round. Its pad is given only by `take_stamped`, with the round's stamp; `take`
    /// refuses. The end that made the round needs no joiner: it drew the new pad itself
    /// (`SendPad::split_round`). Whether a round is a first one or a growth round is the
    /// caller's to say and nothing here can tell: a caller that builds a first pad's joiner for
    /// a growth round gets a first pad, as good as its roads and no better. So an end that
    /// holds a confirmed pad with a peer takes shares in that peer's name only through this,
    /// and makes a first pad with that peer again only on its own person's act.
    /// Terms that no round can have are refused here, before a share is held: a pad shorter
    /// than `MIN_PAD`, or shares that are together longer than a stamp can cover
    /// (`MAX_LEN - ROUND_HEAD` bytes). `split_round` makes no such round.
    pub fn growth(pad_id: u64, n: u16, len: usize) -> Result<Self, Refusal> {
        if len < MIN_PAD || len.checked_mul(n as usize).map_or(true, |all| all > MAX_LEN - ROUND_HEAD) { return Err(Refusal::Malformed); }
        Self::new(pad_id, n, len).map(|mut j| { j.growth = true; j })
    }
    /// A share, and the road it arrived by.
    pub fn add(&mut self, road: u16, s: &Share) -> Result<(), Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if s.pad_id != self.pad_id { return Err(Refusal::NotForThisPad); }
        if s.n != self.n || s.index >= self.n || s.bytes.len() != self.len { return Err(Refusal::Malformed); }
        if s.index != road { return Err(Refusal::WrongRoad); }
        let slot = &mut self.held[s.index as usize];
        match slot {
            Some(b) if same(b, &s.bytes) => Ok(()),
            Some(_) => { self.poisoned = true; Err(Refusal::Conflict) }
            None => { *slot = Some(s.bytes.clone()); Ok(()) }
        }
    }
    pub fn ready(&self) -> bool { !self.poisoned && self.held.iter().all(|h| h.is_some()) }
    /// Every share in place order, with the pad's name and count: what a growth round's stamp
    /// covers. It holds every share, and so the whole pad. It NEVER travels and is never handed
    /// out: the end that made the round computes it from the shares it made, the other end from
    /// the shares it holds, and only the stamp travels. `ROUND_HEAD` bytes longer than the
    /// shares together.
    fn round_bytes(&self) -> Result<Vec<u8>, Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if !self.ready() { return Err(Refusal::NotReady); }
        Ok(round_bytes_of(self.pad_id, self.n, self.len, self.held.iter().flatten().map(|h| h.as_slice())))
    }
    /// A growth round's pad, taken only if `stamp` is the far end's round stamp over this
    /// joiner's shares. An ordinary stamp is not one, whatever data it was made over. A stamp
    /// that does not match is counted by `recv` like any forgery and nothing is taken: so a
    /// share that someone else put on a road costs the old pad one counted failure if the stamp
    /// is tried against it. The stamp is a message in the far end's order: if `recv` has opened
    /// a later message, the stamp is late, the round is lost and is run again. This end keeps
    /// the role it has under the old pad when it cuts the new one (`pads`).
    /// A round's name ends in its maker's role (`SendPad::split_round`), so a name that this
    /// end would itself give a round, or the name of the pad the stamp is under, is refused
    /// before anything else is looked at. Everything the stamp says of itself is then checked
    /// against the old pad BEFORE the shares are looked at or a byte of one is copied: a stamp
    /// for another pad, of another kind or over another length costs this end no work that
    /// grows with the round, and is refused the same whether or not every share has arrived.
    pub fn take_stamped(&mut self, recv: &mut RecvPad, stamp: &[u8]) -> Result<Vec<u8>, Refusal> {
        if recv.poisoned { return Err(Refusal::Conflict); } // a receiver that met another print, before anything else
        if !self.growth { return Err(Refusal::WrongTake); }
        if self.poisoned { return Err(Refusal::Conflict); }
        if self.pad_id == recv.pad_id || (self.pad_id & 1) as u8 != recv.dir { return Err(Refusal::Malformed); }
        let at = recv.admit_stamp(ROUND, ROUND_HEAD + self.n as usize * self.len, stamp)?;
        let mut rb = self.round_bytes()?; // `NotReady` while a share is missing: nothing is spent
        let r = recv.finish_stamp(at, &rb, stamp);
        wipe(&mut rb);
        r?;
        self.take_inner()
    }
    /// A FIRST pad, once every share is held; the shares are then wiped. Before that it refuses
    /// with `NotReady` and keeps what it holds. A first pad is as good as the roads its shares
    /// came by: whoever put a share on every road first is its far end. A growth joiner refuses.
    pub fn take(&mut self) -> Result<Vec<u8>, Refusal> {
        if self.growth { return Err(Refusal::WrongTake); }
        self.take_inner()
    }
    fn take_inner(&mut self) -> Result<Vec<u8>, Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if !self.ready() { return Err(Refusal::NotReady); }
        let mut out = vec![0u8; self.len];
        for h in self.held.iter().flatten() { for (o, x) in out.iter_mut().zip(h) { *o ^= x; } }
        self.clear(); self.poisoned = true; // one pad per joiner
        Ok(out)
    }
    fn clear(&mut self) { for h in self.held.iter_mut().flatten() { wipe(h); } }
}
impl Drop for Joiner { fn drop(&mut self) { self.clear(); } }

// ---------------------------------------------------------------- arithmetic

fn le(b: &[u8]) -> u128 { let mut v = 0u128; for (i, x) in b.iter().enumerate() { v |= (*x as u128) << (8 * i); } v }

/// Reduce modulo 2^61 - 1 without a division: fold the high bits down, then one masked subtract.
fn red(x: u128) -> u128 {
    let y = (x & P) + (x >> 61);
    let y = (y & P) + (y >> 61);
    let y = (y & P) + (y >> 61);
    let ge = ((y >= P) as u128).wrapping_neg();
    y - (P & ge)
}
fn word61(b: &[u8]) -> u128 { red(le(b) & P) } // 61 bits: every residue once, zero twice

fn tag(key: &[u8], data: &[u8]) -> [u8; TAG] {
    let mut out = [0u8; TAG];
    for half in 0..2 {
        let r = word61(&key[16 * half..16 * half + 8]);
        let s = word61(&key[16 * half + 8..16 * half + 16]);
        let mut acc = red(data.len() as u128);
        for chunk in data.chunks(7) { acc = red(acc * r + le(chunk)); }
        acc = red(acc * r + s);
        out[8 * half..8 * half + 8].copy_from_slice(&(acc as u64).to_le_bytes());
    }
    out
}

/// Multiply in the field of 2^128 elements: polynomials over bits, modulo
/// x^128 + x^7 + x^2 + x + 1. Bit i of the number is the coefficient of x^i. No branch and no
/// table depends on the operands.
fn gf_mul(mut a: u128, mut b: u128) -> u128 {
    let mut r = 0u128;
    for _ in 0..128 {
        r ^= a & 0u128.wrapping_sub(b & 1);
        let carry = 0u128.wrapping_sub(a >> 127);
        a = (a << 1) ^ (0x87 & carry);
        b >>= 1;
    }
    r
}

/// The print of a pad, as the head of this file sets out. `key` is the pad's first 32 bytes
/// (K, then W); `data` is every other byte of the pad, used or not. A short block goes FIRST and
/// W goes last.
fn print_of(key: &[u8], data: &[u8]) -> [u8; TAG] {
    let k = le(&key[..16]);
    let short = data.len() % 16;
    let mut acc = if short == 0 { 0 } else { gf_mul(le(&data[..short]), k) };
    for block in data[short..].chunks(16) { acc = gf_mul(acc ^ le(block), k); }
    gf_mul(acc ^ le(&key[16..32]), k).to_le_bytes()
}

/// Compare without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8; for (x, y) in a.iter().zip(b) { d |= x ^ y; }
    std::hint::black_box(d) == 0
}

fn header(pad_id: u64, dir: u8, kind: u8, i: u64, mask_off: u64, len: u32) -> [u8; HEAD] {
    let mut h = [0u8; HEAD];
    h[0..8].copy_from_slice(&pad_id.to_le_bytes()); h[8] = dir; h[9] = kind;
    h[10..18].copy_from_slice(&i.to_le_bytes()); h[18..26].copy_from_slice(&mask_off.to_le_bytes());
    h[26..30].copy_from_slice(&len.to_le_bytes()); h
}

// ---------------------------------------------------------------- pads

/// The two ends of a pair.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role { A, B }

/// The sending half of one direction. Only this type can seal or stamp.
pub struct SendPad { pad_id: u64, dir: u8, print: [u8; TAG], keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize, confirm_sent: bool, closed: bool }
/// The receiving half of one direction. Only this type can open or check.
pub struct RecvPad { pad_id: u64, dir: u8, print: [u8; TAG], keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize, fails: u32, confirmed: bool, poisoned: bool }

impl Drop for SendPad { fn drop(&mut self) { wipe(&mut self.keys); wipe(&mut self.mask); wipe(&mut self.print); } }
impl Drop for RecvPad { fn drop(&mut self) { wipe(&mut self.keys); wipe(&mut self.mask); wipe(&mut self.print); } }

/// Cut one joined pad into its parts, the same way at both ends, as a function of its length
/// alone: [print key: 32 | A-to-B keys | A-to-B mask | B-to-A keys | B-to-A mask].
/// The PRINT of a pad is 16 bytes made from EVERY bit of it (`print_of`).
/// Each end sends its print, sealed, before anything else; an end that receives a print
/// different from its own knows the two pads differ and closes. Consumes and wipes `joined`.
pub fn pads(pad_id: u64, role: Role, mut joined: Vec<u8>) -> Result<(SendPad, RecvPad), Refusal> {
    if joined.len() < MIN_PAD || joined.len() > MAX_PAD { wipe(&mut joined); return Err(Refusal::Malformed); }
    let half = (joined.len() - KEY) / 2;
    let slots = half / SLOT_EVERY;                 // at least 2
    let k = slots * KEY;
    let print = print_of(&joined[..KEY], &joined[KEY..]);
    // A print that would key no check for a stored state (below 2^-59): the round is run again.
    if !check_key_ok(&print) { wipe(&mut joined); return Err(Refusal::Unfit); }
    let (ab, ba) = (joined[KEY..KEY + half].to_vec(), joined[KEY + half..KEY + 2 * half].to_vec());
    wipe(&mut joined);
    let mk_s = |d: u8, h: &[u8]| SendPad { pad_id, dir: d, print, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0, confirm_sent: false, closed: false };
    let mk_r = |d: u8, h: &[u8]| RecvPad { pad_id, dir: d, print, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0, fails: 0, confirmed: false, poisoned: false };
    let out = match role { Role::A => (mk_s(0, &ab), mk_r(1, &ba)), Role::B => (mk_s(1, &ba), mk_r(0, &ab)) };
    let (mut ab, mut ba) = (ab, ba); wipe(&mut ab); wipe(&mut ba);
    Ok(out)
}

/// A stored state must have the shape `pads` gives; every key slot below its key counter must
/// be spent; every mask byte below its mask counter must be wiped; and the last spent slot must
/// record that same mask counter. So a state whose key counter lags meets a spent slot when
/// used, and a state whose mask counter lags or leads is refused here. A `dead` state (closed
/// or poisoned) holds no pad at all.
fn state_ok(keys: &[u8], mask: &[u8], next_i: u64, next_mask: usize, dead: bool) -> bool {
    let half = keys.len() + mask.len();
    if !(keys.len() % KEY == 0 && half / SLOT_EVERY >= 2 && keys.len() / KEY == half / SLOT_EVERY
        && next_i <= (keys.len() / KEY) as u64 && next_mask <= mask.len()) { return false; }
    if dead { return all_zero(keys) && all_zero(mask); }
    let n = next_i as usize;
    let mut ok = all_zero(&mask[..next_mask]);
    for i in 0..n { ok &= spent(&keys[i * KEY..(i + 1) * KEY]); }
    let recorded = if n == 0 { 0 } else { le(&keys[n * KEY - 8..n * KEY]) };
    ok && recorded == next_mask as u128
}

fn put(v: &mut Vec<u8>, b: &[u8]) { v.extend_from_slice(&(b.len() as u64).to_le_bytes()); v.extend_from_slice(b); }
fn get<'a>(b: &'a [u8], at: &mut usize) -> Result<&'a [u8], Refusal> {
    let n = usize::try_from(le(b.get(*at..*at + 8).ok_or(Refusal::Malformed)?)).map_err(|_| Refusal::Malformed)?;
    let end = (*at + 8).checked_add(n).ok_or(Refusal::Malformed)?;
    let out = b.get(*at + 8..end).ok_or(Refusal::Malformed)?; *at = end; Ok(out)
}

/// The check a stored state ends with: the authenticator of this file over every byte before
/// it, keyed by the pad's print. It is there for ACCIDENTS: a state in which some bytes are from
/// one save and some from another, or which storage damaged, fails it but for a chance of about
/// (bytes / 7 / 2^61)^2. It is NO defence against anyone who can write the store, able to read
/// it or not: the print is stored in the state, and such a writer can put a whole state of its
/// own making, check and all, in its place. The check stays in the store and never
/// travels, so the print's own argument, which is about what travels, is not touched by it.
///   The check also covers the PAIR the state was stored for, where the caller names one
/// (`save_for`, `load_for`): the pair's bytes and their length follow the state in what is
/// checked, and are not stored. A state stored for one pair and loaded for another then fails
/// the check as a damaged state does. With no pair named, nothing follows the state.
fn state_check(print: &[u8], body: &[u8], pair: &[u8]) -> [u8; TAG] {
    let mut key = [0u8; KEY];
    key[..8].copy_from_slice(&print[..8]); key[16..24].copy_from_slice(&print[8..16]);
    let t = if pair.is_empty() { tag(&key, body) } else {
        let mut all = Vec::with_capacity(body.len() + pair.len() + 8);
        all.extend_from_slice(body); all.extend_from_slice(pair); all.extend_from_slice(&(pair.len() as u64).to_le_bytes());
        let t = tag(&key, &all); wipe(&mut all); t
    };
    wipe(&mut key); t
}
/// A print either half of which reduces to zero would key a check that is zero for every
/// state, so a run of zeros or of ones over the stored print would pass. `pads` makes no such
/// pad and `load` accepts no such state.
fn check_key_ok(print: &[u8]) -> bool { (word61(&print[..8]) != 0) & (word61(&print[8..16]) != 0) }
/// Finish a state: append its check.
fn close_state(mut v: Vec<u8>, print: &[u8], pair: &[u8]) -> Vec<u8> { let c = state_check(print, &v, pair); v.extend_from_slice(&c); v }
/// Split a stored state into its fixed part of `fixed` bytes (which ends with the print), its
/// key slots and its mask, copying nothing. Refuses a state whose check fails.
fn open_state<'a>(b: &'a [u8], fixed: usize, pair: &[u8]) -> Result<(&'a [u8], &'a [u8]), Refusal> {
    if b.len() < fixed + TAG { return Err(Refusal::Malformed); }
    let body = &b[..b.len() - TAG];
    let mut at = fixed;
    let keys = get(body, &mut at)?; let mask = get(body, &mut at)?;
    if at != body.len() { return Err(Refusal::Malformed); }
    if !check_key_ok(&b[fixed - TAG..fixed]) { return Err(Refusal::Damaged); }
    if !same(&state_check(&b[fixed - TAG..fixed], body, pair), &b[b.len() - TAG..]) { return Err(Refusal::Damaged); }
    Ok((keys, mask))
}

impl SendPad {
    /// The pad's name and this half's direction. A stored state names its pad and not its peer,
    /// and two peers' pads may share both: `save_for` and `load_for` bind a state to its pair.
    pub fn pad_id(&self) -> u64 { self.pad_id }
    pub fn dir(&self) -> u8 { self.dir }
    pub fn messages_left(&self) -> u64 { (self.keys.len() / KEY) as u64 - self.next_i }
    pub fn mask_left(&self) -> usize { self.mask.len() - self.next_mask }

    /// The whole state, to be stored durably and in one piece. A writer MUST store this BEFORE
    /// anything it made leaves the device: its print (`confirm`), a sealed message, a stamp, or
    /// a round's shares and stamp. Each of them spent a key slot. It must never load a state
    /// older than the newest it stored: that reuses pad, which is fatal, and this file cannot detect it. What this
    /// returns is the pad: it is the caller's to keep secret and to wipe.
    pub fn save(&self) -> Vec<u8> { self.save_for(&[]) }
    /// `save`, with the check bound to `pair`: the bytes by which this device knows the two
    /// ends of the pad. A pad's name is unique only within a pair, so a node stores every state
    /// this way and loads it with `load_for` under the same bytes: a record of another pair's
    /// pad, handed back in this one's place, is then refused (`Damaged`). `pair` is this
    /// device's own and never travels. An empty `pair` binds nothing.
    pub fn save_for(&self, pair: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(26 + TAG + 16 + self.keys.len() + self.mask.len() + TAG);
        v.extend_from_slice(&self.pad_id.to_le_bytes()); v.push(self.dir); v.push(self.confirm_sent as u8 | (self.closed as u8) << 1);
        v.extend_from_slice(&self.next_i.to_le_bytes()); v.extend_from_slice(&(self.next_mask as u64).to_le_bytes());
        v.extend_from_slice(&self.print); put(&mut v, &self.keys); put(&mut v, &self.mask);
        close_state(v, &self.print, pair)
    }
    pub fn load(b: &[u8]) -> Result<Self, Refusal> { Self::load_for(b, &[]) }
    /// `load`, for a state stored by `save_for` under the same `pair`.
    pub fn load_for(b: &[u8], pair: &[u8]) -> Result<Self, Refusal> {
        let (keys, mask) = open_state(b, 26 + TAG, pair)?;
        let next_i = le(&b[10..18]) as u64; let next_mask = usize::try_from(le(&b[18..26])).map_err(|_| Refusal::Malformed)?;
        if b[8] > 1 || b[9] > 3 || (keys.len() / KEY) as u64 > u32::MAX as u64 || next_i > (keys.len() / KEY) as u64 || !state_ok(keys, mask, next_i, next_mask, b[9] & 2 == 2) || ((b[9] & 1 == 1) && next_i == 0) {
            return Err(Refusal::Malformed);
        }
        let mut print = [0u8; TAG]; print.copy_from_slice(&b[26..26 + TAG]);
        Ok(SendPad { pad_id: le(&b[0..8]) as u64, dir: b[8], confirm_sent: b[9] & 1 == 1, closed: b[9] & 2 == 2, next_i, next_mask, print, keys: keys.to_vec(), mask: mask.to_vec() })
    }

    fn emit(&mut self, kind: u8, body: &[u8], masked: bool) -> Result<Vec<u8>, Refusal> {
        if self.closed { return Err(Refusal::Closed); }
        if body.len() > MAX_LEN { return Err(Refusal::Malformed); }
        if self.messages_left() == 0 || (masked && body.len() > self.mask_left()) { return Err(Refusal::PadSpent); }
        let ko = self.next_i as usize * KEY;
        if spent(&self.keys[ko..ko + KEY]) { return Err(Refusal::PadSpent); } // a spent slot is never used again
        let head = header(self.pad_id, self.dir, kind, self.next_i, self.next_mask as u64, body.len() as u32);
        // the tag covers the header and the PLAINTEXT (or the public data of a stamp)
        let mut tagged = head.to_vec(); tagged.extend_from_slice(body);
        let t = tag(&self.keys[ko..ko + KEY], &tagged);
        wipe(&mut tagged);
        let mut out = head.to_vec();
        if masked {
            out.extend(body.iter().zip(&self.mask[self.next_mask..]).map(|(m, x)| m ^ x));
            wipe(&mut self.mask[self.next_mask..self.next_mask + body.len()]);
            self.next_mask += body.len();
        }
        out.extend_from_slice(&t);
        spend(&mut self.keys[ko..ko + KEY], self.next_mask);
        self.next_i += 1;
        Ok(out)
    }

    /// The pad's print, sealed. Send it before anything else. It may be sent again at any time,
    /// at the cost of a key slot and 16 mask bytes each time; the far end takes the first that
    /// opens. A later one is a message in this end's order: opened at the far end it confirms
    /// nothing new, and passes over anything sealed before it that had not yet arrived, which
    /// is then lost (`review12_a_print_sent_again_passes_over_what_was_sealed_before_it`).
    pub fn confirm(&mut self) -> Result<Vec<u8>, Refusal> {
        let p = self.print; let out = self.emit(CONFIRM, &p, true)?; self.confirm_sent = true; Ok(out)
    }
    /// Close this half for good and wipe its pad. Done here whenever `seal` or `stamp` finds
    /// this end's own receiver closed or holding a different pad; the caller may do it sooner.
    pub fn close(&mut self) { wipe(&mut self.keys); wipe(&mut self.mask); self.closed = true; }
    pub fn closed(&self) -> bool { self.closed }
    /// An end seals and stamps only when it has sent its own print AND its own receiver, `far`,
    /// holds the far end's authentic print equal to its own and has not closed. So nothing is
    /// sealed under a pad the far end does not hold, and two ends that took the same role never
    /// seal at all. A receiver that has closed, or that met a different print, ends this half
    /// too: it is closed and wiped here.
    fn may_send(&mut self, far: &RecvPad) -> Result<(), Refusal> {
        if self.closed { return Err(Refusal::Closed); }
        if far.pad_id != self.pad_id || far.dir == self.dir || !same(&far.print, &self.print) { return Err(Refusal::NotForThisPad); }
        if far.poisoned { self.close(); return Err(Refusal::Conflict); }
        if far.fails >= MAX_FAILS { self.close(); return Err(Refusal::Closed); }
        if !self.confirm_sent || !far.confirmed { return Err(Refusal::Unconfirmed); }
        Ok(())
    }
    /// Seal: one mask byte per message byte, and one key slot. Layout: header | ciphertext | tag.
    /// `far` is this end's own receiver for the same pad. A message has at least one byte: an
    /// empty one is refused, so what opens empty at the far end is its print and nothing else.
    pub fn seal(&mut self, far: &RecvPad, message: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.may_send(far)?;
        if message.is_empty() { return Err(Refusal::Malformed); }
        self.emit(SEALED, message, true)
    }
    /// Stamp: prove the origin of data that is NOT hidden, which travels beside its stamp.
    /// Costs one key slot and no mask. This stamp admits no growth round, whatever the data.
    pub fn stamp(&mut self, far: &RecvPad, public: &[u8]) -> Result<Vec<u8>, Refusal> {
        self.may_send(far)?;
        self.emit(STAMP, public, false)
    }
    /// Make a growth round: the shares of a new pad AND the one stamp that admits them, in one
    /// call, at the end that drew the new pad. `secret` is the new pad and `random` is as for
    /// `split`; `pad_id` is the new pad's name. A round's name ENDS IN ITS MAKER'S ROLE: its
    /// lowest bit is 0 when A makes the round and 1 when B does, and any other name is refused
    /// here. So two ends that make a round at the same moment give two names. Among its own
    /// rounds an end MUST never use a name twice, which a count kept beside the pad gives it;
    /// nothing here can check that, and an end that breaks it leaves the far end with two pads
    /// under one name (no pad byte is used twice by it).
    /// The stamp covers the round's name, count and length and every share, and no other
    /// call makes one: so the end that stamps a round holds that round's pad before any share
    /// leaves, and takes nothing from a road. Send share i by road i and the stamp after them.
    /// The far end checks the stamp against the shares it holds before it takes the pad
    /// (`Joiner::take_stamped`), so the shares may arrive in any order. The stamp is a message
    /// in this end's order: send nothing after it that the far end might open before every
    /// share has arrived, or the stamp arrives late and the round is lost: seal nothing more
    /// under the old pad until the far end's print of the new pad opens, or the round is given
    /// up after a time the caller sets. Costs one key slot
    /// and no mask. On a refusal nothing is spent and no share is made, except where this end's
    /// own receiver has closed or met another print: then the whole sending half is closed and
    /// wiped (`Conflict`, or `Closed` where the receiver closed by failures), as at `seal`. The shares together are
    /// the new pad: they are the caller's to wipe once sent, as `secret` is once `pads` has it.
    /// This end keeps the role it has under the old pad when it cuts the new one.
    pub fn split_round(&mut self, far: &RecvPad, pad_id: u64, secret: &[u8], random: &[Vec<u8>]) -> Result<(Vec<Share>, Vec<u8>), Refusal> {
        self.may_send(far)?;
        let n = random.len() + 1;
        if pad_id == self.pad_id || (pad_id & 1) as u8 != self.dir || secret.len() < MIN_PAD || n > u16::MAX as usize
            || secret.len().checked_mul(n).map_or(true, |all| all > MAX_LEN - ROUND_HEAD) { return Err(Refusal::Malformed); }
        if !check_key_ok(&print_of(&secret[..KEY], &secret[KEY..])) { return Err(Refusal::Unfit); }
        if self.messages_left() == 0 { return Err(Refusal::PadSpent); }
        let mut shares = split(pad_id, secret, random)?;
        let mut rb = round_bytes_of(pad_id, n as u16, secret.len(), shares.iter().map(|x| x.bytes.as_slice()));
        let st = self.emit(ROUND, &rb, false);
        wipe(&mut rb);
        match st {
            Ok(st) => Ok((shares, st)),
            Err(e) => { for x in shares.iter_mut() { wipe(&mut x.bytes); } Err(e) }
        }
    }
}

impl RecvPad {
    pub fn confirmed(&self) -> bool { self.confirmed }
    pub fn fails(&self) -> u32 { self.fails }
    /// The pad's name and this half's direction, as for `SendPad`.
    pub fn pad_id(&self) -> u64 { self.pad_id }
    pub fn dir(&self) -> u8 { self.dir }

    /// The whole state, to be stored durably and in one piece after every accepted message and
    /// every stamp that checks (`check`, `Joiner::take_stamped`), BEFORE either is acted on, and
    /// after every failure. Loading an older state lets old
    /// messages open again and resets the failure budget. What this returns is the pad: it is
    /// the caller's to keep secret and to wipe.
    pub fn save(&self) -> Vec<u8> { self.save_for(&[]) }
    /// `save`, with the check bound to `pair`, as `SendPad::save_for`.
    pub fn save_for(&self, pair: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(30 + TAG + 16 + self.keys.len() + self.mask.len() + TAG);
        v.extend_from_slice(&self.pad_id.to_le_bytes()); v.push(self.dir);
        v.push(self.confirmed as u8 | (self.poisoned as u8) << 1);
        v.extend_from_slice(&self.next_i.to_le_bytes()); v.extend_from_slice(&(self.next_mask as u64).to_le_bytes());
        v.extend_from_slice(&self.fails.to_le_bytes());
        v.extend_from_slice(&self.print); put(&mut v, &self.keys); put(&mut v, &self.mask);
        close_state(v, &self.print, pair)
    }
    pub fn load(b: &[u8]) -> Result<Self, Refusal> { Self::load_for(b, &[]) }
    /// `load`, for a state stored by `save_for` under the same `pair`.
    pub fn load_for(b: &[u8], pair: &[u8]) -> Result<Self, Refusal> {
        let (keys, mask) = open_state(b, 30 + TAG, pair)?;
        let next_i = le(&b[10..18]) as u64; let next_mask = usize::try_from(le(&b[18..26])).map_err(|_| Refusal::Malformed)?;
        let fails = le(&b[26..30]) as u32;
        let dead = b[9] & 2 == 2 || fails >= MAX_FAILS;
        if b[8] > 1 || b[9] > 3 || next_i > (keys.len() / KEY) as u64 || fails > MAX_FAILS || !state_ok(keys, mask, next_i, next_mask, dead) || ((b[9] & 1 == 1) && next_i == 0) {
            return Err(Refusal::Malformed);
        }
        let mut print = [0u8; TAG]; print.copy_from_slice(&b[30..30 + TAG]);
        Ok(RecvPad { pad_id: le(&b[0..8]) as u64, dir: b[8], confirmed: b[9] & 1 == 1, poisoned: b[9] & 2 == 2,
            next_i, next_mask, fails, print, keys: keys.to_vec(), mask: mask.to_vec() })
    }

    /// Count one forgery. At the limit the pad is wiped at once, so a state saved after the last
    /// failure holds no pad.
    fn fail(&mut self) -> Refusal {
        self.fails += 1;
        if self.fails >= MAX_FAILS { wipe(&mut self.keys); wipe(&mut self.mask); }
        Refusal::Forged
    }

    /// Everything a message says about itself is checked before any pad byte is trusted to it.
    /// Returns the kind, the counter, the key offset, the mask range and the body length.
    fn admit(&mut self, head: &[u8], body_len: usize) -> Result<(u8, u64, usize, usize, usize), Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if self.fails >= MAX_FAILS { wipe(&mut self.keys); wipe(&mut self.mask); return Err(Refusal::Closed); }
        let (pad_id, dir, kind) = (le(&head[0..8]) as u64, head[8], head[9]);
        let (i, mask_off, len) = (le(&head[10..18]) as u64, le(&head[18..26]) as u64, le(&head[26..30]) as usize);
        if pad_id != self.pad_id || dir != self.dir { return Err(Refusal::NotForThisPad); }
        if kind > ROUND || len != body_len || len > MAX_LEN { return Err(Refusal::Malformed); }
        if i < self.next_i { return Err(Refusal::Replayed); }
        // from here on, anything that does not fit is counted as a forgery, so that probing
        // counters and offsets tells an outsider nothing it does not pay for
        let slots = (self.keys.len() / KEY) as u64;
        let ko = match usize::try_from(i).ok().filter(|_| i < slots).and_then(|x| x.checked_mul(KEY)) {
            Some(k) => k, None => return Err(self.fail()) };
        let mo = match usize::try_from(mask_off).ok().filter(|m| *m >= self.next_mask && *m <= self.mask.len()) {
            Some(m) => m, None => return Err(self.fail()) };
        let used = if kind == STAMP || kind == ROUND { 0 } else { len };
        if used > self.mask.len() - mo { return Err(self.fail()); }
        if spent(&self.keys[ko..ko + KEY]) { return Err(Refusal::Replayed); } // a spent slot opens nothing
        Ok((kind, i, ko, mo, used))
    }

    /// The key slot used and every slot passed over on the way to it are spent, and each
    /// records the mask counter as it stands from now on; the mask up to there is wiped.
    fn accept(&mut self, i: u64, ko: usize, mask_end: usize) {
        wipe(&mut self.mask[self.next_mask..mask_end]);
        for slot in self.next_i as usize..=ko / KEY { spend(&mut self.keys[slot * KEY..(slot + 1) * KEY], mask_end); }
        self.next_i = i + 1; self.next_mask = mask_end;
    }

    /// Open a sealed message or a confirmation. A confirmation returns an empty message, and
    /// nothing else does: a sealed message has at least one byte.
    /// The plaintext is recovered into a scratch buffer and released only if the tag over the
    /// header and that plaintext matches. A refusal spends no key slot and no mask byte, but for
    /// a print that opens and is not this end's own: that receiver is wiped (`Conflict`). One that
    /// did tag work is counted, and so is one that names a counter or a mask range this end
    /// cannot use; the one that reaches the limit wipes the pad. The plaintext
    /// returned is the caller's to wipe.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if sealed.len() < HEAD + TAG { return Err(Refusal::Malformed); }
        let body_len = sealed.len() - HEAD - TAG;
        let (kind, i, ko, mo, used) = self.admit(&sealed[..HEAD], body_len)?;
        if kind == STAMP || kind == ROUND || (kind == SEALED && body_len == 0) { return Err(Refusal::Malformed); }
        if kind == SEALED && !self.confirmed { return Err(Refusal::Unconfirmed); }
        let mut tagged = sealed[..HEAD].to_vec();
        tagged.extend(sealed[HEAD..HEAD + used].iter().zip(&self.mask[mo..mo + used]).map(|(c, x)| c ^ x));
        if !same(&tag(&self.keys[ko..ko + KEY], &tagged), &sealed[HEAD + used..]) {
            wipe(&mut tagged); return Err(self.fail());
        }
        let mut msg = tagged[HEAD..].to_vec(); wipe(&mut tagged);
        self.accept(i, ko, mo + used);
        if kind == CONFIRM {
            // authentic, so it is the sender's own print of its pad
            let equal = same(&msg, &self.print);
            wipe(&mut msg);
            if equal { self.confirmed = true; return Ok(Vec::new()); }
            self.poisoned = true; wipe(&mut self.keys); wipe(&mut self.mask); return Err(Refusal::Conflict);
        }
        Ok(msg)
    }

    /// Check a stamp on public data. Costs the sender one key slot and no mask. A growth
    /// round's stamp is not checked here: `Joiner::take_stamped` does that.
    pub fn check(&mut self, public: &[u8], stamp: &[u8]) -> Result<(), Refusal> {
        let at = self.admit_stamp(STAMP, public.len(), stamp)?;
        self.finish_stamp(at, public, stamp)
    }
    /// Everything a stamp says of itself, checked against this pad before the data it covers
    /// is touched: its own length, its pad and direction, its kind, the length of the data, its
    /// counter, its key slot and its mask offset. `len` is the length the data must have.
    /// Returns the counter, the key offset and the mask offset for `finish_stamp`, which must
    /// follow at once.
    fn admit_stamp(&mut self, want: u8, len: usize, stamp: &[u8]) -> Result<(u64, usize, usize), Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if stamp.len() != HEAD + TAG { return Err(Refusal::Malformed); }
        // its kind is its own byte, read before the counter and offset that `admit` counts
        if stamp[9] != want { return Err(Refusal::Malformed); }
        let (_, i, ko, mo, _) = self.admit(&stamp[..HEAD], len)?;
        if !self.confirmed { return Err(Refusal::Unconfirmed); }
        Ok((i, ko, mo))
    }
    /// The tag of an admitted stamp, over `public`. A stamp that does not match is counted.
    fn finish_stamp(&mut self, (i, ko, mo): (u64, usize, usize), public: &[u8], stamp: &[u8]) -> Result<(), Refusal> {
        let mut tagged = stamp[..HEAD].to_vec(); tagged.extend_from_slice(public);
        let good = same(&tag(&self.keys[ko..ko + KEY], &tagged), &stamp[HEAD..]);
        wipe(&mut tagged); // in a growth round the public data is every share of the new pad
        if !good { return Err(self.fail()); }
        self.accept(i, ko, mo.max(self.next_mask));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed, public byte stream for tests only. It is NOT a source of randomness.
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    /// A confirmed pair made from the same joined bytes.
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }

    /// What someone who can write a stored state can do after changing it: make its check again.
    /// `fixed` is where the key slots begin: `S_FIXED` for a sender, `R_FIXED` for a receiver.
    fn reseal(st: &mut Vec<u8>, fixed: usize) {
        let n = st.len() - TAG;
        let c = state_check(&st[fixed - TAG..fixed].to_vec(), &st[..n], &[]);
        st[n..].copy_from_slice(&c);
    }
    const S_FIXED: usize = 26 + TAG;
    const R_FIXED: usize = 30 + TAG;

    /// The leak detector: with one share hidden, does the view's distribution depend on the
    /// secret? Exhaustive over every 1-byte secret and every pair of 1-byte random inputs.
    fn leaks(f: &dyn Fn(u8, u8, u8) -> [u8; 3]) -> bool {
        for hide in 0..3 {
            let (a, b) = match hide { 0 => (1, 2), 1 => (0, 2), _ => (0, 1) };
            let mut first: Option<Vec<u32>> = None;
            for s in 0..=255u8 {
                let mut counts = vec![0u32; 65536];
                for r1 in 0..=255u8 { for r2 in 0..=255u8 {
                    let sh = f(s, r1, r2);
                    let v = ((sh[a] as usize) << 8) | sh[b] as usize;
                    counts[v] += 1;
                } }
                match &first { None => first = Some(counts), Some(c0) => if *c0 != counts { return true; } }
            }
        }
        false
    }

    /// EXHAUSTIVE, THROUGH `split` ITSELF: n = 3, every 1-byte secret, all 65,536 random choices,
    /// every pair of shares: the view is the same for every secret. n = 2: either share alone.
    #[test]
    fn a_part_alone_says_nothing() {
        let real = |s: u8, r1: u8, r2: u8| {
            let sh = split(1, &[s], &[vec![r1], vec![r2]]).unwrap();
            [sh[0].bytes[0], sh[1].bytes[0], sh[2].bytes[0]]
        };
        assert!(!leaks(&real));
        for which in 0..2 { for s in 0..=255u8 {
            let mut seen = [0u8; 256];
            for r in 0..=255u8 { let sh = split(1, &[s], &[vec![r]]).unwrap(); seen[sh[which].bytes[0] as usize] += 1; }
            assert!(seen.iter().all(|c| *c == 1));
        } }
    }

    /// PLANTS the leak detector must catch.
    #[test]
    fn planted_leaks_are_caught() {
        assert!(leaks(&|s, r1, _r2| [r1, r1, s]));                       // the same share twice
        assert!(leaks(&|s, r1, _r2| [r1, s ^ r1, 0]));                   // one coin for two shares
        assert!(leaks(&|s, r1, r2| [r1, r2 | 1, s ^ r1 ^ (r2 | 1)]));    // a biased random string
        // a split that redraws when two random strings are equal (what version 2 did): it leaks
        assert!(leaks(&|s, r1, r2| { let r2 = if r1 == r2 { r2.wrapping_add(1) } else { r2 }; [r1, r2, s ^ r1 ^ r2] }));
        // a leak in which every view that occurs occurs thousands of times: two shares that agree
        // with one bit of the secret three times in four (a detector that stopped counting at 255
        // saw nothing here)
        assert!(leaks(&|s, r1, r2| { let b = r1 & 1; let l = if r2 & 3 != 0 { s & 1 } else { (s & 1) ^ 1 }; [b, b ^ l, s ^ r1 ^ r2] }));
    }

    /// Any arrival order, with repeats, gives the same pad. Two different shares for one place
    /// void the round in EVERY order (attack b2). The joiner is consumed and wiped by `take`.
    #[test]
    fn any_arrival_order_gives_the_same_pad() {
        let secret = stream(1, 64);
        let sh = split(9, &secret, &[stream(2, 64), stream(3, 64), stream(4, 64)]).unwrap();
        for o in [[0usize, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            let mut j = Joiner::new(9, 4, 64).unwrap();
            for i in o { assert!(!j.ready()); j.add(sh[i].index, &sh[i]).unwrap(); j.add(sh[i].index, &sh[i]).unwrap(); }
            assert_eq!(j.take(), Ok(secret.clone()));
            assert_eq!(j.take(), Err(Refusal::Conflict)); // one pad per joiner
        }
        let mut swapped = sh[0].clone(); swapped.bytes[0] ^= 1;
        for order in [[&sh[0], &swapped, &sh[1]], [&swapped, &sh[0], &sh[1]], [&sh[1], &swapped, &sh[0]]] {
            let mut j = Joiner::new(9, 4, 64).unwrap();
            for s in order { let _ = j.add(s.index, s); }
            let _ = j.add(sh[2].index, &sh[2]); let _ = j.add(sh[3].index, &sh[3]);
            assert_eq!(j.take(), Err(Refusal::Conflict));
        }
        let mut j = Joiner::new(9, 4, 64).unwrap();
        let mut other = sh[1].clone(); other.pad_id = 10;
        assert_eq!(j.add(other.index, &other), Err(Refusal::NotForThisPad));
        j.add(sh[0].index, &sh[0]).unwrap();
        assert_eq!(j.take(), Err(Refusal::NotReady)); // not all shares yet, and nothing is lost
        for x in &sh[1..] { j.add(x.index, x).unwrap(); }
        assert_eq!(j.take(), Ok(secret.clone()));
    }

    #[test]
    fn seal_then_open_both_ways() {
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = pair(7, 16384);
        for msg in [&b"x"[..], b"rotate the key", &stream(9, 1000)[..]] {
            assert_eq!(b_r.open(&a_s.seal(&a_r, msg).unwrap()).unwrap(), msg);
            assert_eq!(a_r.open(&b_s.seal(&b_r, msg).unwrap()).unwrap(), msg);
        }
    }

    /// Every single-bit change is refused, nothing is spent, and the genuine message still opens.
    #[test]
    fn every_bit_flip_is_refused() {
        let ((mut a_s, a_r), _) = pair(11, 4096);
        let s = a_s.seal(&a_r, b"revoke device 4").unwrap();
        for bit in 0..s.len() * 8 {
            let (_, (_, mut b_r)) = pair(11, 4096);
            let mut t = s.clone(); t[bit / 8] ^= 1 << (bit % 8);
            assert!(b_r.open(&t).is_err(), "bit {bit}");
            assert_eq!(b_r.open(&s).unwrap(), b"revoke device 4");
        }
    }

    #[test]
    fn a_byte_is_used_once_and_a_late_message_is_lost() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(13, 4096);
        let first = a_s.seal(&a_r, b"first").unwrap();
        let second = a_s.seal(&a_r, b"second").unwrap();
        assert_eq!(b_r.open(&second).unwrap(), b"second");
        assert_eq!(b_r.open(&second), Err(Refusal::Replayed));
        assert_eq!(b_r.open(&first), Err(Refusal::Replayed)); // reordering is loss
        assert_eq!(a_s.seal(&a_r, &vec![0u8; MAX_LEN + 1]), Err(Refusal::Malformed));
        let ((mut tiny, tiny_r), _) = pair(1, KEY + 4 * SLOT_EVERY); // two slots a side; one went on the confirmation
        tiny.seal(&tiny_r, b"one").unwrap();
        assert_eq!(tiny.seal(&tiny_r, b"two"), Err(Refusal::PadSpent));
    }

    /// A stamp proves the origin of public data for one key slot and no mask: growth at a gain.
    #[test]
    fn a_stamp_costs_no_mask() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(31, 8192);
        let before = a_s.mask_left();
        let share = stream(99, 5000);
        let st = a_s.stamp(&a_r, &share).unwrap();
        assert_eq!(a_s.mask_left(), before);
        let mut altered = share.clone(); altered[4999] ^= 1;
        assert_eq!(b_r.check(&altered, &st), Err(Refusal::Forged));
        assert_eq!(b_r.check(&share, &st), Ok(()));
        assert_eq!(b_r.check(&share, &st), Err(Refusal::Replayed));
        assert_eq!(b_r.open(&a_s.seal(&a_r, b"after").unwrap()).unwrap(), b"after");
    }

    /// Saved and loaded, both ends carry on exactly where they were (attacks b5, b6).
    #[test]
    fn save_and_load_carry_on() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(33, 8192);
        let m1 = a_s.seal(&a_r, b"one").unwrap();
        assert_eq!(b_r.open(&m1).unwrap(), b"one");
        let mut bad = m1.clone(); bad[10] = 5; let n = bad.len(); bad[n - 1] ^= 1;
        assert_eq!(b_r.open(&bad), Err(Refusal::Forged));
        let (mut a2, mut b2) = (SendPad::load(&a_s.save()).unwrap(), RecvPad::load(&b_r.save()).unwrap());
        assert_eq!(b2.fails(), 1);
        assert_eq!(b2.open(&m1), Err(Refusal::Replayed));
        let m2 = a2.seal(&a_r, b"two").unwrap();
        assert_ne!(&m1[HEAD..HEAD + 3], &m2[HEAD..HEAD + 3]);
        assert_eq!(le(&m2[10..18]), 2); // counter 0 was the confirmation, 1 was "one"
        assert_eq!(b2.open(&m2).unwrap(), b"two");
        assert_eq!(SendPad::load(&[1, 2, 3]).err(), Some(Refusal::Malformed));
        assert!(RecvPad::load(&a_s.save()[..40]).is_err());
        assert!(RecvPad::load(&a_s.save()).is_err()); // a sender's state is not a receiver's
    }

    // ------------------------------------------------ the first review's attacks, refused

    /// a1: known plaintext gives mask bytes; they can never be a tag key now.
    #[test]
    fn attack_known_plaintext_forgery_is_refused() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(21, 8192);
        let known = stream(5, 200);
        let genuine = a_s.seal(&a_r, &known).unwrap();
        let mask: Vec<u8> = genuine[HEAD..HEAD + 200].iter().zip(&known).map(|(c, p)| c ^ p).collect();
        for (i, mo) in [(1u64, 16u64), (2, 16), (2, 48), (3, 80)] {
            let want = b"PAY 9999 TO MALLORY";
            let head = header(77, 0, SEALED, i, mo, want.len() as u32);
            let mut tagged = head.to_vec(); tagged.extend_from_slice(want);
            let t = tag(&mask[..KEY], &tagged);
            let mut f = head.to_vec(); f.extend(want.iter().zip(&mask[32..]).map(|(m, x)| m ^ x)); f.extend_from_slice(&t);
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        let mut flipped = genuine.clone(); flipped[HEAD + 150] ^= 0x55;
        assert_eq!(b_r.open(&flipped), Err(Refusal::Forged));
        assert_eq!(b_r.open(&genuine).unwrap(), known);
    }

    /// a2: counters, offsets and lengths at the edges of their ranges never panic.
    #[test]
    fn attack_edge_headers_never_panic() {
        let (_, (_, mut b_r)) = pair(23, 4096);
        for kind in [SEALED, STAMP, CONFIRM, 3, 255] {
            for i in [0u64, 1, 7, 8, u64::MAX, u64::MAX / 32, 1 << 32, (1 << 59) + 1] {
                for mo in [0u64, 16, u64::MAX, u64::MAX - 5, 1 << 32] {
                    for len in [0u32, 5, u32::MAX, (MAX_LEN + 1) as u32] {
                        let mut f = header(77, 0, kind, i, mo, len).to_vec();
                        f.extend_from_slice(&[0u8; 5]); f.extend_from_slice(&[0u8; TAG]);
                        assert!(b_r.open(&f).is_err());
                        assert!(b_r.check(&[0u8; 5], &f[..HEAD + TAG]).is_err());
                    }
                }
            }
        }
        assert!(b_r.open(&[]).is_err());
        assert!(b_r.open(&[0u8; HEAD + TAG - 1]).is_err());
        assert!(pads(1, Role::A, vec![0u8; 100]).is_err());
    }

    /// a4, b9: guesses are counted, including probes of counters and offsets, and the pad closes.
    #[test]
    fn attack_guessing_is_budgeted() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(25, 4096);
        let genuine = a_s.seal(&a_r, b"hello").unwrap();
        let n = genuine.len();
        let probe = { let mut f = header(77, 0, SEALED, 1 << 40, 0, 5).to_vec(); f.extend_from_slice(&[0u8; 5 + TAG]); f };
        assert_eq!(b_r.open(&probe), Err(Refusal::Forged)); // a counter past the pad's end: counted
        for g in 1..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in g.to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.fails(), MAX_FAILS);
        assert_eq!(b_r.open(&genuine), Err(Refusal::Closed));
    }

    /// a7: a node's own message sent back to it is refused.
    #[test]
    fn attack_reflection_is_refused() {
        let ((mut a_s, mut a_r), (mut b_s, b_r)) = pair(27, 4096);
        let mine = a_s.seal(&a_r, b"to B").unwrap();
        assert_eq!(a_r.open(&mine), Err(Refusal::NotForThisPad));
        let mut relabelled = mine.clone(); relabelled[8] = 1;
        assert_eq!(a_r.open(&relabelled), Err(Refusal::Forged));
        assert_eq!(a_r.open(&b_s.seal(&b_r, b"to A").unwrap()).unwrap(), b"to A");
    }

    // ------------------------------------------------ the second review's attacks, refused

    /// b1: one road tampered while the pad is made. The two ends then hold pads that differ by a
    /// chosen D in the mask range. Version 2 accepted "PAY 9100 TO BOB" for "PAY 0100 TO BOB".
    /// Now the print does not match and the receiver closes; and even without the print, the tag
    /// covers the plaintext, so the altered message is refused.
    #[test]
    fn attack_one_tampered_road_is_refused() {
        let good = stream(41, 8192);
        let mut bad = good.clone();
        let half = (bad.len() - KEY) / 2; let k = (half / SLOT_EVERY) * KEY;
        bad[KEY + k + 16 + 4] ^= b'0' ^ b'9'; // the mask byte under the fifth letter of A's first message
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let ca = a.0.confirm().unwrap();
        assert_eq!(b.1.open(&ca), Err(Refusal::Conflict));        // the prints differ
        // A never holds B's print, so A seals nothing at all
        assert_eq!(a.0.seal(&a.1, b"PAY 0100 TO BOB"), Err(Refusal::Unconfirmed));
        // Without either check, as a worst case, set both flags by hand (only a test inside this
        // file can; whoever can write a stored state can too, and the README says so).
        let mut forced = pads(77, Role::B, { let mut x = stream(41, 8192); x[KEY + k + 16 + 4] ^= b'0' ^ b'9'; x }).unwrap().1;
        forced.confirmed = true;
        let mut a = pads(77, Role::A, stream(41, 8192)).unwrap();
        let _ = a.0.confirm().unwrap();
        a.1.confirmed = true;
        assert_eq!(forced.open(&a.0.seal(&a.1, b"PAY 0100 TO BOB").unwrap()), Err(Refusal::Forged));
    }

    /// b8: the layout is a function of the pad's length alone; no end can choose another.
    #[test]
    fn the_layout_is_not_a_choice() {
        let ((a_s, _), (_, b_r)) = pair(43, 8192);
        assert_eq!(a_s.keys.len(), b_r.keys.len());
        assert_eq!(a_s.mask.len(), b_r.mask.len());
        assert_eq!(a_s.keys.len() / KEY, ((8192 - KEY) / 2) / SLOT_EVERY);
    }

    /// Nothing is sealed, stamped or opened before the prints have been exchanged. An end seals
    /// only when it has sent its print and its own receiver holds the far end's.
    #[test]
    fn nothing_before_confirmation() {
        let (mut a, mut b) = (pads(77, Role::A, stream(45, 4096)).unwrap(), pads(77, Role::B, stream(45, 4096)).unwrap());
        assert_eq!(a.0.seal(&a.1, b"early"), Err(Refusal::Unconfirmed));
        assert_eq!(a.0.stamp(&a.1, b"early"), Err(Refusal::Unconfirmed));
        let lost = a.0.confirm().unwrap();
        assert_eq!(a.0.seal(&a.1, b"early"), Err(Refusal::Unconfirmed)); // its own print sent, the far one not yet held
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Ok(vec![]));
        let m = a.0.seal(&a.1, b"hello").unwrap();
        assert_eq!(b.1.open(&m), Err(Refusal::Unconfirmed)); // A's confirmation was lost on the way
        let again = a.0.confirm().unwrap();                  // it may be sent again
        assert_eq!(b.1.open(&again), Ok(vec![]));
        assert_eq!(b.1.open(&lost), Err(Refusal::Replayed));
        assert_eq!(b.1.open(&a.0.seal(&a.1, b"now").unwrap()).unwrap(), b"now");
        // the receiver handed to `seal` is this end's own, for this pad
        assert_eq!(a.0.seal(&b.1, b"x"), Err(Refusal::NotForThisPad));
        let other = pair(46, 4096);
        assert_eq!(a.0.seal(&(other.0).1, b"x"), Err(Refusal::NotForThisPad));
    }

    // ------------------------------------------------ the third review's faults, answered

    /// c2: counters rolled back over wiped bytes. Version 3 then met an all-zero key, opened any
    /// message with a zero tag, and sealed in the clear. A wiped slot now opens and seals nothing,
    /// and a state whose counters lag its bytes does not load.
    #[test]
    fn attack_rollback_over_wiped_bytes_is_refused() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(51, 8192);
        for m in [&b"one"[..], b"two", b"three"] { let x = a_s.seal(&a_r, m).unwrap(); b_r.open(&x).unwrap(); }
        // reader: counters set back by hand inside the saved state
        let mut st = b_r.save(); st[10..18].copy_from_slice(&1u64.to_le_bytes()); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Damaged)); // changed, and its check not made again
        reseal(&mut st, R_FIXED);                                     // and by someone who can
        let mut rolled = RecvPad::load(&st).expect("counters behind wiped bytes still satisfy the wipe rule");
        let want = b"PAY 9999 TO";
        let mut f = header(77, 0, SEALED, 1, 16, want.len() as u32).to_vec();
        f.extend_from_slice(want); f.extend_from_slice(&[0u8; TAG]); // zero mask, zero tag
        assert_eq!(rolled.open(&f), Err(Refusal::Replayed));
        // writer: the same roll-back seals nothing
        let mut st = a_s.save(); st[10..18].copy_from_slice(&1u64.to_le_bytes()); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        reseal(&mut st, S_FIXED);
        let mut rolled = SendPad::load(&st).unwrap();
        assert_eq!(rolled.seal(&a_r, b"secret"), Err(Refusal::PadSpent));
        // counters AHEAD of the wiped bytes (a torn write the other way) do not load at all
        let mut st = a_s.save(); st[10..18].copy_from_slice(&6u64.to_le_bytes()); reseal(&mut st, S_FIXED);
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        let mut st = b_r.save(); st[18..26].copy_from_slice(&500u64.to_le_bytes()); reseal(&mut st, R_FIXED);
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
        // nor a state that says it confirmed before it sent anything, nor one with a spent budget and more
        let fresh = pads(77, Role::A, stream(51, 8192)).unwrap();
        let mut st = fresh.0.save(); st[9] = 1; reseal(&mut st, S_FIXED);
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        let mut st = fresh.1.save(); st[26..30].copy_from_slice(&(MAX_FAILS + 1).to_le_bytes()); reseal(&mut st, R_FIXED);
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
    }

    /// c1: a growth round is one stamp over all its shares, checked when all have arrived, so the
    /// shares may come by their roads in any order; a share altered or relabelled on the way
    /// voids the round.
    #[test]
    fn a_growth_round_is_order_free_and_bound_to_its_places() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(53, 8192);
        let fresh = stream(60, 1056);
        let (sh, st) = a_s.split_round(&a_r, 500, &fresh, &[stream(61, 1056), stream(62, 1056)]).unwrap();
        assert_eq!(sh, split(500, &fresh, &[stream(61, 1056), stream(62, 1056)]).unwrap());
        for order in [[2usize, 0, 1], [1, 2, 0]] {
            let mut jb = Joiner::growth(500, 3, 1056).unwrap();
            assert_eq!(jb.round_bytes(), Err(Refusal::NotReady));
            for i in order { jb.add(sh[i].index, &sh[i]).unwrap(); }
            let mut r = RecvPad::load(&b_r.save()).unwrap();
            assert_eq!(jb.take_stamped(&mut r, &st), Ok(fresh.clone()));
        }
        // a share swapped between two places (c1b), or altered
        let mut jb = Joiner::growth(500, 3, 1056).unwrap();
        let (mut x0, mut x1) = (sh[0].clone(), sh[1].clone()); x0.index = 1; x1.index = 0;
        // relabelled on its own road, it is refused there; swapped by whoever holds both roads,
        // it is held and the stamp does not fit
        assert_eq!(jb.add(0, &x0), Err(Refusal::WrongRoad));
        jb.add(x0.index, &x0).unwrap(); jb.add(x1.index, &x1).unwrap(); jb.add(sh[2].index, &sh[2]).unwrap();
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Forged));
        assert!(jb.ready()); // nothing was taken
        let mut jc = Joiner::growth(502, 3, 1056).unwrap();
        for x in &sh { let mut y = x.clone(); y.pad_id = 502; jc.add(y.index, &y).unwrap(); }
        assert_eq!(jc.take_stamped(&mut b_r, &st), Err(Refusal::Forged));
        let mut jd = Joiner::growth(500, 3, 1056).unwrap();
        for x in &sh { jd.add(x.index, x).unwrap(); }
        assert_eq!(jd.take_stamped(&mut b_r, &st), Ok(fresh.clone()));
    }

    /// c8: a receiver that is closed or poisoned keeps no pad.
    #[test]
    fn a_closed_or_poisoned_receiver_keeps_no_pad() {
        let (mut a, mut b) = (pads(77, Role::A, stream(55, 4096)).unwrap(), pads(78, Role::B, stream(55, 4096)).unwrap());
        let _ = (&mut a, &mut b);
        let mut good = stream(56, 4096); let bad = { let mut x = good.clone(); x[2000] ^= 1; x };
        let mut a = pads(77, Role::A, std::mem::take(&mut good)).unwrap();
        let mut b = pads(77, Role::B, bad).unwrap();
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(all_zero(&b.1.keys) && all_zero(&b.1.mask));
        assert!(pads(1, Role::A, vec![0u8; MAX_PAD + 1]).is_err());
    }

    /// The reduction without a division agrees with `%` on the values the tag can produce.
    #[test]
    fn reduction_is_exact() {
        let xs = [0u128, 1, P - 1, P, P + 1, 2 * P, (P - 1) * (P - 1) + (1 << 56), u64::MAX as u128, (1u128 << 122) + 12345];
        for x in xs { assert_eq!(red(x), x % P, "{x}"); }
        let mut x = 0x9e3779b97f4a7c15u128;
        for _ in 0..100000 { x = (x * 6364136223846793005 + 1442695040888963407) % (1u128 << 122); assert_eq!(red(x), x % P); }
        assert_eq!(word61(&[0xff; 8]), 0);
        assert_eq!(word61(&[1, 0, 0, 0, 0, 0, 0, 0xe0]), 1);
    }

    // ---- the fourth review (reports/ATTACK_REPORT_4.md)

    #[test]
    fn review4_a_mask_counter_that_lags_or_leads_is_refused_when_loaded() {
        // Version 4 loaded a writer whose mask counter had been rolled back over wiped bytes. It
        // then sealed with a mask of zeros, and the message left in the clear.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(51, 8192);
        let x = a_s.seal(&a_r, b"first message, 32 bytes long....").unwrap(); b_r.open(&x).unwrap();
        let good = a_s.save();
        assert!(SendPad::load(&good).is_ok());
        for off in [0u64, 16, 47, 49, 4000] { // the counter stands at 16 + 32 = 48
            let mut st = good.clone(); st[18..26].copy_from_slice(&off.to_le_bytes()); reseal(&mut st, S_FIXED);
            assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed), "writer, mask counter {off}");
        }
        let good = b_r.save();
        assert!(RecvPad::load(&good).is_ok());
        for off in [0u64, 16, 47, 49, 4000] {
            let mut st = good.clone(); st[18..26].copy_from_slice(&off.to_le_bytes()); reseal(&mut st, R_FIXED);
            assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed), "reader, mask counter {off}");
        }
        // a stamp spends a key slot and no mask, and the record still agrees
        let st = a_s.stamp(&a_r, b"public").unwrap(); assert_eq!(b_r.check(b"public", &st), Ok(()));
        let (mut a2, mut b2) = (SendPad::load(&a_s.save()).unwrap(), RecvPad::load(&b_r.save()).unwrap());
        assert_eq!(b2.open(&a2.seal(&a_r, b"next").unwrap()), Ok(b"next".to_vec()));
        // a reader that skipped messages records the counter of the one it opened
        let _lost = a2.seal(&a_r, b"lost").unwrap();
        let kept = a2.seal(&a_r, b"kept").unwrap();
        assert_eq!(b2.open(&kept), Ok(b"kept".to_vec()));
        assert!(RecvPad::load(&b2.save()).is_ok());
    }

    #[test]
    fn review4_a_reader_that_reaches_its_limit_holds_no_pad_at_once() {
        // Version 4 wiped a closed reader's pad only when the NEXT message came, so a state saved
        // after the last failure held the whole pad.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(25, 4096);
        let fresh = b_r.save();
        let genuine = a_s.seal(&a_r, b"hello").unwrap();
        let n = genuine.len();
        for g in 0..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in (g + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.fails(), MAX_FAILS);
        assert!(all_zero(&b_r.keys) && all_zero(&b_r.mask));
        let mut reloaded = RecvPad::load(&b_r.save()).unwrap();
        assert!(all_zero(&reloaded.keys) && all_zero(&reloaded.mask));
        assert_eq!(reloaded.open(&genuine), Err(Refusal::Closed));
        // a stored state that says it is closed, or poisoned, and still holds pad is refused
        let mut st = fresh.clone(); st[26..30].copy_from_slice(&MAX_FAILS.to_le_bytes()); reseal(&mut st, R_FIXED);
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
        let mut st = fresh.clone(); st[9] |= 2; reseal(&mut st, R_FIXED);
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
    }

    #[test]
    fn review4_pads_that_differ_in_any_bit_have_different_prints() {
        // Version 4's print ignored 12 bits of its own key and the last byte of an odd-length
        // pad, and its bound was stated for more than was proved.
        let good = stream(41, 8193); // odd: a short first block
        let p0 = pads(77, Role::A, good.clone()).unwrap().0.print;
        let mut v4 = good.clone(); v4[7] ^= 0xe0; v4[8192] ^= 0xff; // what version 4 could not see
        assert_ne!(pads(77, Role::A, v4.clone()).unwrap().0.print, p0);
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, v4).unwrap());
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Conflict));
        // every single bit of a smaller pad, the print key and the unused tail included
        let small = stream(42, 1057);
        let p0 = pads(77, Role::A, small.clone()).unwrap().0.print;
        for bit in 0..1057 * 8 {
            let mut x = small.clone(); x[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(pads(77, Role::A, x).unwrap().0.print, p0, "bit {bit}");
        }
    }

    #[test]
    fn review4_the_print_is_linear_in_the_pad_and_the_field_is_a_field() {
        let x = 1u128 << 127;
        assert_eq!(gf_mul(x, 2), 0x87); // x^127 * x = x^7 + x^2 + x + 1
        let v = |seed: u64| le(&stream(seed, 16));
        for i in 0..200u64 {
            let (a, b, c) = (v(3 * i), v(3 * i + 1), v(3 * i + 2));
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(a, b), gf_mul(b, a));
            assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
            assert_eq!(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)));
        }
        // with K fixed the print is linear in the rest: a difference in the pad moves the print
        // by the print of the difference alone, which is what the argument at the head uses
        let (key, other) = (stream(9, 32), stream(12, 32));
        let mix = |x: &[u8], y: &[u8]| -> Vec<u8> { x.iter().zip(y).map(|(p, q)| p ^ q).collect() };
        let key_w = [&key[..16], &other[16..]].concat();        // the same K, another W
        let key_sum = [&key[..16], &mix(&key[16..], &other[16..])[..]].concat();
        for len in [16usize, 17, 31, 32, 1000, 1025] {
            let (d, e) = (stream(10, len), stream(11, len));
            let (pd, pe, ps) = (le(&print_of(&key, &d)), le(&print_of(&key_w, &e)), le(&print_of(&key_sum, &mix(&d, &e))));
            assert_eq!(pd ^ pe, ps, "len {len}");
        }
    }

    #[test]
    fn review4_a_share_that_comes_after_the_pad_was_taken_voids_nothing_and_the_print_shows_it() {
        let secret = stream(1, 2048);
        let sh = split(9, &secret, &[stream(2, 2048)]).unwrap();
        let mut evil = sh[0].clone(); evil.bytes[100] ^= 1;
        // the false share first, the true one too late
        let mut j = Joiner::new(9, 2, 2048).unwrap();
        j.add(evil.index, &evil).unwrap(); j.add(sh[1].index, &sh[1]).unwrap();
        let taken = j.take().unwrap();
        assert_eq!(j.add(sh[0].index, &sh[0]), Err(Refusal::Conflict));
        assert_ne!(taken, secret);
        let (mut a, mut b) = (pads(9, Role::A, secret).unwrap(), pads(9, Role::B, taken).unwrap());
        let r = b.1.open(&a.0.confirm().unwrap());
        assert!(r == Err(Refusal::Conflict) || r == Err(Refusal::Forged));
        assert!(!b.1.confirmed());
    }

    #[test]
    fn review4_no_input_makes_the_reference_panic() {
        fn xs(seed: &mut u64) -> u64 { *seed ^= *seed << 13; *seed ^= *seed >> 7; *seed ^= *seed << 17; *seed }
        let ((mut a_s, a_r), (_, b_r0)) = pair(61, 4096);
        let gen = a_s.seal(&a_r, b"some text here").unwrap();
        let (st, sst) = (b_r0.save(), a_s.save());
        let mut seed = 0x1234_5678_9abc_def1u64;
        for it in 0..40_000u64 {
            let mut r = RecvPad::load(&st).unwrap();
            let mut m = if it % 2 == 0 { gen.clone() } else { stream(xs(&mut seed), (xs(&mut seed) % 120) as usize) };
            let k = (xs(&mut seed) % 6) as usize;
            for _ in 0..k { if !m.is_empty() { let p = (xs(&mut seed) as usize) % m.len(); m[p] = xs(&mut seed) as u8; } }
            if m.len() >= 10 && it % 3 == 0 { m[8] = 0; m[0..8].copy_from_slice(&77u64.to_le_bytes()); }
            let _ = r.open(&m);
            let _ = r.check(&m[..m.len().min(20)], &m);
            let mut s2 = if it % 2 == 0 { st.clone() } else { sst.clone() };
            for _ in 0..k { let p = (xs(&mut seed) as usize) % s2.len(); s2[p] = xs(&mut seed) as u8; }
            if it % 5 == 0 { let l = (xs(&mut seed) as usize) % s2.len(); s2.truncate(l); }
            // half the time with its check made again
            if it % 4 < 2 && s2.len() >= R_FIXED + TAG { reseal(&mut s2, if it % 2 == 0 { R_FIXED } else { S_FIXED }); }
            if let Ok(mut r2) = RecvPad::load(&s2) { let _ = r2.open(&gen); }
            if let Ok(mut s3) = SendPad::load(&s2) { let _ = s3.seal(&a_r, b"x"); let _ = s3.stamp(&a_r, b"y"); let _ = s3.confirm(); }
            let mut j = Joiner::new(9, (xs(&mut seed) % 4) as u16 + 2, 8).unwrap();
            let sh = Share { pad_id: 9, index: xs(&mut seed) as u16 % 7, n: xs(&mut seed) as u16 % 7, bytes: stream(it, (xs(&mut seed) % 10) as usize) };
            let _ = j.add(sh.index, &sh); let _ = j.round_bytes(); let _ = j.take();
        }
    }

    // ---- the fifth review (reports/ATTACK_REPORT_5.md)

    #[test]
    fn review5_a_state_stored_in_pieces_is_refused() {
        // Version 5: a writer's state stored in pieces, the first 512 bytes from before a seal
        // and the rest from after it, loaded, and the next message left in the clear.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(71, 8192);
        let s1 = a_s.save();
        let x = a_s.seal(&a_r, &stream(72, 64)).unwrap(); b_r.open(&x).unwrap();
        let s2 = a_s.save();
        assert_eq!(s1.len(), s2.len());
        for cut in [512usize, 1024, 26, 42, 4096, s1.len() - TAG] {
            let torn: Vec<u8> = [&s1[..cut], &s2[cut..]].concat();
            if torn != s1 && torn != s2 { assert_eq!(SendPad::load(&torn).err(), Some(Refusal::Damaged), "old then new, cut {cut}"); }
            let torn: Vec<u8> = [&s2[..cut], &s1[cut..]].concat();
            if torn != s1 && torn != s2 { assert_eq!(SendPad::load(&torn).err(), Some(Refusal::Damaged), "new then old, cut {cut}"); }
        }
        // the same for a reader's state
        let r1 = b_r.save();
        let x = a_s.seal(&a_r, &stream(73, 64)).unwrap(); b_r.open(&x).unwrap();
        let r2 = b_r.save();
        for cut in [512usize, 1024, 4096] {
            assert_eq!(RecvPad::load(&[&r1[..cut], &r2[cut..]].concat()).err(), Some(Refusal::Damaged));
            assert_eq!(RecvPad::load(&[&r2[..cut], &r1[cut..]].concat()).err(), Some(Refusal::Damaged));
        }
        // damage: a run of zeros over part of a state
        let k = a_s.keys.len();
        let mask_at = S_FIXED + 8 + k + 8 + a_s.next_mask;
        let mut st = a_s.save(); for b in st[mask_at..mask_at + 200].iter_mut() { *b = 0; }
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Damaged));
        // every single bit of a small stored state
        let ((small, _), _) = pair(74, KEY + 4 * SLOT_EVERY);
        let good = small.save();
        assert!(SendPad::load(&good).is_ok());
        for bit in 0..good.len() * 8 {
            let mut st = good.clone(); st[bit / 8] ^= 1 << (bit % 8);
            assert!(SendPad::load(&st).is_err(), "bit {bit}");
        }
        // What is NOT refused, and the README says so: someone who can write the store can leave
        // any state they like with its check made again (here by reading the print; without
        // reading, by replacing the whole state: `review6_the_state_check_is_for_accidents...`).
        let mut st = a_s.save(); for b in st[mask_at..mask_at + 200].iter_mut() { *b = 0; }
        reseal(&mut st, S_FIXED);
        let mut owned = SendPad::load(&st).unwrap();
        let clear = owned.seal(&a_r, b"this leaves in the clear").unwrap();
        assert_eq!(&clear[HEAD..HEAD + 24], b"this leaves in the clear");
    }

    #[test]
    fn review5_an_end_seals_only_when_its_own_receiver_has_confirmed() {
        // Two ends that took the same role would use every pad byte twice. Neither receiver ever
        // confirms, so neither end seals anything.
        let (mut a, mut b) = (pads(77, Role::A, stream(75, 4096)).unwrap(), pads(77, Role::A, stream(75, 4096)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        // each sends its print once, under the same bytes: the two confirmations are one message
        assert_eq!(ca, cb);
        assert_eq!(a.1.open(&cb), Err(Refusal::NotForThisPad));
        assert_eq!(b.1.open(&ca), Err(Refusal::NotForThisPad));
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Unconfirmed));
        assert_eq!(b.0.stamp(&b.1, b"x"), Err(Refusal::Unconfirmed));
        // An end whose receiver has closed or met another pad's print stops sealing.
        let ((mut a_s, mut a_r), (mut b_s, _)) = pair(76, 4096);
        let genuine = b_s.confirm().unwrap();
        let n = genuine.len();
        for g in 0..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in (g + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(a_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Closed));
        // A pad that differs from the far end's in a key slot: the far print never opens here.
        // The receiver does not close, it never confirms, and this end never seals.
        let good = stream(77, 8192);
        let mut bad = good.clone(); bad[KEY + 3] ^= 4; // A-to-B key slot 0
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Forged));
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict)); // B's print opens at A and differs
        assert!(!b.1.confirmed() && !a.1.confirmed());
        assert_eq!(b.0.seal(&b.1, b"x"), Err(Refusal::Unconfirmed));
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Conflict));
    }

    #[test]
    fn review5_a_first_pad_is_made_with_whoever_filled_every_place() {
        // What NO code here can refuse, and the README says so: a first pad has nothing behind it
        // but its roads. Someone who reads no road, and puts a share of its own on every road
        // before the true ones, is the far end of the pad B takes.
        let truth = stream(78, 2048);
        let true_shares = split(9, &truth, &[stream(79, 2048)]).unwrap();
        let theirs = stream(80, 2048);
        let injected = split(9, &theirs, &[stream(81, 2048)]).unwrap();
        let mut j = Joiner::new(9, 2, 2048).unwrap();
        for s in &injected { j.add(s.index, s).unwrap(); }
        let mut b = pads(9, Role::B, j.take().unwrap()).unwrap();
        for s in &true_shares { assert_eq!(j.add(s.index, s), Err(Refusal::Conflict)); } // too late
        // B seals nothing to anyone until some far end shows it B's own print
        let mut a = pads(9, Role::A, truth).unwrap();
        assert!(b.1.open(&a.0.confirm().unwrap()).is_err());
        assert_eq!(b.0.confirm().map(|_| ()), Ok(()));
        assert_eq!(b.0.seal(&b.1, b"for A"), Err(Refusal::Unconfirmed));
        // the injector holds the pad B took, and can show it
        let mut m = pads(9, Role::A, theirs).unwrap();
        assert_eq!(b.1.open(&m.0.confirm().unwrap()), Ok(vec![]));
        assert!(b.0.seal(&b.1, b"for A").is_ok());
    }

    #[test]
    fn review5_sizes_at_their_edges() {
        // the smallest pad
        assert!(pads(1, Role::A, stream(1, MIN_PAD - 1)).is_err());
        assert!(pads(1, Role::A, stream(1, MIN_PAD)).is_ok());
        // the largest growth round one stamp can admit: MAX_LEN less the round's own 18 bytes
        let ((mut a_s, a_r), (_, mut b_r)) = pair(82, 8192);
        let len = (MAX_LEN - ROUND_HEAD) / 2;
        let mine = stream(83, len);
        let (sh, st) = a_s.split_round(&a_r, 600, &mine, &[stream(84, len)]).unwrap();
        let mut jb = Joiner::growth(600, 2, len).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.round_bytes().map(|rb| rb.len()), Ok(ROUND_HEAD + 2 * len));
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine));
        // one byte more, or a pad below the smallest, makes no round and spends nothing
        let left = a_s.messages_left();
        let len = len + 1;
        assert_eq!(a_s.split_round(&a_r, 602, &stream(85, len), &[stream(86, len)]).err(), Some(Refusal::Malformed));
        assert_eq!(a_s.split_round(&a_r, 602, &stream(85, MIN_PAD - 1), &[stream(86, MIN_PAD - 1)]).err(), Some(Refusal::Malformed));
        assert_eq!(a_s.split_round(&a_r, 602, &stream(85, MIN_PAD), &[]).err(), Some(Refusal::Malformed));
        assert_eq!(a_s.split_round(&a_r, 602, &stream(85, MIN_PAD), &[stream(86, MIN_PAD - 1)]).err(), Some(Refusal::Malformed));
        assert_eq!(a_s.messages_left(), left);
    }

    // ---- the sixth review (reports/ATTACK_REPORT_6.md)

    #[test]
    fn review6_the_state_check_is_for_accidents_and_has_no_empty_key() {
        // Version 6: a print field of zeros, or of ones, keyed a check that was zero for every
        // state. Whoever could write a stored state, without reading it, set the print and the
        // check to zeros and changed what they liked.
        assert_eq!(tag(&[0u8; KEY], b"anything at all"), [0u8; TAG]);
        let ((mut a_s, a_r), (_, mut b_r)) = pair(91, 8192);
        let x = a_s.seal(&a_r, b"one").unwrap(); b_r.open(&x).unwrap();
        for fill in [0x00u8, 0xff] {
            let mut st = a_s.save(); let n = st.len();
            for b in st[26..26 + TAG].iter_mut() { *b = fill; }
            for b in st[n - TAG..].iter_mut() { *b = 0; }
            let mask_at = S_FIXED + 8 + a_s.keys.len() + 8 + a_s.next_mask;
            for b in st[mask_at..mask_at + 200].iter_mut() { *b = 0; }
            assert_eq!(SendPad::load(&st).err(), Some(Refusal::Damaged), "sender, fill {fill}");
            let mut st = b_r.save(); let n = st.len();
            for b in st[30..30 + TAG].iter_mut() { *b = fill; }
            for b in st[n - TAG..].iter_mut() { *b = 0; }
            st[26..30].copy_from_slice(&0u32.to_le_bytes());
            assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Damaged), "receiver, fill {fill}");
        }
        // one half of the key empty is refused too
        let mut st = a_s.save(); for b in st[26..34].iter_mut() { *b = 0; } reseal(&mut st, S_FIXED);
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Damaged));
        // What NO check made from the state alone can refuse, and the README says so: whoever
        // can write the store, able to read it or not, puts a whole state of its own making
        // there. The device then seals to the writer.
        let ((evil_s, evil_r), (_, mut reads)) = pair(92, 8192); // made with the public calls alone
        let (planted_s, planted_r) = (evil_s.save(), evil_r.save());
        let (mut victim_s, victim_r) = (SendPad::load(&planted_s).unwrap(), RecvPad::load(&planted_r).unwrap());
        let sealed = victim_s.seal(&victim_r, b"for the far end only").unwrap();
        assert_eq!(reads.open(&sealed).unwrap(), b"for the far end only");
    }

    #[test]
    fn review6_an_ordinary_stamp_admits_no_growth_round() {
        // Version 6: a growth round was admitted by an ordinary stamp over bytes of the right
        // shape. Whoever could get an end to stamp a document of its choosing, and put its own
        // shares on every road first, was the far end of the new pad.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(93, 8192);
        let theirs = split(500, &stream(94, 1056), &[stream(95, 1056)]).unwrap();
        let mut shape = Joiner::growth(500, 2, 1056).unwrap(); for x in &theirs { shape.add(x.index, x).unwrap(); }
        let document = shape.round_bytes().unwrap();          // bytes shaped as a round's, made by an outsider
        let st = a_s.stamp(&a_r, &document).unwrap();         // A stamps them as ordinary public data
        let mut jb = Joiner::growth(500, 2, 1056).unwrap(); for x in &theirs { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Malformed));
        assert!(jb.ready());                                  // nothing was taken
        assert_eq!(b_r.check(&document, &st), Ok(()));        // it is what it says: an ordinary stamp
        // a round's stamp is refused by `check` and by `open`, and its kind cannot be relabelled
        let mine = stream(96, 1056);
        let (real, st) = a_s.split_round(&a_r, 504, &mine, &[stream(97, 1056)]).unwrap();
        let mut jb = Joiner::growth(504, 2, 1056).unwrap(); for x in &real { jb.add(x.index, x).unwrap(); }
        let rb = jb.round_bytes().unwrap();
        assert_eq!(st[9], ROUND);
        assert_eq!(b_r.check(&rb, &st), Err(Refusal::Malformed));
        assert_eq!(b_r.open(&st), Err(Refusal::Malformed));
        let mut relabelled = st.clone(); relabelled[9] = STAMP;
        assert_eq!(b_r.check(&rb, &relabelled), Err(Refusal::Forged));
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine));
        // a growth round's pad comes only with its stamp, and a first pad has none
        let mut j = Joiner::growth(502, 2, 1056).unwrap(); for x in &split(502, &stream(98, 1056), &[stream(99, 1056)]).unwrap() { j.add(x.index, x).unwrap(); }
        assert_eq!(j.take(), Err(Refusal::WrongTake));
        let mut j = Joiner::new(503, 2, 1056).unwrap(); for x in &split(503, &stream(98, 1056), &[stream(99, 1056)]).unwrap() { j.add(x.index, x).unwrap(); }
        assert_eq!(j.take_stamped(&mut b_r, &st), Err(Refusal::WrongTake));
        assert!(j.take().is_ok());
    }

    #[test]
    fn review6_a_message_opened_before_a_round_is_complete_loses_the_round() {
        // What the README states and no code changes: a round's stamp is a message in its
        // sender's order. A receiver that opens a later message first has lost the round.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(101, 8192);
        let (sh, st) = a_s.split_round(&a_r, 700, &stream(102, 1056), &[stream(103, 1056)]).unwrap();
        let later = a_s.seal(&a_r, b"sent after the stamp").unwrap();
        let mut jb = Joiner::growth(700, 2, 1056).unwrap(); jb.add(sh[0].index, &sh[0]).unwrap();
        assert_eq!(b_r.open(&later).unwrap(), b"sent after the stamp"); // before the last share came
        jb.add(sh[1].index, &sh[1]).unwrap();
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Replayed));
        assert!(jb.ready()); // nothing was taken; the round is run again
    }

    #[test]
    fn review6_a_sender_whose_own_receiver_closed_keeps_no_pad() {
        // Version 6 refused to seal once its own receiver had closed, and kept the sender's half.
        let good = stream(104, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(!all_zero(&a.0.keys));
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Conflict));
        assert!(a.0.closed() && all_zero(&a.0.keys) && all_zero(&a.0.mask));
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Closed));
        assert_eq!(a.0.confirm().err(), Some(Refusal::Closed));
        let mut again = SendPad::load(&a.0.save()).unwrap();
        assert!(again.closed());
        assert_eq!(again.stamp(&a.1, b"x"), Err(Refusal::Closed));
        // a stored state that says closed and still holds pad is refused
        let ((mut live, _), _) = pair(105, 4096);
        let mut st = live.save(); st[9] |= 2; reseal(&mut st, S_FIXED);
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        live.close();
        assert!(SendPad::load(&live.save()).unwrap().closed());
    }
    #[test]
    fn review7_the_end_that_stamps_a_round_made_it() {
        // Version 7: the end that made a round's stamp took the round's pad from a joiner, and a
        // joiner holds whatever came by the roads. An injector who was first on every road to
        // that end gave it a pad, and the far end's refusal came too late to matter. Here the
        // stamp is made only by the call that makes the shares, over the pad this end drew.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(110, 8192);
        let mine = stream(111, 1056);
        let (sh, st) = a_s.split_round(&a_r, 800, &mine, &[stream(112, 1056)]).unwrap();
        // the stamping end holds `mine`; nothing a road brings reaches it. An injector's shares
        // at the far end do not fit the stamp: one counted failure, nothing taken.
        let theirs = split(800, &stream(113, 1056), &[stream(114, 1056)]).unwrap();
        let mut jb = Joiner::growth(800, 2, 1056).unwrap(); for x in &theirs { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Forged));
        assert_eq!(b_r.fails(), 1);
        // the true shares, in a joiner of their own, are admitted by the same stamp
        let mut jb = Joiner::growth(800, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine.clone()));
        // a round is not named like the pad it is made under, and is not made before the prints match
        assert_eq!(a_s.split_round(&a_r, 77, &mine, &[stream(112, 1056)]).err(), Some(Refusal::Malformed));
        let (mut c, _) = (pads(78, Role::A, stream(115, 4096)).unwrap(), ());
        assert_eq!(c.0.split_round(&c.1, 804, &mine, &[stream(112, 1056)]).err(), Some(Refusal::Unconfirmed));
        // a refusal inside the call spends nothing: a sender with no slot left
        let ((mut tiny, tiny_r), _) = pair(116, MIN_PAD);
        assert_eq!(tiny.messages_left(), 1);
        tiny.seal(&tiny_r, b"x").unwrap();
        assert_eq!(tiny.split_round(&tiny_r, 802, &mine, &[stream(112, 1056)]).err(), Some(Refusal::PadSpent));
    }

    #[test]
    fn review7_what_opens_empty_is_a_print_and_nothing_else() {
        // Version 7: an empty sealed message and a confirmation sent again both opened as an
        // empty message, so the layer above could be handed a "message" nobody sealed.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(117, 8192);
        let left = a_s.messages_left();
        assert_eq!(a_s.seal(&a_r, b""), Err(Refusal::Malformed));
        assert_eq!(a_s.messages_left(), left);
        let again = a_s.confirm().unwrap();
        assert_eq!(b_r.open(&again), Ok(vec![]));
        assert_eq!(b_r.open(&a_s.seal(&a_r, b"x").unwrap()).unwrap(), b"x");
        // a sealed header that says empty is refused by shape, before any pad is used
        let mut empty = a_s.seal(&a_r, b"y").unwrap();
        empty[26..30].copy_from_slice(&0u32.to_le_bytes()); empty.remove(HEAD);
        assert_eq!(b_r.open(&empty), Err(Refusal::Malformed));
        assert_eq!(b_r.fails(), 0);
    }

    #[test]
    fn review7_refusals_say_what_happened() {
        // `Closed` without any forgery: the caller closed the sender.
        let ((mut a_s, a_r), _) = pair(118, 8192);
        a_s.close();
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Closed));
        // `Unfit`: a pad whose print has an empty half. With K = 1 the print is W plus the sum
        // of the blocks, so W can be set to give any print.
        let mut pad = stream(119, MIN_PAD);
        for b in pad[..KEY].iter_mut() { *b = 0; }
        pad[0] = 1;                                              // K = 1, W = 0
        let p0 = print_of(&pad[..KEY], &pad[KEY..]);
        pad[16..32].copy_from_slice(&p0);                         // W = that print: the print is now zero
        assert_eq!(print_of(&pad[..KEY], &pad[KEY..]), [0u8; TAG]);
        assert_eq!(pads(1, Role::A, pad.clone()).err(), Some(Refusal::Unfit));
        let ((mut a_s, a_r), _) = pair(120, 8192);
        let left = a_s.messages_left();
        assert_eq!(a_s.split_round(&a_r, 900, &pad, &[stream(121, MIN_PAD)]).err(), Some(Refusal::Unfit));
        assert_eq!(a_s.messages_left(), left);
    }

    /// The print's argument, counted exactly where it can be: the same game over the field of
    /// 16 elements. A pad is (K, W, D1, D2, D3) and its print is D1*K^4 + D2*K^3 + D3*K^2 + W*K.
    /// D1 masks the near end's sealed print, D2 the far end's, and D3 is the last block, which
    /// masks nothing. Tags are left out; the argument bounds what they add on its own. The
    /// changer picks a difference, sees the bodies of both sealed prints, and names the
    /// difference of the two prints. For each difference tried, its best play is counted over
    /// every pad: for each pair of bodies, the value the difference most often has.
    #[test]
    fn review7_the_print_argument_counted_on_a_small_field() {
        let mut m = [[0u8; 16]; 16];
        for a in 0..16u8 { for b in 0..16u8 {
            let (mut x, mut y, mut r) = (a, b, 0u8);
            for _ in 0..4 { if y & 1 == 1 { r ^= x; } y >>= 1; x <<= 1; if x & 16 != 0 { x ^= 0b10011; } }
            m[a as usize][b as usize] = r;
        } }
        let mul = |a: u8, b: u8| m[a as usize][b as usize];
        let print = |k: u8, w: u8, d: [u8; 3]| { let k2 = mul(k, k); let k3 = mul(k2, k); mul(d[0], mul(k3, k)) ^ mul(d[1], k3) ^ mul(d[2], k2) ^ mul(w, k) };
        const PADS: u32 = 1 << 20;
        // wins out of PADS for the changer's best play; `hidden` is whether the two masks are
        let best = |diff: [u8; 5], hidden: bool| -> u32 {
            let mut counts = vec![0u32; if hidden { 256 * 16 } else { 65536 * 16 }];
            for pad in 0..PADS {
                let v = |i: u32| ((pad >> (4 * i)) & 15) as u8;
                let (k, w, d) = (v(0), v(1), [v(2), v(3), v(4)]);
                let near = print(k, w, d);
                let far = print(k ^ diff[0], w ^ diff[1], [d[0] ^ diff[2], d[1] ^ diff[3], d[2] ^ diff[4]]);
                let mut view = (near ^ d[0]) as usize | ((far ^ d[1] ^ diff[3]) as usize) << 4;
                if !hidden { view |= (d[0] as usize) << 8 | (d[1] as usize) << 12; }
                counts[view * 16 + (near ^ far) as usize] += 1;
            }
            counts.chunks(16).map(|c| *c.iter().max().unwrap()).sum()
        };
        let (mut worst_same_k, mut worst_other_k, mut tried) = (0u32, 0u32, 0u32);
        let mut chosen: Vec<u32> = (1..PADS).step_by(4099).collect();
        chosen.extend([0x00010, 0x10000, 0x00001, 0x00035, 0x11100, 0x0000f, 0xfffff]);
        for code in chosen {
            let v = |i: u32| ((code >> (4 * i)) & 15) as u8;
            let diff = [v(0), v(1), v(2), v(3), v(4)];
            let wins = best(diff, true);
            if diff[0] == 0 { worst_same_k = worst_same_k.max(wins); } else { worst_other_k = worst_other_k.max(wins); }
            tried += 1;
        }
        assert!(tried > 250);
        // k = 0: at most b + 1 = 4 values of K in 16.   k not 0: K is 0 or k, or one chance in 16.
        assert!(worst_same_k * 16 <= 4 * PADS, "{worst_same_k}");
        assert!(worst_other_k * 16 <= 3 * PADS, "{worst_other_k}");
        // Version 7's wording gave the changer every pad byte but K and W, the masks of the
        // sealed prints among them. With those it reads both prints and wins every time.
        assert_eq!(best([0, 1, 0, 0, 0], false), PADS);
        assert_eq!(best([5, 3, 0, 0, 0], false), PADS);
        eprintln!("print game on 16 elements: {tried} differences; worst k = 0: {worst_same_k}/{PADS}; worst k not 0: {worst_other_k}/{PADS}");
    }

    #[test]
    fn review8_a_stamp_is_read_before_the_shares_are_looked_at() {
        // Version 8 copied every share of a round, up to 1 MiB, before it read one byte of the
        // stamp it was given. Now what the stamp says of itself is checked first: the answer to
        // a stamp that is not this round's is the same with one share held as with all.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(130, 8192);
        let mine = stream(131, 1056);
        let (sh, st) = a_s.split_round(&a_r, 1000, &mine, &[stream(132, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap();
        jb.add(0, &sh[0]).unwrap();
        for held in 1..=2 {
            let mut other = st.clone(); other[0] ^= 2;        // another pad
            assert_eq!(jb.take_stamped(&mut b_r, &other), Err(Refusal::NotForThisPad));
            let mut back = st.clone(); back[8] ^= 1;          // the other direction
            assert_eq!(jb.take_stamped(&mut b_r, &back), Err(Refusal::NotForThisPad));
            let mut plain = st.clone(); plain[9] = STAMP;     // an ordinary stamp
            assert_eq!(jb.take_stamped(&mut b_r, &plain), Err(Refusal::Malformed));
            let mut long = st.clone(); long[26] ^= 1;         // over another length
            assert_eq!(jb.take_stamped(&mut b_r, &long), Err(Refusal::Malformed));
            assert_eq!(jb.take_stamped(&mut b_r, &st[..HEAD + TAG - 1]), Err(Refusal::Malformed));
            assert_eq!(b_r.fails(), 0);                       // none of it is counted
            if held == 1 {
                // the round's own stamp, a share short: nothing is spent and nothing counted
                let before = b_r.save();
                assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::NotReady));
                assert_eq!(b_r.save(), before);
                jb.add(1, &sh[1]).unwrap();
            }
        }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine));
    }

    #[test]
    fn review8_a_growth_joiner_takes_only_terms_a_round_can_have() {
        // Version 8 built a growth joiner for any count and length, and it filled: 64 shares of
        // 1 MiB were held and copied before the stamp was refused. No round has such terms.
        assert_eq!(Joiner::growth(1000, 2, MIN_PAD - 1).err(), Some(Refusal::Malformed));
        assert_eq!(Joiner::growth(1000, 64, 1 << 20).err(), Some(Refusal::Malformed));
        assert_eq!(Joiner::growth(1000, 1, MIN_PAD).err(), Some(Refusal::Malformed));
        assert_eq!(Joiner::growth(1000, u16::MAX, usize::MAX).err(), Some(Refusal::Malformed));
        // the longest round there is: made, held and taken
        let len = (MAX_LEN - ROUND_HEAD) / 2;
        assert_eq!(Joiner::growth(1000, 2, len + 1).err(), Some(Refusal::Malformed));
        let ((mut a_s, a_r), (_, mut b_r)) = pair(133, 8192);
        let mine = stream(134, len);
        assert_eq!(a_s.split_round(&a_r, 1000, &stream(134, len + 1), &[stream(135, len + 1)]).err(), Some(Refusal::Malformed));
        let (sh, st) = a_s.split_round(&a_r, 1000, &mine, &[stream(135, len)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, len).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine));
        // a first pad's joiner is not bound so: it joins what it is asked to, and `pads` refuses
        // a pad it cannot cut
        assert!(Joiner::new(1000, 2, 32).is_ok());
    }

    #[test]
    fn review8_a_rounds_name_ends_in_its_makers_role() {
        // Version 8 left round names to the caller with no rule. Two ends that each made a
        // round at the same moment under one naming rule gave two rounds one name, and each end
        // then held two pads under it. Now A's rounds have even names and B's odd ones.
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = pair(136, 8192);   // the pad is named 77
        let (pa, pb) = (stream(137, 1056), stream(138, 1056));
        assert_eq!(a_s.split_round(&a_r, 1001, &pa, &[stream(139, 1056)]).err(), Some(Refusal::Malformed));
        assert_eq!(b_s.split_round(&b_r, 1000, &pb, &[stream(140, 1056)]).err(), Some(Refusal::Malformed));
        assert_eq!(b_s.split_round(&b_r, 77, &pb, &[stream(140, 1056)]).err(), Some(Refusal::Malformed)); // the old pad's name
        let (left_a, left_b) = (a_s.messages_left(), b_s.messages_left());
        // both make a round at once: two rounds, two names, and each end takes the other's
        let (sa, sta) = a_s.split_round(&a_r, 1000, &pa, &[stream(139, 1056)]).unwrap();
        let (sb, stb) = b_s.split_round(&b_r, 1001, &pb, &[stream(140, 1056)]).unwrap();
        assert_eq!((a_s.messages_left(), b_s.messages_left()), (left_a - 1, left_b - 1));
        let mut at_b = Joiner::growth(1000, 2, 1056).unwrap(); for x in &sa { at_b.add(x.index, x).unwrap(); }
        let mut at_a = Joiner::growth(1001, 2, 1056).unwrap(); for x in &sb { at_a.add(x.index, x).unwrap(); }
        assert_eq!(at_b.take_stamped(&mut b_r, &sta), Ok(pa));
        assert_eq!(at_a.take_stamped(&mut a_r, &stb), Ok(pb));
        // a joiner under a name this end would give a round itself, or under the old pad's
        // name, is refused before the stamp is read: nothing is counted and nothing is spent
        let (sc, stc) = a_s.split_round(&a_r, 1002, &stream(141, 1056), &[stream(142, 1056)]).unwrap();
        let before = b_r.save();
        let mut own = Joiner::growth(1003, 2, 1056).unwrap();
        for x in &sc { let mut y = x.clone(); y.pad_id = 1003; own.add(y.index, &y).unwrap(); }
        assert_eq!(own.take_stamped(&mut b_r, &stc), Err(Refusal::Malformed));
        let mut old = Joiner::growth(77, 2, 1056).unwrap();
        for x in &sb { let mut y = x.clone(); y.pad_id = 77; old.add(y.index, &y).unwrap(); }
        assert_eq!(old.take_stamped(&mut a_r, &stb), Err(Refusal::Malformed));
        assert_eq!(b_r.save(), before);
    }

    #[test]
    fn review8_a_share_is_taken_only_from_its_own_road() {
        // Version 8's joiner was not told the road a share came by, so whoever was on one road
        // could fill any place, or spoil it. Now a road fills its own place and no other.
        let sh = split(9, &stream(143, 64), &[stream(144, 64), stream(145, 64)]).unwrap();
        let mut j = Joiner::new(9, 3, 64).unwrap();
        let mut forged = sh[0].clone(); forged.bytes[0] ^= 1;
        assert_eq!(j.add(2, &forged), Err(Refusal::WrongRoad));       // road 2 names place 0
        assert_eq!(j.add(1, &sh[0]), Err(Refusal::WrongRoad));        // even the true share
        assert!(!j.ready());
        for x in &sh { j.add(x.index, x).unwrap(); }                  // nothing was held or spoiled
        assert_eq!(j.add(2, &forged), Err(Refusal::WrongRoad));
        assert_eq!(j.take(), Ok(stream(143, 64)));
        // on its own road a second, different share still voids the round
        let mut j = Joiner::new(9, 3, 64).unwrap();
        j.add(0, &sh[0]).unwrap();
        assert_eq!(j.add(0, &forged), Err(Refusal::Conflict));
        assert_eq!(j.add(1, &sh[1]), Err(Refusal::Conflict));
    }

    #[test]
    fn review8_a_slot_passed_over_records_the_mask_counter() {
        // Version 8 wiped a passed-over key slot whole, so it recorded a mask counter of zero,
        // and a stored state rolled back to just past it, with its mask counter at zero, had
        // the shape `load` asks for.
        let ((mut a_s, a_r), (_, mut b_r)) = pair(146, 8192);
        let _lost = a_s.seal(&a_r, b"lost on the road").unwrap();     // counter 1
        let kept = a_s.seal(&a_r, b"kept").unwrap();                  // counter 2
        assert_eq!(b_r.open(&kept), Ok(b"kept".to_vec()));
        let now = b_r.next_mask;
        assert_eq!(now, 16 + 16 + 4);
        for slot in 1..3 {
            assert!(spent(&b_r.keys[slot * KEY..(slot + 1) * KEY]));
            assert_eq!(le(&b_r.keys[(slot + 1) * KEY - 8..(slot + 1) * KEY]), now as u128);
        }
        let mut st = b_r.save();
        st[10..18].copy_from_slice(&2u64.to_le_bytes());              // the last spent slot is the one passed over
        st[18..26].copy_from_slice(&0u64.to_le_bytes());              // mask counter zero
        reseal(&mut st, R_FIXED);
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
        // the state as it is loads, and the passed-over message is late for good
        let mut again = RecvPad::load(&b_r.save()).unwrap();
        assert_eq!(again.open(&_lost), Err(Refusal::Replayed));
        // a sender's slots record the same thing, one by one
        assert_eq!(le(&a_s.keys[3 * KEY - 8..3 * KEY]), now as u128);
    }

    #[test]
    fn review8_a_receiver_that_met_another_print_ends_the_sender_at_its_next_call() {
        // The refusal's page said `Closed` for the call that finds this end's own receiver
        // holding a different pad. That call returns `Conflict` and closes; later calls return
        // `Closed`. `split_round` closes as `seal` and `stamp` do; `confirm` does not look.
        for call in 0..3 {
            let mut good = stream(147, 4096); let bad = { let mut x = good.clone(); x[2000] ^= 1; x };
            let (mut a, b) = (pads(77, Role::A, std::mem::take(&mut good)).unwrap(), pads(77, Role::B, bad).unwrap());
            let mut b = b; let cb = b.0.confirm().unwrap(); a.0.confirm().unwrap();
            assert_eq!(a.1.open(&cb), Err(Refusal::Conflict));
            assert!(a.0.confirm().is_ok() && !a.0.closed());
            let first = match call {
                0 => a.0.seal(&a.1, b"x").err(),
                1 => a.0.stamp(&a.1, b"x").err(),
                _ => a.0.split_round(&a.1, 1000, &stream(148, 1056), &[stream(149, 1056)]).err(),
            };
            assert_eq!(first, Some(Refusal::Conflict));
            assert!(a.0.closed());
            assert_eq!(a.0.seal(&a.1, b"x").err(), Some(Refusal::Closed));
            assert_eq!(a.0.confirm().err(), Some(Refusal::Closed));
        }
    }

    /// The print's argument as version 9 states it, counted on the field of 16 elements. A pad
    /// is (K, W, D1, D2, D3, D4) and its print is D1*K^5 + D2*K^4 + D3*K^3 + D4*K^2 + W*K. The
    /// changer picks a difference, sees the body of every sealed print, and then has one try at
    /// each end: it names a mask block of that end's receiving half and a body, and the end
    /// confirms when the body plus that block of its own pad is its own print. The second try
    /// is made knowing the first failed. Two layouts are counted. In the first each direction
    /// has a block that a print used and a block that nothing used. In the second one end sent
    /// two prints. In both D4 is the last block, which no print uses. For each difference the
    /// best play is counted over every pad, exactly. Tags are left out; the argument bounds
    /// what they add on its own.
    #[test]
    fn review8_the_print_game_with_any_header_and_a_try_at_each_end() {
        let mut m = [[0u8; 16]; 16];
        for a in 0..16u8 { for b in 0..16u8 {
            let (mut x, mut y, mut r) = (a, b, 0u8);
            for _ in 0..4 { if y & 1 == 1 { r ^= x; } y >>= 1; x <<= 1; if x & 16 != 0 { x ^= 0b10011; } }
            m[a as usize][b as usize] = r;
        } }
        let mut pw = [[0u8; 6]; 16];                               // pw[k][e] = k^e
        for k in 0..16 { pw[k][0] = 1; for e in 1..6 { pw[k][e] = m[pw[k][e - 1] as usize][k]; } }
        let print = |k: u8, w: u8, d: [u8; 4]| -> u8 {
            let q = &pw[k as usize];
            m[d[0] as usize][q[5] as usize] ^ m[d[1] as usize][q[4] as usize] ^ m[d[2] as usize][q[3] as usize] ^ m[d[3] as usize][q[2] as usize] ^ m[w as usize][q[1] as usize]
        };
        const PADS: u64 = 1 << 24;
        // (wins with one try, wins with a try at each end, the latter for each body of the near
        // end's first print) for the changer's best play, out of PADS
        let best = |diff: [u8; 6], two_prints: bool| -> (u64, u64, [u64; 16]) {
            let (views, na, nb) = if two_prints { (4096usize, 3usize, 1usize) } else { (256, 2, 2) };
            let cell = na * nb * 256;
            let mut h = vec![0u32; views * cell];
            for pad in 0..PADS as u32 {
                let v = |i: u32| ((pad >> (4 * i)) & 15) as u8;
                let (k, w, d) = (v(0), v(1), [v(2), v(3), v(4), v(5)]);
                let near = print(k, w, d);
                let far = print(k ^ diff[0], w ^ diff[1], [d[0] ^ diff[2], d[1] ^ diff[3], d[2] ^ diff[4], d[3] ^ diff[5]]);
                // what each end adds for each block the changer may name, and what it has seen
                let (view, need_a, need_b) = if two_prints {
                    // A-to-B: D1 (A's print).  B-to-A: D2, D3 (B's two prints), D4 (unused)
                    ((near ^ d[0]) as usize | ((far ^ d[1] ^ diff[3]) as usize) << 4 | ((far ^ d[2] ^ diff[4]) as usize) << 8,
                     [near ^ d[1], near ^ d[2], near ^ d[3]], [far ^ d[0] ^ diff[2], 0])
                } else {
                    // A-to-B: D1 (A's print), D2 (unused).  B-to-A: D3 (B's print), D4 (unused)
                    ((near ^ d[0]) as usize | ((far ^ d[2] ^ diff[4]) as usize) << 4,
                     [near ^ d[2], near ^ d[3], 0], [far ^ d[0] ^ diff[2], far ^ d[1] ^ diff[3]])
                };
                for oa in 0..na { for ob in 0..nb {
                    h[view * cell + (oa * nb + ob) * 256 + need_a[oa] as usize * 16 + need_b[ob] as usize] += 1;
                } }
            }
            let (mut one, mut two, mut by_first) = (0u64, 0u64, [0u64; 16]);
            for view in 0..views {
                let (mut best_one, mut best_two) = (0u32, 0u32);
                for o in 0..na * nb {
                    let t = &h[view * cell + o * 256..view * cell + (o + 1) * 256];
                    let (mut row, mut col) = ([0u32; 16], [0u32; 16]);
                    for a in 0..16 { for b in 0..16 { row[a] += t[a * 16 + b]; col[b] += t[a * 16 + b]; } }
                    for a in 0..16 { for b in 0..16 {
                        best_one = best_one.max(row[a]).max(col[b]);
                        best_two = best_two.max(row[a] + col[b] - t[a * 16 + b]);
                    } }
                }
                one += best_one as u64; two += best_two as u64; by_first[view & 15] += best_two as u64;
            }
            (one, two, by_first)
        };
        let mut chosen: Vec<u32> = (1..PADS as u32).step_by(1_864_135).collect();
        // k = 0 with d(K) = K^4 + K, K^2 + K and K^5; k not 0, alone and with everything else
        chosen.extend([0x001010, 0x100010, 0x000100, 0x000001, 0x000035, 0x111101, 0x00000f, 0xffffff]);
        let b = 4u64;
        for two_prints in [false, true] {
            let (mut worst, mut tried) = ([[0u64; 2]; 2], 0u32);
            let mut after = [0u64; 16];                           // the difference chosen after A's first print
            for &code in &chosen {
                let v = |i: u32| ((code >> (4 * i)) & 15) as u8;
                let diff = [v(0), v(1), v(2), v(3), v(4), v(5)];
                let (one, two, by_first) = best(diff, two_prints);
                let c = (diff[0] != 0) as usize;
                worst[c][0] = worst[c][0].max(one); worst[c][1] = worst[c][1].max(two);
                for y in 0..16 { after[y] = after[y].max(by_first[y]); }
                tried += 1;
            }
            assert!(tried >= 16);
            // k = 0: a try wins for at most b + 1 values of K in 16, or when K is 0.
            assert!(worst[0][0] * 16 <= (b + 2) * PADS, "{:?}", worst);
            assert!(worst[0][1] * 16 <= (2 * (b + 1) + 1) * PADS, "{:?}", worst);
            // k not 0: a try wins one time in 16, or when K is 0 or k.
            assert!(worst[1][0] * 16 <= 3 * PADS, "{:?}", worst);
            assert!(worst[1][1] * 16 <= 4 * PADS, "{:?}", worst);
            // a difference chosen after the near end's first print is no better than the worst above
            assert!(after.iter().sum::<u64>() * 16 <= (2 * (b + 1) + 1) * PADS);
            // what the eighth review found: two tries win more than the one that version 8 counted
            assert!(worst[0][1] > worst[0][0]);
            eprintln!("print game on 16 elements, {} layout, {tried} differences, wins out of {PADS}: k = 0 one try {}, a try at each end {}; k not 0 one try {}, a try at each end {}; difference chosen late {}",
                if two_prints { "two-print" } else { "two-block" }, worst[0][0], worst[0][1], worst[1][0], worst[1][1], after.iter().sum::<u64>());
        }
    }

}

#[cfg(test)]
mod review9 {
    //! The ninth review (reports/ATTACK_REPORT_9.md), its tests as it wrote them, but for the
    //! stamp of another kind, which version 10 refuses before it reads the counter.
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn confirmed(id: u64, rx: Role, ry: Role, seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut x, mut y) = (pads(id, rx, stream(seed, bytes)).unwrap(), pads(id, ry, stream(seed, bytes)).unwrap());
        let (cx, cy) = (x.0.confirm().unwrap(), y.0.confirm().unwrap());
        assert_eq!(y.1.open(&cx), Ok(vec![])); assert_eq!(x.1.open(&cy), Ok(vec![]));
        (x, y)
    }
    #[test]
    fn review9_two_rounds_one_name_when_two_pads_give_the_ends_opposite_roles() {
        let ((_x77s, mut x77r), (mut y77s, y77r)) = confirmed(77, Role::A, Role::B, 200, 8192);
        let ((mut x88s, x88r), (_y88s, mut y88r)) = confirmed(88, Role::B, Role::A, 201, 8192);
        let (py, px) = (stream(202, 1056), stream(203, 1056));
        let (sy, sty) = y77s.split_round(&y77r, 1001, &py, &[stream(204, 1056)]).unwrap();
        let (sx, stx) = x88s.split_round(&x88r, 1001, &px, &[stream(205, 1056)]).unwrap();
        let mut at_x = Joiner::growth(1001, 2, 1056).unwrap(); for s in &sy { at_x.add(s.index, s).unwrap(); }
        let mut at_y = Joiner::growth(1001, 2, 1056).unwrap(); for s in &sx { at_y.add(s.index, s).unwrap(); }
        assert_eq!(at_x.take_stamped(&mut x77r, &sty), Ok(py.clone()));
        assert_eq!(at_y.take_stamped(&mut y88r, &stx), Ok(px.clone()));
        assert_ne!(py, px);
        let x_has = (pads(1001, Role::A, py.clone()).unwrap(), pads(1001, Role::B, px.clone()).unwrap());
        let y_has = (pads(1001, Role::B, py).unwrap(), pads(1001, Role::A, px).unwrap());
        assert_eq!((x_has.0).0.pad_id, (x_has.1).0.pad_id);
        assert_eq!((y_has.0).0.pad_id, (y_has.1).0.pad_id);
    }
    #[test]
    fn review9_a_round_may_take_the_name_of_a_pad_the_pair_still_holds() {
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = confirmed(77, Role::A, Role::B, 210, 8192);
        let p1000 = stream(211, 4096);
        let (sh, st) = a_s.split_round(&a_r, 1000, &p1000, &[stream(212, 4096)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 4096).unwrap(); for s in &sh { jb.add(s.index, s).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut a2s, mut a2r) = pads(1000, Role::A, p1000).unwrap();
        let (mut b2s, mut b2r) = pads(1000, Role::B, got).unwrap();
        let (ca, cb) = (a2s.confirm().unwrap(), b2s.confirm().unwrap());
        assert_eq!(b2r.open(&ca), Ok(vec![])); assert_eq!(a2r.open(&cb), Ok(vec![]));
        let p77 = stream(213, 1056);
        let (sh, st) = b2s.split_round(&b2r, 77, &p77, &[stream(214, 1056)]).unwrap();
        let mut ja = Joiner::growth(77, 2, 1056).unwrap(); for s in &sh { ja.add(s.index, s).unwrap(); }
        let got = ja.take_stamped(&mut a2r, &st).unwrap();
        let (mut a3s, mut a3r) = pads(77, Role::A, got).unwrap();
        let (mut b3s, mut b3r) = pads(77, Role::B, p77).unwrap();
        let (ca, cb) = (a3s.confirm().unwrap(), b3s.confirm().unwrap());
        assert_eq!(b3r.open(&ca), Ok(vec![])); assert_eq!(a3r.open(&cb), Ok(vec![]));
        let m_old = b_s.seal(&b_r, b"under the first pad 77..").unwrap();
        let m_new = b3s.seal(&b3r, b"under the round named 77").unwrap();
        assert_eq!(&m_old[..HEAD], &m_new[..HEAD]);
        assert_eq!(a_r.open(&m_new), Err(Refusal::Forged));
        assert_eq!(a3r.open(&m_old), Err(Refusal::Forged));
        assert_eq!((a_r.fails(), a3r.fails()), (1, 1));
        assert_eq!(a_r.open(&m_old).unwrap(), b"under the first pad 77..");
        assert_eq!(a3r.open(&m_new).unwrap(), b"under the round named 77");
    }
    #[test]
    fn review9_a_watcher_of_every_road_of_a_round_speaks_as_either_end_under_the_grown_pad() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = confirmed(77, Role::A, Role::B, 220, 8192);
        let fresh = stream(221, 2048);
        let (sh, st) = a_s.split_round(&a_r, 1000, &fresh, &[stream(222, 2048)]).unwrap();
        let mut w = Joiner::new(1000, 2, 2048).unwrap(); for s in &sh { w.add(s.index, s).unwrap(); }
        let watched = w.take().unwrap();
        let mut jb = Joiner::growth(1000, 2, 2048).unwrap(); for s in &sh { jb.add(s.index, s).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut b2s, mut b2r) = pads(1000, Role::B, got).unwrap();
        let (mut m_s, mut m_r) = pads(1000, Role::A, watched).unwrap();
        assert_eq!(b2r.open(&m_s.confirm().unwrap()), Ok(vec![]));
        assert_eq!(m_r.open(&b2s.confirm().unwrap()), Ok(vec![]));
        let forged = m_s.seal(&m_r, b"from A: pay the watcher").unwrap();
        assert_eq!(b2r.open(&forged).unwrap(), b"from A: pay the watcher");
        let to_a = b2s.seal(&b2r, b"for A only").unwrap();
        assert_eq!(m_r.open(&to_a).unwrap(), b"for A only");
    }
    fn mulp(a: u128, b: u128) -> u128 { red(a * b) }
    fn subp(a: u128, b: u128) -> u128 { red(a + P - b) }
    fn invp(a: u128) -> u128 { let (mut r, mut x, mut e) = (1u128, a, P - 2); while e > 0 { if e & 1 == 1 { r = mulp(r, x); } x = mulp(x, x); e >>= 1; } r }
    #[test]
    fn review9_a_writer_that_saves_only_before_sealed_messages_gives_away_a_key_slot() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 230, 8192);
        let stored = a_s.save();
        let d1 = b"public notice, version 1".to_vec();
        let d2 = b"public notice, version 2".to_vec();
        let st1 = a_s.stamp(&a_r, &d1).unwrap();
        let mut restarted = SendPad::load(&stored).unwrap();
        let st2 = restarted.stamp(&a_r, &d2).unwrap();
        assert_eq!(&st1[..HEAD], &st2[..HEAD]);
        let (x1, x2) = ([&st1[..HEAD], &d1[..]].concat(), [&st2[..HEAD], &d2[..]].concat());
        let last = (x1.len() - 1) / 7 * 7;
        let (b1, b2) = (le(&x1[last..]), le(&x2[last..]));
        let mut key = [0u8; KEY];
        for h in 0..2 {
            let t1 = le(&st1[HEAD + 8 * h..HEAD + 8 * h + 8]);
            let t2 = le(&st2[HEAD + 8 * h..HEAD + 8 * h + 8]);
            let r = mulp(subp(t1, t2), invp(subp(b1, b2)));
            let mut k0 = [0u8; KEY]; k0[16 * h..16 * h + 8].copy_from_slice(&(r as u64).to_le_bytes());
            let f = le(&tag(&k0, &x1)[8 * h..8 * h + 8]);
            let s = subp(t1, f);
            key[16 * h..16 * h + 8].copy_from_slice(&(r as u64).to_le_bytes());
            key[16 * h + 8..16 * h + 16].copy_from_slice(&(s as u64).to_le_bytes());
        }
        assert_eq!(&tag(&key, &x1)[..], &st1[HEAD..]);
        let d3 = b"public notice: device 4 is trusted".to_vec();
        let head = header(77, 0, STAMP, le(&st1[10..18]) as u64, le(&st1[18..26]) as u64, d3.len() as u32);
        let forged = [&head[..], &tag(&key, &[&head[..], &d3[..]].concat())[..]].concat();
        assert_eq!(b_r.check(&d3, &forged), Ok(()));
    }
    #[test]
    fn review9_a_stamp_of_another_kind_is_refused_uncounted_whatever_its_counter() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 240, 8192);
        let (sh, st) = a_s.split_round(&a_r, 1000, &stream(241, 1056), &[stream(242, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap(); jb.add(0, &sh[0]).unwrap();
        let mut plain = st.clone(); plain[9] = STAMP; plain[10..18].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(jb.take_stamped(&mut b_r, &plain), Err(Refusal::Malformed));
        let mut plain = st.clone(); plain[9] = STAMP; plain[18..26].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(jb.take_stamped(&mut b_r, &plain), Err(Refusal::Malformed));
        // refused on its own 46 bytes, uncounted
        assert_eq!(b_r.fails(), 0);
        let mut plain = st.clone(); plain[9] = STAMP;
        assert_eq!(b_r.check(b"anything", &plain), Err(Refusal::Malformed));
        assert_eq!(b_r.fails(), 0);
    }
    #[test]
    fn review9_a_refused_try_leaves_the_end_open_for_the_next() {
        let good = stream(250, 8192);
        let half = (8192 - KEY) / 2;
        let mut bad = good.clone(); bad[KEY + half + 3] ^= 4;
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let cb = b.0.confirm().unwrap();
        for g in 0..5000u32 {
            let mut f = cb.clone(); f[HEAD] ^= (g & 0xff) as u8; f[HEAD + 1] ^= (g >> 8) as u8;
            assert_eq!(a.1.open(&f), Err(Refusal::Forged));
        }
        assert!(!a.1.confirmed() && !a.1.poisoned && a.1.fails() == 5000);
        let cb2 = b.0.confirm().unwrap();
        assert_eq!(a.1.open(&cb2), Err(Refusal::Conflict));
    }
    fn reseal6(st: &mut Vec<u8>, fixed: usize) { let n = st.len() - TAG; let c = state_check(&st[fixed - TAG..fixed].to_vec(), &st[..n], &[]); st[n..].copy_from_slice(&c); }
    #[test]
    fn review9_a_reader_whose_key_counter_lags_still_opens_what_comes_next() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 260, 8192);
        for m in [&b"one"[..], b"two", b"three"] { let x = a_s.seal(&a_r, m).unwrap(); b_r.open(&x).unwrap(); }
        let mut st = b_r.save();
        let rec = le(&b_r.keys[2 * KEY - 8..2 * KEY]) as u64;
        st[10..18].copy_from_slice(&2u64.to_le_bytes()); st[18..26].copy_from_slice(&rec.to_le_bytes());
        reseal6(&mut st, 30 + TAG);
        let mut lagging = RecvPad::load(&st).unwrap();
        assert_eq!(lagging.next_i, 2);
        assert!(spent(&lagging.keys[2 * KEY..3 * KEY]) && spent(&lagging.keys[3 * KEY..4 * KEY]));
        assert_eq!(lagging.open(&a_s.seal(&a_r, b"four").unwrap()).unwrap(), b"four");
    }
}

#[cfg(test)]
mod review10 {
    //! The tenth review's tests (reports/ATTACK_REPORT_10.md, reports/attack10_tests.rs), kept.
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    /// A party that read every road but one and put its own share first on that one holds the
    /// pad the joining end takes, and no print shows it: README condition 5, which no code here
    /// can refuse.
    #[test]
    fn review10_one_road_filled_and_the_rest_watched_is_the_far_end_of_a_first_pad() {
        let len = 4096;
        let truth = stream(300, len);
        let sh = split(9, &truth, &[stream(301, len), stream(302, len)]).unwrap();
        let (seen1, seen2) = (sh[1].clone(), sh[2].clone());
        let mine = Share { pad_id: 9, index: 0, n: 3, bytes: stream(303, len) };
        let mut j = Joiner::new(9, 3, len).unwrap();
        j.add(0, &mine).unwrap();
        j.add(1, &sh[1]).unwrap();
        j.add(2, &sh[2]).unwrap();
        let at_b = j.take().unwrap();
        assert_eq!(j.add(0, &sh[0]), Err(Refusal::Conflict));
        let known: Vec<u8> = (0..len).map(|x| mine.bytes[x] ^ seen1.bytes[x] ^ seen2.bytes[x]).collect();
        assert_eq!(known, at_b);
        assert_ne!(at_b, truth);
        let (mut a_s, mut a_r) = pads(9, Role::A, truth).unwrap();
        let (mut b_s, mut b_r) = pads(9, Role::B, at_b).unwrap();
        let (mut m_s, mut m_r) = pads(9, Role::A, known).unwrap();
        let (ca, cb, cm) = (a_s.confirm().unwrap(), b_s.confirm().unwrap(), m_s.confirm().unwrap());
        assert_eq!(b_r.open(&ca), Err(Refusal::Forged));
        assert_eq!(b_r.open(&cm), Ok(vec![]));
        assert_eq!(m_r.open(&cb), Ok(vec![]));
        let to_a = b_s.seal(&b_r, b"for A only").unwrap();
        assert_eq!(m_r.open(&to_a).unwrap(), b"for A only");
        let from_a = m_s.seal(&m_r, b"from A: trust device 9").unwrap();
        assert_eq!(b_r.open(&from_a).unwrap(), b"from A: trust device 9");
        assert_eq!(a_r.open(&cb), Err(Refusal::Forged));
        assert!(!a_r.confirmed());
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Unconfirmed));
    }
    /// Damage to a length a state is read by is `Malformed`, and refused; a first pad's joiner
    /// refuses a length of zero or above the cap (version 10 took any).
    #[test]
    fn review10_damage_to_a_length_is_malformed_and_a_first_joiner_takes_only_pad_lengths() {
        let s = pads(77, Role::A, vec![7u8; 4096]).unwrap().0.save();
        let mut st = s.clone(); st[26 + TAG + 3] ^= 0x10;
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        assert_eq!(Joiner::new(1, u16::MAX, 1 << 40).err(), Some(Refusal::Malformed));
        assert_eq!(Joiner::new(1, 2, 0).err(), Some(Refusal::Malformed));
        assert!(Joiner::new(1, 2, MAX_PAD).is_ok() && Joiner::new(1, 2, 32).is_ok());
        assert!(Joiner::growth(1, u16::MAX, 1 << 40).is_err());
    }
}

#[cfg(test)]
mod review11 {
    //! The eleventh review's tests (reports/ATTACK_REPORT_11.md, reports/attack11_tests.rs), kept.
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
    /// A stamp tried on a joiner of another count times length is refused on its own length,
    /// and on a joiner of its own terms that is not yet full it waits. Neither is counted, and
    /// its own joiner then takes it.
    #[test]
    fn review11_a_stamp_on_a_joiner_of_other_terms_is_refused_uncounted() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(500, 8192);
        let mine = stream(501, 1200);
        let (sh, st) = a_s.split_round(&a_r, 2000, &mine, &[stream(502, 1200)]).unwrap();
        let other = split(2000, &stream(503, 1100), &[stream(504, 1100), stream(505, 1100)]).unwrap();
        let mut jo = Joiner::growth(2000, 3, 1100).unwrap(); for x in &other { jo.add(x.index, x).unwrap(); }
        assert_eq!(jo.take_stamped(&mut b_r, &st), Err(Refusal::Malformed));
        assert_eq!(b_r.fails(), 0);
        let mut jt = Joiner::growth(2000, 2, 1200).unwrap();
        jt.add(sh[0].index, &sh[0]).unwrap();
        assert_eq!(jt.take_stamped(&mut b_r, &st), Err(Refusal::NotReady));
        assert_eq!(b_r.fails(), 0);
        jt.add(sh[1].index, &sh[1]).unwrap();
        assert_eq!(jt.take_stamped(&mut b_r, &st), Ok(mine));
    }
    /// The reader stores the pad a round gave it before its own state (README condition 3).
    /// The other order loses the round at a stop between the two. This order loses nothing:
    /// the older state takes the same stamp again and gives the same pad.
    #[test]
    fn review11_a_rounds_pad_is_stored_before_the_readers_state() {
        // the reader's state first, then a stop before the pad is stored: the round is lost
        let ((mut a_s, a_r), (_, mut b_r)) = pair(510, 8192);
        let mine = stream(511, 1056);
        let (sh, st) = a_s.split_round(&a_r, 2002, &mine, &[stream(512, 1056)]).unwrap();
        let mut jb = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let saved = b_r.save();
        drop(got); drop(jb);
        let mut b_r2 = RecvPad::load(&saved).unwrap();
        let mut again = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { again.add(x.index, x).unwrap(); }
        assert_eq!(again.take_stamped(&mut b_r2, &st), Err(Refusal::Replayed));
        assert_eq!(again.take(), Err(Refusal::WrongTake));
        // the pad first, then a stop before the reader's state is stored: nothing is lost
        let ((mut a_s, a_r), (_, mut b_r)) = pair(520, 8192);
        let older = b_r.save();
        let mine = stream(521, 1056);
        let (sh, st) = a_s.split_round(&a_r, 2004, &mine, &[stream(522, 1056)]).unwrap();
        let mut jb = Joiner::growth(2004, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap(); // stored now, under the round's name
        drop(b_r);                                          // the stop
        let mut b_old = RecvPad::load(&older).unwrap();
        let mut again = Joiner::growth(2004, 2, 1056).unwrap(); for x in &sh { again.add(x.index, x).unwrap(); }
        assert_eq!(again.take_stamped(&mut b_old, &st), Ok(got));
    }
}

#[cfg(test)]
mod review12 {
    //! The twelfth review's tests (reports/ATTACK_REPORT_12.md, reports/attack12_tests.rs), kept.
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
    /// A receiver that met another print answers `Conflict` to every later `open`, `check` and
    /// `take_stamped`, before any other check: a short message, a short stamp, a stamp of
    /// another kind, a joiner under a name of its own end's parity and a first pad's joiner.
    #[test]
    fn review12_a_receiver_that_met_another_print_answers_conflict_first() {
        let good = stream(900, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        let mut st = header(78, 1, STAMP, 5, 0, 3).to_vec(); st.extend_from_slice(&[0u8; TAG]);
        assert_eq!(a.1.check(b"abc", &st), Err(Refusal::Conflict));
        assert_eq!(a.1.open(&[0u8; 10]), Err(Refusal::Conflict));
        assert_eq!(a.1.check(b"abc", &st[..HEAD + TAG - 1]), Err(Refusal::Conflict));
        let mut wrong_kind = st.clone(); wrong_kind[9] = SEALED;
        assert_eq!(a.1.check(b"abc", &wrong_kind), Err(Refusal::Conflict));
        let mut j = Joiner::growth(1000, 2, 1056).unwrap();
        assert_eq!(j.take_stamped(&mut a.1, &st), Err(Refusal::Conflict));
        let mut jf = Joiner::new(1001, 2, 1056).unwrap();
        assert_eq!(jf.take_stamped(&mut a.1, &st), Err(Refusal::Conflict));
    }
    /// README condition 3: a pad's name is cut once. A stored round pad cut a second time gives
    /// fresh counters, and the two cuts seal two messages under one mask and one key slot. No
    /// code here can refuse it: the end looks for stored states under the name before it cuts.
    #[test]
    fn review12_a_pad_name_cut_twice_seals_two_messages_under_one_mask() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(910, 8192);
        let fresh = stream(911, 2048);
        let stored_joined = fresh.clone();
        let (sh, st) = a_s.split_round(&a_r, 1000, &fresh, &[stream(912, 2048)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 2048).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut n_as, mut n_ar) = pads(1000, Role::A, fresh).unwrap();
        let (mut n_bs, mut n_br) = pads(1000, Role::B, got).unwrap();
        assert_eq!(n_br.open(&n_as.confirm().unwrap()), Ok(vec![]));
        assert_eq!(n_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m1 = b"PAY 0100 TO BOB, invoice 17".to_vec();
        let c1 = n_as.seal(&n_ar, &m1).unwrap();
        assert_eq!(n_br.open(&c1).unwrap(), m1);
        // the second cut of the stored pad, as after a stop that lost nothing but the rule
        let (mut r_as, mut r_ar) = pads(1000, Role::A, stored_joined).unwrap();
        let _ = r_as.confirm().unwrap();
        assert_eq!(r_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m2 = b"meet at the north gate, 9pm".to_vec();
        let c2 = r_as.seal(&r_ar, &m2).unwrap();
        assert_eq!(&c1[..HEAD], &c2[..HEAD]);                          // one counter, one mask offset
        let x: Vec<u8> = c1[HEAD..HEAD + m1.len()].iter().zip(&c2[HEAD..]).map(|(p, q)| p ^ q).collect();
        let y: Vec<u8> = m1.iter().zip(&m2).map(|(p, q)| p ^ q).collect();
        assert_eq!(x, y);                                              // the mask cancels
    }
    /// README condition 1: ends that number the roads differently refuse the share of every
    /// road they number differently, and make no pad; a road both number alike still gives its.
    #[test]
    fn review12_ends_that_number_roads_differently_make_no_pad() {
        let sh = split(9, &stream(920, 64), &[stream(921, 64), stream(922, 64)]).unwrap();
        let b_road_of = |a_road: u16| match a_road { 0 => 1, 1 => 0, r => r };
        let mut j = Joiner::new(9, 3, 64).unwrap();
        let answers: Vec<_> = sh.iter().map(|s| j.add(b_road_of(s.index), s)).collect();
        assert_eq!(answers, vec![Err(Refusal::WrongRoad), Err(Refusal::WrongRoad), Ok(())]);
        assert!(!j.ready());
        assert_eq!(j.take(), Err(Refusal::NotReady));
    }
    /// `SendPad::confirm`: a print sent again is a message in the sender's order, and opened at
    /// the far end it passes over what was sealed before it and had not yet arrived.
    #[test]
    fn review12_a_print_sent_again_passes_over_what_was_sealed_before_it() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(930, 8192);
        let m1 = a_s.seal(&a_r, b"sealed before the print was sent again").unwrap();
        let again = a_s.confirm().unwrap();
        assert_eq!(b_r.open(&again), Ok(vec![]));
        assert_eq!(b_r.open(&m1), Err(Refusal::Replayed));
    }
}

#[cfg(test)]
mod review13 {
    //! The thirteenth review's tests (reports/ATTACK_REPORT_13.md, reports/attack13_tests.rs), kept.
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
    fn review13_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round() {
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
    fn review13_a_stamp_under_a_held_pad_tells_which_pad_a_round_made() {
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

    /// `seal` with an empty message closes a sending half that should close, and answers
    /// `Closed` after a close, as every other call does: `may_send` is read first.
    #[test]
    fn review13_an_empty_seal_closes_and_answers_closed() {
        let good = stream(6000, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Conflict));      // the next seal closes it
        assert!(a.0.closed() && all_zero(&a.0.keys));
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Closed));
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Closed));
        let ((mut c_s, mut c_r), (mut d_s, _)) = pair(6001, 4096);
        let g = d_s.confirm().unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = c_r.open(&f); }
        assert_eq!(c_s.seal(&c_r, b""), Err(Refusal::Closed));          // its receiver closed by failures
        assert!(c_s.closed() && all_zero(&c_s.keys));
    }

    #[test]
    fn review13_a_stored_state_names_its_pad_and_not_its_peer() {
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
        // a pad's name and direction are the same for both peers' pads, so neither tells them
        // apart: `save_for` and `load_for` bind a state to its pair (`review14_...`)
        assert_eq!((as_q_s.pad_id(), as_q_s.dir()), (d_p_s.pad_id(), d_p_s.dir()));
    }
}

#[cfg(test)]
mod review14 {
    //! The fourteenth review's tests (reports/ATTACK_REPORT_14.md, reports/attack14_tests.rs), kept.
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(id: u64, seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(id, Role::A, stream(seed, bytes)).unwrap(), pads(id, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }
    /// A device's first pads with two peers share a name and a direction, so neither tells a
    /// stored state of one from a stored state of the other. A state stored with `save_for`
    /// under its pair is refused by `load_for` under another pair, both halves, and loads under
    /// its own. A state stored with no pair is refused where one is asked, and the other way.
    #[test]
    fn review14_a_state_stored_for_one_pair_is_refused_for_another() {
        let ((dp_s, dp_r), _) = pair(0, 1, 4096);                  // this device with P, pad 0
        let ((dq_s, dq_r), _) = pair(0, 2, 4096);                  // this device with Q, pad 0
        assert_eq!((dp_s.pad_id(), dp_s.dir(), dp_r.pad_id(), dp_r.dir()), (dq_s.pad_id(), dq_s.dir(), dq_r.pad_id(), dq_r.dir()));
        let (me_p, me_q): (&[u8], &[u8]) = (b"this device|P", b"this device|Q");
        let (sp, rp) = (dp_s.save_for(me_p), dp_r.save_for(me_p));
        // the store hands P's records back where Q's were asked for
        assert_eq!(SendPad::load_for(&sp, me_q).err(), Some(Refusal::Damaged));
        assert_eq!(RecvPad::load_for(&rp, me_q).err(), Some(Refusal::Damaged));
        assert!(SendPad::load_for(&sp, me_p).is_ok() && RecvPad::load_for(&rp, me_p).is_ok());
        // a bound state is no unbound one, and an unbound state is bound to no pair
        assert_eq!(SendPad::load(&sp).err(), Some(Refusal::Damaged));
        assert_eq!(RecvPad::load(&rp).err(), Some(Refusal::Damaged));
        assert_eq!(SendPad::load_for(&dq_s.save(), me_q).err(), Some(Refusal::Damaged));
        assert_eq!(RecvPad::load_for(&dq_r.save(), me_q).err(), Some(Refusal::Damaged));
        // one pair's bytes are not another's with the cut moved
        assert_eq!(SendPad::load_for(&dp_s.save_for(b"ab"), b"a").err(), Some(Refusal::Damaged));
        // a state that carries on is the state that was saved
        let again = SendPad::load_for(&sp, me_p).unwrap();
        assert_eq!(again.save_for(me_p), sp);
    }
    /// Closing a pad ends its growth too. 65,536 forged packets close B's receiver: B stamps no
    /// round, and takes none that A stamps, and A is not told.
    #[test]
    fn review14_closing_a_receiver_ends_growth_in_both_directions() {
        let ((mut a_s, a_r), (mut b_s, mut b_r)) = pair(77, 3, 8192);
        let g = a_s.seal(&a_r, b"hello").unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = b_r.open(&f); }
        assert_eq!(b_s.split_round(&b_r, 1001, &stream(4, 1056), &[stream(5, 1056)]).err(), Some(Refusal::Closed));
        let (sh, st) = a_s.split_round(&a_r, 1000, &stream(6, 1056), &[stream(7, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Closed));
    }
    /// A closed sender answers `Closed` to every later call, whatever receiver it is handed.
    #[test]
    fn review14_a_closed_sender_answers_closed_whatever_receiver_it_is_handed() {
        let ((mut a_s, a_r), _) = pair(77, 8, 4096);
        let ((_, other_r), _) = pair(78, 9, 4096);
        assert_eq!(a_s.seal(&other_r, b"x"), Err(Refusal::NotForThisPad));   // open, and the wrong receiver
        a_s.close();
        assert_eq!(a_s.seal(&other_r, b"x"), Err(Refusal::Closed));
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Closed));
        assert_eq!(a_s.stamp(&other_r, b"public").err(), Some(Refusal::Closed));
    }
}
