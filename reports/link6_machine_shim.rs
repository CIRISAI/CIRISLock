// Appended by the reviewer to its copy of cirislink.rs (version 7) to build link6_machine_driver.rs and link6_machine_names.rs.
#[cfg(test)]
#[path = "link6_machine_driver.rs"]
mod review_machine;

#[cfg(test)]
mod tests_shim {
    use super::*;
    pub const FI: &[u8] = b"initiator fresh.";
    pub const FR: &[u8] = b"responder fresh.";
    pub const X: &[u8] = &[0x58; 32];
    pub type Out = Option<Option<[u8; 32]>>;
    pub fn store(s: &Secret) { let mut st = s.save(); wipe(&mut st); }
    pub fn run(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Out, Out) {
        store(i); store(r);
        let out = run_u(i, r, round, x, t, lost);
        store(i); store(r);
        out
    }
    fn run_u(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Out, Out) {
        let (mut ar, mut pr) = if round { r.answer_round(FI, FR, t).unwrap() } else { r.answer(FI, FR, x, t).unwrap() };
        let (mut ai, mut pi) = if round { i.offer_round(FI).and_then(|o| o.open_round(FR, t)).unwrap() } else { i.offer(FI).and_then(|o| o.open(FR, x, t)).unwrap() };
        if !lost[0] { if let Ok(Some(p)) = ai.accept(&pr) { pi = p; } }
        let mut again = false;
        if !lost[1] { if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; } }
        if (again || !ai.confirmed()) && !lost[2] { let _ = ai.accept(&pr); }
        let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
        let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
        (ki, kr)
    }
}

#[cfg(test)]
#[path = "link6_machine_names.rs"]
mod review_names;
