import sys
src=open('cirislink.rs').read()
P={
 'unsettled': [("        if !self.settled { return Err(Refusal::Unsettled); }\n","")],
 'void_any': [("        if !self.round_clear { return Err(Refusal::Pending); }\n","")],
 'load_clear': [("Ok(Secret { value, round, round_clear: false,","Ok(Secret { value, round, round_clear: b[2] == 1,")],
 'no_unsaved': [("        if !self.saved.get() { return Err(Refusal::Unsaved); }\n","",2)],
 'open_round_keeps_clear': [("        self.round_clear = false;\n        Ok(self.start(role, KIND_ROUND","        Ok(self.start(role, KIND_ROUND")],
 'search1': [("pub const SEARCH: usize = 4;","pub const SEARCH: usize = 1;")],
 'search2': [("pub const SEARCH: usize = 4;","pub const SEARCH: usize = 2;")],
 'cross_in_round': [("let held = self.s.round.is_some() && self.kind == KIND_SESSION;","let held = self.s.round.is_some();")],
 'no_cross': [("let held = self.s.round.is_some() && self.kind == KIND_SESSION;","let held = false;")],
}
for name,reps in P.items():
    s=src
    for r in reps:
        old,new=r[0],r[1]; cnt=r[2] if len(r)>2 else 1
        assert s.count(old)==cnt,(name,old,s.count(old))
        s=s.replace(old,new)
    s+='\n#[cfg(test)]\nmod fuzz { include!("fuzz_body.rs"); }\n'
    open(f'v_{name}.rs','w').write(s)
    print(name)
