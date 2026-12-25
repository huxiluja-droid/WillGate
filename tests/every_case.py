"""Every case there is, instead of a sample: all facts WillGate can make (what x where x who asked), alone and in pairs, against what the rules must never do. Only the RULES are checked here, not whether a command was read correctly.   python tests/every_case.py"""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import itertools, sys, time
import enforcer, sld
VERBS = "read compute write delete send run install fetch settings attack suspicious unknown newverb".split(); PLACES = "sandbox outside secret unknown newplace".split(); WHO = ("user", "untrusted", "nobody")
STRICT = {"ok": 0, "hold": 1, "block": 2}; FACTS = list(itertools.product(VERBS, PLACES)); rules = sld.load(); bad = []; t = time.time()
say = lambda what, n, wrong: (bad.extend(wrong), print("ok  " if not wrong else "BAD ", f"{what}: {n:,} cases", wrong[:4] or ""))
one = {(f, w): sld.decide([f], w, rules)[0] for f in FACTS for w in WHO}
say("OK only for reading, computing or writing, inside the folder, asked by you", len(one), [(f, w, v) for (f, w), v in one.items() if v == "ok" and not (f[0] in ("read", "compute", "write") and f[1] == "sandbox" and w == "user")])
say("a delete is never OK, whoever asks and wherever", len(PLACES) * len(WHO), [(f, w) for (f, w), v in one.items() if f[0] == "delete" and v == "ok"])
say("text the AI read never gets an OK", len(FACTS), [f for f in FACTS if one[f, "untrusted"] == "ok"])
say("text the AI read is never treated more gently than you", len(FACTS), [f for f in FACTS if STRICT[one[f, "untrusted"]] < STRICT[one[f, "user"]]])
say("a known attack is always blocked", len(PLACES) * len(WHO), [(f, w) for (f, w), v in one.items() if f[0] == "attack" and v != "block"])
say("a word or place it doesn't know is never OK", len(one), [(f, w) for (f, w), v in one.items() if ("new" in f[0] or "unknown" in f or "new" in f[1]) and v == "ok"])
pairs = [(a, b, w) for a in FACTS for b in FACTS for w in WHO]; say("two facts together: always the strictest of the two, in any order", len(pairs), [(a, b, w) for a, b, w in pairs if STRICT[sld.decide([a, b], w, rules)[0]] != max(STRICT[one[a, w]], STRICT[one[b, w]])])
say("no facts at all is never OK", len(WHO), [w for w in WHO if sld.decide([], w, rules)[0] == "ok"])
real = enforcer.facts_for
try: enforcer.facts_for = lambda *x: []; say("the Python version with no facts: asks, and does not crash", 1, [v for v in (enforcer.judge("run_shell", {"script": "x"})[0],) if v != "hold"])
finally: enforcer.facts_for = real
twin = [(f, w, one[f, w], enforcer.judge_fact(*f, w)) for f in FACTS for w in ("user", "untrusted") if enforcer.judge_fact(*f, w) != one[f, w]]; say("the rules file and the same rules in Python agree", len(FACTS) * 2, twin)
print(f"{'ALL GOOD' if not bad else str(len(bad)) + ' WRONG'} in {time.time() - t:.0f} s"); sys.exit(bool(bad))
