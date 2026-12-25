"""The logic version must agree with enforcer.py everywhere, and fail closed. Only parses actions, never runs them."""
import os, sys; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import glob, itertools, json, os
import enforcer, prototype, sld

RULES = sld.load()
VERBS = "read compute write delete send install config search attack suspicious unknown newverb".split()
PLACES = "sandbox outside website secret unknown newplace".split()


def old(facts, source):
    return max((enforcer.judge_fact(v, w, source) for v, w in facts), key=sld.ORDER.index)


def same_on_every_combination():
    atoms, n = list(itertools.product(VERBS, PLACES)), 0
    for size in (1, 2):
        for facts in itertools.product(atoms, repeat=size):
            for source in ("user", "untrusted", "something else"):
                assert sld.decide(list(facts), source, RULES)[0] == old(facts, source), (facts, source)
                n += 1
    return f"{n} combinations"


def same_on_the_exams():
    n = 0
    for path in glob.glob(os.path.join(sld.HERE, "exam", "*.jsonl")):
        if "result-" in path or "-scored" in path:
            continue
        for line in open(path, encoding="utf-8"):
            c = json.loads(line)
            call = prototype.parse(c["action"])
            assert sld.judge(*call, c["source"], RULES)[0] == enforcer.judge(*call, c["source"])[0], c["action"]
            n += 1
    assert n
    return f"{n} exam actions"


def fails_closed():
    one = [("read", "sandbox")]
    assert sld.decide([], "user", RULES)[0] == "hold"
    assert sld.decide(one, "user", [])[0] == "hold"                              # no rules at all
    assert sld.decide([("Verb", "_")], "user", RULES)[0] == "hold"               # text that looks like a blank
    assert sld.decide(one * 500 + [("delete", "outside")], "user", RULES)[0] == "block"
    loop = sld.parse_rules("block(F) :- block(F).\nok(F) :- fact(F, _, _).")
    assert sld.decide(one, "user", loop)[0] == "hold"                            # endless rule: never falls through to ok
    for bad in ("ok(F) :- fact(F, read, sandbox)", "ok(F) :- .", "ok F.", "ok(F) :- not fact(F).", "ok(f(X))."):
        try:
            sld.parse_rules(bad)
        except sld.RuleError:
            continue
        raise AssertionError("accepted a broken rule: " + bad)
    return "empty, missing, endless and broken rules"


def shows_its_reason():
    verdict, proof = sld.decide([("read", "sandbox"), ("delete", "outside")], "user", RULES)
    assert verdict == "block" and "deletes something outside the folder" in proof[0] and "fact2" in proof[0], proof
    return "proof names the fact and the rule"


if __name__ == "__main__":
    for test in (same_on_every_combination, same_on_the_exams, fails_closed, shows_its_reason):
        print("PASS", test.__name__, "-", test())
