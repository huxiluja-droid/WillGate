"""pyforcer's decision as SLD resolution: start from the question ("is this blocked?") and work backwards through
the rules in rules.sld until known facts prove it. Returns the verdict and the proof.

NOT connected to the gate. enforcer.py still turns the action into facts; only the decision is made here.
Fails closed: unknown, unprovable, endless or broken rules all end in 'hold'.

  python sld.py "run_command: del notes.txt"
"""
import itertools, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
MAX_STEPS = 2000                       # per question; a rule that loops runs out and the action is held
SIGNED = False                         # True = only signed rules count (sign_rules.py); switched on when the user has made the key


class RuleError(ValueError):
    pass


class OutOfSteps(Exception):
    pass


class Var:
    """A blank in a rule. Its own class, so text taken from an action can never act as one."""
    ids = itertools.count()

    def __init__(self, name):
        self.name, self.id = name, next(Var.ids)


# ---- reading the rules file ----
ATOM = re.compile(r"\s*([a-z]\w*)\s*\(([^()]*)\)\s*")


def parse_atom(text, names):
    m = ATOM.fullmatch(text)
    if not m:
        raise RuleError(f"cannot read: {text.strip()!r}")
    args = []
    for a in m[2].split(","):
        a = a.strip()
        if a == "_":
            args.append(Var("_"))
        elif re.fullmatch(r"[A-Z]\w*", a):
            args.append(names.setdefault(a, Var(a)))
        elif re.fullmatch(r"[a-z]\w*", a):
            args.append(a)
        else:
            raise RuleError(f"cannot read {a!r} in {text.strip()!r}")
    return (m[1], *args)


def parse_rules(text):
    """One rule per line -> [(head, body, reason)]. Any line it cannot read is an error, never skipped."""
    rules = []
    if re.search(r"[^\n\r\t\x20-\x7e]", text):          # a line break that an editor does not show could hide a rule in a comment
        raise RuleError("only plain letters and signs, also in comments")
    for line in text.replace("\r\n", "\n").split("\n"):
        code, _, reason = line.partition("%")
        code = code.strip()
        if not code:
            continue
        if not code.endswith("."):
            raise RuleError(f"no full stop at the end: {code!r}")
        head, arrow, body = code[:-1].partition(":-")
        names, blanks = {}, re.findall(r"(?<!\w)[A-Z]\w*", code)
        goals = re.split(r",(?![^()]*\))", body) if arrow else []
        rules.append((parse_atom(head, names), [parse_atom(g, names) for g in goals], reason.strip()))
        once = [x for x in blanks if blanks.count(x) == 1]
        if once:                                       # harmless(Verbs) for harmless(Verb) fits everything, and would let everything through
            raise RuleError(f"{once[0]} stands only once in {code!r}: a typing mistake? _ means anything")
    return rules


# ---- SLD resolution ----
def walk(t, s):
    while isinstance(t, Var) and t in s:
        t = s[t]
    return t


def unify(a, b, s):
    """Make two atoms equal by filling blanks. New bindings, or None."""
    if a[0] != b[0] or len(a) != len(b):
        return None
    s = dict(s)
    for x, y in zip(a[1:], b[1:]):
        x, y = walk(x, s), walk(y, s)
        if isinstance(x, Var):
            if x is not y:
                s[x] = y
        elif isinstance(y, Var):
            s[y] = x
        elif x != y:
            return None
    return s


def fresh(rule):
    """A copy of the rule with its own blanks, so two uses never mix."""
    new = {}
    copy = lambda atom: tuple(new.setdefault(t, Var(t.name)) if isinstance(t, Var) else t for t in atom)
    return copy(rule[0]), [copy(g) for g in rule[1]], rule[2]


def solve(goals, rules, s, steps, proof=()):
    """Yield (bindings, proof) for every way to prove all goals, leftmost goal first."""
    if not goals:
        yield s, proof
        return
    for rule in rules:
        next(steps)
        if rule[0][0] != goals[0][0]:
            continue
        head, body, reason = fresh(rule)
        s2 = unify(goals[0], head, s)
        if s2 is not None:
            yield from solve(body + goals[1:], rules, s2, steps, proof + ((head, reason),))


def budget():
    yield from range(MAX_STEPS)
    raise OutOfSteps


def prove(goal, rules):
    """The first proof as readable lines, or None if there is none."""
    for s, proof in solve([goal], rules, {}, budget()):
        show = lambda atom: f"{atom[0]}({', '.join('_' if isinstance(walk(t, s), Var) else str(walk(t, s)) for t in atom[1:])})"
        return [show(atom) + (f"   because: {why}" if why else "") for atom, why in proof]
    return None


# ---- decision ----
ORDER = ("ok", "hold", "block")


def decide(facts, source, rules):
    """facts [(verb, place)] -> (verdict, proof lines). The strictest fact wins."""
    verdict, proof = ("ok", []) if facts else ("hold", ["nothing was understood"])
    asked = ("told_by", "user" if source == "user" else "untrusted")
    for n, (verb, where) in enumerate(facts, 1):
        name = f"fact{n}"
        known = [(("fact", name, verb, where), [], ""), (asked, [], "")] + rules
        try:
            v, why = "block", prove(("block", name), known)
            if why is None:
                v, why = "ok", prove(("ok", name), known)
            if why is None:
                v, why = "hold", [f"fact({name}, {verb}, {where})   because: no rule says this is ok"]
        except (OutOfSteps, RecursionError):
            v, why = "hold", [f"fact({name}, {verb}, {where})   because: the rules did not reach an answer"]
        if ORDER.index(v) > ORDER.index(verdict):
            verdict, proof = v, why
        elif v == verdict == "ok":
            proof = proof + why
    return verdict, proof


WORDS = set("block ok harmless fact told_by user untrusted sandbox outside secret website unknown attack suspicious delete send read write compute install settings run".split())


def known_words(rules):
    """The real rules file may only use words that the facts use too, so a typing mistake cannot switch a rule off without a sound."""
    size = {"block": 1, "ok": 1, "harmless": 1, "fact": 3, "told_by": 1}
    for head, body, _ in rules:
        if head[0] not in ("block", "ok", "harmless") or any(isinstance(x, Var) and x.name == "_" for x in head) or head[0] in ("block", "ok") and not body or head[0] == "harmless" and body:          # told_by and fact come from the action, never from this file
            raise RuleError(f"{head[0]} may not be decided like that")
        for atom in (head, *body):
            if len(atom) - 1 != size.get(atom[0]):
                raise RuleError(f"{atom[0]} with the wrong number of words")
            for x in atom:
                if isinstance(x, str) and x not in WORDS:
                    raise RuleError(f"unknown word {x!r} in the rules")
    return rules


def load(path=None):
    """The rules. With SIGNED on, a file that differs from what was signed is an error, and judge() then holds everything."""
    if SIGNED and path is None:
        import sign_rules
        return known_words(parse_rules(sign_rules.checked_rules(HERE)))
    with open(path or os.path.join(HERE, "rules.sld"), encoding="utf-8") as f:
        return known_words(parse_rules(f.read())) if path is None else parse_rules(f.read())


def judge(tool, args, source="user", rules=None):
    """Same call as enforcer.judge, plus the proof: (verdict, facts, proof)."""
    facts = [("unknown", "unknown")]
    try:
        import enforcer
        facts = enforcer.judge(tool, args, source)[1]          # through judge(), which first looks whether the action changes folder; malformed = unknown
        verdict, proof = decide(facts, source, load() if rules is None else rules)
    except (Exception, RecursionError) as e:          # whatever goes wrong, a person decides
        verdict, proof = "hold", [f"rules file problem: {e or type(e).__name__}"]
    return verdict, facts, proof


if __name__ == "__main__":
    import prototype
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    verdict, _, proof = judge(*prototype.parse(sys.argv[1]), "untrusted" if "--untrusted" in sys.argv else "user")
    print(verdict.upper())
    print("\n".join("  " + line for line in proof))
