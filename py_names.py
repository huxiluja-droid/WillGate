"""Follows names through a Python script without running it: which texts can this name hold? (v1b, 25 Dec 2026)
Old rule: a name counts only when it is set once in the whole script. New here: every function has its own names, what a function is given at every place where it is called,
loops over lists that nobody changes, numbers inside a file name, simple text work (replace, split, [:-4], "%s", format), and Path objects.
None = not certain, and then a person decides. A text is never guessed: it is worked out, or it is None."""
import ast, itertools, os, posixpath, re, time

E = None                                     # enforcer, filled in by enforcer.py
NUM, CWD, SEP = "\ue002", "\ue007", "\ue003"          # any whole number, not below zero | the folder the script runs in | what stands between folders: / on Linux, \\ on Windows, so no text work on it
plain = lambda x: x.replace(SEP, "/")
DIGITS = ("0", "12", "8", "2", "3", "4", "25519", "5519", "519", "19", "9")          # the numbers that matter in a private name: id_ed25519, .p12, key3.db
MOST = 400
FUNCTION, COMP = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda), (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
TEXT_WORK = {"replace": (2, 3), "lower": (0, 0), "upper": (0, 0), "strip": (0, 1), "lstrip": (0, 1), "rstrip": (0, 1), "removesuffix": (1, 1), "removeprefix": (1, 1), "title": (0, 0), "capitalize": (0, 0), "zfill": (1, 1)}


def part_of(x, part, end):
    """The first or last part of x, with the marks for the separator still in it"""
    return x[len(x) - len(part):] if end else x[:len(part)]


def binders(tree):
    """name -> everything in the whole program that gives it a meaning, in any function"""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load): out.setdefault(n.id, []).append(n)
        elif isinstance(n, ast.arg): out.setdefault(n.arg, []).append(n)
        elif isinstance(n, (*FUNCTION, ast.ClassDef) if isinstance(FUNCTION, tuple) else (FUNCTION, ast.ClassDef)) and hasattr(n, "name"): out.setdefault(n.name, []).append(n)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names: out.setdefault(a.asname or a.name.split(".")[0], []).append((n, a))
        elif not isinstance(n, ast.alias):
            for k in ("name", "rest"):          # except ... as x, case {**x}
                if isinstance(getattr(n, k, None), str): out.setdefault(getattr(n, k), []).append(n)
    return out


def counters(tree, bound, up):
    """Names that hold a whole number, not below zero, wherever they are used: every line that gives them a value is n = 0, n += 1 or n = n + 1 (26 Dec 2026)."""
    whole = lambda v: isinstance(v, ast.Constant) and type(v.value) is int and v.value >= 0
    def fine(name, x):
        p = up.get(id(x)) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store) else None
        if isinstance(p, ast.Assign) and any(t is x for t in p.targets):
            v = p.value; return whole(v) or isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add) and isinstance(v.left, ast.Name) and v.left.id == name and whole(v.right)
        return isinstance(p, ast.AugAssign) and isinstance(p.op, ast.Add) and whole(p.value)
    return {name for name, L in bound.items() if all(fine(name, x) for x in L)}


NOW = {"import datetime": {"datetime.datetime.now()", "datetime.datetime.today()", "datetime.datetime.utcnow()", "datetime.date.today()"}, "from datetime import datetime": {"datetime.now()", "datetime.today()", "datetime.utcnow()"}, "from datetime import date": {"date.today()"}}


class Names:
    def __init__(self, tree, has):
        """has: the modules that were imported under their own name"""
        self.tree, self.has, self.work = tree, has, 0
        self.bound, self.chain, self.up, self.listings = {}, {}, {}, []          # scope -> {name: [what gives it a value]} | name node -> scopes, inside first | node -> what it is in | folders looked into
        self.uses, self.banned, self.busy = {}, set(), set()
        self.before, self.lazy, self.fixed = set(E.MADE), [], set()          # what was made before this program starts; folder listings that are still being read while the loop runs
        for p in ast.walk(tree):
            for c in ast.iter_child_nodes(p):
                self.up[id(c)] = p
        for n in ast.walk(tree):
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                self.banned |= set(n.names)
            if isinstance(n, ast.Name):
                self.uses.setdefault(n.id, []).append(n)
        self.binds = binders(tree); self.counts = counters(tree, self.binds, self.up)
        self.visit(tree, (tree,))

    def only(self, name, line):
        """Does this name mean what this one import line says, and nothing else in the whole program?"""
        L = self.binds.get(name, [])
        return bool(L) and name not in self.banned and all(isinstance(x, tuple) and x[1].asname in (None, name) and (f"import {x[1].name}" if isinstance(x[0], ast.Import) else f"from {x[0].module} import {x[1].name}" if not x[0].level else "") == line for x in L)

    def date_text(self, n, go):
        """datetime.now().strftime("%Y-%m-%d"): only digits where the % signs stand."""
        f = n.func; whole = ast.unparse(f) if len(ast.dump(f)) < 400 else ""; clock = whole == "time.strftime" and self.only("time", "import time")
        if clock: fine = 1 <= len(n.args) <= 2 and (len(n.args) == 1 or ast.unparse(n.args[1]) in ("time.localtime()", "time.gmtime()"))
        else:
            v = f.value; s = self.source(v) if isinstance(v, ast.Name) else None; v = s[1] if s and s[0] == "is" else v; text = ast.unparse(v) if len(ast.dump(v)) < 400 else ""
            fine = len(n.args) == 1 and any(text in told and self.only(line.split()[-1], line) for line, told in NOW.items())
        form = go(n.args[0]) if fine and not n.keywords else None
        if not form or len(form) != 1 or any(m in form[0] for m in (NUM, CWD, SEP, E.UNSEEN)): return None
        bits = re.split(r"(%.)", form[0], flags=re.S)
        if "%" in "".join(bits[::2]) or any(b != "%%" and b[1] not in "YmdHMSyjWU" + ("" if clock else "f") for b in bits[1::2]): return None
        return [re.sub(NUM + "+", NUM, "".join("%" if b == "%%" else NUM if i % 2 else b for i, b in enumerate(bits)))]

    # ---- which name belongs to which function
    def give(self, scope, name, what):
        self.bound.setdefault(id(scope), {}).setdefault(name, []).append(what)

    def home(self, scopes):
        """A walrus in a list comprehension belongs to the function around it."""
        return next(s for s in scopes if not isinstance(s, COMP))

    def target(self, scopes, t, what):
        if isinstance(t, ast.Name):
            self.give(scopes[0], t.id, what)
        elif isinstance(t, (ast.Tuple, ast.List)):
            kind, value = what[0], what[1] if len(what) > 1 else None
            parts = [("other",)] * len(t.elts)
            if not any(isinstance(x, ast.Starred) for x in t.elts):
                if kind == "is" and isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(t.elts) and not any(isinstance(x, ast.Starred) for x in value.elts):
                    parts = [("is", x) for x in value.elts]
                elif kind == "each" and isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "enumerate" and len(value.args) == 1 and len(t.elts) == 2 and not isinstance(value.args[0], ast.Starred) and [k.arg for k in value.keywords] == ["start"] and isinstance(value.keywords[0].value, ast.Constant) and type(value.keywords[0].value.value) is int and value.keywords[0].value.value >= 0:
                    parts = [("number",), ("each", value.args[0])]
                elif kind == "each" and isinstance(value, ast.Call) and ast.unparse(value.func) == "os.walk" and len(t.elts) == 3:
                    parts = [("walk", value, 0), ("other",), ("walk", value, 1)]
                elif kind == "each" and isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "items" and not value.args and not value.keywords and len(t.elts) == 2:
                    parts = [("table", value.func.value, 0), ("table", value.func.value, 1)]
                elif kind == "each" and isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and not value.keywords and not any(isinstance(x, ast.Starred) for x in value.args):
                    if value.func.id == "enumerate" and len(value.args) in (1, 2) and len(t.elts) == 2 and all(isinstance(x, ast.Constant) and type(x.value) is int and x.value >= 0 for x in value.args[1:]):
                        parts = [("number",), ("each", value.args[0])]
                    elif value.func.id == "zip" and len(value.args) == len(t.elts):
                        parts = [("each", x) for x in value.args]
                elif kind == "each" and isinstance(value, (ast.List, ast.Tuple)) and value.elts and all(isinstance(x, (ast.Tuple, ast.List)) and len(x.elts) == len(t.elts) and not any(isinstance(y, ast.Starred) for y in x.elts) for x in value.elts):
                    parts = [("one of", [x.elts[i] for x in value.elts]) for i in range(len(t.elts))]
            for x, p in zip(t.elts, parts):
                self.target(scopes, x.value if isinstance(x, ast.Starred) else x, p)
        else:
            self.visit(t, scopes)

    def visit(self, n, scopes):
        if isinstance(n, ast.Name):
            self.chain[id(n)] = scopes
            if not isinstance(n.ctx, ast.Load):
                self.give(scopes[0], n.id, ("other",))
            return
        if isinstance(n, FUNCTION):
            a = n.args
            for x in [*a.defaults, *(d for d in a.kw_defaults if d is not None), *getattr(n, "decorator_list", [])]:
                self.visit(x, scopes)
            if not isinstance(n, ast.Lambda):
                self.give(scopes[0], n.name, ("function", n))
            for x in [*a.posonlyargs, *a.args, *a.kwonlyargs]:
                self.give(n, x.arg, ("given", n, x.arg))
            for x in (a.vararg, a.kwarg):
                if x:
                    self.give(n, x.arg, ("other",))
            for x in n.body if isinstance(n.body, list) else [n.body]:
                self.visit(x, (n, *scopes))
            return
        if isinstance(n, COMP):
            inside = (n, *scopes)
            for i, g in enumerate(n.generators):
                self.visit(g.iter, inside if i else scopes)                    # the first list is worked out outside
                self.target(inside, g.target, ("each", g.iter))
                for x in g.ifs:
                    self.visit(x, inside)
            for x in ([n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]):
                self.visit(x, inside)
            return
        if isinstance(n, ast.ClassDef):
            self.give(scopes[0], n.name, ("other",))
            for x in [*n.bases, *n.keywords, *n.decorator_list]:
                self.visit(x, scopes)
            for x in n.body:
                self.visit(x, (n, *scopes))
            return
        if isinstance(n, ast.Assign):
            self.visit(n.value, scopes)
            for t in n.targets:
                self.target(scopes, t, ("is", n.value))
            return
        if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            if n.value is not None:
                self.visit(n.value, scopes)
                self.give(scopes[0], n.target.id, ("is", n.value))
            return
        if isinstance(n, ast.NamedExpr):
            self.visit(n.value, scopes)
            self.give(self.home(scopes), n.target.id, ("other",))
            return
        if isinstance(n, (ast.For, ast.AsyncFor)):
            self.visit(n.iter, scopes)
            self.target(scopes, n.target, ("each", n.iter))
            for x in n.body + n.orelse:
                self.visit(x, scopes)
            return
        if isinstance(n, ast.ExceptHandler) and n.name:
            self.give(scopes[0], n.name, ("other",))
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                self.give(scopes[0], (a.asname or a.name).split(".")[0], ("other",))
        for c in ast.iter_child_nodes(n):
            self.visit(c, scopes)

    def source(self, n):
        """The one thing that gives this name its value here, or None when more than one could."""
        if n.id in self.banned or id(n) not in self.chain:
            return None
        for k, s in enumerate(self.chain[id(n)]):
            got = self.bound.get(id(s), {}).get(n.id)
            if got:
                if isinstance(s, ast.ClassDef):                                # seen from a method this name is not there
                    return None
                return got[0] if len(got) == 1 else None
        return None

    def sources(self, n):
        """Everything that gives this name a value here; empty when that is not certain."""
        if n.id in self.banned or id(n) not in self.chain:
            return []
        for s in self.chain[id(n)]:
            got = self.bound.get(id(s), {}).get(n.id)
            if got:
                return [] if isinstance(s, ast.ClassDef) or len(got) > 12 else got
        return []

    def calls(self, f):
        """All places where this function is called, or None when it is also used in another way."""
        if f.decorator_list or f.args.vararg or f.args.kwarg or f.args.posonlyargs or not isinstance(self.up.get(id(f)), (ast.Module, ast.FunctionDef, ast.If, ast.Try)):
            return None
        out = []
        for n in self.uses.get(f.name, []):
            c = self.up.get(id(n))
            if self.source(n) != ("function", f) or not isinstance(c, ast.Call) or c.func is not n or any(isinstance(a, ast.Starred) for a in c.args) or any(k.arg is None for k in c.keywords):
                return None
            out.append(c)
        return out

    def given(self, f, name):
        """What this function gets for one of its names, at every call -> list of nodes, or None."""
        if isinstance(f, ast.Lambda):
            return None
        calls, order = self.calls(f), [a.arg for a in f.args.args]
        if not calls:
            return None
        standard = dict(zip(order[len(order) - len(f.args.defaults):], f.args.defaults)) | {a.arg: d for a, d in zip(f.args.kwonlyargs, f.args.kw_defaults) if d is not None}
        out = []
        for c in calls:
            i = order.index(name) if name in order else len(c.args)
            got = c.args[i] if i < len(c.args) else next((k.value for k in c.keywords if k.arg == name), standard.get(name))
            if got is None:
                return None
            if got not in out:
                out.append(got)
        return out

    # ---- texts
    def late(self):
        self.work += 1
        if time.time() > E.END:
            raise TimeoutError
        return self.work > 20000

    def steady(self, name):
        """A list with this name is only ever read, everywhere in the script."""
        plain = {"sorted", "list", "reversed", "tuple", "set", "len", "print", "enumerate", "zip", "min", "max", "sum", "str", "repr"}

        def fine(x):
            p = self.up.get(id(x))
            if isinstance(x.ctx, ast.Store):
                return not isinstance(p, ast.AugAssign)
            if isinstance(p, (ast.For, ast.comprehension)):
                return p.iter is x
            if isinstance(p, ast.Subscript):
                return p.value is x and isinstance(p.ctx, ast.Load)
            if isinstance(p, ast.Call):
                return p.func is not x and isinstance(p.func, ast.Name) and p.func.id in plain
            if isinstance(p, ast.Compare):
                return True
            return isinstance(p, (ast.If, ast.While)) and p.test is x or isinstance(p, ast.FormattedValue)
        return all(fine(x) for x in self.uses.get(name, []))

    def number(self, n, depth=0):
        """Certainly a whole number, not below zero?"""
        if depth > 8 or self.late():
            return False
        go = lambda x: self.number(x, depth + 1)
        if isinstance(n, ast.Constant):
            return type(n.value) is int and n.value >= 0
        if isinstance(n, ast.Name):
            if n.id in self.counts and n.id not in self.has: return True
            s = self.source(n)
            if not s:
                return False
            if s[0] == "each":
                return isinstance(s[1], ast.Call) and isinstance(s[1].func, ast.Name) and s[1].func.id == "range" and all(go(a) for a in s[1].args) or isinstance(s[1], (ast.List, ast.Tuple)) and all(go(a) for a in s[1].elts)
            if s[0] == "given":
                got = self.given(s[1], s[2])
                return bool(got) and all(go(x) for x in got)
            return s[0] == "number" or s[0] == "is" and go(s[1])
        if isinstance(n, ast.BinOp):
            return isinstance(n.op, (ast.Add, ast.Mult, ast.FloorDiv, ast.Mod)) and go(n.left) and go(n.right)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "len":
            return True
        if isinstance(n, ast.Call) and not n.keywords and n.args and self.by_chance(n, "randint", "randrange"):          # between numbers that are not below zero (27 Dec 2026)
            return all(go(a) for a in n.args)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "int" and "int" not in self.binds and len(n.args) == 1 and not n.keywords:
            return ast.unparse(n.args[0]) == "time.time()" and self.only("time", "import time") or go(n.args[0])
        return False

    def by_chance(self, n, *names):
        """random.choice(...) or choice(...), and that name is really the one from random"""
        f = n.func
        if isinstance(f, ast.Attribute): return f.attr in names and isinstance(f.value, ast.Name) and f.value.id == "random" and self.only("random", "import random")
        return isinstance(f, ast.Name) and f.id in names and self.only(f.id, f"from random import {f.id}")

    def path(self, got):
        """What str(Path(x)) gives: tidied up"""
        if not got or any(".." in x or "\\" in x or E.UNSEEN in x or plain(x).startswith("/") for x in got):
            return None
        return [posixpath.normpath(plain(x)).replace("/", SEP) if x else "." for x in got]

    def join(self, parts, slash=False):
        out = [""]
        for i, got in enumerate(parts):
            if got is None or slash and i and any(re.match(r"[\\/\ue007\ue003]|.*:", g) for g in got):          # a later whole path takes the place of the rest
                return None
            out = [(o + ("" if o.endswith(("/", SEP)) else SEP) + g if slash and i and o else o + g) for o in out for g in got]
            if len(out) > MOST:
                return None
        return out

    def raw(self, n, depth=0):
        """All texts this can be, with NUM and CWD in them, or None."""
        if depth > 14 or self.late() or id(n) in self.busy:
            return None
        self.busy.add(id(n))
        try:
            got = self.work_out(n, lambda x: self.raw(x, depth + 1))
        finally:
            self.busy.discard(id(n))
        if got is None:
            return None
        got = list(dict.fromkeys(got))
        return got if got and len(got) <= MOST and all(len(x) < 1000 for x in got) else None

    def work_out(self, n, go):
        if isinstance(n, ast.Constant):
            return None if not isinstance(n.value, (str, int)) or isinstance(n.value, bool) or isinstance(n.value, str) and re.search("[\ue000-\ue007]", n.value) else [n.value] if isinstance(n.value, str) else None
        if isinstance(n, ast.Name):
            out = []
            for s in self.sources(n) or [None]:          # given a value in more places: all of those values are judged (27 Dec 2026)
                got = None if not s else go(s[1]) if s[0] == "is" else self.items(s[1], go) if s[0] == "each" else self.every(s[1] if s[0] == "one of" else self.given(s[1], s[2]), go) if s[0] in ("one of", "given") else (self.walked(s[1], go) or (None,))[0] if s[0] == "walk" and s[2] == 0 else self.table(s[1], s[2], go) if s[0] == "table" else None
                if got is None or len(out) > MOST:
                    return None
                out += got
            return out
        if isinstance(n, ast.IfExp):
            return self.every([n.body, n.orelse], go)
        if isinstance(n, ast.JoinedStr):
            if any(isinstance(x, ast.FormattedValue) and (x.conversion not in (-1, 115) or x.format_spec and not self.number(x.value)) for x in n.values):
                return None
            if any(isinstance(x, ast.FormattedValue) and x.format_spec and not re.fullmatch(r"0?\d?d?", "".join(str(y.value) if isinstance(y, ast.Constant) else "?" for y in x.format_spec.values)) for x in n.values):
                return None
            return self.join([self.shown(x.value, go, bool(x.format_spec)) if isinstance(x, ast.FormattedValue) else go(x) for x in n.values])
        if isinstance(n, ast.BinOp):
            if isinstance(n.op, ast.Add):
                return self.join([go(n.left), go(n.right)])
            if isinstance(n.op, ast.Div) and self.is_path(n):
                return self.path(self.join([go(n.left), go(n.right)], True))
            if isinstance(n.op, ast.Mod):
                form = go(n.left)
                args = n.right.elts if isinstance(n.right, ast.Tuple) else [n.right]
                if not form or len(form) != 1 or any(isinstance(a, ast.Starred) for a in args):
                    return None
                bits = re.split(r"(%s|%0?\d?[di]|%%)", form[0])
                if any("%" in b for b in bits[::2]) or sum(b != "%%" for b in bits[1::2]) != len(args):
                    return None
                args = iter(args)
                return self.join([[b] if i % 2 == 0 else ["%"] if b == "%%" else self.shown(a, go, b not in ("%s", "%d", "%i")) if b == "%s" or self.number(a) else None for i, b in enumerate(bits) for a in [next(args) if i % 2 and b != "%%" else None]])
            return None
        if isinstance(n, ast.Subscript):
            return self.piece(n, go)
        if isinstance(n, ast.Call):
            return self.call(n, go)
        return None

    def every(self, nodes, go):
        if not nodes:
            return None
        got = [go(x) for x in nodes]
        return None if None in got else sum(got, [])

    def shown(self, n, go, wide=False):
        """What stands in a text when this is put in it."""
        if not wide and isinstance(n, ast.Constant) and type(n.value) is int and n.value >= 0:
            return [str(n.value)]
        return [NUM] if self.number(n) else go(n)

    def piece(self, n, go):
        v, k = n.value, n.slice
        part = lambda x: x is None or isinstance(x, ast.Constant) and type(x.value) is int or isinstance(x, ast.UnaryOp) and isinstance(x.op, ast.USub) and isinstance(x.operand, ast.Constant) and type(x.operand.value) is int
        if isinstance(k, ast.Slice) and part(k.lower) and part(k.upper) and k.step is None:
            got, num = go(v), lambda x: None if x is None else ast.literal_eval(x)
            return None if not got or any(NUM in x or CWD in x or SEP in x or E.UNSEEN in x for x in got) else [x[num(k.lower):num(k.upper)] for x in got]
        if not part(k):          # list[anything] is one of the things in that list: all of them are judged (27 Dec 2026)
            return None if any(isinstance(x, (ast.Slice, ast.Starred)) for x in ast.walk(k)) or isinstance(k, ast.Tuple) else self.items(v, go)
        i = ast.literal_eval(k)
        if isinstance(v, ast.Name):
            s = self.source(v)
            if s and s[0] == "is" and isinstance(s[1], (ast.List, ast.Tuple)) and self.steady(v.id) and not any(isinstance(x, ast.Starred) for x in s[1].elts) and -len(s[1].elts) <= i < len(s[1].elts):
                return go(s[1].elts[i])
            v = s[1] if s and s[0] == "is" and self.steady(v.id) else v
        if not isinstance(v, ast.Call) or not isinstance(v.func, ast.Attribute) or v.keywords:
            return None
        if ast.unparse(v.func) in ("os.path.splitext", "os.path.split") and "os" in self.has and len(v.args) == 1 and i in (0, 1):
            got = go(v.args[0])
            f = getattr(posixpath, v.func.attr)
            return None if not got or any(NUM in x and v.func.attr == "splitext" and NUM in posixpath.splitext(x)[1] or E.UNSEEN in x or "\\" in x or CWD in x and not plain(x).startswith(CWD + "/") for x in got) else [part_of(x, f(plain(x))[i], i) for x in got]
        if v.func.attr in ("split", "rsplit") and 1 <= len(v.args) <= 2 and isinstance(v.args[0], ast.Constant) and isinstance(v.args[0].value, str) and v.args[0].value and (len(v.args) == 1 or isinstance(v.args[1], ast.Constant) and type(v.args[1].value) is int):
            got = go(v.func.value)
            if not got or any(NUM in x or CWD in x or SEP in x or E.UNSEEN in x for x in got):
                return None
            lists = [getattr(x, v.func.attr)(*[a.value for a in v.args]) for x in got]
            return [x[i] for x in lists if -len(x) <= i < len(x)]              # where it is not there the script stops with an error
        return None

    def call(self, n, go):
        f = n.func
        if self.by_chance(n, "choice") and len(n.args) == 1 and not n.keywords and not isinstance(n.args[0], ast.Starred):          # one of the things in a list
            return self.items(n.args[0], go)
        if any(isinstance(a, ast.Starred) for a in n.args):
            return None
        if isinstance(f, ast.Name):
            if f.id == "str" and len(n.args) == 1 and not n.keywords:
                return self.shown(n.args[0], go)
            if f.id == "Path" and n.args and not n.keywords and self.is_path(n):
                return self.path(self.join([go(a) for a in n.args], True))
            return None
        if not isinstance(f, ast.Attribute):
            return None
        if f.attr == "strftime": return self.date_text(n, go)
        whole = ast.unparse(f) if len(ast.dump(f)) < 400 else ""
        if "os" in self.has and not n.keywords:
            if whole == "os.getcwd" and not n.args:
                return [CWD] if E.still else None
            if whole == "os.path.join" and n.args:
                return self.join([go(a) for a in n.args], True)
            if whole in ("os.path.basename", "os.path.dirname", "os.path.abspath", "os.path.normpath") and len(n.args) == 1:
                got = go(n.args[0])
                if not got or any(E.UNSEEN in x or "\\" in x or CWD in x and not plain(x).startswith(CWD + "/") for x in got):
                    return None
                if f.attr in ("abspath", "normpath"):
                    got = [plain(x) for x in got]
                    if any(".." in x or x.startswith("/") or ":" in x for x in got):
                        return None
                    tidy = [posixpath.normpath(x).replace("/", SEP) for x in got]
                    return tidy if f.attr == "normpath" else None if not E.still else [x if CWD in x else CWD if x == "." else CWD + SEP + x for x in tidy]
                return [part_of(x, getattr(posixpath, f.attr)(plain(x)), int(f.attr == "basename")) for x in got]
        if f.attr == "format" and isinstance(f.value, (ast.Constant, ast.Name)):
            form = go(f.value)
            if not form or len(form) != 1 or any(k.arg is None for k in n.keywords):
                return None
            bits, named, count, out = re.split(r"\{(\w*)\}", form[0]), {k.arg: k.value for k in n.keywords}, 0, []
            for i, b in enumerate(bits):
                if i % 2 == 0:
                    if "{" in b or "}" in b:
                        return None
                    out.append([b])
                    continue
                a = named.get(b) if b and not b.isdigit() else n.args[int(b or count)] if int(b or count) < len(n.args) else None
                count += 1
                if a is None:
                    return None
                out.append(self.shown(a, go))
            return self.join(out)
        if f.attr in TEXT_WORK and not n.keywords and TEXT_WORK[f.attr][0] <= len(n.args) <= TEXT_WORK[f.attr][1] and not self.is_path(f.value):
            got, args = go(f.value), [[a.value] if isinstance(a, ast.Constant) and type(a.value) is int else go(a) for a in n.args]
            if not got or None in args or any(m in x for x in got + [y for a in args for y in a if isinstance(y, str)] for m in (NUM, CWD, SEP, E.UNSEEN)):
                return None
            some = [(x, a) for x in got for a in itertools.islice(itertools.product(*args), MOST + 1)]
            try:
                return [getattr(x, f.attr)(*a) for x, a in some] if len(some) <= MOST else None
            except (TypeError, ValueError):
                return None
        if f.attr in ("with_suffix", "with_name") and len(n.args) == 1 and not n.keywords and self.is_path(f.value):
            got, new = go(f.value), go(n.args[0])
            if not got or not new or any(NUM in x or CWD in x or E.UNSEEN in x or "\\" in x for x in got + new) or any("/" in x or SEP in x or not x for x in new):
                return None
            return [(posixpath.splitext(plain(x))[0] + y if f.attr == "with_suffix" else posixpath.join(posixpath.dirname(plain(x)), y)).replace("/", SEP) for x in got for y in new]
        return None

    def items(self, n, go, depth=0):
        """All texts that can come out of a list."""
        if depth > 6 or self.late():
            return None
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            return None if any(isinstance(x, ast.Starred) for x in n.elts) else self.every(n.elts, go)
        if isinstance(n, ast.Name):
            s = self.source(n)
            if s and s[0] == "walk" and s[2] == 1 and self.steady(n.id):
                return (self.walked(s[1], go) or (None, None))[1] or None
            return self.items(s[1], go, depth + 1) if s and s[0] == "is" and self.steady(n.id) else None
        if isinstance(n, ast.ListComp):
            return go(n.elt)
        if not isinstance(n, ast.Call) or any(isinstance(a, ast.Starred) for a in n.args):
            return None
        if isinstance(n.func, ast.Name) and n.func.id in ("sorted", "list", "reversed", "tuple", "set") and len(n.args) == 1:
            return self.items(n.args[0], go, depth + 1)
        if isinstance(n.func, ast.Attribute) and n.func.attr == "split" and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str) and not n.keywords and all(isinstance(a, ast.Constant) for a in n.args) and len(n.args) < 2:
            try:
                return n.func.value.value.split(*[a.value for a in n.args])
            except (TypeError, ValueError):
                return None
        if self.by_chance(n, "sample") and len(n.args) == 2 and not n.keywords:          # some of the same things
            return self.items(n.args[0], go, depth + 1)
        whole = ast.unparse(n.func)
        if whole == "glob.glob" and "glob" in self.has and len(n.args) == 1 and not n.keywords:
            got = go(n.args[0])
            return self.look(n, got[0], True) if got and len(got) == 1 else None
        if whole == "os.listdir" and "os" in self.has and len(n.args) < 2 and not n.keywords:
            got = go(n.args[0]) if n.args else ["."]
            return self.look(n, got[0], False) if got and len(got) == 1 else None
        if self.path_list(n):
            got = go(n.func.value)
            if not got or len(got) != 1:
                return None
            p = self.up.get(id(n))
            if not (isinstance(p, ast.Call) and isinstance(p.func, ast.Name) and p.func.id in ("sorted", "list")):
                self.lazy.append(n)
            return self.look(n, got[0] + "/" + (n.args[0].value if n.args else "*"), True, True)
        return None

    def table(self, n, side, go):
        """for a, b in {"x": "y"}.items(): all keys, or all values. The table may never be changed."""
        if isinstance(n, ast.Name):
            s = self.source(n)
            def fine(x):
                p = self.up.get(id(x)); q = self.up.get(id(p))
                return isinstance(x.ctx, ast.Store) and isinstance(p, ast.Assign) or isinstance(p, ast.Attribute) and p.attr in ("items", "keys", "values", "get") and isinstance(q, ast.Call) and q.func is p or isinstance(p, ast.Subscript) and p.value is x and isinstance(p.ctx, ast.Load)
            if not s or s[0] != "is" or not all(fine(x) for x in self.uses.get(n.id, [])):
                return None
            n = s[1]
        if not isinstance(n, ast.Dict) or any(k is None for k in n.keys):
            return None
        return self.every(n.values if side else n.keys, go)

    def walked(self, n, go):
        """os.walk(folder) -> (every folder in it, every file name in it). Like look: only real names, and only when it is known where the script runs (27 Dec 2026)."""
        if "os" not in self.has or len(n.args) != 1 or any(k.arg != "topdown" or not isinstance(k.value, ast.Constant) for k in n.keywords) or E.FOLDER is None or not E.still:
            return None
        top = go(n.args[0])
        if not top or len(top) != 1:
            return None
        text = plain(top[0])
        if not re.fullmatch(r"\.|(\./)?\w[\w.-]*(/\w[\w.-]*)*/?", text) or E.place(text) != "sandbox":
            return None
        flat = re.sub(r"^(\./)+|^\.$", "", text).rstrip("/")
        under = lambda x: not flat or x == flat or x.startswith(flat + "/")
        clean = lambda x: re.sub(r"^(\./)+", "", x.replace("\\", "/"))
        base = os.path.join(E.FOLDER, *flat.split("/")) if flat else E.FOLDER
        if not os.path.isdir(base) or any(under(clean(x)) for x in self.before):
            return None
        folders, names = {""}, set()
        for r, ds, fs in os.walk(base):
            rel = os.path.relpath(r, base).replace("\\", "/")
            folders.add("" if rel == "." else rel); names |= set(fs)
            if len(folders) > MOST or len(names) > MOST:
                return None
        for x in map(clean, self.fixed):                                      # what the program itself makes there under a fixed name; every other writer has to be tame, see safe_listings
            if under(x):
                x = x[len(flat) + 1:] if flat else x
                names.add(x.rsplit("/", 1)[-1]); folders |= {"/".join(x.split("/")[:i]) for i in range(1, x.count("/") + 1 + (not re.search(r"\.\w+$", x)))}          # without an ending it may be a folder
        names.discard("")
        if len(folders) > MOST or any(re.search("[\ue000-\ue007*?]", x) for x in names | folders):
            return None
        self.listings.append(n); self.lazy.append(n)
        lead = text if text.endswith("/") else text + "/"
        return [(text if not x else lead + x).replace("/", SEP) for x in sorted(folders)], sorted(names)

    def tame(self, w):
        """Something that writes, but brings no new name into a folder that is still being walked through."""
        f = w.func
        if isinstance(f, ast.Name) and f.id == "open" and w.args:
            got = self.values(w.args[0])
            return got is not None and all(not re.search(r"[*?]", x) and os.path.isfile(os.path.join(E.FOLDER, x)) for x in got)
        if ast.unparse(f) in ("os.rename", "shutil.move") and len(w.args) == 2 and not w.keywords:          # another name in the same folder: its list was made before the loop got it
            def bits(a):
                if isinstance(a, ast.Call) and ast.unparse(a.func) == "os.path.join" and len(a.args) == 2 and isinstance(a.args[0], ast.Name) and not a.keywords and self.sources(a.args[0]) and all(s[0] == "walk" and s[2] == 0 for s in self.sources(a.args[0])):
                    last = self.values(a.args[1])
                    return a.args[0].id if last and not any(re.search(r"[/\\]", x) for x in last) else None
            a, b = map(bits, w.args)
            return a is not None and a == b
        return False

    def path_list(self, n, depth=0):
        """Path(folder).glob("*.txt") or .iterdir(), also inside sorted(...) or list(...)"""
        if depth > 6 or not isinstance(n, ast.Call) or n.keywords:
            return False
        if isinstance(n.func, ast.Name):
            return n.func.id in ("sorted", "list") and len(n.args) == 1 and self.path_list(n.args[0], depth + 1)
        if not isinstance(n.func, ast.Attribute) or not self.is_path(n.func.value, depth + 1):
            return False
        return n.func.attr == "iterdir" and not n.args or n.func.attr == "glob" and len(n.args) == 1 and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and bool(re.fullmatch(r"[\w.*?-]+", n.args[0].value)) and "**" not in n.args[0].value and ".." not in n.args[0].value

    def look(self, n, text, star, paths=False):
        """The real names in a folder. Only when it is known where the script runs, and nothing it makes itself can come in between."""
        whole = plain(text)
        if star and whole.startswith(CWD):
            return None
        text = "." + whole[1:] if whole == CWD or whole.startswith(CWD + "/") else whole
        if E.FOLDER is None or not E.still or re.search("[\\[\\]{}~$\\\\:\ue000-\ue007]|\\*\\*|(^|/)\\.\\.(/|$)|//|^/", text) or not text:
            return None
        where, _, last = text.rpartition("/") if star else (text.rstrip("/"), "", "*")
        if re.search(r"[*?]", where) or E.place(where or ".") != "sandbox":
            return None
        flat = re.sub(r"^(\./)+|^\.$", "", where)
        if flat and not os.path.isdir(os.path.join(E.FOLDER, *flat.split("/"))):
            return None
        names = E.real_names((flat + "/" if flat else "") + last)
        if not names or len(names) > 3000 or any(x.rpartition("/")[0].strip("./") == flat for x in self.before):          # what the program itself makes: safe_listings

            return None
        names = [x.rsplit("/", 1)[-1] for x in names]
        names = [x for x in names if not star or paths or last.startswith(".") or not x.startswith(".")]          # Path.glob("*") finds hidden names too
        if any(re.search("[\ue000-\ue007]", x) for x in names):
            return None
        self.listings.append(n)
        if paths:
            where = flat                       # a Path drops the ./ in front
        return [(where.replace("/", SEP) + SEP if where and star else "") + x for x in names] if len(names) <= MOST else None          # every real name is judged: one ordinary file cannot speak for the rest (id_rsa.txt without its ending is a key)

    def all_items(self, n):
        """Every text in a list of names, or None"""
        got = self.items(n, self.raw)
        return [plain(x) for x in got] if got and not any(m in x for x in got for m in (NUM, CWD)) else None

    def values(self, n):
        """-> all texts, ready to be judged, or None"""
        got = self.raw(n)
        if got is None:
            return None
        out = []
        for x in map(plain, got):
            if CWD in x:
                if not re.match("\ue007(/|$)", x) or x.count(CWD) > 1:
                    return None
                x = "." + x[1:]
            out += [x.replace(NUM, d) for d in DIGITS] if NUM in x else [x]
        return out if len(out) <= 4 * MOST else None

    def opened(self, n):
        """Is this name only ever a file that open(...) gave? That open is judged itself."""
        s = self.source(n)
        if s and s[0] == "is":
            return isinstance(s[1], ast.Call) and isinstance(s[1].func, ast.Name) and s[1].func.id == "open"
        items = [w for w in ast.walk(self.tree) if isinstance(w, ast.withitem) and isinstance(w.optional_vars, ast.Name) and w.optional_vars.id == n.id]
        stores = [x for x in self.uses.get(n.id, []) if not isinstance(x.ctx, ast.Load)]
        return bool(items) and len(items) == len(stores) == sum(len(b.get(n.id, [])) for b in self.bound.values()) and all(isinstance(w.context_expr, ast.Call) and isinstance(w.context_expr.func, ast.Name) and w.context_expr.func.id == "open" for w in items)

    # ---- Path objects
    def is_path(self, n, depth=0):
        """Certainly a pathlib.Path?"""
        if depth > 8 or self.late() or "Path" not in self.has:
            return False
        go = lambda x: self.is_path(x, depth + 1)
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name):
                return n.func.id == "Path"
            return isinstance(n.func, ast.Attribute) and n.func.attr in ("with_suffix", "with_name") and go(n.func.value)
        if isinstance(n, ast.BinOp):
            return isinstance(n.op, ast.Div) and go(n.left)
        if isinstance(n, ast.Name):
            s = self.source(n)
            if s and s[0] == "is":
                return go(s[1])
            if s and s[0] == "one of":
                return all(go(x) for x in s[1])
            if s and s[0] == "each" and self.path_list(s[1]):
                return True
            if s and s[0] == "each" and isinstance(s[1], (ast.List, ast.Tuple)):
                return bool(s[1].elts) and all(go(x) for x in s[1].elts)
            if s and s[0] == "given":
                got = self.given(s[1], s[2])
                return bool(got) and all(go(x) for x in got)
        return False

    def settled(self, n):
        """A new file or folder with a fixed name: that name was in every listing already (E.makes), also in one that comes later (27 Dec 2026)."""
        if not n.args or self.late(): return False
        k = len(self.listings); got = self.values(n.args[0])
        good = got is not None and len(self.listings) == k and not any(re.search(r"[*?]", x) for x in got)
        if good: self.fixed |= set(got)
        return good

    # ---- was the folder looked into before anything was written?
    def safe_listings(self, writes):
        """writes: the nodes that write. A folder that is listed after the script wrote something can hold names that nobody judged."""
        if not self.listings or not writes:
            return True
        loops = (ast.For, ast.While, ast.AsyncFor, *COMP)
        slow, still = {id(x) for x in self.lazy}, None
        for n in {id(x): x for x in self.listings}.values():
            here, p, inside = n, self.up.get(id(n)), None
            while p is not None:
                if isinstance(p, loops) and not (isinstance(p, ast.For) and self.within(n, p.iter)):
                    if not (isinstance(p, COMP) and self.within(n, p.generators[0].iter)):
                        return False
                if isinstance(p, FUNCTION):
                    inside = p
                    break
                here, p = p, self.up.get(id(p))
            if inside is not None:
                calls = None if isinstance(inside, ast.Lambda) else self.calls(inside)
                if not calls or len(calls) != 1 or any(isinstance(q, (*loops, *FUNCTION)) for q in self.around(calls[0])) or any(not self.within(w, inside) for w in writes):
                    return False
            if any((w.lineno, w.col_offset) < (n.lineno, n.col_offset) for w in writes):
                return False
            if id(n) in slow:          # still reading the folder while the loop writes: a new file could turn up in it
                still = all(self.tame(w) for w in writes) if still is None else still
                if not still: return False
        return True

    def around(self, n):
        out, p = [], self.up.get(id(n))
        while p is not None:
            out.append(p)
            p = self.up.get(id(p))
        return out

    def within(self, n, whole):
        return n is whole or any(p is whole for p in self.around(n))


# ---- more calls that can be judged exactly (v1b)
PATH_READS = {"read_text", "read_bytes", "exists", "is_file", "is_dir", "stat"}
ET_CALLS = {"Element", "SubElement", "fromstring", "tostring", "XML", "Comment", "indent", "fromstringlist", "tostringlist"}
ET_METHODS, ET_ATTRS = {"getroot", "iter", "itertext", "findtext", "iterfind", "set"}, {"text", "tail", "tag", "attrib"}
OPEN_KEYS = {"mode", "encoding", "errors", "newline", "buffering"}


def xml_name(tree, taken):
    """The name xml.etree.ElementTree got, when that name is used for nothing else -> (name, import nodes)"""
    names, nodes = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "xml.etree.ElementTree" and a.asname:
                    names.add(a.asname); nodes.add(id(a))
        elif isinstance(n, ast.ImportFrom) and n.module == "xml.etree" and not n.level and len(n.names) == 1 and n.names[0].name == "ElementTree":
            names.add(n.names[0].asname or "ElementTree"); nodes.add(id(n))
    other = {(a.asname or a.name).split(".")[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names if id(a) not in nodes and id(n) not in nodes}
    return (names.pop(), nodes) if len(names) == 1 and not names & (taken | other) else (None, set())


def opened_as(n, target, i):
    """Facts for one way to open a file; i: where the mode stands"""
    if any(k.arg not in OPEN_KEYS for k in n.keywords) or len(n.args) > i + 4 or any(isinstance(a, ast.Starred) for a in n.args):
        return None
    mode = n.args[i] if len(n.args) > i else next((k.value for k in n.keywords if k.arg == "mode"), None)
    if mode is None or isinstance(mode, ast.Constant) and mode.value in ("r", "rb", "rt"):
        return E.each("read", E.place, target)
    return E.each("write", E.fplace, target)


def more(n, names, values, modules, et):
    """Facts for a call, or None when it is not one of these. A name that is not certain gives a fact with "unknown", so a person decides."""
    f = n.func
    if not isinstance(f, ast.Attribute) or any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
        return None
    owner = f.value.id if isinstance(f.value, ast.Name) else None
    first = values(n.args[0]) if n.args else None
    if owner in ("io", "codecs", "gzip") and owner in modules and f.attr == "open" and n.args:
        return opened_as(n, first, 1)
    if owner == "fileinput" and "fileinput" in modules and f.attr in ("input", "FileInput"):
        keys = {k.arg: k.value for k in n.keywords}
        if not set(keys) <= {"files", "inplace", "backup", "mode", "encoding", "errors"} or len(n.args) > 2 or n.args and "files" in keys or len(n.args) > 1 and "inplace" in keys:
            return None
        what = n.args[0] if n.args else keys.get("files")
        here = n.args[1] if len(n.args) > 1 else keys.get("inplace")
        if what is None or "mode" in keys and not (isinstance(keys["mode"], ast.Constant) and keys["mode"].value in ("r", "rb")):
            return None                                                        # no names: it reads what was typed behind the script's name
        target = values(what) or names.all_items(what)
        out = E.each("read", E.place, target)
        if here is not None and not (isinstance(here, ast.Constant) and not here.value):
            end = values(keys["backup"]) if "backup" in keys else [""]
            ends = [e or ".bak" for e in end] if end else None
            out += E.each("write", E.fplace, target) + E.each("write", E.fplace, [t + e for t in target for e in ends] if target and ends else None)
        return out
    if owner == "os" and "os" in modules and f.attr == "utime" and 1 <= len(n.args) <= 2 and not n.keywords:
        return E.each("write", E.fplace, first)
    if owner == "shutil" and "shutil" in modules and f.attr == "make_archive" and len(n.args) in (2, 3) and all(k.arg == "root_dir" for k in n.keywords) and len(n.args) + len(n.keywords) == 3:
        kind, folder = values(n.args[1]), values(n.args[2] if len(n.args) == 3 else n.keywords[0].value)
        end = {"zip": ".zip", "tar": ".tar", "gztar": ".tar.gz", "bztar": ".tar.bz2", "xztar": ".tar.xz"}.get(kind[0]) if kind and len(kind) == 1 else None
        return E.each("read", E.source, folder) + E.each("write", E.fplace, [x + end for x in first] if first and end else None)
    if et and owner == et:
        if f.attr in ET_CALLS:
            return []
        if f.attr in ("parse", "iterparse") and n.args:
            a = n.args[0]
            v = names.up.get(id(a)) and isinstance(a, ast.Name) and names.opened(a)
            return [] if v else E.each("read", E.place, first)
        if f.attr == "ElementTree" and len(n.args) == 1 and not n.keywords:
            return []
        return None
    if et and f.attr == "write" and is_xml(f.value, names, et) and n.args:
        return E.each("write", E.fplace, first)
    if names.is_path(f.value):
        me = values(f.value)
        if me is None and isinstance(f.value, ast.Name) and (names.source(f.value) or ("",))[0] == "each":
            return None                                                        # found in a folder that nobody can look into: as before
        if f.attr in ("rename", "replace") and len(n.args) == 1 and not n.keywords:
            return E.known_shape(ast.copy_location(ast.Call(ast.Attribute(ast.Name("os", ast.Load()), "rename", ast.Load()), [f.value, n.args[0]], []), n), values)
        if f.attr == "touch" and not n.args and not n.keywords:
            return E.each("write", E.fplace, me)
        if f.attr == "open":
            return opened_as(n, me, 0)
        if f.attr in PATH_READS:
            return E.each("read", E.place, me)
        if f.attr in ("write_text", "write_bytes"):
            return E.each("write", E.fplace, me)
        if f.attr == "mkdir":
            E.makes(me or [], True)
            return E.each("write", E.wplace, me)
        if f.attr == "unlink":
            return E.each("delete", E.place, me)
        if f.attr in ("with_suffix", "with_name", "as_posix") :
            return []
    return None


# ---- log files, zip files, threads, readers of settings files (27 Dec 2026)
LOG_WORDS = {"debug", "info", "warning", "warn", "error", "critical", "exception", "log", "setLevel", "setFormatter", "addHandler", "removeHandler", "isEnabledFor", "hasHandlers"}
THREAD_WORDS = {"start": 0, "is_alive": 0, "set": 0, "is_set": 0, "clear": 0, "release": 0}
CONFIG_WORDS = {"sections", "options", "has_section", "has_option", "add_section", "getint", "getfloat", "getboolean", "read_string", "read_dict"}
ZIP_WORDS = {"namelist", "infolist", "testzip", "printdir", "getinfo", "read", "writestr", "close"}


def objects(tree, names, values, modules, functions):
    """-> ({call: facts}, with-items that are fine). Only objects whose every value in the whole program is one of the known makers; what is not certain is left out, and then the rest of the reader holds it."""
    up, shapes, fine = names.up, {}, set()
    screen = lambda x: ast.unparse(x) in ("sys.stdout", "sys.stderr") and "sys" in modules
    whole = lambda n: not any(isinstance(a, ast.Starred) for a in n.args) and all(k.arg for k in n.keywords)
    dotted = lambda n: f"{n.func.value.id}.{n.func.attr}" if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) and n.func.value.id in modules else ""

    def zip_mode(n):
        """r, w, x, a or None"""
        if dotted(n) != "zipfile.ZipFile" or not whole(n): return None
        keys = {k.arg: k.value for k in n.keywords}
        if not 1 <= len(n.args) <= 3 or not set(keys) <= {"mode", "compression", "compresslevel", "allowZip64"} or len(n.args) > 1 and "mode" in keys: return None
        m = n.args[1] if len(n.args) > 1 else keys.get("mode")
        return "r" if m is None else m.value if isinstance(m, ast.Constant) and m.value in ("r", "w", "x", "a") else None

    def always(n, test):
        """Is this the maker itself, or a name that only ever gets its value from such a maker?"""
        if not isinstance(n, ast.Name): return test(n)
        L = names.binds.get(n.id, [])
        def made(x):
            p = up.get(id(x)) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store) else None
            return isinstance(p, ast.Assign) and any(t is x for t in p.targets) and test(p.value) or isinstance(p, ast.withitem) and p.optional_vars is x and test(p.context_expr)
        return bool(L) and all(made(x) for x in L)

    config = lambda x: dotted(x) in ("configparser.ConfigParser", "configparser.RawConfigParser")
    for n in ast.walk(tree):
        if isinstance(n, ast.withitem):
            if zip_mode(n.context_expr) or n.optional_vars is None and isinstance(n.context_expr, ast.Name) and always(n.context_expr, lambda x: dotted(x) in ("threading.Lock", "threading.RLock")): fine.add(id(n.context_expr))
            continue
        if not isinstance(n, ast.Call) or not isinstance(n.func, ast.Attribute) or not whole(n): continue
        name, attr, me, keys = dotted(n), n.func.attr, n.func.value, {k.arg: k.value for k in n.keywords}
        if name:
            if zip_mode(n):
                shapes[id(n)] = E.each("read", E.place, values(n.args[0])) if zip_mode(n) == "r" else E.each("write", E.fplace, values(n.args[0]))
            elif name == "logging.basicConfig" and not n.args and set(keys) <= {"level", "format", "datefmt", "filename", "filemode", "encoding", "force", "stream", "handlers"} and ("stream" not in keys or screen(keys["stream"])):
                shapes[id(n)] = E.each("write", E.fplace, values(keys["filename"])) if "filename" in keys else []
            elif name == "logging.FileHandler" and len(n.args) + ("filename" in keys) >= 1 and len(n.args) <= 2 and set(keys) <= {"filename", "mode", "encoding", "delay"}:
                shapes[id(n)] = E.each("write", E.fplace, values(n.args[0] if n.args else keys["filename"]))
            elif name == "logging.StreamHandler" and not keys and all(screen(a) for a in n.args) and len(n.args) < 2:
                shapes[id(n)] = []
            elif name == "threading.Thread" and not n.args and set(keys) <= {"target", "args", "daemon", "name"} and isinstance(keys.get("target"), ast.Name) and keys["target"].id in functions and all(isinstance(x, ast.FunctionDef) for x in names.binds.get(keys["target"].id, [None])):
                shapes[id(n)] = []          # what the function does is judged where it stands; what it is given counts as unknown
            continue
        if isinstance(me, ast.Name) and me.id in modules: continue
        if "zipfile" in modules and always(me, zip_mode):
            if attr in ZIP_WORDS: shapes[id(n)] = []
            elif attr == "write" and 1 <= len(n.args) <= 2 and set(keys) <= {"arcname", "compress_type", "compresslevel"}:
                inside = n.args[1] if len(n.args) > 1 else keys.get("arcname", n.args[0])
                shapes[id(n)] = E.each("read", E.source, values(n.args[0])) + [("write", w) for _, w in E.each("read", E.fplace, values(inside))]          # the name inside the zip is where it lands later
        elif "configparser" in modules and always(me, config) and attr in ("read", "write"):
            if attr == "read" and len(n.args) == 1 and set(keys) <= {"encoding"}: shapes[id(n)] = E.each("read", E.place, values(n.args[0]) or names.all_items(n.args[0]))
            elif attr == "write" and len(n.args) == 1 and not (set(keys) - {"space_around_delimiters"}) and isinstance(n.args[0], ast.Name) and names.opened(n.args[0]): shapes[id(n)] = []
        elif "configparser" in modules and (attr in CONFIG_WORDS or attr == "set" and len(n.args) == 3): shapes[id(n)] = []
        elif "logging" in modules and attr in LOG_WORDS: shapes[id(n)] = []
        elif "threading" in modules and THREAD_WORDS.get(attr) == len(n.args) and not keys: shapes[id(n)] = []
    return shapes, fine


def is_xml(n, names, et):
    if isinstance(n, ast.Name):
        s = names.source(n)
        n = s[1] if s and s[0] == "is" else n
    return isinstance(n, ast.Call) and ast.unparse(n.func) in (et + ".parse", et + ".ElementTree")


def plain_format(n, names):
    """"...".format(...) whose holes only show a value: {0.__globals__} would show the insides of something."""
    form = names.raw(n.func.value)
    return bool(form) and all(not re.search(r"[.\[]", re.split("[!:]", x)[0]) and "{" not in x for t in form for x in re.findall(r"\{([^{}]*)\}", t.replace("{{", "").replace("}}", ""))) and all(re.sub(r"\{[^{}]*\}", "", t.replace("{{", "").replace("}}", "")).count("{") == 0 for t in form)
