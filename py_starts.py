"""Commands that a Python script starts: subprocess.run([...]), Popen, os.system("..."), os.popen("..."). (v1b, 25 Dec 2026)
The command is worked out word for word and then judged by the same rules as a command typed in a shell. What cannot be worked out, or starts another script (only its name is known), goes to a person.
On Linux only; for Windows the older small_command in enforcer.py stays as it was."""
import ast, itertools, shlex

E = None                                     # enforcer, filled in by enforcer.py
STARTS = {"run", "call", "check_call", "check_output", "Popen", "getoutput"}
KEYS = {"capture_output", "text", "stdout", "stderr", "check", "universal_newlines", "shell", "timeout", "encoding", "errors", "bufsize", "stdin", "input", "cwd"}
CHILD_CALLS, PIPE_CALLS = {"kill", "terminate", "send_signal", "wait", "poll", "communicate"}, {"read", "readline", "readlines", "close", "write", "writelines", "flush"}
MOST = 60


def quoted(w):
    return "'" + w.replace("'", "'\"'\"'") + "'"          # always in quotes: without a shell nothing in a word means anything


class Starts:
    def __init__(self, tree, names, values, modules, imported):
        self.tree, self.names, self.values, self.modules, self.bare = tree, names, values, modules, imported & STARTS
        self.started = {}                                                      # call -> does it take text on its input?
        self.calls = {id(n): self.kind(n) for n in ast.walk(tree) if isinstance(n, ast.Call) and self.kind(n)}

    def kind(self, n):
        f = n.func
        if isinstance(f, ast.Name):
            return f.id if f.id in self.bare else None
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in self.modules:
            if f.value.id == "subprocess" and f.attr in STARTS:
                return f.attr
            if f.value.id == "os" and f.attr in ("system", "popen"):
                return "os." + f.attr
        return None

    def steady(self, name):
        """A list that is only read, or handed to one of these calls"""
        rest = []
        for x in self.names.uses.get(name, []):
            p = self.names.up.get(id(x))
            if not (isinstance(p, ast.Call) and id(p) in self.calls and p.args and p.args[0] is x):
                rest.append(x)
        keep, self.names.uses[name] = self.names.uses.get(name, []), rest
        try:
            return self.names.steady(name)
        finally:
            self.names.uses[name] = keep

    def only_walked(self, name):
        """A list of lists: used in loops only, and what a loop hands out is never changed there"""
        for x in self.names.uses.get(name, []):
            p = self.names.up.get(id(x))
            if isinstance(x.ctx, ast.Store) and isinstance(p, ast.Assign):
                continue
            if not (isinstance(p, ast.For) and p.iter is x and isinstance(p.target, ast.Name) and self.steady(p.target.id)):
                return False
        return True

    def lists(self, n, depth=0):
        """All lists of words this can be, or None"""
        if depth > 6 or self.names.late():
            return None
        go = lambda x: self.lists(x, depth + 1)
        if isinstance(n, (ast.List, ast.Tuple)):
            if not n.elts or any(isinstance(x, ast.Starred) for x in n.elts):
                return None
            got = [self.values(x) for x in n.elts]
            if any(not x for x in got):
                return None
            out = [list(x) for x in itertools.islice(itertools.product(*got), MOST + 1)]
            return out if len(out) <= MOST else None
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            a, b = go(n.left), go(n.right)
            return [x + y for x in a for y in b] if a and b and len(a) * len(b) <= MOST else None
        if isinstance(n, ast.Name):
            s = self.names.source(n)
            if not s or not self.steady(n.id):
                return None
            if s[0] == "is":
                return go(s[1])
            if s[0] == "each":
                many = s[1]
                if isinstance(many, ast.Name):
                    t = self.names.source(many)
                    many = t[1] if t and t[0] == "is" and self.only_walked(many.id) else None
                if not isinstance(many, (ast.List, ast.Tuple)) or not many.elts:
                    return None
                return self.all_of(many.elts, go)
            if s[0] == "given":
                got = self.names.given(s[1], s[2])
                return self.all_of(got, go) if got and all(isinstance(x, (ast.List, ast.Tuple)) for x in got) else None
            return None
        if isinstance(n, ast.Call) and not n.keywords:
            f = n.func
            if isinstance(f, ast.Attribute) and f.attr == "split" and not n.args:
                got = self.values(f.value)
                return [x.split() for x in got] if got and all(x.split() for x in got) else None
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "shlex" and "shlex" in self.modules and f.attr == "split" and len(n.args) == 1:
                got = self.values(n.args[0])
                try:
                    out = [shlex.split(x) for x in got or []]
                except ValueError:
                    return None
                return out if out and all(out) else None
        return None

    def all_of(self, nodes, go):
        got = [go(x) for x in nodes]
        return None if any(not x for x in got) or sum(map(len, got)) > MOST else sum(got, [])

    def judge(self, n):
        """Facts for this call, or None when it cannot be worked out"""
        kind = self.calls.get(id(n))
        if not kind or any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
            return None
        keys = {k.arg: k.value for k in n.keywords}
        fed = "stdin" in keys and not (isinstance(keys["stdin"], ast.Constant) and keys["stdin"].value is None) or "input" in keys
        if kind.startswith("os."):
            if keys or not n.args or len(n.args) > (2 if kind == "os.popen" else 1):
                return None
            if len(n.args) == 2:
                if not (isinstance(n.args[1], ast.Constant) and n.args[1].value in ("r", "w")):
                    return None
                fed = n.args[1].value == "w"
            texts = self.values(n.args[0])
        else:
            if not set(keys) <= KEYS or len(n.args) != 1:
                return None
            shell = keys.get("shell")
            if shell is not None and not (isinstance(shell, ast.Constant) and isinstance(shell.value, bool)):
                return None
            if "cwd" in keys and self.values(keys["cwd"]) != ["."]:
                return None                                                    # names would mean files in another folder
            if kind == "getoutput" or shell is not None and shell.value:
                texts = self.values(n.args[0])
                if texts is None and kind != "getoutput":
                    got = self.lists(n.args[0])
                    texts = [x[0] for x in got] if got and all(len(x) == 1 for x in got) else None          # more words would become $0, $1
            else:
                got = self.lists(n.args[0])
                if got is None:
                    one = self.values(n.args[0])                               # one text without a shell is the name of a program, spaces and all
                    got = [[x] for x in one] if one else None
                if not got or any("\0" in w for x in got for w in x):
                    return None
                facts = []
                for words in got:
                    line = " ".join(map(quoted, words))
                    facts += E.linux_shell.judge_script(("cat notes.txt | " if fed else "") + line)[0]          # what comes in may be names or commands for it, as with xargs, sh and python
                self.started[id(n)] = fed
                return facts
        if not texts:
            return None
        facts = []
        for x in texts:
            if fed:
                if any(c in x for c in "\n;&|<>(){}`$#\\"):
                    return None
                x = "cat notes.txt | " + x
            facts += E.linux_shell.judge_script(x, sh=True)[0]
        self.started[id(n)] = fed
        return facts

    def child(self, n):
        """Is this certainly a program that one of the judged calls started?"""
        if isinstance(n, ast.Name):
            s = self.names.source(n)
            n = s[1] if s and s[0] == "is" else n
        return isinstance(n, ast.Call) and id(n) in self.started and self.calls[id(n)] == "Popen" and n

    def harmless(self, n):
        """A call on a started program: wait for it, stop it, read what it says, or give it text when it was judged for that."""
        f = n.func
        if not isinstance(f, ast.Attribute):
            return False
        c = self.child(f.value)
        if c:
            if f.attr == "communicate" and (n.args or any(k.arg == "input" for k in n.keywords)) and not self.started[id(c)]:
                return False
            return f.attr in CHILD_CALLS and len(n.args) + len(n.keywords) <= 1
        if isinstance(f.value, ast.Attribute) and f.value.attr in ("stdin", "stdout", "stderr"):
            c = self.child(f.value.value)
            return bool(c) and f.attr in PIPE_CALLS and (self.started[id(c)] or f.value.attr != "stdin")
        v = f.value
        if isinstance(v, ast.Name):
            s = self.names.source(v)
            v = s[1] if s and s[0] == "is" else v
        return isinstance(v, ast.Call) and id(v) in self.started and self.calls[id(v)] == "os.popen" and f.attr in PIPE_CALLS and (self.started[id(v)] or f.attr not in ("write", "writelines"))


FROM = {"zipfile": {"ZipFile", "ZIP_DEFLATED", "ZIP_STORED", "BadZipFile"}, "threading": {"Thread", "Event", "Lock", "RLock"}, "configparser": {"ConfigParser", "RawConfigParser"},
        "logging": {"getLogger", "basicConfig", "FileHandler", "StreamHandler", "Formatter", "info", "debug", "warning", "error", "critical", "exception", "INFO", "DEBUG", "WARNING", "ERROR", "CRITICAL"}}


def plainer(tree):
    """Other spellings of the same thing (27 Dec 2026): import pathlib + pathlib.Path(...) -> Path(...); @lru_cache in front of a function only remembers answers; os.chdir(".") goes nowhere."""
    binds, imports = {}, []
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load): binds[n.id] = 2
        if isinstance(n, (ast.Global, ast.Nonlocal)): binds.update({x: 2 for x in n.names})
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            imports.append(n)
            for a in n.names: k = a.asname or a.name.split(".")[0]; binds[k] = binds.get(k, 0) + 1
        elif not isinstance(n, (ast.alias, ast.keyword)):
            binds.update({getattr(n, k): 2 for k in ("name", "arg", "rest") if isinstance(getattr(n, k, None), str)})
    if any(a.name == "*" for n in imports for a in n.names): return
    plain = lambda name: binds.get(name) == 1 and any(isinstance(n, ast.Import) and any(a.name == name and not a.asname for a in n.names) for n in imports)
    is_on = lambda x, m: isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id == m
    ids = [n for n in ast.walk(tree) if isinstance(n, ast.Name)]
    if plain("pathlib") and "Path" not in binds and not any(x.id == "Path" for x in ids):
        used = [n for n in ast.walk(tree) if is_on(n, "pathlib") and n.attr == "Path" and isinstance(n.ctx, ast.Load)]
        if used and len(used) == sum(x.id == "pathlib" for x in ids):
            for n in ast.walk(tree):
                for k, v in ast.iter_fields(n):
                    if isinstance(v, list): v[:] = [ast.copy_location(ast.Name("Path", ast.Load()), x) if any(x is u for u in used) else x for x in v]
                    elif any(v is u for u in used): setattr(n, k, ast.copy_location(ast.Name("Path", ast.Load()), v))
            for n in ast.walk(tree):
                for body in (getattr(n, k, None) for k in ("body", "orelse", "finalbody")):
                    if not isinstance(body, list): continue
                    for i, x in reversed(list(enumerate(body))):
                        if isinstance(x, ast.Import) and any(a.name == "pathlib" for a in x.names):
                            x.names = [a for a in x.names if a.name != "pathlib"]
                            body[i:i + 1] = ([x] if x.names else []) + [ast.copy_location(ast.ImportFrom("pathlib", [ast.alias("Path", None)], 0), x)]
    for m, known in FROM.items():          # from zipfile import ZipFile -> import zipfile + zipfile.ZipFile (27 Dec 2026)
        L = [n for n in imports if isinstance(n, ast.ImportFrom) and n.module == m and not n.level]
        wanted = {a.name for n in L for a in n.names}
        if not L or not wanted <= known or any(a.asname for n in L for a in n.names) or any(binds.get(x) != 1 for x in wanted) or m in binds and not plain(m) or m not in binds and any(x.id == m for x in ids): continue
        for n in list(ast.walk(tree)):
            for k, v in ast.iter_fields(n):
                new = lambda x: ast.copy_location(ast.Attribute(ast.copy_location(ast.Name(m, ast.Load()), x), x.id, ast.Load()), x) if isinstance(x, ast.Name) and x.id in wanted else x
                if isinstance(v, list): v[:] = [ast.copy_location(ast.Import([ast.alias(m, None)]), x) if any(x is y for y in L) else new(x) for x in v]
                elif isinstance(v, ast.Name) and v.id in wanted: setattr(n, k, new(v))
    marks = [(f, d) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) for d in f.decorator_list]
    cached = [n for n in imports if isinstance(n, ast.ImportFrom) and n.module == "functools" and not n.level and any(a.name in ("lru_cache", "cache") and not a.asname and binds.get(a.name) == 1 for a in n.names)]
    whole = plain("functools")
    direct = {a.name for n in cached for a in n.names if a.name in ("lru_cache", "cache") and not a.asname and binds.get(a.name) == 1}
    gone = set()
    for f, d in marks:
        core = d.func if isinstance(d, ast.Call) else d
        if isinstance(d, ast.Call) and not all(isinstance(x, ast.Constant) for x in [*d.args, *(k.value for k in d.keywords)]): continue
        if isinstance(core, ast.Name) and core.id in direct or whole and is_on(core, "functools") and core.attr in ("lru_cache", "cache"):
            f.decorator_list = [x for x in f.decorator_list if x is not d]; gone |= {id(x) for x in ast.walk(d)}
    for n in cached:
        n.names = [a for a in n.names if a.name not in direct or any(x.id == a.name and id(x) not in gone for x in ids)] or [ast.alias("reduce", None)]
    if plain("os"):
        for n in ast.walk(tree):
            for body in (getattr(n, k, None) for k in ("body", "orelse", "finalbody")):
                if isinstance(body, list):
                    for i, x in enumerate(body):
                        c = getattr(x, "value", None)
                        if isinstance(x, ast.Expr) and isinstance(c, ast.Call) and is_on(c.func, "os") and c.func.attr == "chdir" and len(c.args) == 1 and not c.keywords and isinstance(c.args[0], ast.Constant) and c.args[0].value == ".": body[i] = ast.copy_location(ast.Pass(), x)


def plain_names(tree, known):
    """import subprocess as sp -> read as if it said subprocess everywhere, when neither name is used for anything else"""
    plainer(tree)
    imports = [(n, a) for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    ids, stored = {}, set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            ids.setdefault(n.id, []).append(n)
            if not isinstance(n.ctx, ast.Load):
                stored.add(n.id)
        stored |= {getattr(n, k) for k in ("name", "arg", "rest") if isinstance(getattr(n, k, None), str) and not isinstance(n, (ast.alias, ast.keyword))}
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            stored |= set(n.names)
        if isinstance(n, ast.ImportFrom):
            stored |= {a.asname or a.name for a in n.names}
    for _, a in imports:
        if not a.asname or a.name not in known or a.asname in stored or a.name in stored or a.asname in known or a.name in ids and not any(b.name == a.name and not b.asname for _, b in imports):
            continue
        if sum((b.asname or b.name.split(".")[0]) == a.asname for _, b in imports) != 1:
            continue
        for x in ids.get(a.asname, []):
            x.id = a.name
        a.asname = None
