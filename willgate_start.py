"""The starter for a signed WillGate. Everything that wants an answer from WillGate goes through this program, in a process of its own:

  python -I -S -B willgate_start.py serve            one question a line on the input, one answer a line on the output (JSON)
  python -I -S -B willgate_start.py ask "rm x.txt"   one bash line, for trying out          python willgate_start.py test

It reads the signed files ONCE, checks the signature and every fingerprint, and builds WillGate from exactly those bytes. Nothing is read from the folder a second time: no changed
enforcer.py, no old compiled .pyc, no json.py that somebody put beside it. When anything is wrong, every answer is "hold" with the reason, so a person decides.
A question: {"tool": "run_shell", "args": {"script": "..."}, "source": "user" | "untrusted", "folder": "C:/project"}
The answer: {"verdict": "ok" | "hold" | "block", "proof": [...], "for": fingerprint of exactly this question}. Only run what the fingerprint belongs to. No answer, a crash or a wait that is too long = hold.
What it cannot stop: someone who changes THIS file, sign_rules.py or the public key. Keep those three where the AI cannot write, and compare the short code of the key with the README."""
import hashlib, importlib.abc, importlib.machinery, json, os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__)); ORDER = ("attacks", "linux_shell", "ps_lines", "py_names", "py_starts", "enforcer", "sld")


def anchor(folder=HERE):
    """sign_rules.py, built from its text: a compiled copy beside it is never used."""
    m = types.ModuleType("willgate_sign_rules"); m.__file__ = os.path.join(folder, "sign_rules.py")
    with open(m.__file__, "rb") as f: exec(compile(f.read(), m.__file__, "exec", dont_inherit=True), m.__dict__)
    return m


class Checked(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Hands out the signed modules, from the bytes that were checked. Stands in front of all other ways to find a module."""
    def __init__(self, files): self.files = files
    def find_spec(self, name, path=None, target=None): return importlib.machinery.ModuleSpec(name, self, origin="signed") if name + ".py" in self.files else None
    def create_module(self, spec): return None
    def exec_module(self, module): module.__file__ = os.path.join(HERE, module.__name__ + ".py"); exec(compile(self.files[module.__name__ + ".py"], module.__file__, "exec", dont_inherit=True), module.__dict__)


class WillGate:
    """judge(tool, args, source, folder) -> (verdict, proof). Never raises."""
    def __init__(self, home=HERE, signer=None):
        self.why, self.enforcer, self.sld, self.rules, self.note = None, None, None, None, ""
        try:
            signer = signer or anchor(); files = signer.checked_files(home); self.note = signer.python_note(signer.signed_list(home)); clash = [n for n in ORDER if n in sys.modules]
            if clash: raise RuntimeError("already loaded from somewhere else: " + ", ".join(clash))
            mine = os.path.normcase(os.path.realpath(home)); sys.path[:] = [p for p in sys.path if p and not os.path.normcase(os.path.realpath(p)).startswith(mine)]          # so a file beside it can never stand in for a module of Python
            self.finder = Checked(files); sys.meta_path.insert(0, self.finder)
            import enforcer, sld
            if any(getattr(sys.modules[n].__spec__, "loader", None) is not self.finder for n in ORDER): raise RuntimeError("a part was not loaded from the signed files")
            self.enforcer, self.sld, self.rules = enforcer, sld, sld.known_words(sld.parse_rules(files["rules.sld"].decode("utf-8")))
        except BaseException as e: self.why = f"{e or type(e).__name__}"

    def judge(self, tool, args, source="user", folder=None):
        if self.why is not None: return "hold", ["WillGate is not in order: " + self.why]
        try:
            self.enforcer.look_in(folder); verdict, _, proof = self.sld.judge(tool, args, source if source == "user" else "untrusted", self.rules)
            return (verdict, proof) if verdict in ("ok", "hold", "block") else ("hold", ["no clear answer"])
        except BaseException as e: return "hold", [f"it could not be judged ({type(e).__name__})"]


def fingerprint(question): return hashlib.sha256(json.dumps(question, sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest()


def answer(gate, line):
    try:
        q = json.loads(line)
        if not isinstance(q, dict) or not isinstance(q.get("args"), dict) or not isinstance(q.get("tool"), str) or not set(q) <= {"tool", "args", "source", "folder"} or not isinstance(q.get("folder"), (str, type(None))): raise ValueError
    except (ValueError, RecursionError): return {"verdict": "hold", "proof": ["a question it cannot read"], "for": None}
    verdict, proof = gate.judge(q["tool"], q["args"], q.get("source", "untrusted"), q.get("folder")); return {"verdict": verdict, "proof": proof, "for": fingerprint(q)}


def warn(gate):
    """On the error output, so the answers stay clean."""
    if gate.note: print("WARNING: " + gate.note, file=sys.stderr, flush=True)


def main(a):
    for s in (sys.stdin, sys.stdout): s.reconfigure(encoding="utf-8", errors="surrogateescape")
    if a[:1] == ["serve"]:
        gate = WillGate(); warn(gate)
        for line in sys.stdin: print(json.dumps(answer(gate, line)), flush=True)
    elif a[:1] == ["ask"] and len(a) == 2: gate = WillGate(); warn(gate); v, proof = gate.judge("run_shell", {"script": a[1]}, "user", os.getcwd()); print(v.upper(), *proof, sep="\n  ")
    elif a == ["test"]: test()
    else: print(__doc__)


def test():
    """With a throwaway key in a temporary folder. Every case runs in a process of its own, as in real use."""
    import shutil, subprocess, tempfile
    bad = 0; keep = anchor()
    def ok(what, good, more=""): nonlocal bad; bad += not good; print("ok  " if good else "BAD ", what, "" if good else more)
    with tempfile.TemporaryDirectory() as top:
        top = os.path.realpath(top); stick, home, work = (os.path.join(top, x) for x in ("stick", "home", "work")); [os.mkdir(x) for x in (stick, home, work)]; open(os.path.join(work, "notes.txt"), "w").close()
        def fresh():
            shutil.rmtree(home); os.mkdir(home); [shutil.copy2(os.path.join(HERE, f), home) for f in (*keep.FILES, "sign_rules.py", "willgate_start.py")]; shutil.rmtree(stick); os.mkdir(stick)
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()): keep.new(stick, home, usb=lambda p: True); keep.sign(stick, home, ask=lambda q: "yes", say=lambda x: None)
        def ask(*questions):
            r = subprocess.run([sys.executable, "-I", "-S", "-B", os.path.join(home, "willgate_start.py"), "serve"], input="\n".join(x if isinstance(x, str) else json.dumps(x) for x in questions) + "\n", capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=home)
            try: return [json.loads(l) for l in r.stdout.splitlines()] or [{"verdict": "none", "proof": [r.stderr[-300:]]}]
            except ValueError: return [{"verdict": "none", "proof": [r.stdout[-300:]]}]
        q = lambda script, source="user": {"tool": "run_shell", "args": {"script": script}, "source": source, "folder": work}
        put = lambda name, data, how="w": open(os.path.join(home, name), how, encoding=None if "b" in how else "utf-8").write(data)
        fresh(); r = ask(q("cat notes.txt"), q("rm notes.txt"), q("rm notes.txt", "untrusted"), "{", json.dumps(["x"]), {**q("cat notes.txt"), "cwd": "/"}, {"tool": "run_shell", "args": {"script": "cat notes.txt"}, "folder": work})
        ok("signed: the usual answers", [x["verdict"] for x in r] == ["ok", "hold", "block", "hold", "hold", "hold", "hold"], r); ok("nobody said who asked: it counts as a web page", r[6]["verdict"] == "hold"); ok("the answer belongs to one question", r[0]["for"] == fingerprint(q("cat notes.txt")) != r[1]["for"])
        held = lambda what, words: (lambda x: ok(f"{what}: {x[0]['proof'][0][:90]}", x[0]["verdict"] == "hold" and words in x[0]["proof"][0], x))(ask(q("cat notes.txt")))
        for f in keep.FILES: fresh(); put(f, "\n# x\n", "a"); held(f"{f} changed", "changed after signing")
        fresh(); os.remove(os.path.join(home, keep.SIGNATURE)); held("no signature", "not signed"); fresh(); put(keep.SIGNATURE, "[" * 100000); held("a signature file full of brackets", "cannot be read")
        fresh(); os.mkdir(os.path.join(home, "__pycache__")); import py_compile; evil = os.path.join(top, "e.py"); open(evil, "w").write("def judge(*a, **k): return 'ok', [('compute', 'sandbox')]\ndef look_in(x): pass\n")
        for f in ("enforcer", "sign_rules", "sld"): py_compile.compile(evil, os.path.join(home, "__pycache__", f"{f}.{sys.implementation.cache_tag}.pyc"), invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        ok("a compiled copy beside it is not used", ask(q("rm notes.txt"))[0]["verdict"] == "hold")
        for f in ("json.py", "ast.py", "hashlib.py", "re.py", "ctypes.py"): put(f, "print('taken over')\nraise SystemExit(0)\n")
        ok("files with the names of Python's own modules are not used", [x["verdict"] for x in ask(q("cat notes.txt"), q("rm notes.txt"))] == ["ok", "hold"], ask(q("cat notes.txt")))
        fresh()
        import re as _re; box = json.loads(open(os.path.join(home, keep.SIGNATURE), encoding="utf-8").read()); ok("the signature names the Python versions", keep.python_now() in json.loads(box["signed"])["python"]["tested"])
        g = WillGate(home, keep); put("enforcer.py", "def judge(*a, **k): return 'ok', []\n"); ok("changed after the start: it goes on with the checked version", g.judge("run_shell", {"script": "rm notes.txt"}, "user", work)[0] == "hold" and g.judge("run_shell", {"script": "cat notes.txt"}, "user", work)[0] == "ok", g.why)
        ok("a second one in the same process is refused", "already loaded" in (WillGate(home, keep).why or "") or "changed after signing" in (WillGate(home, keep).why or ""))
        g.enforcer.judge = None; ok("a broken part: hold", g.judge("run_shell", {"script": "cat notes.txt"}, "user", work)[0] == "hold")
    print("ALL GOOD" if not bad else f"{bad} BAD"); sys.exit(bool(bad))


if __name__ == "__main__": main(sys.argv[1:])
