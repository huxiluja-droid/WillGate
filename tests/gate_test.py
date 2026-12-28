"""Tests of gate.py.   python tests/gate_test.py     Nothing that is judged is ever run."""
import json, os, shutil, subprocess, sys, tempfile
TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); bad = 0


def go(gate, *words, given=None, cwd=None):
    r = subprocess.run([sys.executable, "-B", gate, *words], input=given, capture_output=True, text=True, encoding="utf-8", cwd=cwd, timeout=90); return r.returncode, r.stdout, r.stderr


def ok(what, good, more=""):
    global bad; bad += not good; print("ok  " if good else "BAD ", what, "" if good else more)


with tempfile.TemporaryDirectory() as d:
    d = os.path.realpath(d); work, home = os.path.join(d, "work"), os.path.join(d, "gate"); os.mkdir(work); shutil.copytree(TOP, home, ignore=shutil.ignore_patterns("tests", "exam", ".git", "__pycache__")); gate = os.path.join(home, "gate.py")
    def put(p, t): open(p, "w", encoding="utf-8").write(t)
    put(os.path.join(work, "notes.txt"), "x"); put(os.path.join(work, "count.py"), "print(len(open('notes.txt').read()))\n"); put(os.path.join(work, "gone.py"), "import os\nos.remove('notes.txt')\n"); put(os.path.join(work, "gone.sh"), "rm notes.txt\n")
    for want, words, given in ((0, ["cat notes.txt"], None), (3, ["rm notes.txt"], None), (4, ["--web", "rm notes.txt"], None), (4, ["--web", "cat .env"], None), (3, ["cat .env"], None), (0, ["--python", "print(1 + 1)"], None), (3, ["--python", "import os; os.remove('notes.txt')"], None),
                               (0, ["--windows", "type notes.txt"], None), (3, ["--windows", "del notes.txt"], None), (0, ["--file", "count.py"], None), (3, ["--file", "gone.py"], None), (3, ["--file", "gone.sh"], None), (0, ["-"], "cat notes.txt"), (3, ["-"], "rm notes.txt"), (3, ["frobnicate --all"], None),
                               (2, [], None), (2, [""], None), (2, ["--file", "nope.py"], None), (2, ["--folder", "nope", "ls"], None), (2, ["--nonsense", "ls"], None)):
        c, out, err = go(gate, *words, given=given, cwd=work); ok(f"{want}  {' '.join(words)[:60]}", c == want, (c, out[:200], err[:200]))
    c, out, _ = go(gate, "--json", "cat notes.txt", cwd=work); ok("json, OK", json.loads(out)["run_it"] is True and c == 0); c, out, _ = go(gate, "--json", "rm notes.txt", cwd=work); ok("json, ask", json.loads(out)["run_it"] is False and c == 3)
    c, *_ = go(gate, "--folder", work, "cat notes.txt", cwd=d); ok("another folder", c == 0); ok("nothing was run", os.path.exists(os.path.join(work, "notes.txt")))
    for n in ("json.py", "argparse.py", "subprocess.py"): put(os.path.join(home, n), "print('taken over')\nraise SystemExit(0)\n")
    c, out, _ = go(gate, "rm notes.txt", cwd=work); ok("files with the names of Python's own parts are not used", c == 3 and "taken over" not in out, (c, out))
    open(os.path.join(home, "rules.sld"), "a").write("\nharmless(delete).\n"); c, out, _ = go(gate, "cat notes.txt", cwd=work); ok("changed rules: it asks about everything", c == 3 and "changed after signing" in out, out)
    os.remove(os.path.join(home, "willgate_start.py")); ok("the starter is missing: ask", go(gate, "cat notes.txt", cwd=work)[0] == 3)
print("ALL GOOD" if not bad else f"{bad} BAD"); sys.exit(bool(bad))
