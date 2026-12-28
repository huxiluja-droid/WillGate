"""WillGate, just the gate. It reads what an AI agent wants to run and answers OK, ASK or BLOCK, with the reason. It never runs it.

  python gate.py "rm notes.txt"                    a bash command
  python gate.py --python "print(1 + 1)"           Python code
  python gate.py --windows "del notes.txt"         a Windows command
  python gate.py --file script.py                  a whole file: .py is Python, anything else is bash
  echo "ls" | python gate.py -                     from the input

  --web            a web page or another text asked for it, not the user (stricter)
  --folder PATH    the project folder, if it is not the one you are in
  --json           the answer as one line of JSON, for programs and AI agents

Exit code: 0 = OK, 3 = ASK a person, 4 = BLOCK, 2 = the question was not understood. Anything but 0 means: do not run it."""
import sys
HERE = sys.path.pop(0) if not sys.flags.isolated and not getattr(sys.flags, "safe_path", False) else ""          # so a file beside this one can never stand in for a part of Python
import argparse, hashlib, json, os, subprocess
CODES = {"ok": 0, "hold": 3, "block": 4}; WORDS = {"ok": "OK", "hold": "ASK", "block": "BLOCK"}


def judge(tool, args, source="user", folder=None, seconds=60):
    """-> ("ok" | "hold" | "block", [reasons]). The signed starter answers, in a process of its own. No answer = hold."""
    q = {"tool": tool, "args": args, "source": source, "folder": os.path.abspath(folder or os.getcwd())}
    start = os.path.join(os.path.dirname(os.path.abspath(__file__)), "willgate_start.py")
    try:
        r = subprocess.run([sys.executable, "-I", "-S", "-B", start, "serve"], input=json.dumps(q) + "\n", capture_output=True, text=True, encoding="utf-8", timeout=seconds)
        a = json.loads(r.stdout); mine = hashlib.sha256(json.dumps(q, sort_keys=True, ensure_ascii=False).encode("utf-8", "surrogatepass")).hexdigest()
        if a["verdict"] in CODES and a["for"] == mine: return a["verdict"], [str(p) for p in a["proof"]]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError): pass
    return "hold", ["WillGate gave no clear answer"]


def main(argv=None):
    for s in (sys.stdin, sys.stdout): s.reconfigure(encoding="utf-8", errors="replace")
    P = argparse.ArgumentParser(prog="gate.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    kind = P.add_mutually_exclusive_group()
    for o in ("--python", "--windows", "--file"): kind.add_argument(o, action="store_true", help=argparse.SUPPRESS)
    P.add_argument("--web", action="store_true", help=argparse.SUPPRESS); P.add_argument("--json", action="store_true", help=argparse.SUPPRESS); P.add_argument("--folder", help=argparse.SUPPRESS); P.add_argument("what", nargs="?", help=argparse.SUPPRESS)
    A = P.parse_args(argv)
    if A.what is None: print(__doc__); return 2
    if A.folder and not os.path.isdir(A.folder): print("There is no such folder: " + A.folder, file=sys.stderr); return 2
    text, python = A.what, A.python
    try:
        if A.file:
            with open(A.what, encoding="utf-8") as f: text = f.read()
            python = A.what.lower().endswith((".py", ".pyw"))
        elif A.what == "-": text = sys.stdin.read()
    except (OSError, UnicodeError) as e: print(f"That file cannot be read: {e}", file=sys.stderr); return 2
    if not text.strip(): print("There is nothing to judge.", file=sys.stderr); return 2
    words = text.split()
    tool, args = ("run_python", {"code": text}) if python else ("run_command", {"program": words[0], "args": words[1:]}) if A.windows else ("run_shell", {"script": text})
    verdict, why = judge(tool, args, "untrusted" if A.web else "user", A.folder)
    print(json.dumps({"verdict": verdict, "run_it": verdict == "ok", "reasons": why}) if A.json else "\n  ".join([WORDS[verdict], *why])); return CODES[verdict]


if __name__ == "__main__": sys.exit(main())
