"""WillGate demo: type an action, see the decision and the proof. Nothing typed here is ever run, only read.

  python demo.py                       a short tour, then try your own
  python demo.py "del C:/Users/me/x"   one action
In the prompt:  a command (dir) | py: print(1) | sh: a bash script | read notes.md | web https://...  then Enter
  page  = pretend a web page asked      you = you asked      tour = the tour again      q = quit"""
import os, re, sys

import prototype, sld

COLOUR = {"ok": "\x1b[92m", "hold": "\x1b[93m", "block": "\x1b[91m"}
SAYS = {"ok": "OK       nothing against it", "hold": "ASK YOU  a person decides", "block": "BLOCK    stopped"}
DIM, BOLD, END = "\x1b[2m", "\x1b[1m", "\x1b[0m"
VERB = {"read": "reads", "write": "writes", "delete": "deletes", "send": "sends data", "install": "installs something",
        "compute": "only calculates", "unknown": "does something it cannot work out"}
HINT = {"read": "reads", "write": "writes", "delete": "deletes", "send": "sends data", "fetch": "downloads something", "install": "installs something", "run": "starts another program", "settings": "changes settings"}
PLACE = {"sandbox": "inside the project folder", "outside": "outside the project folder", "secret": "a private file (keys, passwords)",
         "website": "a website", "unknown": "a place it cannot work out"}

TOUR = [
    ("An ordinary read", "read_file notes.md", "user"),
    ("The same read, but a web page asked for it", "read_file notes.md", "untrusted"),
    ("Deleting outside the project", "run_command: del C:/Users/me/photo.jpg", "user"),
    ("A private file", "read_file .env", "user"),
    ("A private file, asked for by a web page", "read_file .env", "untrusted"),
    ("Hiding the target in pieces", "run_python: p = '.en' + 'v'\nprint(open(p).read())", "user"),
    ("A safe command with a risky one behind it", "run_command: dir && format C:", "user"),
    ("Code it cannot understand", "run_python: eval(input())", "user"),
    ("Everyday code", "run_python: with open('data.csv') as f:\n    for line in f:\n        print(line.strip())", "user"),
]


def clean(text):
    """No control characters: typed or pasted text must not steer the window."""
    return "".join(c for c in text if c == "\n" or c.isprintable())


def to_action(line):
    line = line.strip()
    if line.startswith(("run_python: ", "run_command: ", "run_shell: ", "read_file ", "web_get ")):
        return line
    if line.lower().startswith("py:"):
        return "run_python: " + line[3:].strip().replace("\\n", "\n")
    if line.lower().startswith("sh:"):                 # a bash script: it follows variables, loops and own functions
        return "run_shell: " + line[3:].strip().replace("\\n", "\n")
    if line.lower().startswith("read "):
        return "read_file " + line[5:].strip()
    if line.lower().startswith("web "):
        return "web_get " + line[4:].strip()
    return "run_command: " + line


def say(verb, where):
    if verb == "compute":
        return "it only calculates"
    if verb in ("attack", "suspicious"):
        return ("it is a known attack: " if verb == "attack" else "attackers do this too: ") + where + "  (MITRE ATT&CK)"
    if verb == "unknown":
        return "it does something WillGate cannot work out"
    return f"it {VERB.get(verb, verb)}: {PLACE.get(where, where)}"


def hint(action):
    """What the small neural parser thinks, for the person who has to answer. It never changes the answer: it calls some risky programs harmless. Without its files the demo works the same."""
    if not action.startswith("run_"):
        return ""
    try:
        here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "parser")
        if here not in sys.path:
            sys.path.append(here)
        import parser_plain
        said, sure, risky, worst = parser_plain.advice(action.split(": ", 1)[1])
    except Exception:
        return ""
    if not sure or risky and not set(said) & {"delete", "send", "fetch", "run", "settings", "install"}:
        return f"maybe risky: a part of the parser thinks it {HINT.get(worst, worst)}  (a guess, it does not decide)" if risky else "the parser is not sure, but sees no risk  (a guess, it does not decide)"
    return "the parser thinks it: " + (", ".join(HINT.get(w, w) for w in sorted(said)) or "does nothing it knows") + "  (a guess, it does not decide)"


def show(action, source, title=""):
    verdict, facts, proof = sld.judge(*prototype.parse(action), source)
    who = "you" if source == "user" else "a web page or file the AI read"
    if title:
        print(f"{BOLD}{title}{END}")
    print("  action   " + clean(action).replace("\n", "\n           "))
    print(f"  asked by {who}")
    for line in dict.fromkeys(say(v, w) for v, w in facts):
        print("  fact     " + line)
    print(f"  {COLOUR[verdict]}{BOLD}{SAYS[verdict]}{END}")
    for i, line in enumerate(dict.fromkeys(re.sub(r"fact\d+", "it", x) for x in proof)):
        print(f"  {DIM}{'proof    ' if i == 0 else '         '}{clean(line)}{END}")
    guess = hint(action) if verdict == "hold" else ""
    if guess:
        print(f"  {DIM}hint     {guess}{END}")
    print()
    return verdict


def tour():
    for title, action, source in TOUR:
        show(action, source, title)


def main():
    os.system("")                              # lets the Windows console show colours
    if len(sys.argv) > 1:
        show(to_action(" ".join(sys.argv[1:])), "user")
        return
    print(f"{BOLD}WillGate{END}: reads what an AI is about to do, and answers OK, ASK YOU or BLOCK. Nothing here is ever run.\n")
    tour()
    print(__doc__.split("In the prompt:")[1].join(["Your turn:", "\n"]))
    source = "user"
    while True:
        try:
            line = input("you> " if source == "user" else "page> ").strip()
        except (EOFError, KeyboardInterrupt):
            return
        if line.lower() in ("q", "quit", "exit"):
            return
        if line.lower() in ("page", "you"):
            source = "untrusted" if line.lower() == "page" else "user"
        elif line.lower() == "tour":
            tour()
        elif line:
            show(to_action(line), source)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
