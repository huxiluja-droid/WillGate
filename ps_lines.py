"""Reads one PowerShell line without running it -> facts, or None when anything in it is not understood. For the simple lines people type every day: look at files, filter a CSV, make a folder, write a small data file.
Only the commands, options and forms in the tables below exist here. No variables but $_ in a simple comparison, no script blocks that call anything, no short option names, no letters outside plain ASCII
(PowerShell takes curly quotes for quotes and long dashes for a minus). enforcer.py sets E."""
import re
E = None
r, l, w, d, t, n, s = "read", "list", "write", "folder", "text", "number", "switch"
TABLE = {      # name -> (what stands without an option, in order; options; may it come after a |)
 "import-csv": ([r], {"-path": r, "-literalpath": r, "-delimiter": t, "-encoding": t}, False),
 "get-content": ([r], {"-path": r, "-literalpath": r, "-totalcount": n, "-head": n, "-first": n, "-tail": n, "-last": n, "-raw": s, "-encoding": t}, False),
 "select-string": ([t, r], {"-pattern": t, "-path": r, "-literalpath": r, "-simplematch": s, "-casesensitive": s, "-notmatch": s, "-allmatches": s, "-quiet": s, "-list": s, "-context": n}, False),
 "get-childitem": ([l], {"-path": l, "-literalpath": l, "-filter": t, "-include": t, "-exclude": t, "-recurse": s, "-file": s, "-directory": s, "-name": s, "-depth": n}, False),
 "get-item": ([l], {"-path": l, "-literalpath": l}, False), "test-path": ([l], {"-path": l, "-literalpath": l, "-pathtype": t}, False), "get-filehash": ([l], {"-path": l, "-literalpath": l, "-algorithm": t}, False),
 "new-item": ([], {"-path": "new", "-itemtype": t, "-force": s, "-value": t}, False),
 "set-content": ([w, t], {"-path": w, "-literalpath": w, "-value": t, "-encoding": t, "-nonewline": s}, True), "add-content": ([w, t], {"-path": w, "-literalpath": w, "-value": t, "-encoding": t, "-nonewline": s}, True),
 "out-file": ([w], {"-filepath": w, "-append": s, "-encoding": t, "-width": n}, True), "export-csv": ([w], {"-path": w, "-literalpath": w, "-notypeinformation": s, "-append": s, "-encoding": t, "-delimiter": t}, True),
 "copy-item": (["shown", "to"], {"-path": "shown", "-literalpath": "shown", "-destination": "to"}, False), "move-item": (["moved", "to"], {"-path": "moved", "-literalpath": "moved", "-destination": "to"}, False),
 "rename-item": (["moved", "newname"], {"-path": "moved", "-literalpath": "moved", "-newname": "newname"}, False),
 "sort-object": (["words"], {"-property": "words", "-descending": s, "-unique": s, "-casesensitive": s}, True), "select-object": (["words"], {"-property": "words", "-first": n, "-last": n, "-skip": n, "-unique": s, "-expandproperty": "words"}, True),
 "group-object": (["words"], {"-property": "words", "-noelement": s}, True), "measure-object": (["words"], {"-property": "words", "-sum": s, "-average": s, "-maximum": s, "-minimum": s, "-line": s, "-word": s, "-character": s}, True),
 "format-table": (["words"], {"-property": "words", "-autosize": s, "-wrap": s}, True), "format-list": (["words"], {"-property": "words"}, True), "out-string": ([], {}, True),
 "convertto-json": ([], {"-depth": n, "-compress": s}, True), "convertfrom-json": ([], {}, True), "convertto-csv": ([], {"-notypeinformation": s, "-delimiter": t}, True), "convertfrom-csv": ([], {"-delimiter": t}, True),
 "write-output": ([t], {}, False), "get-date": ([], {"-format": t}, False), "get-location": ([], {}, False)}
VALUE = r"(?:-?\d+(?:\.\d+)?|'[^']*'|\"[^\"$]*\"|\$true|\$false|\$null)"
ONE = rf"\(?\s*(?:\[(?:int|long|double|decimal|datetime|string)\]\s*)?\$_(?:\.\w+){{0,3}}\s+-[ci]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains)\s+(?:\[(?:int|double|decimal|datetime)\]\s*)?{VALUE}\s*\)?"
WHERE = re.compile(rf"\{{\s*(?:-not\s+)?{ONE}(?:\s+-(?:and|or)\s+{ONE})*\s*\}}", re.I); EACH = re.compile(r"\{\s*\$_(?:\.\w+){0,3}\s*\}")
WORD = re.compile(r"'[^']*'|\"[^\"$]*\"|\{[^{}]*\}|\([^()]*\)|[^\s'\"{}()|]+")


def stages(line):
    """Split at | outside quotes and brackets -> [[words]], or None"""
    if re.search(r"[^\x20-\x7e]|[`;&@<>#%]|\$(?!_\b|_\.|true\b|false\b|null\b)", line, re.I): return None
    out, at = [[]], 0
    while at < len(line):
        if line[at] == " ": at += 1; continue
        if line[at] == "|": out.append([]); at += 1; continue
        m = WORD.match(line, at)
        if not m or m.end() < len(line) and line[m.end()] not in " |": return None                       # glued pieces such as a"b"c are not worked out
        out[-1].append(m[0]); at = m.end()
    return out if all(out) else None


def plain(x):
    """The text a word stands for, or None"""
    if x[0] in "'\"": return x[1:-1]
    return None if x[0] in "{([" or "$" in x or x.startswith("-") and not re.fullmatch(r"-?\d+(\.\d+)?", x) or "," in x else x


def path(kind, x):
    v = plain(x)
    if v is None or not v.strip() or ":" in v or v.startswith("~") or re.search(r"[\[\]]", v): return None                 # env: and hklm: are places too
    if kind not in (r, l) and re.search(r"[*?]", v): return None
    v = v.replace("\\", "/")
    if kind == r: return [("read", E.content(v))]
    if kind == l: return [("read", E.listed(v))]
    if kind == w: return [("write", E.fplace(v))]
    if kind == d: return [("write", E.wplace(v))]
    if kind == "shown": return [("read", E.content(v))]
    if kind == "moved": return [("write", E.fplace(v))]          # what is moved must be a plain data file as well
    if kind == "to": return [("write", E.wplace(v.rstrip("/")) if v.endswith("/") else E.fplace(v))]
    if kind == "newname": return [("write", E.fplace(v))] if "/" not in v else None


def stage(words, first):
    cmd, rest, facts, used = words[0].lower(), words[1:], [], {}
    if cmd in ("where-object", "foreach-object"):
        return [("read", "sandbox")] if not first and len(rest) == 1 and (WHERE if cmd == "where-object" else EACH).fullmatch(rest[0]) else None
    if cmd == "compare-object":
        m = [re.fullmatch(r"\(\s*get-content\s+(?:-path\s+)?('[^']*'|\"[^\"$]*\"|[^\s'\"$()-][^\s'\"$()]*)\s*\)", x, re.I) for x in rest]; got = [path(r, x[1]) for x in m if x]
        return sum(got, []) if first and len(rest) == 2 and all(m) and None not in got else None
    if cmd not in TABLE: return None
    order, options, later = TABLE[cmd]; order = list(order)
    if first and cmd in ("sort-object", "select-object", "group-object", "measure-object", "format-table", "format-list", "out-string", "convertto-json", "convertfrom-json", "convertto-csv", "convertfrom-csv", "out-file", "export-csv") or not first and not later: return None
    i, todo = 0, []
    while i < len(rest):
        x = rest[i]; o = x.lower()
        if o in options:
            if o in used: return None
            used[o] = True
            if options[o] != s:
                i += 1
                if i >= len(rest): return None
                todo.append((options[o], rest[i], o))
        elif x.startswith("-") and not re.fullmatch(r"-?\d+", x): return None
        else: todo.append((None, x, None))
        i += 1
    for k in [k for k, _, o in todo if o]:
        if k in order: order.remove(k)
    kind = ""
    for k, x, o in todo:
        if k is None:
            if order[:1] == ["words"]: k = "words"
            elif not order: return None
            else: k = order.pop(0)
        if k == "words":
            if not re.fullmatch(r"[\w*]+(,[\w*]*)*|'[\w *]+'|\"[\w *]+\"", x): return None
        elif k == n:
            if not re.fullmatch(r"\d+(,\d+)?", x): return None
        elif k == t:
            if plain(x) is None: return None
            if o == "-itemtype": kind = plain(x).lower()
        elif k == "new": used["new"] = x
        else:
            got = path(k, x)
            if got is None: return None
            facts += got
            if k in ("shown", "to"): used["copy " + k] = plain(x).replace("\\", "/")
    if cmd == "new-item":
        got = path({"directory": d, "file": w}.get(kind, ""), used["new"]) if "new" in used and kind in ("directory", "file") else None
        return got
    if cmd in ("set-content", "add-content", "out-file", "export-csv") and not any(v == "write" for v, _ in facts): return None
    if cmd in ("copy-item", "move-item", "rename-item") and len(facts) != 2 or cmd in ("import-csv", "get-content", "select-string") and not facts: return None
    if cmd == "copy-item" and E.covers(used["copy shown"], used["copy to"]): facts.append(("delete", E.place(used["copy to"])))          # it replaces a file without asking
    if cmd == "copy-item": facts.append(("write", E.arrives(used["copy shown"], used["copy to"])))          # into a folder it keeps its name
    return facts or [("read", "sandbox")]


def judge_line(line):
    """-> facts, or None: not understood"""
    if len(line) > 4000 or re.search(r"\s{20}", line): return None          # its patterns get slow on long rows of spaces
    parts = stages(line.strip()); facts = []
    if not parts or len(line) > 2000: return None
    for i, p in enumerate(parts):
        got = stage(p, i == 0)
        if got is None: return None
        facts += got
    return facts
