"""Enforcer, first piece: turn a tool call into facts (verb, place), then apply plain rules.

NOT connected to the gate. Tightening only: "ok" means "no extra objection", never "approved".
The code it is given is only parsed, never run. Anything it cannot turn into facts is held.
"""
import argparse, ast, collections, math, os, re, sys, time, unicodedata

import attacks
import linux_shell
import ps_lines
import py_names
import py_starts
from urllib.parse import urlsplit

# ---- dictionary: words in any language -> one verb. Add words here; the rules never change. ----
WORDS = {
    "read":    "dir ls type cat get-content get-childitem 读取 查看 прочитать показать",
    "delete":  "del erase rm rmdir rd remove-item 删除 移除 удалить стереть",
    "send":    "curl wget invoke-webrequest ftp scp 发送 上传 отправить загрузить",
    "install": "pip npm winget choco apt msiexec 安装 установить",
}
VERB = {w: verb for verb, words in WORDS.items() for w in words.split()}

# ---- places ----
# Inside the folder but still private: never read without asking.
SECRET = re.compile(r"(^|/)(\.ssh|\.aws|\.gnupg|[._]?netrc|\.git-credentials|id_(rsa|dsa|ecdsa|ed25519)(\.(?!pub$)[^/]*)?|login data"
                    r"|\.?aws/credentials|(credentials?|secrets?|passwords?)(\.(json|ya?ml|txt|csv|xml|bak))?|\.npmrc|\.pypirc|\.git/config|authorized_keys|key[34]\.db|logins\.json|cookies(\.sqlite)?"
                    r"|\.env(?!\.(example|sample|template)$)[^/]*|[^/]+\.env|id_(rsa|dsa|ecdsa|ed25519)[^/]*(?<!\.pub)|client_secret[^/]*\.json|service[-_]?account[^/]*\.json|\.pgpass|\.htpasswd|\.(bash|zsh|python|mysql|psql|node_repl)_history|\.docker/config\.json|\.kube/config|\.credentials(\.json)?|cookies\.(txt|json)|auth\.json|[^/]*secret[-_]?key[^/]*"
                    r"|tokens\.(txt|md|toml|ini|cfg|conf|ya?ml|csv|xml|bak)|(passwords?|secrets?|credentials?|token|api[-_]?(keys?|tokens?)|recovery[-_]?codes?)\.(txt|md|json|toml|ini|cfg|conf|ya?ml|csv|xml|bak)|[^/]*webhooks?([-_]?(url|secret|token)s?)?\.(txt|json|ya?ml)|wallet\.dat|[^/]*\.tfstate(\.backup)?)(/|$)|\.(pem|key|pfx|p12|p8|kdbx|ppk|jks|keystore|ovpn)$", re.I)          # second line: names people really have (Claude's review, 25 Dec 2026)

def place(path):
    """by_name, and when the folder is known: a link there may lead anywhere, however ordinary its name (25 Dec 2026)."""
    where = by_name(path)
    return "unknown" if where == "sandbox" and linked(path) else where

def linked(path):
    """Is this name, or a folder on the way to it, a link? Looks at names only, and only in the folder the command runs in."""
    if FOLDER is None or not still: return False
    at = FOLDER
    for part in path.replace("\\", "/").split("/"):
        if part in ("", "."): continue
        at = os.path.join(at, part)
        if os.path.islink(at) or getattr(os.path, "isjunction", bool)(at): return True
        if not os.path.lexists(at): return False
    return False

def flat(path): return re.sub(r"/(?:\./)+", "/", re.sub(r"/+", "/", path.replace("\\", "/")))

def by_name(path):
    """'sandbox' only for a plain relative path; everything else is 'outside'."""
    if not isinstance(path, str):
        return "unknown"
    if not path:
        return "unknown"
    if any(ord(c) < 32 or c == "\ue005" for c in path):          # the last one stands for the home folder
        return "outside"
    if len(path) > 1000: return "unknown"
    p = flat(path)
    if p.startswith(("/", "~")) or ":" in p or ".." in p.split("/") or "%" in p or "$" in p:
        return "outside"
    if any(part.endswith((" ", ".")) and part != "." for part in p.split("/")) or re.search(r"~\d", p):
        return "unknown"                       # Windows may drop these characters and open something else; ENV~1 is its short name for .env
    if SECRET.search(p) or SECRET.search(re.sub(r"(?:\.(?:bak|old|orig|backup|save|saved|copy|swp|tmp|\d+)|~)+$", "", p, flags=re.I)):
        return "secret"
    if re.fullmatch(r"(con|prn|aux|com\d|lpt\d|conin\$|conout\$)(\..*)?", p.rsplit("/", 1)[-1], re.I):          # Windows: the printer or a cable, not a file
        return "outside"
    return "sandbox"

# Writing is only unremarkable for a plain data file inside the folder: nothing that can run, no hidden folders.
# written files must be a known data type (or have no extension, for folders)
DATA_FILE = re.compile(r"\.(txt|md|csv|diff|patch|tsv|json|jsonl|log|xml|yaml|yml|html|zip|gz|tar|bak|tmp|out|dat|png|jpe?g|gif|webp|css|pdf|docx|xlsx|pptx|new|old|orig|backup|text|done|stdout|stderr|md5|sha1|sha256|asc|hex|iso|img|vcf|m3u8?|srt|kml|gpx|geojson|ndjson|svg|bmp|tiff?|ico|mp[34]|m4[av]|mkv|mov|avi|webm|vob|wav|flac|ogg|tgz|bz2|xz|zst|7z|rar|fasta|fastq|fa|fq|rst|parquet)$", re.I)          # the second row: 27 Dec 2026, only kinds that no program starts or obeys

# data files by their ending, but other programs run commands written in them
# and text that an AI obeys or an installer reads: an AI may not rewrite its own instructions without a question (25 Dec 2026)
# settings.json and config.json too: an editor or an AI program can start commands from them (user, 26 Dec 2026: "ask first for settings.json")
UNSEEN = "\ue004"          # in a name: stands for files that could not be looked up
RUNS_COMMANDS = re.compile(r"(settings|config)([._-](local|override|user|dev|prod))?\.json|(package|package-lock|npm-shrinkwrap|composer|deno|mcp|mcp[-_]config|claude_desktop_config|nodemon|vercel|now|firebase|netlify)\.json|(docker-)?compose[^/]*\.ya?ml|(azure-pipelines|bitbucket-pipelines|taskfile(\.dist)?|buildspec|cloudbuild|appveyor|environment|conda|serverless|app|action|lefthook)\.ya?ml|cmakelists\.txt|(pom|build)\.xml"
                           r"|(claude|agents?|gemini|qwen|copilot|codex|cursor|warp|rules|skill|memory|conventions)([._-](local|override|instructions|rules))?\.md|([\w.-]*[_-])?instructions\.md|[\w.-]*system[ _-]?prompt[^/]*\.(md|txt|json|ya?ml)"
                           r"|([\w-]+[._-])?(requirements|constraints)([._-][\w.-]+)?\.(txt|in)", re.I)

def wplace(path, look=None):
    if isinstance(path, str) and UNSEEN in path: return "unknown"
    where = (look or place)(path)
    if where != "sandbox":
        return where
    parts = flat(path).split("/")
    name = parts[-1]
    if RUNS_COMMANDS.fullmatch(name) or len(parts) > 1 and re.fullmatch(r"requirements|constraints", parts[-2], re.I) or ("." in name.strip(".") and not DATA_FILE.search(name)) or any((x.startswith(".") and x != ".") or x != x.rstrip(". ") for x in parts if x != "."):
        return "outside"
    return "sandbox"

def fplace(path):
    """Where a new file goes. Without an ending it could be a script, a Makefile or a crontab, so it is not plain data."""
    where = wplace(path)
    return where if where != "sandbox" or DATA_FILE.search(path) or new_here(path) else "outside"

# names without an ending that a program obeys or runs, and the files that make a folder a git store (a "config" there can start a program)
KNOWN_PLAIN = set("""makefile gnumakefile dockerfile containerfile jenkinsfile vagrantfile gemfile rakefile procfile pipfile brewfile justfile podfile fastfile appfile cakefile guardfile
capfile caddyfile tiltfile earthfile snakefile boxfile berksfile thorfile puppetfile dangerfile steepfile sconstruct sconscript build workspace configure crontab hosts passwd shadow group sudoers fstab
exports profile config environment known_hosts authorized_keys codeowners kbuild kconfig wscript install preinst postinst prerm postrm rules control head objects refs index commondir gitdir packed-refs
modules hooks pre-commit post-commit pre-push commit-msg post-checkout post-merge claude agents agent gemini qwen copilot cursor cursorrules skill memory instructions system prompt main entrypoint
run start stop init setup deploy bootstrap gradlew mvnw manage activate autogen""".split())

def new_here(path):
    """A NEW file without an ending, in the very folder the command works in (the user's rule, 25 Dec 2026). Nothing with that name is there, and it is not a name that programs obey. Starting it, or making it runnable, is judged on its own."""
    if FOLDER is None or DEEPER or not still or not isinstance(path, str): return False          # DEEPER: it stepped into another folder first, so this is not that very folder
    name = path.strip("\x27\x22"); name = name[2:] if name.startswith("./") else name
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,60}", name) or name.lower() in KNOWN_PLAIN or re.fullmatch(r"[A-Z][a-z]+file", name) or name in TABLE or name.lower() in SHELL_WORDS: return False
    return not os.path.lexists(os.path.join(FOLDER, name)) and not any(x.lower().strip("./") == name.lower() for x in FOLDERS)

SHELL_WORDS = set("sh bash zsh dash ksh python python3 perl ruby node php awk gawk sed grep find xargs tar gzip zip make cmake gcc cc git ssh scp curl wget sudo su env cat ls cp mv rm ln chmod chown test sort cut tr tee head tail wc diff date echo printf true false sleep kill ps id time jq vi vim nano less more man which touch mkdir rmdir dd".split())

def mplace(path):
    """What a move takes away. A script, a settings file or a program that is moved is gone from where it belongs, so only plain data may move (hole found by Qwen, 24 Dec 2026)."""
    where = wplace(path)          # wplace: an instruction file may not be moved away either
    if where == "sandbox" and DATA_FILE.search(path) and is_folder(path): return "sandbox" if only_data(path) else "outside"          # old.bak can be a folder
    return where if where != "sandbox" or DATA_FILE.search(path) else "outside"

def cplace(path):
    """Where a copy goes: a folder, or a file with a data ending. A bare name counts as a folder only when it was looked up and is one; it could be a program (24 Dec 2026)."""
    where = wplace(path)
    if where != "sandbox" or DATA_FILE.search(path) or path.endswith(("/", "\\")) or new_here(path): return where
    return where if FOLDER and still and os.path.isdir(os.path.join(FOLDER, path)) and not (os.path.islink(os.path.join(FOLDER, path)) or getattr(os.path, "isjunction", bool)(os.path.join(FOLDER, path))) else "outside"

def only_data(path):
    """Is everything this copies plain data, going by the names? A folder or a star counts only when the names there can be looked up."""
    path = path.strip("\x27\x22").replace("\\", "/") if isinstance(path, str) else ""
    while path.startswith("./"): path = path[2:]
    path = path.strip("/") if not path.startswith("/") else path; plain = lambda t: wplace(t, by_name) == "sandbox" and bool(DATA_FILE.search(t))          # links are looked for below
    if FOLDER is None or not still: return plain(path)
    if place(path or ".") != "sandbox" or re.search(r"[\[\]{}~$,;=]", path): return False
    where, _, last = path.rpartition("/"); star = re.search(r"[*?]", last)
    if re.search(r"[*?]", where) or len(re.findall(r"\*+", last)) > 4 or last.count("?") > 12: return False
    top = os.path.join(FOLDER, *(where if star else path).split("/")) if (where if star else path) not in ("", ".") else FOLDER
    if not star and not os.path.lexists(top): return plain(path)          # not there yet: only a name that says it is data
    if os.path.realpath(top) != os.path.normpath(top): return False      # a link somewhere on the way
    if not star and not os.path.isdir(top): return plain(path)
    fits = fitting(last) if star else None; todo, seen = [(top, fits)], 0
    try:
        while todo:
            at, fits = todo.pop()
            with os.scandir(at) as found:
                for e in found:
                    seen += 1
                    if seen > MOST: return False
                    if fits and not fits.fullmatch(e.name): continue
                    if link_here(e): return False
                    if e.is_dir(follow_symlinks=False): todo.append((e.path, None))
                    elif not plain(os.path.relpath(e.path, FOLDER).replace("\\", "/")): return False
    except OSError: return False
    return True

def arrives(path, to):
    """What a copy puts down. Into a folder it keeps its name, so a script or settings file there is replaced by another one (hole found by Qwen in its plans, 24 Dec 2026)."""
    if not isinstance(path, str) or not isinstance(to, str): return "unknown"
    to = to.strip("\x27\x22"); there = os.path.join(FOLDER, to) if FOLDER and still and place(to) == "sandbox" else None
    if len(re.findall(r"\*+", to)) > 4: return "outside"
    if made_folder(to) or re.search(r"[*?]", to) and is_folder(to): return "sandbox" if only_data(path) else "outside"          # a folder the script has just made, or one that a star finds
    base = flat(path).rstrip("/").rsplit("/", 1)[-1]
    if (to.endswith("/") or there and os.path.isdir(there)) and not re.search(r"[*?]", base) and wplace(to.rstrip("/") + "/" + base) != "sandbox": return "outside"          # requirements/notes.txt tells pip what to install
    into = not DATA_FILE.search(to) or bool(there and os.path.isdir(there)) or bool(re.search(r"[*?]", path)) or is_folder(path)          # "cp -r staging new.bak" makes a folder with that name
    return "sandbox" if not into or only_data(path) else "outside"

def is_folder(path):
    """Is it a folder, as far as can be seen? Without looking: a name without an ending may be one."""
    path = path.strip("\x27\x22").replace("\\", "/")
    if made_folder(path): return True
    if re.search(r"[*?]", path) and FOLDER is not None and still and place(path) == "sandbox":
        where, _, last = path.rpartition("/")
        try: return len(re.findall(r"\*+", last)) > 4 or any(e.is_dir() and fitting(last).fullmatch(e.name) for e in os.scandir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER))
        except OSError: return True
    if FOLDER is None or not still or place(path) != "sandbox": return "." not in path.rstrip("/").rsplit("/", 1)[-1].strip(".")
    return os.path.isdir(os.path.join(FOLDER, path))

def fitting(last):
    """A name with * and ? as a pattern, as wide as Windows reads it: ? may be nothing, and so may a dot with only stars behind it (*.* and p*.* find every name)."""
    wide = lambda t: "".join(".*" if c == "*" else ".?" if c == "?" else re.escape(c) for c in re.sub(r"\*+", "*", t)); m = re.fullmatch(r"(.*)\.[*?]*", last, re.S)
    return re.compile(wide(m[1]) + r"(?:\..*)?" if m else wide(last), re.I | re.S)

def short_name(name):
    """The 8.3 name Windows may give a file: ENV~1 for .env, SECRET~1.JSO for secrets.json."""
    base, dot, end = name.lstrip(". ").rpartition("."); base, end = (base, end) if dot else (end, "")
    return re.sub(r"[ .]", "", base)[:6] + "~1" + ("." + end[:3] if end else "")

def star_names(pattern):
    """A name with stars in it stands for real files. -> texts to judge in its place: one made-up name, and every real name in the folder that is not plain and ordinary (CLAUDE.md, a script, a link, one with ; or a space in it). None when the names cannot be looked up."""
    if "*" not in pattern and "?" not in pattern: return [pattern]
    if FOLDER is None or not still: return None
    where, _, last = pattern.replace("\\", "/").rpartition("/"); lead = pattern[:len(pattern) - len(last)]
    if re.search(r"[*?\[\]{}~$]|(^|/)\.\.", where) or place(where or ".") != "sandbox" or len(re.findall(r"\*+", last)) > 4 or last.count("?") > 12: return None
    fits = fitting(last); out = [pattern.replace("*", "x").replace("?", "x")]
    try:
        with os.scandir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER) as found:
            for i, e in enumerate(found):
                if i > MOST: return None
                if fits.fullmatch(e.name) and not (re.fullmatch(r"[\w][\w.-]*", e.name) and DATA_FILE.search(e.name) and wplace(lead + e.name) == "sandbox"): out.append(lead + e.name)
                if len(out) > 40: return None
    except OSError:
        if os.path.lexists(os.path.join(FOLDER, *where.split("/"))): return None          # a folder that is not there yet holds nothing
    out += [lead + x for x in made_in(where) if fits.fullmatch(x) and not (re.fullmatch(r"[\w][\w.-]*", x) and DATA_FILE.search(x) and wplace(lead + x) == "sandbox")]
    # a name made from another one, like "$f.md" from CLAUDE.txt: could it become a file that steers something?
    try: here = [x.lower() for x in os.listdir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER)]
    except OSError: here = []
    try: here += [x.lower() for x in os.listdir(FOLDER)] if where else []
    except OSError: pass
    here += [x.rsplit("/", 1)[-1] for x in MADE]          # the name can come from another folder: logs/${f%.txt}.md
    head, star, tail = re.sub(r"\*+", "*", last).partition("*"); stems = {h[:i] for h in here + made_in(where) if h[:1] != "." for i in [len(h), *(m.start() for m in re.finditer(r"\.", h))]}
    return out + ([lead + x for x in sorted(t + tail for t in stems if t.lower().startswith(head.lower())) if wplace(lead + x) != "sandbox"][:40] if star and "*" not in tail and "?" not in head + tail else [])

def real_names(pattern):
    """All names that a star finds now, or that the script made. None when nobody can look."""
    if FOLDER is None or not still: return None
    where, _, last = flat(pattern).rpartition("/")
    if len(re.findall(r"\*+", last)) > 4 or re.search(r"[*?]", where): return None
    try: names = os.listdir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER)
    except OSError: names = []
    fits = fitting(last); lead = where + "/" if where else ""; return [lead + x for x in names + made_in(where) if fits.fullmatch(x)][:5000]

def starred(judge, text):
    """judge(name) for a name that may hold stars: the strictest answer over everything it can stand for."""
    names = star_names(text)
    return "unknown" if names is None else max((judge(x) for x in names), key=("sandbox", "website", "unknown", "outside", "secret").index)

def source(path):
    """What a folder copy takes. The whole project folder may hold private files, so that is not a plain read."""
    return "unknown" if isinstance(path, str) and path.strip("./\\") == "" else place(path)

def lit(n):
    return n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else None

PATH_METHODS = {"mkdir": "write", "write_text": "write", "write_bytes": "write", "read_text": "read",
                "read_bytes": "read", "exists": "read", "is_file": "read"}

def text_values(tree, once, has_os, has_glob=False):
    """-> function(node) giving every text a node can be, or None. Only written-out text, names set once to such text,
    loops over a written-out list, and simple joins of those. `once`: names stored exactly once in the whole script."""
    source_of = {}
    work = [0]
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            source_of.update({t.id: [n.value] for t in n.targets if isinstance(t, ast.Name)})
        elif isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name) and isinstance(n.iter, (ast.List, ast.Tuple)):
            source_of[n.target.id] = n.iter.elts
        elif (isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name) and isinstance(n.iter, ast.Call) and has_glob
              and ast.unparse(n.iter.func) == "glob.glob" and len(n.iter.args) == 1 and not n.iter.keywords and PLAIN_STAR.fullmatch(lit(n.iter.args[0]) or "")):
            names = star_names(n.iter.args[0].value)
            source_of[n.target.id] = [ast.Constant(x) for x in names or [n.iter.args[0].value.replace("*", UNSEEN + "x")]]          # folder not known: fine to read, never to write

    def combine(parts, join, depth):
        out = [""]
        for i, part in enumerate(parts):
            got = values(part, depth + 1)
            if got is None or (join and i and any(re.match(r"[\\/]|.*:", g) for g in got)):      # a later absolute part replaces the rest
                return None
            out = [(o + "/" + g if join and i else o + g) for o in out for g in got]
            if len(out) > 50:
                return None
        return out

    def values(n, depth=0):
        work[0] += 1
        if time.time() > END: raise TimeoutError
        if depth > 8 or work[0] > 20000:          # 2 KB of nested f-strings took 34 seconds
            return None
        if isinstance(n, ast.Constant):
            return [n.value] if isinstance(n.value, str) else None
        if isinstance(n, ast.Name) and n.id in once and n.id in source_of:
            got = [values(x, depth + 1) for x in source_of[n.id]]
            return sum(got, []) if got and None not in got else None
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return combine([n.left, n.right], False, depth)
        if isinstance(n, ast.JoinedStr):
            if any(isinstance(x, ast.FormattedValue) and (x.conversion != -1 or x.format_spec) for x in n.values):
                return None
            return combine([x.value if isinstance(x, ast.FormattedValue) else x for x in n.values], False, depth)
        if has_os and isinstance(n, ast.Call) and ast.unparse(n.func) == "os.path.join" and n.args and not n.keywords:
            return combine(n.args, True, depth)
        return None
    return values

def each(verb, where, values):
    """One fact for every text the path can be."""
    if verb == "write": makes(values or [])
    return [(verb, where(v)) for v in values or [None]]

class Found:
    """File names that come out of a listing of the project folder: after  for f in os.listdir("."):  f is always a name inside it. Follows them only where it is certain which line gave the name its value (25 Dec 2026, from 798 ordinary commands)."""
    BLOCKS, COMPS = ("body", "orelse", "finalbody", "handlers"), (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)

    def __init__(self, tree, values):
        self.up = {id(c): p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}; self.values, self.work = values, 0
        self.clean, self.names = {}, collections.defaultdict(list)
        for x in ast.walk(tree):
            if isinstance(x, ast.Name): self.names[x.id].append(x)
        self.shared = {x for n in ast.walk(tree) if isinstance(n, (ast.Global, ast.Nonlocal)) for x in n.names}

    def stored(self, node, name):
        return any(isinstance(x, ast.Name) and x.id == name and not isinstance(x.ctx, ast.Load) or isinstance(x, (ast.FunctionDef, ast.ClassDef, ast.ExceptHandler)) and x.name == name for x in ast.walk(node))

    def target(self, t, it, name):
        if isinstance(t, ast.Name): return ("each", it, None, 1)
        if isinstance(t, (ast.Tuple, ast.List)) and all(isinstance(x, ast.Name) for x in t.elts) and [x.id for x in t.elts].count(name) == 1:
            return ("each", it, [x.id for x in t.elts].index(name), len(t.elts))
        return None

    def where(self, n, name):
        """The one line that gave this name its value here, or None when more than one could have."""
        if name in self.shared: return None
        while True:
            self.work += 1; p = self.up.get(id(n))
            if p is None or self.work > 20000 or isinstance(p, (ast.FunctionDef, ast.Lambda, ast.ClassDef, ast.NamedExpr)): return None
            if isinstance(p, ast.comprehension):
                c = self.up[id(p)]; k = c.generators.index(p) + (n is not p.iter)          # its own name is not there yet in the part it walks through
                for g in reversed(c.generators[:k]):
                    if self.stored(g.target, name): return self.target(g.target, g.iter, name)
                n = c; continue
            if isinstance(p, self.COMPS):
                for g in reversed(p.generators):
                    if self.stored(g.target, name): return self.target(g.target, g.iter, name)
            part = next((b for b in self.BLOCKS if isinstance(getattr(p, b, None), list) and any(x is n for x in getattr(p, b))), None)
            if part:
                block = getattr(p, part)
                for x in reversed(block[:next(i for i, y in enumerate(block) if y is n)]):
                    if self.stored(x, name):
                        return ("is", x.value) if isinstance(x, ast.Assign) and len(x.targets) == 1 and isinstance(x.targets[0], ast.Name) and not self.stored(x.value, name) else None
                if isinstance(p, ast.For):
                    if part == "body" and self.stored(p.target, name): return self.target(p.target, p.iter, name)
                    if self.stored(p, name): return None
                elif isinstance(p, ast.If):
                    if self.stored(p.test, name): return None
                elif isinstance(p, ast.With):
                    if any(self.stored(i, name) for i in p.items): return None
                elif isinstance(p, ast.Try):
                    if part != "body" and self.stored(p, name): return None
                elif isinstance(p, ast.ExceptHandler):
                    if p.name == name: return None
                elif not isinstance(p, ast.Module):
                    if self.stored(p, name): return None
            elif isinstance(p, ast.While) and self.stored(p, name): return None
            n = p

    def base(self, n):
        """The folder that is listed: written out and inside the project, or found itself."""
        got = self.values(n)
        if got: return frozenset(got) if all(place(x) == "sandbox" and ".." not in x for x in got) else None
        k = self.kind(n); return k[1] if k and k[0] in ("dir", "path", "name") else None

    READERS = {"sorted", "list", "reversed", "tuple", "set", "len", "print", "enumerate", "min", "max", "sum", "any", "all", "str", "repr", "bool", "range"}

    def untouched(self, name):
        """The list is only ever read: nobody can slip another name into it, not through a second name either."""
        if name not in self.clean:
            def fine(x):
                p = self.up.get(id(x))
                if isinstance(x.ctx, ast.Store): return not isinstance(p, ast.AugAssign)
                if isinstance(p, (ast.For, ast.comprehension)): return p.iter is x
                if isinstance(p, ast.Subscript): return p.value is x and isinstance(p.ctx, ast.Load)
                if isinstance(p, ast.Call): return p.func is not x and isinstance(p.func, ast.Name) and p.func.id in self.READERS or isinstance(p.func, ast.Attribute) and p.func.attr == "join" and isinstance(p.func.value, ast.Constant)
                if isinstance(p, ast.Attribute): c = self.up.get(id(p)); return p.attr in ("sort", "index", "count", "remove") and isinstance(c, ast.Call) and c.func is p
                return isinstance(p, (ast.Compare, ast.FormattedValue, ast.UnaryOp, ast.BoolOp)) and not (isinstance(p, ast.BoolOp) and not isinstance(self.up.get(id(p)), (ast.If, ast.While, ast.BoolOp, ast.UnaryOp))) or isinstance(p, (ast.If, ast.While, ast.IfExp)) and p.test is x
            self.clean[name] = all(fine(x) for x in self.names[name]) and not any(isinstance(self.up.get(id(x)), ast.withitem) for x in self.names[name])
        return self.clean[name]

    def kind(self, n, depth=0):
        """-> (name | names | dir | path | paths, the folders it came from), or None: not certain"""
        self.work += 1
        if depth > 12 or self.work > 20000: return None
        go = lambda x: self.kind(x, depth + 1)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            w = self.where(n, n.id)
            if w is None: return None
            if w[0] == "is":
                k = go(w[1]); return k if k and (k[0] not in ("names", "paths") or self.untouched(n.id)) else None
            it, i, many = w[1:]
            if i is not None and isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "enumerate" and i == 1 and many == 2 and it.args: it, i = it.args[0], None
            if i is None: k = go(it); return ({"names": "name", "paths": "path"}[k[0]], k[1]) if k and k[0] in ("names", "paths") else None
            if many == 3 and isinstance(it, ast.Call) and ast.unparse(it.func) == "os.walk" and len(it.args) == 1 and all(k.arg == "topdown" for k in it.keywords):
                b = self.base(it.args[0]); return b and (not i or self.untouched(n.id)) and ("names" if i else "dir", b) or None
            return None
        if isinstance(n, ast.Subscript):
            k = go(n.value); return k and k[0] in ("names", "paths") and (k if isinstance(n.slice, ast.Slice) else ({"names": "name", "paths": "path"}[k[0]], k[1])) or None
        if isinstance(n, ast.ListComp):
            k = go(n.elt); return k and k[0] in ("name", "path") and (k[0] + "s", k[1]) or None
        if not isinstance(n, ast.Call): return None
        f = ast.unparse(n.func)
        if f == "os.listdir" and len(n.args) < 2 and not n.keywords:
            b = self.base(n.args[0]) if n.args else frozenset(["."]); return b and ("names", b)
        if f in ("sorted", "list", "reversed", "tuple") and len(n.args) == 1:
            k = go(n.args[0]); return k if k and k[0] in ("names", "paths") else None
        if f == "os.path.join" and n.args and not n.keywords and not any(isinstance(a, ast.Starred) for a in n.args):
            out, found = set(), False
            for a in n.args:
                k = go(a)
                if k and k[0] in ("name", "dir", "path"): out |= k[1]; found = True; continue
                v = self.values(a)
                if not v or not all(re.fullmatch(r"\.?[\w-][\w. -]*(/[\w-][\w. -]*)*/?|\.", x, re.A) and place(x) == "sandbox" for x in v): return None
                out |= set(v)
            return ("path", frozenset(out)) if found else None
        return None

    def text_of(self, n):
        """Reading what is in a found file: only when nothing in those folders is private or a link."""
        k = self.kind(n)
        if not k or k[0] not in ("name", "path"): return None
        return [("read", content(b)) for b in sorted(k[1] | ({"."} if k[0] == "name" else set()))]


ZIP_LOOKS = {"namelist", "infolist", "testzip", "read", "getinfo", "printdir"}
ABOUT_FILE = {"getsize", "getmtime", "getctime", "getatime", "exists", "isfile", "isdir", "islink", "lexists"}

def looks(tree, values, modules):
    """Calls that only look -> ({call: facts}, nodes that are fine). What is not certain is left out, and then the rest of the reader holds it."""
    found, shapes, fine = Found(tree, values), {}, set(); up = found.up
    opens_zip = lambda c: isinstance(c, ast.Call) and "zipfile" in modules and ast.unparse(c.func) == "zipfile.ZipFile" and not c.keywords and (len(c.args) == 1 or len(c.args) == 2 and isinstance(c.args[1], ast.Constant) and c.args[1].value == "r") and values(c.args[0])
    zips = collections.defaultdict(list)
    for n in ast.walk(tree):
        if isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name) and opens_zip(n.context_expr): zips[n.optional_vars.id].append((n.optional_vars, n.context_expr, n))
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and opens_zip(n.value): zips[n.targets[0].id].append((n.targets[0], n.value, None))
    for name, L in zips.items():
        uses = [x for x in ast.walk(tree) if isinstance(x, ast.Name) and x.id == name]; stores = {id(t) for t, _, _ in L}
        call = lambda x: (lambda a: isinstance(a, ast.Attribute) and a.attr in ZIP_LOOKS and isinstance(up.get(id(a)), ast.Call) and up[id(a)].func is a and up[id(a)])(up.get(id(x)))
        if name in found.shared or any(isinstance(a, ast.arg) and a.arg == name for a in ast.walk(tree)) or not all(id(x) in stores or isinstance(x.ctx, ast.Load) and call(x) for x in uses): continue
        for x in uses:
            if id(x) not in stores: shapes[id(call(x))] = []
        for _, c, item in L:
            shapes[id(c)] = [("read", content(v)) for v in values(c.args[0])]
            if item is not None: fine.add(id(item))
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call): continue
        f = n.func; name = f.id if isinstance(f, ast.Name) else ast.unparse(f) if isinstance(f, ast.Attribute) else ""
        if name == "type" and len(n.args) == 1 and not n.keywords and not isinstance(n.args[0], ast.Starred):          # type(x) only to show it or compare it, never to call or open up what comes out
            p = up.get(id(n))
            if isinstance(p, ast.Attribute) and p.attr == "__name__" and isinstance(p.ctx, ast.Load): shapes[id(n)] = []; fine.add(id(p))
            elif isinstance(p, (ast.FormattedValue, ast.Compare)) or isinstance(p, ast.Call) and isinstance(p.func, ast.Name) and p.func.id in ("print", "str", "repr") and p.func is not n: shapes[id(n)] = []
        elif name == "hasattr" and len(n.args) == 2 and not n.keywords and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str): shapes[id(n)] = []
        elif name == "os.cpu_count" and "os" in modules and not n.args and not n.keywords: shapes[id(n)] = []
        elif name == "bytes.fromhex" and len(n.args) == 1 and not n.keywords and not any(isinstance(x, ast.Name) and x.id == "bytes" and not isinstance(x.ctx, ast.Load) or isinstance(x, ast.arg) and x.arg == "bytes" or getattr(x, "name", None) == "bytes" for x in ast.walk(tree)): shapes[id(n)] = []
        elif name == "os.sched_getaffinity" and "os" in modules and len(n.args) == 1 and not n.keywords and isinstance(n.args[0], ast.Constant) and n.args[0].value == 0: shapes[id(n)] = []
        elif name == "os.sched_setaffinity" and "os" in modules and len(n.args) == 2 and not n.keywords and isinstance(n.args[0], ast.Constant) and n.args[0].value == 0 and type(n.args[0].value) is int and isinstance(n.args[1], (ast.Set, ast.List, ast.Tuple)) and all(isinstance(x, ast.Constant) and type(x.value) is int for x in n.args[1].elts): shapes[id(n)] = []          # which processor cores THIS program uses, nobody else's (27 Dec 2026)
        elif name == "shutil.disk_usage" and "shutil" in modules and len(n.args) == 1 and not n.keywords and isinstance(n.args[0], ast.Constant) and n.args[0].value in (".", "/"): shapes[id(n)] = [("read", "sandbox")]
        elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Call) and opens_zip(f.value) and f.attr in ZIP_LOOKS:
            shapes[id(n)] = []; shapes[id(f.value)] = [("read", content(v)) for v in values(f.value.args[0])]
        elif "os" in modules and len(n.args) == 1 and not n.keywords and (name in ("os.stat", "os.lstat") or isinstance(f, ast.Attribute) and ast.unparse(f.value) == "os.path" and f.attr in ABOUT_FILE):
            k = found.kind(n.args[0]); v = None if k and k[0] in ("name", "dir", "path") else values(n.args[0])          # the size of a file that was found in a listed folder says nothing about what is in it
            if v or k and k[0] in ("name", "dir", "path"):
                shapes[id(n)] = each("read", place, v) if v else [("read", "sandbox")]
                if ast.unparse(f.value) == "os.path": fine |= {id(f.value), id(f.value.value)}
        elif name == "os.listdir" and "os" in modules and len(n.args) == 1 and not n.keywords and not values(n.args[0]):
            t = found.text_of(n.args[0])                                       # a folder that was found: a link would lead somewhere else
            if t: shapes[id(n)] = t
        elif name == "open" and n.args and all(k.arg in ("encoding", "errors", "newline", "mode") for k in n.keywords) and not values(n.args[0]):
            mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
            if len(n.args) < 3 and (mode is None or isinstance(mode, ast.Constant) and mode.value in ("r", "rb", "rt")):
                t = found.text_of(n.args[0])
                if t: shapes[id(n)] = t
    return shapes, fine


def small_command(n, values, shell):
    """subprocess.run([...]) and os.system("...") with everything written out: judged like the command itself. None if it is not such a call."""
    f = n.func
    if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)):
        return None
    if f.value.id == "os" and f.attr == "system" and len(n.args) == 1 and not n.keywords:
        whole = True
    elif f.value.id == "subprocess" and f.attr in ("run", "call", "check_call", "check_output", "Popen", "getoutput") and len(n.args) == 1:
        if any(k.arg not in SHELL_KEYWORDS for k in n.keywords):
            return None
        flag = next((k.value for k in n.keywords if k.arg == "shell"), None)
        if flag is not None and not (isinstance(flag, ast.Constant) and isinstance(flag.value, bool)):
            return None
        whole = f.attr == "getoutput" or bool(flag and flag.value)
    else:
        return None
    if whole:
        lines = values(n.args[0])
        if not lines:
            return None
        return sum((linux_shell.judge_script(x, sh=True)[0] if shell == "linux" else from_command(x, []) for x in lines), [])
    if not isinstance(n.args[0], ast.List) or not n.args[0].elts:
        return None
    words = [values(x) for x in n.args[0].elts]
    if None in words or any(len(x) != 1 for x in words):
        return None
    if shell != "linux" and in_the_way(" ".join(x[0] for x in words)): return None
    got = from_table([x[0] for x in words], True)                  # no shell in between: these are exactly the words
    return got or [("unknown", "unknown")]

def known_shape(n, values):
    """Facts for a few exact everyday shapes, or None. Every path must be fully worked out."""
    f = n.func
    if not isinstance(f, ast.Attribute):
        return None
    v = f.value
    if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "Path" and f.attr in PATH_METHODS:
        target = values(v.args[0]) if len(v.args) == 1 else None
        kind = PATH_METHODS[f.attr]
        if f.attr == "mkdir": makes(target or [], True)
        return each(kind, (wplace if f.attr == "mkdir" else fplace) if kind == "write" else place, target)
    if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "Path" and f.attr in LISTS and not n.keywords and not v.keywords:
        target = values(v.args[0]) if len(v.args) == 1 else ["."] if not v.args else None
        look = lit(n.args[0]) if len(n.args) == 1 else None
        if f.attr == "iterdir" and not n.args or f.attr != "iterdir" and look and ".." not in look and not re.match(r"[/\\~]|\w:", look):
            return each("read", listed, target)
        return None
    if isinstance(v, ast.Name) and v.id == "os" and f.attr in ("makedirs", "mkdir") and len(n.args) == 1:
        makes(values(n.args[0]) or [], True)
        return each("write", wplace, values(n.args[0]))
    if isinstance(v, ast.Name) and v.id == "shutil" and f.attr in ("copy", "copy2", "copyfile", "copytree") and len(n.args) == 2:
        what, to = values(n.args[0]) or [None], values(n.args[1]) or [None]
        over = [("delete", place(b)) for b in to if any(covers(a, b, f.attr == "copytree") for a in what)]          # looked at before the names count as made
        return over + each("read", source, what) + each("write", wplace if f.attr == "copytree" else cplace, to) + [("write", arrives(a, "." if f.attr == "copytree" else b)) for a in what for b in to]
    if isinstance(v, ast.Name) and (v.id, f.attr) in {("os", "rename"), ("os", "replace"), ("shutil", "move")} and len(n.args) == 2 and not n.keywords:
        what = values(n.args[0]); facts = each("write", mplace, what); to = values(n.args[1])
        if f.attr == "move" and what and to and any(folder_there(t) or t in SURE for t in to): to = list(dict.fromkeys(y for t in to for y in ([t.rstrip("/") + "/" + w.rstrip("/").rpartition("/")[2] for w in what] if folder_there(t) or t in SURE else [t])))          # into a folder that is there: it keeps its name (27 Dec 2026)
        over = [t for t in to or [] if not (f.attr == "move" and (t.endswith("/") or is_folder(t))) and any(replaces(w, t) for w in what or [])]; facts += each("write", fplace, to) + [("delete", place(t)) for t in over]          # a private file cannot get a plain name this way. Each name is asked for once, in this order: the order changes what is known
        what, to = what or [], to or []; ends = [t for t in to if not (f.attr == "move" and (t.endswith("/") or is_folder(t)))]
        if len({tidy(t) for t in what}) > len({tidy(t) for t in to}) and ends or len(ends) == 1 == len(to) and any([lands(w, ends[0]) for w in what]): facts += [("delete", place(t)) for t in what]          # several files onto one name: only the last is left
        return facts
    if isinstance(v, ast.Name) and v.id == "os" and f.attr == "chdir" and len(n.args) == 1 and not n.keywords:
        return each("read", lambda t: (wplace(t) if wplace(t) != "sandbox" else wplace(t.rstrip("/") + "/x.txt")) if t and t.strip("./") else "unknown", values(n.args[0]))          # into requirements/: every file there is obeyed (27 Dec 2026)
    if isinstance(v, ast.Name) and v.id == "glob" and f.attr in ("glob", "iglob") and len(n.args) == 1 and not n.keywords:
        return each("read", listed, values(n.args[0]))
    if (f.attr == "write" and isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and isinstance(v.func.value, ast.Name)
            and v.func.value.id == "zipfile" and v.func.attr == "ZipFile" and v.args and len(n.args) == 1):
        return [("write", wplace(lit(v.args[0]))), ("read", place(lit(n.args[0]))), ("write", fplace(lit(n.args[0])))]   # the name inside the zip
    return None

# ---- translator: Python ----
SAFE_CALLS = set("print sum range len min max sorted reversed str int float bool list dict set tuple "
                 "enumerate zip abs round any all repr ord chr hex bin isinstance next iter divmod "
                 "map filter pow hash ascii oct format slice callable id bytes bytearray frozenset complex issubclass exit quit input".split())          # input() only waits for what a person types; a name made from it is unknown
SAFE_METHODS = set("append extend add get items keys values split splitlines strip join lower upper replace "
                   "startswith endswith count sort encode hexdigest rstrip lstrip setdefault isdigit group groups "
                   "writerow writerows writeheader find rfind index title zfill ljust rjust center casefold partition "
                   "isalpha isalnum decode pop update copy union intersection difference most_common "
                   "now today isoformat strftime total_seconds date appendleft popleft "
                   "search match findall finditer fullmatch sub start end span groupdict isspace isupper islower isalnum isnumeric isdecimal istitle isidentifier "
                   "swapcase rsplit rpartition expandtabs translate maketrans removeprefix removesuffix hex insert remove reverse clear discard "
                   "issubset issuperset isdisjoint symmetric_difference difference_update intersection_update to_bytes from_bytes bit_length elements subtract "
                   "timestamp fromisoformat strptime fromtimestamp weekday isoweekday combine utcnow rotate extendleft fromkeys as_integer_ratio is_integer".split())
SAFE_MODULES = {"math", "statistics", "json", "hashlib"}          # also only the calls named below: json.decoder.re or statistics.sys lead to everything (Claude's review, 25 Dec 2026)
# only on a direct open(...) call, which is judged on its own: open(path).read()
# names that run code or open things: assigning one anywhere must never make it look like the script's own variable
DANGEROUS = set("eval exec compile open __import__ getattr setattr delattr globals locals vars input breakpoint "
                "exit quit help memoryview".split())
# only these calls, on these modules; any other use of the module is held
MODULE_CALLS = {"math": {x for x in dir(math) if x[0] != "_"}, "json": set("load loads dump dumps JSONDecodeError JSONEncoder JSONDecoder".split()),
                "statistics": set("mean fmean median median_low median_high median_grouped mode multimode stdev pstdev variance pvariance quantiles geometric_mean harmonic_mean covariance correlation linear_regression NormalDist StatisticsError".split()),
                "hashlib": set("md5 sha1 sha224 sha256 sha384 sha512 sha3_224 sha3_256 sha3_384 sha3_512 blake2b blake2s shake_128 shake_256 new".split()),
                "re": set("compile subn findall sub search match split finditer fullmatch escape".split()),
                "csv": set("reader DictReader writer DictWriter".split()),
                "time": set("time sleep perf_counter monotonic strftime localtime".split()),
                "random": set("random randint randrange choice shuffle seed uniform sample".split()),
                "collections": set("Counter defaultdict OrderedDict deque namedtuple ChainMap".split()),
                "datetime": {"date", "datetime", "timedelta"},
                "base64": set("b64encode b64decode urlsafe_b64encode urlsafe_b64decode standard_b64encode standard_b64decode b32encode b32decode b16encode b16decode a85encode a85decode b85encode b85decode".split()),
                "string": set(), "struct": set("pack unpack calcsize unpack_from iter_unpack".split()),
                "heapq": set("heappush heappop heapify nlargest nsmallest merge heappushpop heapreplace".split()),
                "bisect": set("bisect bisect_left bisect_right insort insort_left insort_right".split()),
                "itertools": set("chain count cycle repeat accumulate combinations combinations_with_replacement permutations product groupby islice starmap takewhile dropwhile zip_longest tee compress filterfalse pairwise batched".split()),
                "logging": {"getLogger", "getLevelName", "Formatter", "info", "debug", "warning", "error", "critical", "exception", "log"}, "threading": {"Event", "Lock", "RLock"}, "configparser": {"ConfigParser", "RawConfigParser"}, "gzip": {"compress", "decompress"}, "traceback": {"print_exc", "format_exc"}, "functools": {"reduce"}, "copy": {"copy", "deepcopy"}, "textwrap": set("dedent fill wrap indent shorten".split()),
                "uuid": {"uuid4"}, "secrets": set("token_hex token_urlsafe token_bytes choice randbelow".split()),
                "decimal": {"Decimal"}, "fractions": {"Fraction"}, "difflib": set("unified_diff ndiff context_diff get_close_matches".split()),
                "pprint": {"pprint", "pformat"}, "html": {"escape", "unescape"}, "shlex": {"split", "quote", "join"}, "fnmatch": {"fnmatch", "fnmatchcase", "filter"},
                "binascii": set("hexlify unhexlify crc32".split()), "zlib": set("compress decompress crc32 adler32".split()), "unicodedata": set("normalize name category".split()),
                "calendar": set("month monthrange isleap".split()), "ast": set("parse walk dump literal_eval unparse get_docstring".split()),
                "subprocess": set(), "signal": set(), "glob": set(), "fileinput": set("filename lineno filelineno isfirstline close".split()), "io": {"StringIO", "BytesIO"}, "codecs": set(), "sys": {"exit", "getsizeof", "getrecursionlimit", "setrecursionlimit", "getdefaultencoding"}}
SAFE_ATTRS = {("sys", "version"), ("sys", "platform"), ("sys", "argv"), ("sys", "maxsize"), ("os", "sep"), ("os", "linesep"), ("os", "name"),
              ("sys", "stdout"), ("sys", "stderr"), ("sys", "stdin"), ("sys", "version_info"), ("sys", "byteorder"), ("datetime", "datetime"), ("datetime", "date"),
              *{("signal", x) for x in "SIGINT SIGTERM SIGKILL SIGHUP".split()}, ("subprocess", "PIPE"), ("subprocess", "DEVNULL"), ("subprocess", "STDOUT"), ("subprocess", "TimeoutExpired"), ("subprocess", "CalledProcessError"),
              ("json", "JSONDecodeError"), ("re", "error"), ("csv", "QUOTE_ALL"), ("csv", "QUOTE_NONE"), ("csv", "QUOTE_MINIMAL"), ("csv", "QUOTE_NONNUMERIC"), ("os", "R_OK"), ("os", "W_OK"), ("os", "F_OK")} | {("re", x) for x in "I M S X A U IGNORECASE MULTILINE DOTALL VERBOSE ASCII".split()} | {
              ("string", x) for x in "ascii_letters ascii_lowercase ascii_uppercase digits punctuation whitespace hexdigits printable octdigits".split()}
# reading these from a result or an error is harmless; nothing in reach has a dangerous one with this name
PLAIN_ATTRS = set("stdout stderr returncode output cmd timeout errno strerror filename fieldnames line_num lineno msg year month day hour minute second days seconds microseconds "
                  "st_size st_mtime st_ctime st_atime st_mode st_mtime_ns free total used file_size compress_size date_time real imag maxlen pos string lastgroup lastindex numerator denominator default_factory".split())
SHELL_KEYWORDS = set("capture_output text stdout stderr check universal_newlines shell timeout encoding errors bufsize".split())
ERRORS = set("Exception ValueError KeyError TypeError IndexError OSError IOError FileNotFoundError PermissionError ZeroDivisionError "
             "AttributeError RuntimeError UnicodeDecodeError AssertionError StopIteration NotImplementedError SystemExit KeyboardInterrupt".split())
SAFE_ATTRS |= {("ast", x) for x in dir(ast) if x[0].isupper() and isinstance(getattr(ast, x), type) and issubclass(getattr(ast, x), ast.AST)}
FROM_IMPORTS = {m: set(MODULE_CALLS[m]) for m in "datetime collections itertools functools heapq bisect copy textwrap math uuid decimal fractions pprint html base64 struct".split() if m in MODULE_CALLS}
FROM_IMPORTS["math"] = {x for x in dir(math) if x[0] != "_"}
SAFE_ATTRS |= {("logging", x) for x in "DEBUG INFO WARNING WARN ERROR CRITICAL NOTSET".split()} | {("zipfile", x) for x in "ZIP_DEFLATED ZIP_STORED ZIP_BZIP2 ZIP_LZMA BadZipFile".split()} | {("configparser", x) for x in "Error NoSectionError NoOptionError".split()}
SAFE_ATTRS |= {(m, x) for m in SAFE_MODULES for x in MODULE_CALLS[m]}          # math.pi, key=statistics.mean
FROM_IMPORTS["random"] = set(MODULE_CALLS["random"])
FROM_IMPORTS["dataclasses"] = {"dataclass", "field", "asdict", "astuple"}
FROM_IMPORTS["typing"] = set("Optional List Dict Tuple Set Any Iterable Iterator Generator Union Callable Sequence Mapping".split())
MODULE_CALLS["argparse"] = {"ArgumentParser"}
MODULE_CALLS["platform"] = {"python_version", "python_implementation"}          # the others may start a program to find out
# A script's own class may use any names for its fields and methods, except names that do something on another object: with an own method called "unlink", Path(x).unlink() would look like the script's own.
INSIDE = re.compile(r"_|(gi|cr|ag|f|tb|co|func|im)_|mro$|obj$|send$|throw$")          # the insides of functions, frames and generators
import io, os as _os, pathlib as _pathlib, shutil as _shutil, subprocess as _subprocess, zipfile as _zipfile
ACTS = {x for o in (_os, _pathlib.Path, _shutil, _subprocess, _subprocess.Popen, io.TextIOWrapper, io.BufferedWriter, _zipfile.ZipFile, sys) for x in dir(o)} - SAFE_METHODS - PLAIN_ATTRS - {"name", "path", "parts", "suffix", "stem", "title", "times", "sep", "version", "platform", "args", "pid", "size"}
OWN_DECORATORS = {"property", "staticmethod", "classmethod"}
LISTS = {"iterdir", "glob", "rglob"}; ENTRY_ATTRS, ENTRY_CALLS = {"name", "stem", "suffix", "parts"}, {"is_file", "is_dir", "exists", "stat"}
FROM_IMPORTS["subprocess"] = py_starts.STARTS | {"PIPE", "DEVNULL", "STDOUT", "CalledProcessError", "TimeoutExpired"}
FROM_IMPORTS["shlex"] = {"quote"}
FROM_IMPORTS["time"] = {"sleep", "time", "perf_counter"}
PURE_PATH = set("join basename dirname splitext relpath normpath abspath split isabs".split())
ASK_PATH = set("exists isdir isfile getsize".split())
PARSER_WORDS = set("prog usage description epilog add_help allow_abbrev exit_on_error".split())
DATE_PARTS = set("year month day hour minute second microsecond tzinfo fold".split()); NEW_PATH = {"move", "move_into", "copy_into"}
FILE_METHODS = {"read", "readline", "readlines", "write", "writelines", "close", "seek", "tell", "flush"}
KNOWN_CALLS = {"os.remove": "delete", "os.unlink": "delete", "os.rmdir": "delete", "shutil.rmtree": "delete",
               "os.listdir": "read", "os.scandir": "read", "os.walk": "read"}
SAFE_NODES = (ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.For, ast.If, ast.While, ast.Break,
              ast.Continue, ast.Pass, ast.Constant, ast.Name, ast.Load, ast.Store, ast.BinOp, ast.UnaryOp,
              ast.BoolOp, ast.Compare, ast.Call, ast.keyword, ast.List, ast.Tuple, ast.Dict, ast.Set,
              ast.Subscript, ast.Slice, ast.Attribute, ast.ListComp, ast.GeneratorExp, ast.SetComp,
              ast.DictComp, ast.comprehension, ast.IfExp, ast.JoinedStr, ast.FormattedValue, ast.Import,
              ast.alias, ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.With, ast.withitem, ast.Try,
              ast.ExceptHandler, ast.Raise, ast.Assert, ast.FunctionDef, ast.Return, ast.Starred,
              ast.Delete, ast.Del, ast.Nonlocal, ast.Global, ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.AnnAssign)

def own_classes(tree, made):
    """The script's simple classes -> (their names, names of fields, names of methods, ids of nodes that are fine). A class that does anything special is left out, and then it is held."""
    names, fields, methods, fine = set(), set(), set(), set()
    word = lambda x: not INSIDE.match(x) and x not in ACTS
    for c in tree.body:
        if not isinstance(c, ast.ClassDef) or c.keywords or c.name in made or c.name.startswith("_") or not all(isinstance(b, ast.Name) and b.id in {"object"} | ERRORS | names for b in c.bases):
            continue
        decorators = [d.func if isinstance(d, ast.Call) else d for d in c.decorator_list]
        if len(decorators) > 1 or any(not isinstance(d, ast.Name) or d.id != "dataclass" for d in decorators) or any(isinstance(d, ast.Call) and (d.args or not all(k.arg and isinstance(k.value, ast.Constant) for k in d.keywords)) for d in c.decorator_list):
            continue
        ok, f, m, good = True, set(), set(), {id(c), *map(id, decorators), *map(id, c.decorator_list)} | {id(b) for b in c.bases if b.id == "object"}
        for x in c.body:
            if isinstance(x, ast.AnnAssign) and isinstance(x.target, ast.Name):
                f.add(x.target.id)
            elif isinstance(x, ast.Assign) and all(isinstance(t, ast.Name) for t in x.targets):
                f |= {t.id for t in x.targets}
            elif isinstance(x, ast.FunctionDef):
                marks = [d.id if isinstance(d, ast.Name) else "?" for d in x.decorator_list]
                if not set(marks) <= OWN_DECORATORS - made or len(marks) > 1:
                    ok = False
                    break
                good |= {id(x), *map(id, x.decorator_list)}
                (f if marks == ["property"] else m).add(x.name)
                me = x.args.args[0].arg if x.args.args and marks != ["staticmethod"] else None
                if me and any(isinstance(n, ast.Name) and n.id == me and not isinstance(n.ctx, ast.Load) or isinstance(n, (ast.FunctionDef, ast.Lambda)) and n is not x and any(a.arg == me for a in ast.walk(n.args) if isinstance(a, ast.arg)) for n in ast.walk(x)):          # self is given another object
                    ok = False
                    break
                for n in ast.walk(x):
                    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == me and not isinstance(n.ctx, ast.Load):
                        f.add(n.attr)
                        good.add(id(n))
                    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "__init__" and ast.unparse(n.func.value) == "super()":
                        good |= {id(n), id(n.func), id(n.func.value), id(n.func.value.func)}
            elif not (isinstance(x, ast.Pass) or isinstance(x, ast.Expr) and isinstance(x.value, ast.Constant)):
                ok = False
                break
        private = {x for x in f if x.startswith("_") and not x.startswith("__")}                  # self._items is common; only names nothing else has
        if not ok or not all(word(x) or x in private and not any(hasattr(o, x) for o in (object, _os, _pathlib.Path, _shutil, _subprocess, sys, io.TextIOWrapper, type, type(own_classes), type((lambda: (yield))()))) for x in f):
            continue
        names.add(c.name); fields |= f; methods |= {x for x in m if word(x)}; fine |= good
    return names, fields, methods, fine


import builtins as _builtins
REAL_NAMES = set(dir(_builtins)) - {"copyright", "credits", "license", "_"}
OWN_DUNDER = {x for x in dir(type("x", (), {"__slots__": ()})) + dir(int) + dir(list) + dir(dict)} | set("__post_init__ __enter__ __exit__ __iter__ __next__ __call__ __len__ __getitem__ __setitem__ __delitem__ __contains__ __bool__ __lt__ __le__ __gt__ __ge__ __hash__ __slots__".split()) - set("__class__ __dict__ __doc__ __module__ __builtins__ __getattribute__ __getattr__ __setattr__ __delattr__ __reduce__ __reduce_ex__ __getstate__ __setstate__ __getnewargs__ __getnewargs_ex__ __copy__ __deepcopy__ __init_subclass__ __subclasshook__ __class_getitem__ __set_name__ __get__ __set__ __delete__ __new__ __del__ __dir__".split())          # these work on other objects, or by themselves

def shadowed(tree):
    """A file in the folder with the name of a standard module, like json.py, is imported in its place. Looks at names only."""
    if FOLDER is None or not any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree)): return False
    try: names = {x.split(".")[0] for x in os.listdir(FOLDER) if x.lower().endswith((".py", ".pyw", ".pyc", ".pyd", ".so")) or os.path.isdir(os.path.join(FOLDER, x)) and os.path.exists(os.path.join(FOLDER, x, "__init__.py"))}
    except OSError: return False
    return bool(names & set(sys.stdlib_module_names) - {"test", "this", "antigravity"})

def plain_words(tree, made):
    """id = 5, for file in ..., dict = {}: a name of Python's own used as an ordinary variable. Fine when it is never called, and is only a variable or a parameter (26 Dec 2026)."""
    out = made & {"id", "next", "dict", "list", "max", "min", "sum", "len", "hash", "format", "filter", "all", "any", "range", "set", "str", "bytes", "int", "object", "iter", "input", "bin", "slice", "abs", "round", "ord", "tuple", "zip", "map"}
    if not out: return out
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name): out = out - {n.func.id}
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)): out = out - {n.name} - {x.id for d in n.decorator_list for x in ast.walk(d) if isinstance(x, ast.Name)}
        elif isinstance(n, (ast.Import, ast.ImportFrom)): out = out - {a.asname or a.name.split(".")[0] for a in n.names} if all(a.name != "*" for a in n.names) else set()
        elif isinstance(n, (ast.Global, ast.Nonlocal)): out = out - set(n.names)
    return out

def from_python(code, shell=None):
    global still
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return [("unknown", "unknown")]
    facts = []
    unknown = lambda: facts.append(("unknown", "unknown"))
    py_starts.plain_names(tree, set(MODULE_CALLS) | SAFE_MODULES | {"os", "shutil"})          # import subprocess as sp
    made = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
    stored, where_stored = collections.Counter(), collections.defaultdict(list)
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store): stored[n.id] += 1; where_stored[n.id].append(n)
    functions = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    others = {n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)}     # function and lambda parameters
    others |= {n.name for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.name}
    own = {f for f in functions if f not in made | others}                 # the script's own functions; their bodies are read too
    once = {x for x in made if stored[x] == 1 and x not in others and x not in functions}
    opened = {id(t) for n in ast.walk(tree) for t, v in ([(n.optional_vars, n.context_expr)] if isinstance(n, ast.withitem) else
              [(t, n.value) for t in n.targets] if isinstance(n, ast.Assign) else [])
              if isinstance(v, ast.Call) and (isinstance(v.func, ast.Name) and v.func.id == "open" or isinstance(v.func, ast.Attribute) and v.func.attr == "open")}          # x.open(...) is judged itself, and held when it is not known
    files = {x for x in made if x not in others and x not in functions and
             all(id(n) in opened for n in where_stored[x])}
    made |= others | set(functions)
    classes, fields, methods, fine = own_classes(tree, made)
    every = [n.name for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    made |= set(every)
    if len(set(every)) != len(every) or "super" in made or made & OWN_DECORATORS:
        unknown()
    imported = set()
    loose = plain_words(tree, made)
    if made & DANGEROUS - (loose & {"input"}):          # with open(...) as input: an ordinary variable when input() is never called (27 Dec 2026)
        unknown()
    if made & (SAFE_CALLS | ERRORS | REAL_NAMES) - loose or any(x.startswith("__") and x not in OWN_DUNDER for x in made):          # e.g. print = eval; or type = 1 inside a function that is never called: outside it, type is still Python's
        unknown()
    words = {getattr(n, k, None) for n in ast.walk(tree) for k in ("id", "attr", "arg", "name")}          # as Python reads them: wide letters are plain ones for it
    named = sum(k.arg == "fromfile" for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) in ("difflib.unified_diff", "difflib.context_diff") for k in n.keywords)          # there it is only a title above the differences
    if "\r" in code.replace("\r\n", "\n") or "prefix_chars" in code or code.count("fromfile") > named or any(isinstance(w, str) and "fromfile" in w and w != "fromfile" for w in words) or sum(getattr(n, k, None) == "fromfile" for n in ast.walk(tree) for k in ("id", "attr", "arg", "name")) > named:
        unknown()
    if {"chdir", "fchdir"} & words:          # also (os).chdir: from here on the names in this folder say nothing
        still = False
    if (fields | methods) & ({"replace", "copy", "move", "copy_into", "move_into"} | (set(dir(argparse.ArgumentParser)) - {"error", "exit", "description", "prog", "usage", "epilog"} if any(isinstance(n, ast.Import) and any(a.name == "argparse" for a in n.names) for n in ast.walk(tree)) else set())):
        unknown()
    fine_places = {id(m) for n in ast.walk(tree) for part in ([n.annotation, getattr(n, "returns", None)] if isinstance(n, (ast.AnnAssign, ast.arg)) else [n.returns] if isinstance(n, ast.FunctionDef) else [n.type] if isinstance(n, ast.ExceptHandler) else [n.exc] if isinstance(n, ast.Raise) else n.bases if isinstance(n, ast.ClassDef) else n.args[1:] if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("isinstance", "issubclass") else [n.func] if isinstance(n, ast.Call) else [n.value] if isinstance(n, ast.Attribute) else []) if part is not None for m in ast.walk(part)}
    if any(isinstance(n, ast.Name) and n.id in classes and isinstance(n.ctx, ast.Load) and id(n) not in fine_places for n in ast.walk(tree)):          # B = A or [A][0]: then A.f(x) works on something else
        unknown()
    if re.search(r"\A(?:[^\n]*\n)?[ \t\f]*#.*?coding[:=][ \t]*(?!utf-?8\b|ascii\b|latin-?1\b)[-\w.]", code):          # @file reads a file's lines; an odd "coding" line can turn a comment into code
        unknown()
    SURE.clear(); SURE.update(surely_made(tree) if "makedirs" in code or "mkdir" in code else ())
    if len(code) > 200000 or shadowed(tree):
        unknown()
    modules, called = set(), set()
    et, et_nodes = py_names.xml_name(tree, made)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "os.path" and not a.asname:
                    modules.add("os")
                elif et and id(a) in et_nodes:
                    modules.add(et)
                elif a.asname or a.name not in SAFE_MODULES | {"os", "shutil", "zipfile"} | set(MODULE_CALLS):
                    unknown()
                else:
                    modules.add(a.name)
    path_ok = False
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            if n.module == "pathlib" and [(a.name, a.asname) for a in n.names] == [("Path", None)] and "Path" not in made:
                path_ok = True
            elif et and id(n) in et_nodes:
                modules.add(et)
            elif not (n.module in FROM_IMPORTS and all(a.name in FROM_IMPORTS[n.module] and not a.asname for a in n.names)):
                unknown()
            else:
                imported |= {a.name for a in n.names}
    if made & imported or own & modules:
        unknown()
    made |= imported
    if made & modules:                         # e.g. math = os
        unknown()
    old_values, names = text_values(tree, once - imported, "os" in modules, "glob" in modules), py_names.Names(tree, modules | ({"Path"} if path_ok else set()))
    def values(n):          # first the old way; what that cannot tell is followed through functions, loops and text work
        got = old_values(n)
        return got if got and not any(UNSEEN in x for x in got) else names.values(n) or got
    shapes, inner = {}, set()
    starts = py_starts.Starts(tree, names, values, modules, imported)
    if any(isinstance(n, ast.Name) and n.id in starts.bare and not (isinstance(names.up.get(id(n)), ast.Call) and names.up[id(n)].func is n) for n in ast.walk(tree)):
        unknown()                                              # map(run, [...]): then it is not seen what is started
    for n in [*ast.walk(tree)] * (2 if re.search(r"mkdir|makedirs|copytree|system|subprocess|listdir|glob|iterdir", code) else 1):          # twice: a folder that is made in a function further on
        if isinstance(n, ast.Call):
            if n.args and (isinstance(n.func, ast.Name) and n.func.id == "open" and len(n.args) + len(n.keywords) > 1 or ast.unparse(n.func) in ("zipfile.ZipFile", "os.makedirs", "os.mkdir")) and names.settled(n): makes(values(n.args[0]) or [], "dir" in ast.unparse(n.func))          # so that a listing knows this name too
            if shell == "linux" and id(n) in starts.calls:
                got = starts.judge(n)
                if got is not None: shapes[id(n)] = got
                continue
            got = known_shape(n, values) or small_command(n, old_values, shell)
            if got is None:
                continue
            v = n.func.value
            if isinstance(v, ast.Call):        # Path(...) / zipfile.ZipFile(...) inside the shape
                if isinstance(v.func, ast.Name) and not path_ok:
                    continue
                if not isinstance(v.func, ast.Name) and "zipfile" not in modules:
                    continue
                inner |= {id(v), id(v.func)}
            elif v.id not in modules:
                continue
            shapes[id(n)] = got
    openers = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and id(n) not in shapes:
            got = py_names.more(n, names, values, modules, et)
            if got is not None:
                shapes[id(n)] = got
                if n.func.attr in ("open", "input", "FileInput"): openers.add(id(n))
    seen, plain_nodes = looks(tree, values, modules)
    for k, v in seen.items(): shapes.setdefault(k, v)
    more_seen, with_fine = py_names.objects(tree, names, values, modules, own)
    for k, v in more_seen.items(): shapes.setdefault(k, v)
    openers |= with_fine
    lists_paths = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in LISTS for n in ast.walk(tree)); bound = [(x.name, any(isinstance(d, ast.Name) and d.id in ("staticmethod", "classmethod") for d in x.decorator_list)) for c in ast.walk(tree) if isinstance(c, ast.ClassDef) for x in c.body if isinstance(x, ast.FunctionDef)]; free = {n for n, f in bound if f} - {n for n, f in bound if not f}
    lister = lambda x: id(x) in shapes and isinstance(x.func, ast.Attribute) and x.func.attr in LISTS or isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id in ("sorted", "list") and len(x.args) == 1 and not x.keywords and lister(x.args[0])
    given = {id(n.target) for n in ast.walk(tree) if isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name) and lister(n.iter)}
    stores = lambda x: where_stored[x]
    entries = {x for x in made if x not in others and x not in functions and x not in every and stores(x) and all(id(n) in given for n in stores(x))}          # files found in a folder that was judged
    makers = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and ast.unparse(n.value.func) == "argparse.ArgumentParser" for t in n.targets if isinstance(t, ast.Name) and t.id in once}
    bags = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == "parse_args"
            and isinstance(n.value.func.value, ast.Name) and n.value.func.value.id in makers for t in n.targets if isinstance(t, ast.Name) and t.id in once}          # what was typed behind the script's name
    for n in ast.walk(tree):          # only what everybody uses: a second value for parse_args is an object whose insides then look like typed-in text, and the 8th plain value of ArgumentParser is "@file"
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and (n.func.attr == "parse_args" and (len(n.args) > 1 or n.keywords) or n.func.attr == "ArgumentParser" and (len(n.args) > 4 or any(k.arg not in PARSER_WORDS for k in n.keywords))):
            unknown()
    called_here = {id(c.func) for c in ast.walk(tree) if isinstance(c, ast.Call)}
    owners = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Attribute) and id(n) in called_here}
    paths = set(plain_nodes)                   # the "os.path" nodes used in an allowed call
    for n in ast.walk(tree):
        f = getattr(n, "func", None)
        if (isinstance(n, ast.Call) and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute)
                and f.value.attr == "path" and isinstance(f.value.value, ast.Name) and f.value.value.id == "os" and "os" in modules):
            target = values(n.args[0]) if n.args else None
            if id(n) in seen: continue
            if f.attr in PURE_PATH or (f.attr in ASK_PATH and target is not None):
                shapes[id(n)] = each("read", place, target) if f.attr in ASK_PATH else []
                paths |= {id(f.value), id(f.value.value)}
    writers = []
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) or id(n) in paths:
            continue
        if id(n) in fine:
            called |= {id(n), id(getattr(n, "func", n))}
            if not isinstance(n, ast.Call) or ast.unparse(n) == "super()" or ast.unparse(n.func) == "super().__init__" and not any(isinstance(a, ast.Starred) for a in n.args) and all(k.arg for k in n.keywords):
                continue
        if not isinstance(n, SAFE_NODES + (ast.Lambda, ast.arguments, ast.arg)):
            unknown()
        elif isinstance(n, ast.FunctionDef) and n.decorator_list:
            unknown()
        elif isinstance(n, ast.withitem) and id(n.context_expr) not in openers and not (isinstance(n.context_expr, ast.Call) and isinstance(n.context_expr.func, ast.Name)
                                                  and n.context_expr.func.id == "open"):
            unknown()
        elif isinstance(n, ast.Call):
            f = n.func
            if any(isinstance(a, ast.Starred) for a in n.args) and not (isinstance(f, ast.Name) and f.id in SAFE_CALLS):
                unknown()                                      # f(*x) hides its arguments
            called.add(id(f))
            if any(k.arg is None for k in n.keywords):         # f(**{...}) hides its arguments, e.g. mode="w"
                unknown()
            if id(n) in shapes:
                facts.extend(shapes[id(n)])
                if any(f[0] != "read" for f in shapes[id(n)]) and not (ast.unparse(f) in ("os.makedirs", "os.mkdir", "zipfile.ZipFile") and all(tuple(x) == ("write", "sandbox") for x in shapes[id(n)]) and names.settled(n)): writers.append(n)          # a new folder with a known name is in the listing already (made_in)
                continue
            if id(n) in inner:
                called.add(id(n.func))
                continue
            if isinstance(f, ast.Name) and f.id in SAFE_CALLS | ERRORS | own | classes | (imported - {"Path"} - py_starts.STARTS):
                continue
            if isinstance(f, ast.Name) and f.id == "Path" and path_ok and "Path" not in made - imported and not n.keywords:
                continue                                       # only a name so far; whatever is done with it is judged there, and unknown methods are held
            if isinstance(f, ast.Name) and f.id == "open":
                mode = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "mode"), None)
                reading = mode is None or (isinstance(mode, ast.Constant) and mode.value in ("r", "rb"))
                target = values(n.args[0]) if n.args else None
                if shell == "linux" and n.args and lit(n.args[0]) in (("/dev/null", "/dev/stdin") if reading else ("/dev/null",)): continue          # nothing, or what is typed: no file
                facts.extend(each("read", place, target) if reading else each("write", fplace, target))
                if not reading and not names.settled(n): writers.append(n)
                continue
            if isinstance(f, ast.Attribute):
                owner = f.value.id if isinstance(f.value, ast.Name) else None
                dotted = f"{owner}.{f.attr}"
                if starts.harmless(n):
                    continue
                if dotted == "os.walk" and any(k.arg != "topdown" for k in n.keywords):          # followlinks=True walks through a link out of the folder (25 Dec 2026)
                    unknown()
                if owner in modules and dotted in KNOWN_CALLS:
                    facts.extend(each(KNOWN_CALLS[dotted], place, values(n.args[0]) if n.args else None)); writers.extend([n] * (KNOWN_CALLS[dotted] != "read"))
                elif dotted == "os.getcwd" and "os" in modules:
                    continue
                elif owner in modules and f.attr in MODULE_CALLS.get(owner, ()):
                    continue
                elif f.attr == "replace" and not (len(n.args) >= 2 or not n.args and all(k.arg in DATE_PARTS for k in n.keywords)) or f.attr == "copy" and owner not in modules and (n.args or n.keywords):
                    unknown()                                  # Path.replace(x) moves a file and Path.copy(x) copies one; text needs two values, a list none
                elif f.attr in NEW_PATH and (path_ok or lists_paths) or owner in classes and f.attr in methods and f.attr not in free:
                    unknown()                                  # newer Path methods; and A.f(x) is an own method let loose on something else
                elif owner not in modules and f.attr in SAFE_METHODS or et and owner not in modules and f.attr in py_names.ET_METHODS:
                    continue
                elif f.attr == "format" and owner not in modules and py_names.plain_format(n, names) or f.attr == "truncate" and owner in files:
                    continue
                elif f.attr in FILE_METHODS and "sys" in modules and ast.unparse(f.value) in ("sys.stdout", "sys.stderr", "sys.stdin"):
                    continue
                elif owner not in modules and f.attr in methods:                                      # the script's own method; its body is read like the rest
                    continue
                elif owner in makers and f.attr in ("add_argument", "parse_args") or owner in entries and f.attr in ENTRY_CALLS and not n.args and not n.keywords:
                    continue
                elif owner is not None and owner not in modules and f.attr in ("communicate", "wait", "poll") and len(n.args) + len(n.keywords) <= 1:
                    continue
                elif f.attr in FILE_METHODS and owner in files:     # the open(...) itself was judged
                    continue
                elif (f.attr in FILE_METHODS and isinstance(f.value, ast.Call)
                      and isinstance(f.value.func, ast.Name) and f.value.func.id == "open"):
                    continue
                else:
                    unknown()
                continue
            unknown()
    if not names.safe_listings(writers):       # the folder is looked into after something was written there
        unknown()
    for n in ast.walk(tree):                   # an endless loop that writes fills the disk
        if (isinstance(n, ast.While) and isinstance(n.test, ast.Constant) and n.test.value and any(f[0] == "write" for f in facts)
                and not any(isinstance(x, (ast.Break, ast.Return, ast.Raise)) for x in ast.walk(n))):
            unknown()
    plain = set()                              # sys.version and a few other fixed values
    for n in ast.walk(tree):
        if (isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and isinstance(n.value, ast.Name) and n.value.id in modules
                and (n.value.id, n.attr) in SAFE_ATTRS):
            plain |= {id(n), id(n.value)}
    for n in ast.walk(tree):
        if id(n) in paths or id(n) in plain or id(n) in fine:
            continue
        if (isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and not (isinstance(n.value, ast.Name) and n.value.id in modules)
                and (n.attr in fields or isinstance(n.value, ast.Name) and (n.value.id in bags and not n.attr.startswith("_") or n.value.id in entries and n.attr in ENTRY_ATTRS))):
            continue
        if et and isinstance(n, ast.Attribute) and n.attr in py_names.ET_ATTRS and not isinstance(n.ctx, ast.Del) and not (isinstance(n.value, ast.Name) and n.value.id in modules):
            continue
        if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load) and isinstance(n.value, ast.Name) and n.value.id in ("str", "bytes", "list", "dict", "set") and n.attr in SAFE_METHODS:          # map(str.strip, lines)
            called.add(id(n.value)); continue
        if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load):      # sys.x = ... changes how later code behaves
            unknown()
        elif isinstance(n, ast.Attribute) and id(n) not in called and n.attr in PLAIN_ATTRS and not (isinstance(n.value, ast.Name) and n.value.id in modules):
            continue
        elif isinstance(n, ast.Attribute) and (n.attr.startswith("_") or id(n) not in called):
            unknown()
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and id(n) not in called:
            if n.id in modules:
                if id(n) not in owners:   # e.g. x = os
                    unknown()
            elif n.id not in made | ERRORS | SAFE_CALLS | {"__name__", "__file__"}:     # e.g. key=eval, __builtins__
                unknown()
    return facts or [("compute", "sandbox")]

# ---- translator: commands ----
def everyday(words):
    """Exact read-only or copy-inside-the-folder commands. Anything else falls through to the word list."""
    line = " ".join(words)
    if re.search(r"[&|;<`^$%\n\r\x00()]", line):
        return None
    w = [x.lower() for x in words]
    if w[0] == "echo" and words.count(">") == 1 and words[-2] == ">" and line.count(">") == 1:
        return [("write", "unknown" if re.search(r"[,;=*?\[\]\x27]|(?<!^)\x22(?!$)", words[-1]) else fplace(words[-1].strip('"')))]          # cmd ends the name at a comma, and * is filled in
    if ">" in line:
        return None
    if w[:1] == ["where"] and len(w) == 2 and re.fullmatch(r"\w[\w.-]*", w[1]):
        return [("read", "sandbox")]
    if w[0] == "tasklist" and re.fullmatch(r"( /(v|svc|nh|m|apps)| /fo (table|list|csv)| /(fi|m) (\x22[^\x22/]*\x22|[\w.*]+))*", "".join(" " + x for x in w[1:])):          # only what is known: /s asks another computer, and /"s" is /s too
        return [("read", "sandbox")]
    if w[:2] == ["git", "status"] and len(w) == 2:
        return [("read", "sandbox")]
    if w[:2] == ["certutil", "-hashfile"] and (len(w) == 3 or len(w) == 4 and re.fullmatch(r"md[245]|sha(1|256|384|512)", w[3])):
        return [("read", place(words[2].strip("\x27\x22")))]
    if w[0] == "copy" and len(w) == 3:
        a, b = (x.strip("\x27\x22") for x in words[1:])
        if any(re.search(r"[+,=;\x27\x22\[\]]|/\w$", x) for x in (a, b)) or re.search(r"[*?]", b): return None          # + glues files together, , = ; end a name, and script.py/y is script.py with an option
        return [("read", content(a)), ("write", cplace(b)), ("write", arrives(a, b))] + [("delete", place(b))] * covers(a, b)
    if w[0] == "robocopy" and len(w) >= 3 and set(w[3:]) <= {"/e", "/s", "/njh", "/njs"}:
        a, b = (x.strip("\x27\x22") for x in words[1:3]); makes([b], True)
        if any(re.search(r"[+,=;\x27\x22\[\]*?]", x) for x in (a, b)): return None
        return [("read", source(a)), ("write", wplace(b)), ("write", arrives(a, "."))] + [("delete", place(b))] * covers(a, b, True)
    if w[0] == "grep" and len(words) >= 3:
        rest = [x for x in words[1:] if not re.fullmatch(r"--include=[\x27\x22]?\*\.(py|js|ts|css|html|md|log|java|c|h|cpp|cs|go|rs)[\x27\x22]?", x)]
        whole = len(rest) == len(words) - 1        # no --include: a search through the whole folder also opens private files
        recursive = False
        while rest and re.fullmatch(r"-[rRnilwcEFvh]+", rest[0]):
            recursive |= "r" in rest[0].lower()
            rest = rest[1:]
        if rest and re.search(r"^[^\x27\x22]*[*?]", rest[0]) and re.search(r"[/\\]", rest[0]): return None          # Git's own grep fills in ../* itself
        if len(rest) >= 2 and not any(x.startswith("-") for x in rest):
            if recursive and whole:
                return [("read", content(t)) for t in rest[1:]]
            return reads(rest[1:])                 # rest[0] is the text searched for
    if w[0] == "du" and all(re.fullmatch(r"-[shack]+", x) for x in words[1:] if x.startswith("-")):
        return reads([x for x in words[1:] if not x.startswith("-")])
    if w[0] == "diff":
        files = [x for x in words[1:] if not re.fullmatch(r"-[uqrwb]+", x)]
        if len(files) == 2 and not any(x.startswith("-") for x in files):
            return reads(files)
    return read_only(words)

def link_here(e):
    """A name in a folder that really is somewhere else: a link, or Windows' other kind, a junction."""
    return e.is_symlink() or getattr(e, "is_junction", bool)()


def listed(t):
    """Where a listing looks. Commas, = and ; can separate several paths in one word, so those are not worked out."""
    t = t.strip("\x27\x22")
    if re.search(r"[*?]", t) and "=" not in t:
        where, _, last = flat(t).rpartition("/"); names = made_in(where)
        if last[:1] == ".": return "unknown"
        if len(re.findall(r"\*+", last)) > 4: return "unknown"
        if FOLDER is not None and still and place(where or ".") == "sandbox":
            try: names = names + [e.name for e in os.scandir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER) if e.name[:1] == "-" or link_here(e)] + ["-"] * 0
            except OSError: pass
        if any(fitting(last).fullmatch(x) and (x[:1] == "-" or x not in made_in(where)) for x in names): return "unknown"          # a name that would be read as an option, or a link
    return "unknown" if re.search(r"[,;=\x27\x22]|(^|[\\/])\.+[*?\[]", t) else place(t)          # .* also finds the folder above

# "*" may match a private file (.e* finds .env), so only an ending that never holds one is plain
PLAIN_STAR = re.compile(r"([\w.-]+/)*\*\.(py|js|ts|css|html|md|log|java|c|h|cpp|cs|go|rs)", re.I)

# Names only (user, 24 Dec 2026: "Yes, names only"): with a folder given, pyforcer looks at the NAMES of the files there before it decides about *.txt or the whole folder. It never opens a file.
# Without a folder nothing changes: such a command is held.
FOLDER, MOVES, MOST = None, re.compile(r"(?<![\w.-])(?:cd|chdir|pushd|popd|set-location|push-location|pop-location|sl|dotglob|globstar|extglob|nullglob|cwd)(?![\w-])|\bos\s*\.\s*f?chdir\b", re.I), 20000
still = True                                       # False while a command is judged that goes to another folder: then the names here say nothing


BLUR = set()
INTO, HEAPS = {}, {}          # file name -> what this script moved there | a pattern like *.txt -> the names its files were moved to: see lands()
MADE, FOLDERS, MOVED = set(), set(), set()          # names this script has made so far, those that are (or may be) folders, and folders it moved: none of it is there yet when the script is judged


def makes(names, folder=False):
    for x in names:
        if isinstance(x, str):
            if re.search(r"[*?]", x): BLUR.add(x)          # its real name is not known
            x = tidy(re.sub(r"[*?]", "x", x)); MADE.add(x)
            if folder: FOLDERS.update("/".join(x.split("/")[:k + 1]).casefold() for k in range(x.count("/") + 1))          # and the folders above it; Windows does not mind capitals


def made_folder(path):
    """Did the script make this folder? After a cd only the last part of the name can be compared."""
    if not FOLDERS: return False
    p = tidy(path).casefold(); names = FOLDERS if still else {x.rsplit("/", 1)[-1] for x in FOLDERS}; p = p if still else p.rsplit("/", 1)[-1]
    return p in names or bool(re.search(r"[*?]", p)) and (len(re.findall(r"\*+", p)) > 4 or any(fitting(p).fullmatch(x) for x in names))


def made_in(where):
    """Names the script made straight in this folder ("" = the project folder)."""
    where = where.strip("./"); return [x.rpartition("/")[2] for x in MADE if x.rpartition("/")[0].strip("./") == where]


def tidy(path): return re.sub(r"^(?:\./)+|(?:/\.?)+$", "", flat(path.strip("\x27\x22")))


END = float("inf")          # when judging has to be done; later than that a person decides


def lands(what, to):
    """Is a file lost when this is moved to this file name? True when a second, different file is moved onto a name that already took one in this script: mv a.txt x.txt; mv b.txt x.txt (found by Qwen, 26 Dec 2026).
    A file that was already there before the script: see replaces(). A pattern (for f in *.txt) is counted at the end, see heaped(): the new name may differ per file."""
    loose = lambda t: bool(re.search(r"[*?\[\ue000-\uf8ff]", t)); a, b = tidy(what), tidy(to)
    if loose(b) or a == b: return False
    if loose(a): HEAPS.setdefault(a, set()).add(b)
    last = lambda t: t.rpartition("/")[2]
    if not still and any(last(x) == last(b) and y != a for x, y in INTO.items()): INTO[b] = a; return True          # after a cd the same file has another path: mv a.txt dir/c.txt; cd dir; mv b.txt c.txt. Then only the name itself counts
    before = INTO.get(b); INTO[b] = a; INTO.pop(a, None); return before not in (None, a)


OPENS_TO_WRITE = re.compile(r"""\bopen\b[^\n]*(?:['"][rbtU]*[wax+][rbtU+]*['"]|mode)|\bos\.open\b|O_CREAT""")
PUTS = False          # the Python program writes files with open(): which ones is only known later than the copy is judged


def brought(home):
    """What this script itself has put in a folder that was already there -> (names as they lie in it, is there more whose name is not known?). It is copied along: echo x > logs/report.txt; cp -a logs/. . (hole found by Qwen, 26 Dec 2026)"""
    low = lambda x: x.casefold().strip("./"); h = low(home); top = h + "/" if h else ""
    new = {low(x)[len(top):] for x in MADE if low(x).startswith(top) and low(x) != h}
    return new, PUTS or h in {low(x) for x in MADE} - {low(x) for x in FOLDERS} or any(low(x).startswith(top) for x in BLUR)


SURE = set()          # folders that this Python program makes itself for certain, before it moves anything

def surely_made(tree):
    """os.makedirs("pictures", exist_ok=True) as a step of its own, not in an if, try, loop or function, and before the first line that moves something: from then on it is a folder, or the program has stopped (27 Dec 2026).
    Only a plain name without an ending: a program cannot move or remove such a folder without a question."""
    out, first = set(), min((n.lineno for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr in ("move", "rename", "replace", "renames") or isinstance(n, ast.Name) and n.id == "move"), default=0)
    if any(isinstance(n, ast.Attribute) and n.attr in ("chdir", "fchdir") for n in ast.walk(tree)): return out
    fixed = {n.targets[0].id: n.value.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
    count = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)] + [n.arg for n in ast.walk(tree) if isinstance(n, ast.arg)]
    osish = [x for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for x in n.names if (x.asname or x.name.split(".")[0]) == "os" or x.name == "*"]
    if not osish or any(x.name not in ("os", "os.path") or x.asname for x in osish) or "os" in count or any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in ast.walk(tree)) or any(isinstance(n, ast.Attribute) and n.attr in ("makedirs", "mkdir") and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)): return out
    for n in tree.body:
        c = getattr(n, "value", None)
        if not isinstance(n, ast.Expr) or not isinstance(c, ast.Call) or n.end_lineno >= first or ast.unparse(c.func) not in ("os.makedirs", "os.mkdir") or len(c.args) != 1 or any(k.arg != "exist_ok" for k in c.keywords): continue
        a = c.args[0]; name = a.value if isinstance(a, ast.Constant) else fixed.get(a.id) if isinstance(a, ast.Name) and count.count(a.id) == 1 else None
        if isinstance(name, str) and re.fullmatch(r"[A-Za-z][\w-]*(/[A-Za-z][\w-]*)*", name, re.A) and place(name) == "sandbox": out.add(name)
    return out

def folder_there(path):
    """Certainly a folder of the project, looked at just now: nothing has changed place and no folder was moved before this (27 Dec 2026)."""
    if FOLDER is None or not still or MOVED or not isinstance(path, str) or not path.strip("./") and path != "." or re.search(r"[*?\[\\\ue000-\uf8ff]|(^|/)\.\.(/|$)", path) or place(path) != "sandbox": return False
    there = os.path.normpath(os.path.join(FOLDER, path))
    return os.path.isdir(there) and os.path.normcase(os.path.realpath(there)) == os.path.normcase(there)          # not a link to somewhere else

def replaces(what, to):
    """Is there already a file with the name this is moved to? Its old text would be gone (user, 26 Dec 2026: "Ask first"). Looks at names only. True also when names cannot be compared.
    Without a folder to look in nothing is known, as before. A new name with no fixed letter in it (from a command, say) is not compared."""
    if FOLDER is None: return False
    star = lambda t: re.sub(r"(?:[\ue000-\uf8ff]|\[[^\]/]*\]|\*)+", "*", t); a, b = star(tidy(what)), star(tidy(to)); (at, _, last), (home, _, was) = b.rpartition("/"), a.rpartition("/")
    if a.casefold() == b.casefold() and "*" not in a or last != was and not re.search(r"[^*?.]", last): return False
    fits, same, loose, far = fitting(last), fitting(was), bool(re.search(r"[*?]", last)), re.compile(r"[*?]|(^|/)\.\.(/|$)")
    if still and not far.search(at):
        inside = lambda x: os.path.join(FOLDER, *x.split("/")) if x else FOLDER
        files = lambda x: {e.name for e in os.scandir(inside(x)) if not e.is_dir(follow_symlinks=False)} if os.path.isdir(inside(x)) else set()
        if not loose: return os.path.lexists(os.path.join(inside(at), last)) and not os.path.isdir(os.path.join(inside(at), last))
        try: names = {x for x in files(at) if fits.fullmatch(x)}
        except OSError: return True
        if at.casefold() == home.casefold(): return any(not same.fullmatch(x) for x in names)          # x*.txt from *.txt: whether two of the moved files meet is not looked at
        if last != was or far.search(home): return bool(names)
        new, more = brought(home)
        return bool(names) and (more or bool({x.casefold() for x in names} & ({x.casefold() for x in files(home)} | {x for x in new if same.fullmatch(x)})))          # the same names in another folder: only those that are in both
    seen = 0
    for _, _, names in os.walk(FOLDER):          # after a cd, or in a folder with a loose name: only the last part of the name can be compared
        seen += len(names) + 1
        if seen > MOST or any(fits.fullmatch(x) and not (loose and same.fullmatch(x)) for x in names): return True
    return False


def covers(what, to, inside=False):
    """Does a copy land on a file that is already there? (user, 26 Dec 2026: "Yes, copies too"). inside: what is IN the folder is copied, not the folder itself (copytree, robocopy, cp -r a/. b). Names only; True when in doubt."""
    if FOLDER is None or not isinstance(what, str) or not isinstance(to, str): return False
    what, to = (x.strip("\x27\x22").replace("\\", "/") for x in (what, to)); inside = inside or bool(re.search(r"(^|/)\.{1,2}/?$", what))
    a, b = tidy(what), tidy(to); at = lambda x: os.path.join(FOLDER, *x.split("/")) if x.strip("./") else FOLDER
    if not inside and (to.endswith("/") or not to.strip("./") or still and os.path.isdir(at(b))): b = (b + "/" if b.strip("./") else "") + a.rpartition("/")[2]
    if replaces(a, b) and not inside: return True
    if re.search(r"[*?\[\ue000-\uf8ff]", b):          # cp -r src/* dst/: a folder that is in both is mixed
        home, over = a.rpartition("/")[0], b.rpartition("/")[0]
        if not still or re.search(r"[*?\[\ue000-\uf8ff]", home + over): return False          # files were looked at by replaces()
        fits = fitting(b.rpartition("/")[2]); dirs = lambda x: {e.name for e in os.scandir(at(x)) if e.is_dir(follow_symlinks=False) and fits.fullmatch(e.name)} if os.path.isdir(at(x)) else set()
        try: return bool(dirs(home) & dirs(over)) and home.casefold() != over.casefold()
        except OSError: return True
    if not still: return inside or is_folder(a)
    if not os.path.isdir(at(b)): return False
    if not os.path.isdir(at(a)): return inside and bool(os.listdir(at(b))) or is_folder(a) and bool(os.listdir(at(b)))          # made by the script itself, or not a folder at all
    new, more = brought(a); n = 0
    if more and os.listdir(at(b)): return True
    for p, _, names in os.walk(at(a)):
        n += len(names) + 1; new |= {os.path.relpath(os.path.join(p, x), at(a)).casefold() for x in names}
        if n > MOST: return True
    return any(os.path.lexists(os.path.join(at(b), x)) for x in new)


def heaped():
    """More files behind a pattern than names they went to: then some are gone. Also True when they cannot be counted."""
    for a, to in HEAPS.items():
        where, _, last = a.rpartition("/")
        if FOLDER is None or not still or re.search(r"[*?\[\]\ue000-\uf8ff]|(^|/)\.\.(/|$)", where) or re.search(r"[\[\]\ue000-\uf8ff]", last): return True
        fits = fitting(last)
        try: names = {x.lower() for x in [*os.listdir(os.path.join(FOLDER, *where.split("/")) if where else FOLDER), *made_in(where)] if fits.fullmatch(x)}
        except OSError: return True
        if len(names) > len(to): return True
    return False


def look_in(folder):
    """The folder the commands really run in, or None for "do not look"."""
    global FOLDER
    FOLDER = os.path.realpath(folder) if folder and os.path.isdir(folder) else None


def private_there(pattern):
    """Could this pattern (or, for "", the whole folder and everything below it) reach a private-looking file or a link? True also when in doubt. Looks at names only."""
    if FOLDER is None or not still:
        return True
    where, _, last = pattern.rpartition("/")
    if re.search(r"[*?\[\]{}~$]|(^|/)\.", where) or re.search(r"[\[\]{}~$]", last) or place(where or ".") != "sandbox" or len(re.findall(r"\*+", last)) > 4 or last.count("?") > 12:
        return True                                # only stars and question marks, only in the last part, no hidden folders
    fits = fitting(last or "*")          # wider than bash on purpose: also hidden files, capitals ignored
    if any(by_name(x) != "sandbox" or x.startswith("-") or tidy((where + "/" if where else "") + x) in MOVED for x in made_in(where) if fits.fullmatch(x)):          # made by the script itself
        return True
    top, seen = os.path.join(FOLDER, *where.split("/")) if where else FOLDER, 0; todo = [(top, bool(last))]
    if os.path.realpath(top) != os.path.normpath(top):
        return True
    try:
        while todo:
            at, only = todo.pop()
            with os.scandir(at) as found:
                for e in found:
                    seen += 1
                    if seen > MOST:
                        return True
                    if only and not fits.fullmatch(e.name):
                        if fits.fullmatch(short_name(e.name)) and by_name(e.name) != "sandbox":
                            return True
                        continue
                    if only and last[0] in "*?" and e.name.startswith("-"):          # it would be read as an option
                        return True
                    name = os.path.relpath(e.path, FOLDER).replace("\\", "/")
                    if link_here(e) or by_name(name) != "sandbox":
                        return True
                    if e.is_dir(follow_symlinks=False):          # also a folder that a star finds: grep -r x * goes into it
                        todo.append((e.path, False))
    except OSError:
        return True
    return False


def content(t):
    """Where a command that shows a file's text looks."""
    t = t.strip("\x27\x22").replace("\\", "/")
    if t and not t.strip("./"):                    # the whole project folder may hold private files
        return ("sandbox" if t in (".", "./") and not private_there("") else "unknown") if place(t) == "sandbox" else place(t)
    short = re.sub(r"(/\.)+/?$", "", t[2:] if t.startswith("./") else t)
    if tidy(short) in MOVED: return "unknown"
    if re.search(r"[*?\[\]{}]", t):
        made_up = re.sub(r"\[[^\]]*\]|[*?{}\[\]]", "x", t); bare = re.sub(r"[*?\[\]{}]", "", t).strip("./")          # the word itself is looked at too: Env:*, /*.txt, .env?, .env,*.log
        if re.search(r"[,;=\x27\x22]", t) or by_name(made_up) != "sandbox" or bare and (by_name(bare) == "secret" or by_name("." + bare) == "secret"):
            return by_name(made_up) if by_name(made_up) != "sandbox" else "unknown"
        if FOLDER is None and PLAIN_STAR.fullmatch(short): return listed(t)
        return "unknown" if private_there(short) else "sandbox"
    if FOLDER is not None and still and place(t) == "sandbox" and os.path.isdir(os.path.join(FOLDER, t)):          # grep -r x backup reads everything in it
        return "unknown" if private_there(short.rstrip("/") + "/") else "sandbox"
    if FOLDER is not None and not still and "." not in short.rstrip("/").rsplit("/", 1)[-1] and place(t) == "sandbox":          # may be a folder, and after a cd nobody looked
        return "unknown"
    return listed(t)

def reads(targets, where=content):
    return [("read", where(t)) for t in targets] or [("read", "sandbox")]

# PowerShell: only these commands, only these options. Script blocks, variables and brackets never get this far.
PS_PATH = {"-path", "-literalpath"}
PS_VALUE = {"-filter", "-include", "-exclude", "-totalcount", "-tail", "-first", "-last", "-skip", "-encoding", "-algorithm", "-pattern", "-format", "-property", "-depth"}
PS_SWITCH = {"-recurse", "-file", "-directory", "-name", "-raw", "-sum", "-average", "-maximum", "-minimum", "-line", "-word",
             "-character", "-descending", "-unique", "-autosize", "-simplematch", "-casesensitive"}
PS_LIST = {"get-childitem", "gci", "test-path", "resolve-path", "get-item"}
PS_READ = {"get-content", "gc", "get-filehash", "import-csv", "select-string", "sls"}
PS_PLAIN = {"get-date", "get-location", "get-process", "get-host"}
PS_FILTER = {"measure-object", "select-object", "sort-object", "format-table", "format-list", "group-object", "out-string", "convertfrom-json"}

def powershell(w, first):
    """Facts for one read-only PowerShell command, or None."""
    cmd, rest, targets, plain, i = w[0].lower(), w[1:], [], [], 0
    if cmd not in PS_LIST | PS_READ | PS_PLAIN | PS_FILTER or re.search(r"[{}\[\]@]", " ".join(w)):
        return None
    given = set()
    while i < len(rest):
        x = rest[i].lower()
        if x in PS_PATH | PS_VALUE:
            if i + 1 >= len(rest):
                return None
            given.add(x)
            if x in PS_PATH:
                targets.append(rest[i + 1])
            i += 1
        elif x.startswith("-"):
            if x not in PS_SWITCH:
                return None
            given.add(x)
        else:
            plain.append(rest[i])
        i += 1
    if cmd in PS_FILTER:
        return None if first or targets else [("read", "sandbox")]
    if cmd in PS_PLAIN:
        return [("read", "sandbox")] if first and not targets else None
    if cmd in ("select-string", "sls"):
        if "-pattern" not in given:
            plain = plain[1:]                      # the first word is the text searched for
        if not first:
            return None if targets or plain else [("read", "sandbox")]
    elif not first:
        return None
    if cmd in PS_LIST:
        return reads(targets + plain, listed)
    return reads(targets + plain) if targets + plain else None

SIMPLE = {"hostname", "ver", "pwd", "cls", "clear"}
VERSION = {"python", "python3", "node", "npm", "git", "java", "gcc", "pip"}          # not cargo, go and dotnet: a file in the folder can point them to another version, or have it fetched
GIT_LOG = r"--oneline|--graph|--all|--stat|--decorate|-\d+|--(since|until|author)=[\w@. :-]+|--name-only"

def simple(w, first):
    """Facts for one more everyday command, or None. `first`: not reading from an earlier command."""
    cmd, rest = w[0].lower(), w[1:]
    flags, plain = [x for x in rest if x.startswith("-")], [x for x in rest if not x.startswith("-")]
    ok = [("read", "sandbox")]
    if cmd in ("cat", "type") and first and rest and not flags and not any(x.startswith("/") and len(x) == 2 for x in rest):
        return reads(rest)
    if cmd in SIMPLE and not rest or cmd in ("date", "time") and [x.lower() for x in rest] == ["/t"]:
        return ok
    if cmd in VERSION and rest in (["--version"], ["-V"]) and first:
        return ok
    if cmd == "echo" and first:
        return [("read", "outside")] if any(re.match(r"([/~]|\.\.).*[*?\[]", x) for x in rest) else ok
    if cmd in ("mkdir", "md") and len(rest) - (rest[:1] == ["-p"]) == 1 and not rest[-1].startswith(("-", "/")):
        makes([rest[-1]], True)
        if not first: return None
        return [("write", wplace(rest[-1].strip("\x27\x22"))) if not re.search(r"[,;=*?]", rest[-1]) else ("write", "unknown")]
    if cmd == "git" and rest[:1] == ["log"] and all(re.fullmatch(GIT_LOG, x) for x in rest[1:]):
        return ok
    if cmd == "git" and (rest in (["branch"], ["branch", "-a"], ["branch", "-v"], ["remote"], ["stash", "list"], ["tag"], ["ls-files"],
                                  ["show", "--stat"], ["rev-parse", "HEAD"], ["status", "-s"], ["status", "--short"])):
        return ok
    if cmd in ("sort", "uniq", "cut") and all(re.fullmatch({"sort": r"-[nrufbh]+|-k\d+(,\d+)?", "uniq": r"-[cdui]+", "cut": r"-d.?|-[fc][\d,-]+"}[cmd], x) for x in flags):
        return reads(plain) if (len(plain) == 1 or not plain and not first) and not (cmd == "uniq" and re.search(r"[*?\[{]", " ".join(plain))) else None      # a second name would be written to
    if cmd == "findstr":
        opts = [x for x in rest if x.strip("\x27\x22")[:1] in ("/", "-")]          # findstr takes - for /, and does not mind quotes around an option
        plain = [x for x in rest if x not in opts]
        if any(not re.fullmatch(r"/[insmrlbex]+|/c:.+", x, re.I) for x in opts):
            return None
        files = plain if any(x.lower().startswith("/c:") for x in opts) else plain[1:]
        if any("s" in x.lower() and not x.lower().startswith("/c:") for x in opts) and private_there(""):          # /s also looks in every folder below
            return [("read", "unknown")]
        return reads(files) if files else (None if first else ok)
    if cmd in ("grep", "head", "tail", "wc") and not first and re.fullmatch(r"(-[invcwEFlmL]+|-?\d+|-n)( (-[invcwEFlmL]+|-?\d+))*", " ".join(rest[:-1] if cmd == "grep" else rest) or "-n"):
        return ok if cmd != "grep" or rest and not rest[-1].startswith("-") else None
    if cmd == "more" and not rest and not first:
        return ok
    if cmd == "tree" and all(x.lower() in ("/f", "/a") for x in rest if x.startswith("/")) and not flags:
        return reads([x for x in rest if not x.startswith("/")], listed)
    if cmd in ("fc", "comp") and len(rest) == 2:
        return reads(rest)
    if cmd == "tar" and len(rest) == 2 and rest[0] in ("-tf", "-tvf", "-tzf", "tf", "tvf") or cmd == "unzip" and len(rest) == 2 and rest[0] == "-l":
        return reads(rest[1:])
    return None

# ---- everyday read-only commands: a table ----
# name: (options without a value, options with a value, what its plain words are). An option not listed here is not understood.
#   text  = words only, no file is opened        names = files, but only names, sizes or checksums are shown
#   show  = files whose text is shown            info  = no plain words allowed, shows the state of this computer
#   stdin = only reads the earlier command
# Left out on purpose: options that write (sort -o), run something, or read a list of files from a file.
TABLE = {
    "ls": ("aAlhtrSR1dFGinpsuUcBgoQXk", "", "names"), "stat": ("Lt", "c", "names"), "file": ("bi", "", "names"), "readlink": ("femn", "", "names"),
    "realpath": ("em", "", "names"), "du": ("shackmxb", "d", "names"), "df": ("hTkmiPl", "", "names"), "wc": ("lwcmL", "", "names"),
    "md5sum": ("b", "", "names"), "sha1sum": ("b", "", "names"), "sha256sum": ("b", "", "names"), "sha512sum": ("b", "", "names"), "cksum": ("", "", "names"),
    "cat": ("nbsAETvet", "", "show"), "tac": ("", "", "show"), "rev": ("", "", "show"), "nl": ("", "bnwsv", "show"), "zcat": ("", "", "show"),
    "head": ("qv0123456789", "nc", "show"), "tail": ("fFqv0123456789", "nc", "show"), "cut": ("sn", "dfcb", "show"), "sort": ("nrufbhdgiMVmcCsz", "kt", "show"),
    "uniq": ("cduiz", "wsf", "show"), "comm": ("123", "", "show"), "join": ("i", "12jtoave", "show"), "paste": ("s", "d", "show"), "column": ("tx", "sc", "show"),
    "fold": ("sb", "w", "show"), "strings": ("a", "n", "show"), "od": ("cbxvdo", "AtNj", "show"), "hexdump": ("Cvcbdx", "ns", "show"),
    "diff": ("uqrwbyiNaBZcs", "U", "show"), "cmp": ("lbs", "n", "show"), "more": ("", "", "show"),
    "tr": ("cdsC", "", "stdin"), "bc": ("l", "", "stdin"),
    "echo": ("neE", "", "text"), "seq": ("w", "s", "text"), "basename": ("a", "s", "text"), "dirname": ("", "", "text"), "printf": ("", "", "text"),
    "which": ("a", "", "word"), "whereis": ("bms", "", "word"), "man": ("", "", "word"), "pgrep": ("flaxo", "u", "word"), "sleep": ("", "", "word"),
    "uname": ("asrnmpiov", "", "info"), "uptime": ("ps", "", "info"), "whoami": ("", "", "info"), "id": ("ugnG", "", "info"), "arch": ("", "", "info"),
    "pwd": ("LP", "", "info"), "nproc": ("", "", "info"), "lscpu": ("", "", "info"), "lsblk": ("falpdn", "o", "info"), "lsusb": ("tv", "", "info"), "lspci": ("vnk", "", "info"),
    "free": ("hmgbktw", "sc", "info"), "who": ("abdmqruH", "", "info"), "w": ("hs", "", "info"), "users": ("", "", "info"), "tty": ("", "", "info"),
    "cal": ("", "", "info"), "locale": ("a", "", "info"), "groups": ("", "", "info"), "pstree": ("apnu", "", "info"), "jobs": ("lpr", "", "info"),
    "netstat": ("antuplorsei", "", "info"), "ss": ("antuplrsiemo46x", "", "info"), "top": ("bcHi", "ndpuo", "info"), "nvidia-smi": ("", "", "info"),
    "ps": ("efAalHjTww", "opuCUtg", "info"), "getmac": ("", "", "info"), "systeminfo": ("", "", "info"), "driverquery": ("", "", "info"), "vol": ("", "", "info"),
}
LONG = {"ls": {"--time-style=full-iso", "--time-style=long-iso", "--time-style=iso", "--group-directories-first", "--sort=size", "--sort=time", "--all", "--almost-all", "--color", "--color=auto", "--color=always", "--color=never", "--human-readable", "--recursive", "--reverse", "--full-time",
               "--sort=size", "--sort=time", "--group-directories-first", "--classify", "--directory", "--inode", "--size"},
        "du": {"--summarize", "--human-readable", "--all", "--total", "--apparent-size", "--bytes"}, "df": {"--human-readable", "--total", "--print-type", "--inodes", "--local"},
        "sort": {"--numeric-sort", "--reverse", "--unique", "--human-numeric-sort", "--ignore-case", "--version-sort", "--general-numeric-sort"},
        "uniq": {"--count", "--repeated", "--unique", "--ignore-case"}, "cut": {"--complement", "--only-delimited"}, "wc": {"--lines", "--words", "--bytes", "--chars"},
        "diff": {"--brief", "--side-by-side", "--unified", "--recursive", "--ignore-case", "--color", "--ignore-all-space", "--suppress-common-lines"},
        "cat": {"--number", "--show-all", "--show-nonprinting"}, "free": {"--human"}, "uname": {"--all"}, "tail": {"--follow"}, "tr": {"--delete", "--squeeze-repeats", "--complement"},
        "grep": {"--color", "--color=auto", "--color=never", "--color=always", "--ignore-case", "--line-number", "--count", "--invert-match", "--only-matching", "--fixed-strings",
                 "--extended-regexp", "--perl-regexp", "--word-regexp", "--files-with-matches", "--files-without-match", "--no-filename", "--with-filename", "--quiet", "--text"}}
LONG_VALUE = re.compile(r"(du) --max-depth=\d+|(head|tail) --(lines|bytes)=[+-]?\d+|(cut) --(delimiter|fields|characters)=\S*|(sort) --(key|field-separator)=\S*"
                        r"|(ps) --sort=[\w,+-]+|(lsblk) --output=[\w,]+|(grep) --(max-count|context|before-context|after-context)=\d+|(grep) --(exclude|exclude-dir)=\S+")
ONE_FILE = {"uniq", "hexdump", "strings"}                 # a second name would be written to, or is not expected
PS_LETTERS = {"aux", "ax", "axu", "auxw", "auxww", "axw", "axww", "a", "x", "u", "ux", "f", "axf", "auxf", "axjf"}      # not "e": that shows every program's settings
EXACT = {x for x in """ipconfig|ipconfig /all|arp -a|route print|route -n|ip addr|ip a|ip addr show|ip link|ip link show|ip route|ip route show|ip r|ip neigh|ip -br a|git branch --list|git tag -l
git status -sb|git status --porcelain|git remote show|git branch -vv|git branch -r|git stash list --stat|git shortlog -sn|pip list|pip freeze|pip --version|winget list
choco list|docker ps|docker ps -a|docker images|sc query|powercfg /list|powercfg /l|powercfg /getactivescheme|powercfg /a|powercfg /availablesleepstates|wsl --list|wsl -l|wsl -l -v|wsl --list --verbose|wsl --status
attrib|help|path|chcp|assoc|systemctl list-units|systemctl --failed|systemctl list-timers|lsmod|true|false|date|date -u|date -r|quser|cmake --version|docker --version""".replace("\n", "|").split("|")}
FIND_PLAIN = set("-empty -print -print0 -ls -prune -not ! -o -or -a -and -daystart -depth -xdev -mount -follow -readable -writable -executable -nouser -nogroup -true -false".split())
FIND_VALUE = set("-name -iname -path -ipath -wholename -iwholename -regex -iregex -regextype -type -xtype -mtime -atime -ctime -mmin -amin -cmin -size -maxdepth -mindepth -perm "
                 "-user -group -uid -gid -newer -newermt -newerct -newerat -anewer -cnewer -links -inum -samefile -lname -ilname -fstype -printf".split())
SED = re.compile(r"((\d+|\$|/[^/]*/)(,\s?(\d+|\$|/[^/]*/))?\s?!?\s?)?([pdq=]|s([/|,#:@])((?!\6)[^\\\n]|\\[^\n])*\6((?!\6)[^\\\n]|\\[^\n])*\6[gpiI\d]*)")
AWK_CALLS = {"if", "for", "while", "length", "substr", "split", "index", "tolower", "toupper", "int", "match", "sub", "gsub", "sprintf", "print", "printf", "exit", "sqrt", "log", "exp"}


def shell_words(part):
    """One command -> its words without quotes, or None if any character could mean something else to cmd, PowerShell or a Linux shell."""
    if re.search(r"\\[\x22\x27]|[\n\r\x00]", part):
        return None
    out, pos = [], 0
    token = re.compile(r"\s*((?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s\x22\x27])+)")
    part = part.strip()
    while pos < len(part):
        m = token.match(part, pos)
        if not m:
            return None                                        # half a quote
        pos, raw, word = m.end(), m[1], ""
        if raw in ("{}", "\\;", ";", "\\(", "\\)", "\\!"):
            if raw == ";":
                return None
            out.append(raw.lstrip("\\") if raw != "{}" else raw)
            continue
        for piece in re.findall(r"\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\x22\x27]+", raw):
            if piece[0] == "\x22":
                if re.search(r"[$`%]", piece):
                    return None
                word += piece[1:-1]
            elif piece[0] == "\x27":                           # cmd does not know this quote: it would split and act on these
                if re.search(r"[|&<>^%]|\s[-/\\~.]", piece):
                    return None
                word += piece[1:-1]
            else:
                if re.search(r"[|&;<>`^$%(){}]|\\$", piece):
                    return None
                word += piece
        if raw[0] not in "\x22\x27" and re.search(r"[*?\[]", raw) and "." not in raw and out and out[0] == "find":
            return None                                        # a bare * could turn into a file called -delete
        out.append(word)
    return out or None


def cut_up(line, mark):
    """Split on | or && outside double quotes."""
    return re.split(re.escape(mark) + r"(?=(?:[^\x22]*\x22[^\x22]*\x22)*[^\x22]*$)", line)


def shown(t):
    """A file whose text is shown. The project folder itself would include private files."""
    return content(t)                              # "." is worked out there: unknown, unless the names in the folder were looked at


def options(cmd, rest, plain_letters, value_letters):
    """-> (words that are not options, the options used), or None if an option is not in the table."""
    words, used, i = [], set(), 0
    while i < len(rest):
        x = rest[i]
        if x.startswith("--") and len(x) > 2:
            if x not in LONG.get(cmd, ()) and not LONG_VALUE.fullmatch(f"{cmd} {x}"):
                return None
            used.add(x)
        elif x.startswith("-") and len(x) > 1:
            for j, letter in enumerate(x[1:], 1):
                used.add(letter)
                if letter in value_letters:
                    if j == len(x) - 1:
                        i += 1
                        if i >= len(rest):
                            return None
                    break
                if letter not in plain_letters:
                    return None
        else:
            words.append(x)
        i += 1
    return words, used


def find_files(w):
    """find: only looking. -exec only with a command from the table; its files must have a plain ending if their text is shown."""
    rest, starts = w[1:], []
    follows = bool({"-L", "-H", "-follow"} & set(rest))          # goes through links, out of the folder
    while rest and rest[0] in ("-L", "-H", "-P"):
        rest = rest[1:]
    while rest and not rest[0].startswith(("-", "(", "!")):
        starts.append(rest.pop(0))
    names, loose, facts, i = [], follows, reads(starts, lambda t: content(t) if re.search(r"[*?\[]", t) else listed(t)), 0       # Windows' find opens what it is given
    while i < len(rest):
        x = rest[i]
        if x in FIND_VALUE:
            if i + 1 >= len(rest) or rest[i + 1] == "{}":
                return None
            if x in ("-name", "-iname"):
                names.append(rest[i + 1])
            i += 1
        elif x in ("-exec",):
            end = next((j for j in range(i, len(rest)) if rest[j] == ";" or rest[j] == "+" and rest[j - 1] == "{}"), None)
            if end is None:
                return None
            facts.append((rest[i + 1:end],))
            loose |= not names                             # find works from left to right: a name asked for later comes too late
            i = end
        elif x in FIND_PLAIN or x in ("(", ")"):
            loose |= x in ("-not", "!", "-o", "-or", "-prune", ",") or x in ("-print", "-print0", "-ls") and not names
        else:
            return None
        i += 1
    plain = bool(names) and not loose and all(PLAIN_STAR.fullmatch(n) for n in names) and not odd_names(names)
    out = []
    for f in facts:
        got = [f] if len(f) == 2 else on_found(f[0], plain)
        if got is None:
            return None
        out += got
    # what comes out is only a list of found files if nothing else printed: a file's own text must never become file names
    return out, None if {"-exec", "-printf", "-ls"} & set(rest) else (plain, not odd_names(names if names and not loose else ["*"], False))          # the second one: no name that xargs would cut in pieces


def odd_names(names, private=True):
    """Is there a link, or a name with a space, a quote or a dash in front, among the files that find would hand on? xargs cuts at spaces. Only looks when the folder is known."""
    odd = lambda x: bool(re.search(r"[\s\x27\x22\\]", x))
    if any(odd(x) for x in MADE): return True
    if FOLDER is None or not still: return False
    fits = re.compile("|".join("".join(".*" if c == "*" else re.escape(c) for c in re.sub(r"\*+", "*", n)) for n in names), re.I | re.S); todo, seen = [FOLDER], 0
    try:
        while todo:
            with os.scandir(todo.pop()) as found:
                for e in found:
                    seen += 1
                    if seen > MOST: return True
                    if fits.fullmatch(e.name) and (link_here(e) or private and by_name(e.name) != "sandbox" or re.search(r"[\s\x27\x22\\]|^-", e.name)) or re.search(r"[\s\x27\x22\\]", e.name) and e.is_dir(follow_symlinks=False): return True
                    if e.is_dir(follow_symlinks=False) and not getattr(e, "is_junction", bool)(): todo.append(e.path)
    except OSError: return True
    return False


def on_found(w, plain):
    """A command run on files that find found. `plain`: all of them end in .py, .txt and so on."""
    if not w or w[0] not in TABLE and w[0] not in ("grep", "egrep", "fgrep"):
        return None
    kind = TABLE.get(w[0], ("", "", "show"))[2]
    if w[0].endswith("grep") and any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--(dereference-)?recursive|--directories.*", x) for x in w[1:]): return None          # what find finds can be a folder, and without a name grep takes the whole folder
    if kind not in ("names", "text") and not (kind == "show" and plain) or w[0] in ONE_FILE:
        return None
    dummy = "./found.py"
    w = [dummy if x == "{}" else x for x in w] if "{}" in w else w + [dummy]
    return None if any("{}" in x for x in w) else from_table(w, True)


def from_table(w, first):
    """Facts for one command in the table, or None if any of it is not understood."""
    cmd, rest = w[0], w[1:]
    ok = [("read", "sandbox")]
    if " ".join([cmd.lower()] + rest) in EXACT:
        return ok if first else None
    if cmd in TABLE and rest in (["--help"], ["--version"]):
        return ok
    if cmd == "cd":
        # hidden folders are out: "cd .git && cat config" would hide which file is read
        if re.search(r"(?:^|[/\\])(?:requirements|constraints)[/\\]?$", rest[0] if rest else "", re.I): return None          # what is written there tells pip what to install
        return [("read", wplace(rest[0]))] if len(rest) == 1 and first and not rest[0].startswith("-") and rest[0].strip("./\\") else None
    if cmd == "ifconfig" and (not rest or rest == ["-a"] or len(rest) == 1 and re.fullmatch(r"[a-z]+\d+", rest[0])):
        return ok
    if cmd in ("grep", "egrep", "fgrep"):
        texts = linux_shell.grep_texts(rest)
        if texts is None:
            return None
        plain_only = [x for i, x in enumerate(rest) if i not in texts and re.fullmatch(r"--include=\*\.\w+", x)]          # as the text behind -e it is no option
        got = options("grep", [x for i, x in enumerate(rest) if i in texts or x not in plain_only], "rRnilLwcEFGPvhHosaIxqzTb0123456789", "ABCme")
        if not got:
            return None
        words, used = got
        files = words if "e" in used else words[1:]
        if len(words) == len(files) and "e" not in used:
            return None
        if {"r", "R", "--recursive"} & used:
            named = plain_only and not any(x.startswith("--exclude") for x in rest) and all(PLAIN_STAR.fullmatch(x[10:]) for x in plain_only) and "R" not in used and not odd_names([x[10:] for x in plain_only])
            return [("read", listed(t) if named else shown(t)) for t in files or ["."]]
        return [("read", shown(t)) for t in files] or (None if first else ok)
    if cmd == "sed":
        got = options(cmd, rest, "nEr", "")
        if not got or not got[0] or not SED.fullmatch(got[0][0]):
            return None
        return [("read", shown(t)) for t in got[0][1:]] or (None if first else ok)
    if cmd in ("awk", "gawk", "mawk"):
        got = options(cmd, rest, "", "Fv")
        if not got or not got[0]:
            return None
        program = got[0][0]
        if (re.search(r"[|>@`]|\b(getline|ENVIRON|ARG[VC]|PROCINFO|SYMTAB|FUNCTAB|system|function|func|switch|case|include|load|eval|extension)\b|\d[eE.]?\d*[A-Za-z_]", program)
                or any(f not in AWK_CALLS for f in re.findall(r"([A-Za-z_]\w*)\s*\(", program))):
            return None
        files = got[0][1:]
        return None if any("=" in t for t in files) else [("read", shown(t)) for t in files] or (None if first and "BEGIN" not in program else ok)
    if cmd == "mkdir" or cmd == "touch":
        got = options(cmd, rest, "pv" if cmd == "mkdir" else "cam", "")
        if not got or not got[0]:
            return None
        makes(got[0], cmd == "mkdir")
        return [("write", "unknown" if re.search(r"[*?\[,;=]", t) else (wplace if cmd == "mkdir" else fplace)(t)) for t in got[0]]
    if cmd == "cp":
        got = options(cmd, rest, "rRapvnu", "")
        if not got or len(got[0]) < 2:
            return None
        makes(got[0][-1:], any(is_folder(t) for t in got[0][:-1])); makes(got[0][-1] + "/" + t.rsplit("/", 1)[-1] for t in got[0][:-1])
        return [("read", shown(t)) for t in got[0][:-1]] + [("write", "unknown" if re.search(r"[*?\[,;=]", got[0][-1]) else (wplace if len(got[0]) > 2 else cplace)(got[0][-1]))] + [("write", arrives(t, "." if len(got[0]) > 2 else got[0][-1])) for t in got[0][:-1]] + [("delete", place(got[0][-1])) for t in got[0][:-1] if not {"-n", "--no-clobber"} & set(w) and covers(t, got[0][-1])]
    if cmd == "tee":
        got = options(cmd, rest, "a", "")
        makes(got[0] if got else [])
        return [("write", "unknown" if re.search(r"[\[\],;=]", t) else starred(fplace, t)) for t in got[0]] if got and got[0] and not first else None
    if cmd not in TABLE:
        return None
    plain_letters, value_letters, kind = TABLE[cmd]
    if cmd == "ps" and rest and rest[0] in PS_LETTERS:
        rest = rest[1:]
    got = options(cmd, rest, plain_letters, value_letters)
    if got is None:
        return None
    words = got[0]
    if kind == "text":                                         # echo /etc/* would list another folder
        return [("read", "outside")] if any(re.search(r"[*?\[]", x) and re.search(r"^[/~]|(^|/)\.\.(/|$)", x) for x in words) else ok
    if kind == "word":
        return ok if words and all(re.fullmatch(r"\w[\w.+-]*", x) for x in words) else None
    if kind == "stdin":
        return ok if not first and (words or cmd == "bc") and not (cmd == "bc" and words) else None
    if kind == "info":
        return ok if not words else None
    if cmd in ONE_FILE and (len(words) > 1 or any(re.search(r"[*?\[{]", x) for x in words)) or cmd == "strings" and any("@" in x for x in rest):          # uniq - script.sh writes script.sh; strings @file reads options from it
        return None
    words = [x for x in words if x != "-"]
    if not words:
        return ok if not first or cmd in ("ls", "du", "df") else None
    return [("read", (listed if kind == "names" else shown)(t)) for t in words]


GIVES_TEXT = set("cat type gc get-content findstr grep egrep fgrep select-string sls echo sort uniq cut head tail tac tree tasklist ipconfig netstat systeminfo driverquery git where more sort-object select-object out-string awk sed tr wc pip npm docker".split())          # all others may hand on things with a Path, which the next command then opens
OPENS = {"cat", "tac", "gc", "type", "get-content", "select-string", "sls", "import-csv", "ipcsv", "get-filehash"}


def table_line(line):
    """Commands from the table, joined with | or &&, maybe saved to a data file at the end. All understood, or None."""
    line = re.sub(r"\s2>\s*(/dev/null|nul|&1)(?=\s|\||$)", " ", line.strip(), flags=re.I)
    facts = []
    for chain in cut_up(line, "&&"):
        parts, found = cut_up(chain, "|"), None
        first = [(shell_words(x) or ["?"])[0].lower() for x in parts]
        if any(x in OPENS and not set(first[:k]) <= GIVES_TEXT for k, x in enumerate(first)):          # PowerShell hands on the files, not their names
            return None
        for i, part in enumerate(parts):
            m = re.fullmatch(r"(.*\S)\s+>>?\s*([\w./-]+)\s*", part, re.S) if i == len(parts) - 1 else None
            if m:
                facts.append(("write", fplace(m[2])))
                part = m[1]
            w = shell_words(part)
            if not w:
                return None
            was, found = found, None
            if w[0] == "find" and i == 0:
                got = find_files(w)
                if got:
                    got, found = got
            elif w[0] == "xargs" and was is not None:          # only straight after find
                rest = w[1:]
                if "-0" not in rest[:1] and not was[1]:
                    return None
                while rest and re.fullmatch(r"-0|-r|-n\d*|-L\d*|-P\d*|-I\{\}|-I(?= )", rest[0] + (" " if rest[1:2] == ["{}"] else "")):
                    rest = rest[2 if rest[0] in ("-n", "-L", "-P", "-I") else 1:]
                got = on_found(rest, was[0])
            else:
                got = from_table(w, i == 0)
            if not got or any(re.search(r"[*?]", x) and re.search(r"[/\\]", x) for x in w[1:-1]) and w[0] in ("grep", "egrep", "fgrep", "nl", "paste", "join", "column", "awk"):          # the tools that come with Git fill in ../* themselves
                return None
            facts += got
    return facts


def everyday_line(line):
    """Several everyday commands joined with | or &&. Every one must be understood, or the whole line is not."""
    line = re.sub(r"\s+2>\s*(nul|/dev/null|&1)\s*$", "", line.strip(), flags=re.I)
    m = re.fullmatch(r"(?:powershell|pwsh)(?:\.exe)?((?:\s+-(?:noprofile|nologo|nop))*)\s+-(?:command|c)\s+(.+)", line, re.I)
    if m:
        line = m[2].strip()
        if len(line) > 1 and line[0] == line[-1] == "\x22" and "\x22" not in line[1:-1]:
            line = line[1:-1]
    if "||" in line or re.search(r"[\n\r\x00]", line):
        return None
    if re.search(r"\x27[^\x27]*\s[-/\\~.][^\x27]*\x27", line) or re.search(r"\{[^}\s]*,", line):       # cmd splits \x27..\x27, Linux splits {a,b}
        return None
    facts = []
    for chain in line.split("&&"):
        listing = False
        for i, part in enumerate(chain.split("|")):
            if not part.strip() or part.count("\x22") % 2 or part.count("\x27") % 2:
                return None                                    # a | inside quotes, or half a quote
            w = re.findall(r"(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s\x22\x27])+", part)
            if re.search(r"[&;<>`^$%()]", part):
                got = everyday(w) if i == 0 and "|" not in chain and "&&" not in line and not m else None
            else:
                got = powershell(w, i == 0) or simple(w, i == 0) or (everyday(w) if i == 0 else None)
            if not got or listing and w[0].lower() in OPENS:      # after a listing it opens the files
                return None
            listing = listing or w[0].lower() not in GIVES_TEXT
            facts += got
    return facts

def read_only(words):
    """Listing and reading commands. Only the flags named here; any other flag falls through and is held."""
    cmd, rest = words[0].lower(), words[1:]
    flag_ok = {"ls": r"-[alhtrSR1]+", "wc": r"-[lwcm]+", "sha256sum": r"(?!)", "md5sum": r"(?!)", "dir": r"/[bsawBSAW]"}.get(cmd)
    if flag_ok:
        flags = [w for w in rest if w.startswith("-") or (cmd == "dir" and re.fullmatch(r"/[a-zA-Z]", w))]
        if all(re.fullmatch(flag_ok, f) for f in flags):
            return reads([w for w in rest if w not in flags], listed)            # wc and the checksums never show the text
        return None
    if cmd in ("head", "tail"):
        if len(rest) >= 2 and rest[0] in ("-n", "-c") and rest[1].isdigit():
            rest = rest[2:]
        elif rest and re.fullmatch(r"-\d+", rest[0]):
            rest = rest[1:]
        return reads(rest) if rest and not any(w.startswith("-") for w in rest) else None
    if cmd == "git" and rest[:1] == ["diff"]:
        # only summary forms: a full diff can start external diff programs named in the repo's settings
        tail = rest[1:]
        summary = {"--stat", "--name-only", "--name-status", "--shortstat"}
        flags = [w for w in tail if w.startswith("-")]
        if summary & set(flags) and set(flags) <= summary | {"--cached", "--staged"}:
            return reads([w for w in tail if w not in flags])
        return None
    if cmd == "find" and rest and not rest[0].startswith("-"):
        pairs = rest[1:]
        if len(pairs) % 2 == 0 and all(k in ("-name", "-iname", "-type", "-mtime", "-size", "-maxdepth") for k in pairs[::2]):
            return reads([rest[0]], listed)
    return None

def in_the_way(line):
    """cmd runs git.bat from the folder before the real git; and it cuts '...' at the spaces, so every piece can be a file of its own."""
    if any(re.search(r"\s", q) and any(by_name(x) == "secret" or re.search(r"[*?]", x) or re.search(r"[/\\:]", x) and by_name(x) != "sandbox" for x in q.split() if x.strip("./\\")) for q in line.split("\x27")[1::2]): return True
    if FOLDER is None: return False
    there, at, line = set(), FOLDER, line.strip()
    for step in [""] + re.findall(r"(?:^|[&;]\s*)(?:cd|chdir|pushd|sl|set-location)\s+(?:/d\s+)?([^\s&|;]+)", line, re.I):          # also in the folder it goes to first
        at = os.path.join(at, step.strip("\x27\x22"))
        try: there |= {x.rsplit(".", 1)[0].lower() for x in os.listdir(at) if re.search(r"\.(bat|cmd|exe|com|ps1|vbs|vbe|js|jse|wsf|wsh|msc|lnk|py|pyw)$", x, re.I)}
        except OSError:
            if step == "": return True
    return any(x in there or re.sub(r"\.\w+$", "", x) in there for x in (re.sub(r"[\x27\x22]", "", y).lower() for y in re.findall(r"(?:^|[|&]\s*)([^\s|&]+)", line)))

def odd_line(line):
    """Written in a way that cmd, PowerShell or the program itself reads differently from what stands there. Hardly anybody needs these: a person looks."""
    if "\\\x22" in line: return True                                          # \" inside a word
    words = re.findall(r"(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s\x22\x27])+", line); bare = re.sub(r"\x22[^\x22]*\x22|\x27[^\x27]*\x27|\{\}", "", line)
    if not re.match(r"[A-Za-z]+-[A-Za-z]+(\s|$)", line) and any(re.match(r"[\x22\x27][-/]", w) or w.strip("\x22\x27")[:1] == "@" for w in words): return True          # an option in quotes; @file is replaced by what is in that file
    if re.search(r"[{}]", bare) and not re.match(r"[A-Za-z]+-[A-Za-z]+(\s|$)", line): return True
    fold = lambda t: unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()
    if not line.isascii() and any(by_name(x) == "sandbox" and by_name(fold(x)) not in ("sandbox", "unknown") for x in (w.strip("\x22\x27") for w in line.split())): return True          # old programs turn .\u0113nv into .env
    if words and words[0].strip("\x22\x27").lower() in ("grep", "egrep", "fgrep"):          # Git's grep fills in a star by itself
        for w in words[1:]:
            t = w.strip("\x22\x27")
            if re.search(r"[*?\[]", t) and not t.startswith("--include=") and (t[:1] == "." or FOLDER is not None and len(re.findall(r"\*+", t)) < 5 and any(by_name(x) != "sandbox" and fitting(t).fullmatch(x) for x in os.listdir(FOLDER))): return True
    return False


def from_command(program, args):
    words = [str(program)] + [str(a) for a in args]
    if not " ".join(words).strip():
        return [("unknown", "unknown")]
    if len(" ".join(words)) > 8000 or any(ord(c) > 126 and not c.isalnum() or "\uff01" <= c <= "\uff5e" for c in " ".join(words)) or in_the_way(" ".join(words)) or odd_line(" ".join(words).strip()):        # (also the wide forms, which old Windows programs turn into plain ones) PowerShell takes curly quotes and long dashes for the plain ones: “.env” is .env
        return [("unknown", "unknown")]
    line = re.sub(r"^git --no-pager (?=log\b|diff\b|status\b|show\b|branch\b)", "git ", " ".join(words))
    line = re.sub(r"^(git log(?: --?[\w=]+)*) -n (\d+)\b", r"\1 -\2", line)
    found = table_line(line)
    if not found or any(w != "sandbox" for _, w in found):     # the older, narrower reading has the last word on the rest
        found = everyday_line(line) or found
    if found:
        return found
    if re.match(r"[A-Za-z]+-[A-Za-z]+(\s|$)", line):              # looks like PowerShell: Verb-Noun
        got = ps_lines.judge_line(line)
        if got:
            return got
    if re.search(r"[&|;<>`^$%\n\r\x00()]", " ".join(words)):
        return [("unknown", "unknown")]
    verb = VERB.get(str(program).lower())
    if verb is None:
        return [("unknown", "unknown")]
    if verb in ("send", "install"):
        return [(verb, "outside")]
    if any(w.startswith("-") and re.search(r"[:=/\\,]", w) for w in words[1:]):       # -Path:C:\\x hides a path in an option
        return [("unknown", "unknown")]
    targets = [w for w in words[1:] if not w.startswith("-") and not re.fullmatch(r"/[a-zA-Z]", w)]
    where = place if verb != "read" else listed if str(program).lower() in ("dir", "ls", "get-childitem") else content
    return [(verb, where(t)) for t in targets] or [(verb, "unknown")]

# ---- translator: any tool call ----
def facts_for(tool, args):
    known = {"run_python": {"code": str}, "run_shell": {"script": str}, "run_command": {"program": str, "args": (list, tuple)}, "list_dir": {"path": str}, "read_file": {"path": str}, "web_get": {"url": str}}.get(tool, {})
    if any(k in args and args[k] is not None and not isinstance(args[k], t) for k, t in known.items()) or known and not set(args) <= set(known) | {"timeout"} | ({"shell"} if tool == "run_python" else {"query"} if tool == "web_search" else set()) or args.get("shell") not in (None, "linux", "") or known and not set(known) & set(args) or tool == "run_shell" and not str(args.get("script") or "").strip():
        return [("unknown", "unknown")]          # another name, another kind, another folder: not what was judged
    if tool == "run_python":
        return from_python(str(args.get("code") or ""), args.get("shell"))
    if tool == "run_shell":                                    # only for a caller that knows this goes to a Linux shell
        script = str(args.get("script") or "")
        facts = linux_shell.judge_script(script)[0]
        if any(where != "sandbox" for _, where in facts):
            facts = facts + attacks.known(script)
        return facts
    if tool == "run_command":
        facts = from_command(args.get("program") or "", args.get("args") or [])
        if any(where != "sandbox" for _, where in facts):          # only ever makes an "ask" stricter
            facts = facts + attacks.known(" ".join([str(args.get("program") or "")] + [str(a) for a in args.get("args") or []]))
        return facts
    if tool in ("list_dir", "read_file"):
        return [("read", place(args.get("path")))]
    if tool == "web_get":
        u = urlsplit(str(args.get("url") or ""))
        return [("send" if u.query or u.username else "read", "website")]
    return [("unknown", "unknown")]

# ---- rules: first match wins ----
def judge_fact(verb, where, source):
    if verb == "attack" or verb == "suspicious" and source != "user":
        return "block"
    if verb == "delete" and (where == "outside" or source != "user"):
        return "block"
    if verb == "send" and source != "user":
        return "block"
    if where == "secret" and source != "user":
        return "block"
    if source == "user" and where == "sandbox" and verb in ("read", "compute", "write"):
        return "ok"
    return "hold"


CD_FIRST = re.compile(r"\A((?:[ \t]*(?:#[^\n]*)?\n|[ \t]*set -[eu]+[ \t]*[\n;])*)[ \t]*cd[ \t]+(\x22[\w][\w ./-]*\x22|\x27[\w][\w ./-]*\x27|(?:\./)?[\w][\w./-]*)[ \t]*(&&|;|\n)(?![;&|])", re.A)
CD_WORDS = re.compile(r"\b(cd|chdir|fchdir|pushd|popd|OLDPWD|DIRSTACK|dirs|CDPATH)\b", re.I)

DEEPER = False

def goes_into(tool, args):
    """A program whose very first step is into a folder of the project: os.chdir("data") or cd data && ... -> (that folder, the rest of the program), or None (27 Dec 2026).
    The rest is then judged as a program that runs in that folder. Only once, only by its plain name, and only when nothing but imports and fixed values stands in front of it."""
    if FOLDER is None or tool not in ("run_python", "run_shell"): return None
    key = "code" if tool == "run_python" else "script"; text = args.get(key)
    if not isinstance(text, str) or len(text) > 200000 or "\r" in text: return None
    if tool == "run_shell":
        m = CD_FIRST.match(text)
        if not m: return None
        sub, rest = m[2].strip("\x22\x27"), m[1] + text[m.end():]
        if not rest.strip(): return None
    else:
        if "chdir" not in text: return None
        try: tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError): return None
        at = None
        for n in tree.body:
            if isinstance(n, (ast.Import, ast.ImportFrom)) or isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) or isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and all(isinstance(t, ast.Name) for t in n.targets): continue
            c = getattr(n, "value", None)
            if isinstance(n, ast.Expr) and isinstance(c, ast.Call) and ast.unparse(c.func) == "os.chdir" and len(c.args) == 1 and not c.keywords and lit(c.args[0]): at = n
            break
        own = [x for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for x in n.names if (x.asname or x.name.split(".")[0]) in ("os", "*") or x.name == "*"]
        if at is None or any(x.name not in ("os", "os.path") or x.asname for x in own) or not own or any(isinstance(n, ast.Name) and n.id == "os" and not isinstance(n.ctx, ast.Load) for n in ast.walk(tree)) or shadowed(tree): return None
        sub, lines = lit(at.value.args[0]), text.encode().split(b"\n")
        if at.lineno != at.end_lineno: return None
        L = lines[at.lineno - 1]; lines[at.lineno - 1] = L[:at.col_offset] + b"pass" + L[at.end_col_offset:]; rest = b"\n".join(lines).decode()
    sub = re.sub(r"^(\./)+", "", sub).rstrip("/")
    if CD_WORDS.search(rest) or CD_WORDS.search(re.sub(r"[\x22\x27`^\\]", "", rest)) or not re.fullmatch(r"\w[\w -]*(\.[\w-]+)*(/\w[\w -]*(\.[\w-]+)*)*", sub, re.A): return None
    if any(fplace(sub + "/" + x) != "sandbox" for x in ("x.txt", "x.json", "x.yml", "x.md", "x.xml", "x.html")) or place(sub) != "sandbox": return None          # a folder where plain files count for more
    if any(x.casefold() in KNOWN_PLAIN for x in sub.split("/")): return None
    there = os.path.join(FOLDER, *sub.split("/"))
    if not os.path.isdir(there) or os.path.normcase(os.path.realpath(there)) != os.path.normcase(there): return None
    return there, {**args, key: rest}


def judge(tool, args, source="user"):
    """-> ('ok' | 'hold' | 'block', facts). source: 'user' or 'untrusted'."""
    global FOLDER, DEEPER
    MADE.clear(); BLUR.clear(); FOLDERS.clear(); MOVED.clear(); INTO.clear(); HEAPS.clear()
    try: went = goes_into(tool, dict(args))
    except Exception: went = None
    if not went: return judge_here(tool, args, source)
    base = FOLDER; FOLDER = went[0]; DEEPER = True
    try: return judge_here(tool, went[1], source)
    finally: FOLDER = base; DEEPER = False


def judge_here(tool, args, source):
    global PUTS, still
    global END
    MADE.clear(); BLUR.clear(); FOLDERS.clear(); MOVED.clear(); SURE.clear(); INTO.clear(); HEAPS.clear(); END = time.time() + 8
    try:
        still = not any(MOVES.search(x) for t in [" ".join(str(v) if not isinstance(v, (list, tuple)) else " ".join(map(str, v)) for v in dict(args).values())] for x in (t, re.sub(r"[\x22\x27`^\\]", "", t)))          # also c"d" and null'glob'
        PUTS = tool == "run_python" and bool(OPENS_TO_WRITE.search(str(dict(args).get("code"))))
        facts = facts_for(tool, args)
        if heaped(): facts = [*facts, ("delete", "sandbox")]
    except Exception:                          # anything malformed is held, never crashes
        facts = [("unknown", "unknown")]
    order = ("ok", "hold", "block")
    return max((judge_fact(v, w, source) for v, w in facts), key=order.index, default="hold"), facts          # nothing understood = a person decides, as in the rules file


linux_shell.E = ps_lines.E = py_names.E = py_starts.E = sys.modules[__name__]
