"""Reads a Linux (bash) script without running it, and says what it does as facts: (verb, place).

It walks through the script and keeps, for every variable, all the texts it can hold. Anything it does not fully understand raises Held,
and then a person decides. It is only used when the caller KNOWS the script goes to a Linux shell: the same text can mean something else in cmd.
Nothing is ever accepted because it "looks fine": a command must be in a table, with every option known and every file worked out."""
import ast, fnmatch, itertools, os, re, time

ANY, NAME, NUM, OUTER = "\ue000", "\ue001", "\ue002", "\ue003"      # unknown text | part of a file name in this folder | digits | a setting from outside the script
MARKS = ANY + NAME + NUM + OUTER
HOME = "\ue005"          # stands for what ~ is filled in with: a script cannot write it, so it cannot cut it off by name


def cut(text):
    """Cut into words as bash does: at space, tab and line end, not at other kinds of space."""
    return [x for x in re.split(r"[ \t\n]+", text) if x]
E = None                                     # enforcer, filled in by enforcer.py (they use each other)


class Held(Exception):
    pass


# ---------------------------------------------------------------- reading: text -> tree
WORDEND = " \t\n;&|<>()"
IDENT = re.compile(r"[A-Za-z_]\w*", re.A)          # plain letters only, as in bash: in $fé the name is f
LIST = r"(?a:\{(?:([\w./:@%+-]*(?:,[\w./:@%+-]*)+)|([a-z])\.\.([a-z]))\})"          # {a,b} and {a..z}, plain letters only
RESERVED = set("if then elif else fi while until for do done case esac in function select time { } ! [[ ]]".split())
CLOSERS = {"then", "elif", "else", "fi", "do", "done", "esac", "}"}


class Reader:
    def __init__(self, s, doc=False):
        self.doc = doc
        if re.search(r"[$&|<>(;{}\[\]!]\\\n|\$\{?\w+\\\n|\$\{[^}\n]*\\\n", s):          # bash joins such lines before it looks what they mean
            raise Held("a line that goes on in the middle of a sign")
        if any(m in s for m in MARKS + HOME + "\ue004") or re.search(r"[\x00-\x08\x0b-\x1f\x7f]", s):
            raise Held("odd characters")
        if len(s) > 100000 or s.count("{") > 1000 or s.count("[") > 2000:
            raise Held("too long to follow")
        if re.search(r"\d\\\n[\d<>&]", s):                                      # bash joins 2\ and > into 2>
            raise Held("a line that goes on in the middle of a sign")
        self.s, self.i, self.waiting, self.depth, self.end = s, 0, [], 0, time.time() + 5

    def at(self, x):
        return self.s.startswith(x, self.i)

    def blanks(self):
        s = self.s
        if time.time() > self.end:
            raise Held("too long to follow")
        while self.i < len(s):
            if s[self.i] in " \t":
                self.i += 1
            elif self.at("\\\n"):
                self.i += 2
            elif s[self.i] == "#" and self.i and s[self.i - 1] in ")<>":          # after <( ) or a=( ) it belongs to the word, after ( ) it is a comment
                raise Held("a # it cannot place")
            elif s[self.i] == "#" and (self.i == 0 or s[self.i - 1] in WORDEND):
                while self.i < len(s) and s[self.i] != "\n":
                    self.i += 1
            else:
                break

    def newline(self):
        self.i += 1
        for doc in self.waiting:
            lines = []
            while True:
                if self.i >= len(self.s):
                    raise Held("a text block without an end")
                end = self.s.find("\n", self.i)
                end = len(self.s) if end < 0 else end
                line, self.i = self.s[self.i:end], min(end + 1, len(self.s))
                line = line.lstrip("\t") if doc["tabs"] else line
                if not doc["plain"] and line.endswith("\\"):                   # bash joins it with the next line before it looks for the end word
                    raise Held("a text block with a line that goes on")
                if line == doc["end"]:
                    break
                if line.strip().startswith((doc["end"] + ")", doc["end"] + "`")):          # in $( ) this ends it too
                    raise Held("a text block with two possible ends")
                lines.append(line)
            text = "".join(x + "\n" for x in lines)
            doc["parts"] = [("t", text)] if doc["plain"] else Reader(text, True).parts("", True)
        self.waiting = []

    def gaps(self):
        """Blanks, newlines, and nothing else."""
        while True:
            self.blanks()
            if self.i < len(self.s) and self.s[self.i] == "\n":
                self.newline()
            else:
                return

    # ---- words
    def parts(self, stop, quoted):
        """Parts up to a character in `stop` (not consumed). quoted: inside double quotes or a text block."""
        out, s = [], self.s
        add = lambda t: out.append(("t", t))
        while self.i < len(s):
            c = s[self.i]
            if c in stop:
                return out
            if c == "\\":
                nxt = s[self.i + 1:self.i + 2]
                self.i += 2
                if nxt == "\n":
                    continue
                if quoted and nxt == "}" and "}" in stop:                      # "${x:-a\}b}": here bash drops the backslash
                    raise Held("a } inside a variable")
                out.append(("q", nxt) if not quoted else ("t", nxt if nxt in ('$`\\' if self.doc else '$`"\\') else "\\" + nxt))
                if not nxt:
                    raise Held("ends with a backslash")
            elif c == "$":
                out.append(self.dollar(quoted))
            elif c == "`":
                j, inner = self.i + 1, ""
                while j < len(s) and s[j] != "`":
                    if s[j] == "\\" and s[j + 1:j + 2] in ("`", "\\", "$"):
                        j += 1
                    inner += s[j]
                    j += 1
                if j >= len(s):
                    raise Held("half a backtick")
                if quoted and '\\"' in inner:
                    raise Held("quotes inside quotes")
                self.i = j + 1
                out.append(("c", parse(inner, self.depth + 1), quoted))
            elif quoted:
                add(c)
                self.i += 1
            elif c == "'":
                j = s.find("'", self.i + 1)
                if j < 0:
                    raise Held("half a quote")
                out.append(("q", s[self.i + 1:j]))
                self.i = j + 1
            elif c == '"':
                self.i += 1
                inner = self.parts('"', True)
                if not self.at('"'):
                    raise Held("half a quote")
                self.i += 1
                out += [("q", "")] + [("q", p[1]) if p[0] == "t" else p for p in inner]
            elif c in "*?":
                if s[self.i + 1:self.i + 2] == "(":
                    raise Held("a pattern it does not know")
                out.append(("g", c))
                self.i += 1
            elif c in "+@!" and s[self.i + 1:self.i + 2] == "(":
                raise Held("a pattern it does not know")
            elif c == "[":
                inside = "}" in stop
                m = re.compile(r"\[[!^]?\]?[^\]\s/'\"$`\\]+\]" if inside else r"\[[!^]?[A-Za-z0-9_.,:@%+=-]+\]").match(s, self.i)
                if m:
                    if re.search(r"[<>]\(", m[0]):
                        raise Held("a pattern it does not know")
                    if "[:" in m[0] or "[." in m[0] or "[=" in m[0]:
                        raise Held("a pattern it does not know")
                    if "}" in stop and "}" in m[0]:
                        raise Held("a } inside a variable")
                    out.append(("g", "["))
                    self.i = m.end()
                elif not inside and not re.compile(r"\[[^\s\]'\"$`\\;&|<>(){}\[]*(?=[\s;&|<>)]|$)|\[[\w.:,-]*/[\w.:,/-]*\]", re.A).match(s, self.i):          # no ] in this word, or a / in between: plain text. All else (["E"], [$x], []E]) may find a file
                    raise Held("a pattern it does not know")
                else:
                    add(c)
                    self.i += 1
            elif c == "{" and "}" in stop:
                raise Held("a { inside a variable")
            elif c == "{":
                m = re.compile(r"\{(-?\d+)\.\.(-?\d+)\}").match(s, self.i)
                if m:
                    if abs(int(m[2][:20]) - int(m[1][:20])) > 100000: raise Held("counts so far that it can fill the disk")          # touch f{1..99999999}
                    out.append(("b",))
                    self.i = m.end()
                elif not quoted and re.compile(LIST).match(s, self.i):          # {a,b}: becomes several words, see spread
                    m = re.compile(LIST).match(s, self.i)
                    out.append(("l", m[1].split(",") if m[1] is not None else [chr(x) for x in range(ord(m[2]), ord(m[3]) + 1)]))
                    if len(out) > 1 and out[-2][0] not in "tqgl" or m[1] is None and ord(m[2]) > ord(m[3]):          # $x{a,b} is $xa and $xb
                        raise Held("a list in { }")
                    self.i = m.end()
                elif not re.compile(r"\{(?=\s|$)|\{(?![^}]*\.\.)[\w.:/@-]*\}", re.A).match(s, self.i):          # {} and stash@{0} are plain text, {a,b} is a list, and all else is not worth guessing
                    raise Held("a list in { }")
                else:
                    add(c)
                    self.i += 1
            else:
                add(c)
                self.i += 1
        return out

    def dollar(self, quoted):
        s, i = self.s, self.i
        if self.at("$(("):
            depth, j = 2, i + 3
            while j < len(s) and depth:
                depth += (s[j] == "(") - (s[j] == ")")
                j += 1
            text = s[i + 3:j - 2]
            open_ = 0
            for c in text:
                open_ += (c == "(") - (c == ")")
                if open_ < 0:
                    raise Held("a sum it cannot read")
            if "\\\n" in text:
                raise Held("a sum it cannot read")
            if depth or s[j - 2:j] != "))":
                raise Held("a sum it cannot read")
            self.i = j
            return ("a", text)
        if self.at("$("):
            if self.waiting:
                raise Held("a text block around a command")
            self.i += 2
            doc, self.doc = self.doc, False                                    # inside $( ) quotes work as always, also in a text block
            nodes = self.sequence({")"})
            self.doc = doc
            if not self.at(")"):
                raise Held("half a bracket")
            if self.waiting:
                raise Held("a text block without an end")
            self.i += 1
            return ("c", nodes, quoted)
        if self.at("${"):
            self.i += 2
            m = re.compile(r"#(\w+|[@*])(\[[@*]\])?\}").match(s, self.i)
            if m:
                self.i = m.end()
                return ("n",)
            m = re.compile(r"!(\w+)\[[@*]\]\}", re.A).match(s, self.i)
            if m:
                self.i = m.end()
                return ("k", m[1])
            m = re.compile(r"([A-Za-z_]\w*|\d+|[@*?$!#])(\[[^\]]*\])?", re.A).match(s, self.i)
            if not m:
                raise Held("a variable it cannot read")
            name, index = m[1], m[2]
            if index and not re.fullmatch(r"\[(\d+|[@*]|-\d+|\$?[A-Za-z_]\w*)\]", index):
                raise Held("a list position it cannot read")
            self.i = m.end()
            op = re.compile(r"\}|:-|:\+|:=|:\?|-|\+|##|#|%%|%|//|/#|/%|/|\^\^|\^|,,|,|:").match(s, self.i)
            if not op or op[0] in (":=", ":?"):
                raise Held("a variable it cannot read")
            self.i = op.end()
            if op[0] == "}":
                return ("v", name, "", [], quoted, index)
            start = self.i
            arg = self.parts("}", False) if op[0] not in ("-", ":-", "+", ":+") else self.parts("}", quoted)
            if not self.at("}") or quoted and any(p[0] == "t" and ('"' in p[1] or "'" in p[1]) for p in arg):
                raise Held("quotes inside quotes")
            if quoted and "${" in s[start:self.i] and re.search(r"['\"\\]", s[start:self.i]):
                raise Held("quotes inside quotes")
            if any(p[0] == "k" or p[0] == "v" and (p[1] in "@*" or p[5] and p[5].strip("[]") in "@*") for p in arg):          # "a${z:-$@}" is still several words
                raise Held("a list inside a variable")
            self.i += 1
            return ("v", name, op[0], arg, quoted, index)
        if self.at("$'") and not quoted:
            m = re.compile(r"\$'((?:[^'\\]|\\[nt\\'r])*)'").match(s, i)
            if not m:
                raise Held("a text it cannot read")
            self.i = m.end()
            return ("q", re.sub(r"\\(.)", lambda x: {"n": "\n", "t": "\t", "r": "\r"}.get(x[1], x[1]), m[1]))
        if self.at("$["):
            raise Held("an old kind of sum")
        if self.at("$-"):
            raise Held("the options of the shell")
        m = re.compile(r"\$([A-Za-z_]\w*|\d|[@*?$!#])", re.A).match(s, i)
        if m:
            self.i = m.end()
            return ("v", m[1], "", [], quoted, None)
        if self.at('$"') and not quoted:
            raise Held("a translated text")
        self.i += 1
        return ("t", "$")

    def spread(self):
        """One word as written, with its {a,b} lists filled in -> the words that bash makes of it, or None. An empty one disappears."""
        w = self.word(True)
        if w is None or not any(p[0] == "l" for p in w):
            return None if w is None else [w]
        out = [[]]
        for p in w:
            out = [o + x for o in out for x in ([[("t", c) for c in item] for item in p[1]] if p[0] == "l" else [[p]])]
            if len(out) > 60:
                raise Held("a list in { }")
        return [o for o in out if o]

    def word(self, lists=False):
        """One word, or None if there is none here."""
        self.blanks()
        if self.at("<("):
            if self.i and (self.s[self.i - 1] not in " \t\n" or self.s[self.i - 2:self.i] == "\\\n"):          # a<( ) is one word
                raise Held("half a bracket")
            if self.waiting:
                raise Held("a text block around a command")
            self.i += 2
            nodes = self.sequence({")"})
            if not self.at(")"):
                raise Held("half a bracket")
            self.i += 1
            if self.i < len(self.s) and self.s[self.i] not in WORDEND:         # what is stuck to it belongs to the same word
                raise Held("half a bracket")
            return [("p", nodes)]
        got = self.parts(WORDEND, False)
        if not lists and any(p[0] == "l" for p in got):                        # in a value, a test or a file name after > it means something else
            raise Held("a list in { }")
        return got or None

    def peek(self):
        """The next word if it is plain text (could be a keyword), without moving."""
        self.blanks()
        m = re.compile(r"[A-Za-z]+|\[\[|\]\]|[{}!]").match(self.s, self.i)
        if m and (m.end() >= len(self.s) or self.s[m.end()] in WORDEND):
            return m[0]
        return None

    # ---- commands
    def sequence(self, stop):
        """Commands up to a closing word or bracket in `stop` (not consumed)."""
        self.depth += 1
        if self.depth > 25:
            raise Held("too deep")
        out = []
        while True:
            self.gaps()
            if self.i >= len(self.s) or self.s[self.i] in stop or self.peek() in stop & CLOSERS or ";;" in stop and self.at(";;"):
                break
            out.append(self.and_or())
            self.blanks()
            if self.at(";;"):
                if ";;" not in stop:
                    raise Held("odd ;;")
            elif self.at(";"):
                self.i += 1
            elif self.at("&"):
                raise Held("a job in the background")
            elif self.i < len(self.s) and self.s[self.i] not in "\n" and self.s[self.i] not in stop:
                raise Held("something it cannot read")
        self.depth -= 1
        return out

    def and_or(self):
        left = self.pipe()
        while True:
            self.blanks()
            if self.at("&&") or self.at("||"):
                self.i += 2
                self.gaps()
                left = ("then", left, self.pipe())
            else:
                return left

    def pipe(self):
        if self.peek() in ("!", "time"):
            self.i += len(self.peek())
        parts = [self.command()]
        while True:
            self.blanks()
            if self.at("|") and not self.at("||"):
                if self.at("|&") and parts[-1][0] == "simple":                 # the same as 2>&1 |
                    parts[-1] = (*parts[-1][:3], parts[-1][3] + [(">&", [("t", "1")])])
                self.i += 2 if self.at("|&") else 1
                self.gaps()
                parts.append(self.command())
            else:
                return parts[0] if len(parts) == 1 else ("pipe", parts)

    def expect(self, w):
        self.gaps()
        if self.peek() != w:
            raise Held("expected " + w)
        self.i += len(w)

    def command(self):
        self.blanks()
        k = self.peek()
        if self.at("((") :
            m = re.compile(r"\(\(([^()]*(?:\([^()]*\)[^()]*)*)\)\)").match(self.s, self.i)
            if not m:
                raise Held("a sum it cannot read")
            self.i = m.end()
            return ("sum", m[1])
        if self.at("("):
            self.i += 1
            body = self.sequence({")"})
            if not self.at(")"):
                raise Held("half a bracket")
            self.i += 1
            return ("group", body, self.redirects(), True)
        if k in ("function", "select", "in") or k in CLOSERS or k == "]]":
            raise Held("something it cannot read")
        if k == "{":
            self.i += 1
            body = self.sequence({"}"})
            self.expect("}")
            return ("group", body, self.redirects(), False)
        if k == "if":
            self.i += 2
            arms, last = [], []
            cond = self.sequence({"then"})
            self.expect("then")
            while True:
                arms.append((cond, self.sequence({"elif", "else", "fi"})))
                w = self.peek()
                self.i += len(w or "")
                if w == "elif":
                    cond = self.sequence({"then"})
                    self.expect("then")
                    continue
                if w == "else":
                    last = self.sequence({"fi"})
                    self.expect("fi")
                elif w != "fi":
                    raise Held("an if without an end")
                return ("if", arms, last, self.redirects())
        if k in ("while", "until"):
            self.i += 5
            cond = self.sequence({"do"})
            self.expect("do")
            body = self.sequence({"done"})
            self.expect("done")
            return ("while", cond, body, self.redirects())
        if k == "for":
            self.i += 3
            self.blanks()
            m = re.compile(r"\(\(([^;()]*);([^;()]*);([^;()]*)\)\)").match(self.s, self.i)
            if m:
                self.i = m.end()
                name, words = None, m.groups()
            else:
                m = IDENT.match(self.s, self.i)
                if not m:
                    raise Held("a loop it cannot read")
                name, self.i, words = m[0], m.end(), None
                self.gaps()
                if self.peek() == "in":
                    self.i += 2
                    words = []
                    while True:
                        w = self.spread()
                        if w is None:
                            break
                        words += w
            self.blanks()
            if self.at(";"):
                self.i += 1
            self.expect("do")
            body = self.sequence({"done"})
            self.expect("done")
            return ("for", name, words, body, self.redirects())
        if k == "case":
            self.i += 4
            word, arms = self.word(), []
            self.expect("in")
            while True:
                self.gaps()
                if self.peek() == "esac":
                    self.i += 4
                    return ("case", word, arms, self.redirects())
                if self.at("("):
                    self.i += 1
                pats = []
                while True:
                    pats.append(self.word())
                    self.blanks()
                    if not self.at("|"):
                        break
                    self.i += 1
                if not self.at(")") or None in pats:
                    raise Held("a case it cannot read")
                self.i += 1
                arms.append((pats, self.sequence({";;", "esac"})))
                if self.at(";;"):
                    self.i += 2
                    if self.at("&") or self.at(";"):
                        raise Held("a case it cannot read")
        if k == "[[":
            self.i += 2
            words = []
            while True:
                self.gaps()
                if self.peek() == "]]":
                    self.i += 2
                    return ("test", words)
                if self.i >= len(self.s):
                    raise Held("half a test")
                if self.at("<(") or self.at(">("):
                    raise Held("a command inside a test")
                if self.s[self.i] in "&|<>()":
                    self.i += 1
                    continue
                if words and words[-1] == [("t", "="), ("t", "~")]:            # a pattern may hold ( ) and |
                    m = re.compile(r"([^\s'\"$`\\]|\\.|\$(?=[\s)|]))+(?=\s)").match(self.s, self.i)
                    if m:
                        if re.search(r"[<>;&]", m[0]):                         # x<(program) starts it, also in a pattern
                            raise Held("a command inside a test")
                        words.append([("q", m[0])])
                        self.i = m.end()
                        continue
                w = self.word()
                if w is None:
                    raise Held("a test it cannot read")
                words.append(w)
        return self.simple()

    def redirects(self):
        out = []
        while True:
            r = self.redirect()
            if not r:
                return out
            out.append(r)

    def redirect(self):
        self.blanks()
        m = re.compile(r"([0-9]*)(<<<|<<-|<<|<&|>&|&>>|&>|>>|>\||<(?!\()|>(?!\())").match(self.s, self.i)
        if self.at(">("):
            raise Held("output into a command")
        if not m:
            return None
        self.i = m.end()
        fd, op = m[1], m[2]
        if fd and op in ("&>", "&>>"):                                         # 2&>file: the 2 is a word
            raise Held("a redirect it does not know")
        if op in ("<<", "<<-"):
            self.blanks()
            m = re.compile(r"'([^'\n]+)'|\"([^\"\n$`\\]+)\"|(\\?)([\w.!-]+)").match(self.s, self.i)
            if not m:
                raise Held("a text block it cannot read")
            self.i = m.end()
            if self.i < len(self.s) and self.s[self.i] not in WORDEND:          # E"F" is one end word
                raise Held("a text block it cannot read")
            doc = {"end": m[1] or m[2] or m[4], "plain": bool(m[1] or m[2] or m[3]), "tabs": op == "<<-", "parts": []}
            self.waiting.append(doc)
            return ("doc", doc)
        w = self.word()
        if w is None:
            raise Held("a redirect without a file")
        return (op, w)

    def simple(self):
        sets, words, reds = [], [], []
        while True:
            r = self.redirect()
            if r:
                reds.append(r)
                continue
            if not words:
                m = re.compile(r"([A-Za-z_]\w*)(\[[^\]\s=]*\])?(\+?=)", re.A).match(self.s, self.i)
                if m:
                    self.i = m.end()
                    if self.at("("):
                        if m[2]:                                               # a[0]=(..) is an error
                            raise Held("a list it cannot read")
                        self.i += 1
                        items = []
                        while True:
                            self.gaps()
                            if self.at(")"):
                                self.i += 1
                                if self.i < len(self.s) and self.s[self.i] not in WORDEND:          # a=(x)y is one text
                                    raise Held("a list it cannot read")
                                break
                            w = self.word()
                            if w is None:
                                raise Held("a list it cannot read")
                            if w[0] in (("t", "["), ("g", "[")):
                                raise Held("a list it cannot read")
                            items.append(w)
                        sets.append((m[1], items, "more" if m[3] == "+=" else "", "()"))
                    else:
                        value = [] if self.i < len(self.s) and self.s[self.i] in " \t\n" else self.parts(WORDEND, False)
                        if any(p[0] in "bl" for p in value):                    # n={1..3} is just that text
                            raise Held("a list in { }")
                        sets.append((m[1], [value], "more" if m[2] else "glue" if m[3] == "+=" else "", m[2]))
                    continue
            many = self.spread()
            if many is None:
                break
            words += many
            if len(many) != 1:
                continue
            w = many[0]
            if self.i < len(self.s) and self.s[self.i] in "<>" and re.fullmatch(r"\{\w+\}", "".join(p[1] for p in w if p[0] in "tq")):          # {name}>file gives the variable a value
                raise Held("a redirect it does not know")
            if len(words) == 1 and re.compile(r"[ \t]*\([ \t]*\)").match(self.s, self.i):
                name = "".join(p[1] if p[0] == "t" else "$" for p in w)
                if not re.fullmatch(r"[A-Za-z_][\w-]*", name) or sets or reds:
                    raise Held("a function it cannot read")
                self.i = re.compile(r"[ \t]*\([ \t]*\)").match(self.s, self.i).end()
                self.gaps()
                return ("func", name, self.command())
        if not (sets or words or reds):
            raise Held("something it cannot read")
        return ("simple", sets, words, reds)


def parse(text, depth=0):
    if depth > 25:
        raise Held("too deep")
    r = Reader(text)
    r.depth = depth
    out = r.sequence(set())
    if r.i < len(r.s) or r.waiting:
        raise Held("something it cannot read")
    return out


# ---------------------------------------------------------------- walking: tree -> facts
OK = [("read", "sandbox")]
# settings that other programs listen to: changing them can change what a harmless command does
SPECIAL = re.compile(r"(?:PIP|BC|GZIP|XZ|ZIPOPT|UNZIP|SYSTEMD|CURL|WGET|RES|QT|GTK|OPENSSL|SSL|CMAKE|MAKE|CARGO|RUST|GO|UV|CONDA|VIRTUAL|LS|QUOTING|TIME)(?:_\w+)?|MAGIC|MAKEFLAGS|HOSTALIASES|LOCALDOMAIN|SHELLOPTS|TABSIZE|BLOCK_SIZE|COLUMNS|PATH|IFS|ENV|HOME|SHELL|PWD|OLDPWD|CDPATH|TMPDIR|PS\d|PROMPT_COMMAND|EDITOR|VISUAL|PAGER|\w*PAGER|BROWSER|DISPLAY|GLOBIGNORE|HIST\w*|EXECIGNORE|FIGNORE|FUNCNEST|OPTIND"
                     r"|(BASH|LD|DYLD|PYTHON|PERL|RUBY|NODE|NPM|GIT|LESS|MAN|AWK|TAR|GCC|JAVA|GREP|POSIX|MALLOC|GLIBC|GCONV|LOCPATH|NLSPATH|TERM|SSH|SUDO|XDG|DOCKER)\w*|\w*_PRELOAD|\w*PATH")
QUIET_ENV = set("HOME USER LOGNAME PWD OLDPWD HOSTNAME SHELL RANDOM SECONDS LINENO UID EUID PPID BASH_VERSION OSTYPE HOSTTYPE MACHTYPE LANG TERM COLUMNS LINES EPOCHSECONDS SHLVL FUNCNAME".split())
NOTHING = set(": true false exit return break continue shift wait sleep".split())
SHOPT = set("nullglob globstar inherit_errexit".split())
BUILTINS = NOTHING | set("local export readonly declare typeset set unset shopt read test [".split()) - {"true", "false", "sleep", "test", "["}


# what a plain sh (dash on Debian and Ubuntu) reads in another way than bash: $'..', [[ ]], (( )), <( ), lists, and settings that only bash has
ONLY_BASH = re.compile(r"""\d\d+[<>]|\$['"]|\[\[(?!:)|(?<!\$)\(\(|[<>]\(|&>|<<<|\|&|\+=|\w=\(|\b(?:function|declare|typeset|source|let|mapfile|readarray|shopt|select|coproc|time|local)\b|\{[^\s}]*(?:,|\.\.)|\b(?:export|readonly)\s[^\n;&|]*[$`]|\$\{!|\$\{\w+(?:\[|:\s*[\d$(-]*\d|:\s*\$|/|\^|,|@)"""
                       r"""|\$\{?(?:RANDOM|SRANDOM|U?ID|EUID|SECONDS|BASH\w*|HOSTNAME|HOSTTYPE|OSTYPE|MACHTYPE|SHLVL|EPOCH\w*|FUNCNAME|PIPESTATUS|GROUPS|DIRSTACK|COLUMNS|LINES)\b""")


def unseen(name):
    """What a name holds that the script did not give a value: maybe a setting from outside. Those are written in capitals, or say what they are."""
    return (OUTER,) if name.isupper() or re.search(r"proxy|secret|token|pass|pwd|auth|cred|key", name, re.I) else ("",)


class Env:
    zero = None

    def __init__(self, vars=None, funcs=None, args=None, depth=0, maps=()):
        self.vars, self.funcs, self.args, self.depth, self.maps, self.inside, self.local, self.maybe, self.dirty = dict(vars or {}), dict(funcs or {}), args, depth, set(maps), False, {}, set(), False          # maps: made with declare -A for certain, so a position in them is only a text

    def copy(self):
        e = Env(self.vars, self.funcs, self.args, self.depth, self.maps)
        e.inside, e.local, e.maybe, e.dirty = self.inside, dict(self.local), set(self.maybe), self.dirty
        e.zero = self.zero                                                     # what $0 is, when that is known
        return e

    def take(self, other):
        self.__dict__.update(other.__dict__)

    def forget(self, secret=False):
        """The arguments are not known any more, only whether a setting from outside was among them."""
        self.dirty |= secret or any(OUTER in x for a in self.args or [] for x in a)
        self.args = None

    def either(self, before):
        """The command may not have happened (its file does not open, its sum fails): every variable may still be what it was."""
        for n, v in self.vars.items():
            if before.vars.get(n) != v:
                self.vars[n] = merge(before.vars.get(n, unseen(n)), v)
        self.maps &= before.maps
        for f in set(self.funcs) | set(before.funcs):
            if self.funcs.get(f) != before.funcs.get(f):
                self.funcs[f] = None
        self.maybe |= set(self.local) - set(before.local)
        if self.args != before.args:
            self.forget(any(OUTER in x for a in before.args or [] for x in a))

    def own(self, name):
        """local name: when the function ends, the old value is back."""
        self.local.setdefault(name, self.vars.get(name))

    def join(self, *others):
        """After a branch: a variable can hold what any branch gave it. Missing somewhere = not known."""
        names = set(self.vars).union(*(o.vars for o in others))
        self.vars = {n: merge(*(e.vars.get(n, (OUTER,)) for e in (self, *others))) for n in names}
        if any(o.args != self.args for o in others):
            self.forget(any(OUTER in x for o in others for a in o.args or [] for x in a))
        self.dirty |= any(o.dirty for o in others)
        self.maps = self.maps.intersection(*(o.maps for o in others))
        every = [e.local for e in (self, *others)]
        for x in set().union(*every):
            if not all(x in l for l in every):
                self.maybe.add(x)
            self.local.setdefault(x, next(l[x] for l in every if x in l))
        self.maybe = self.maybe.union(*(o.maybe for o in others))
        for f in set(self.funcs).union(*(o.funcs for o in others)):
            bodies = [e.funcs.get(f) for e in (self, *others)]
            self.funcs[f] = bodies[0] if all(x is not None and x == bodies[0] for x in bodies) else None


def merge(*sets):
    out = tuple(dict.fromkeys(x for s in sets for x in s))
    return out if len(out) <= 40 else (OUTER if any(OUTER in x for x in out) else ANY,)


def number(alts):
    return all(re.fullmatch(f"-?[0-9{NUM}]+|", a) for a in alts)


class Walk:
    def __init__(self):
        self.facts, self.steps, self.end = [], 0, time.time() + 8
        self.trace = self.outer = self.brace = False          # set -x was used | a setting from outside was looked at | {1..3} was used
        self.lists, self.anymap, self.frozen, self.puts, self.returns, self.breaks = set(), set(), set(), [], [], []
        self.names, self.straight = {}, {}                     # loop variable -> {pattern: the real names it can be} | how often a loop gave it such a name
        self.many = self.globbed = False                       # a list became several words | a loose * on the command line, which can be several words
        self.weak = self.dated = False                         # a sum may have failed: then bash gave up that whole line, and nothing after it is certain | digits of a date, like 08
        self.locals, self.deep, self.exported = set(), 0, False

    def tick(self):
        self.steps += 1
        if self.steps > 4000:
            raise Held("too long to follow")
        self.late()

    def late(self):
        if time.time() > self.end:
            raise Held("too long to follow")

    def position(self, name, index, env):
        """name[index]=... : in a list bash works the position out as a sum, and that can run a command hidden in a variable's text."""
        i = (index or "").strip("[]")
        if index in (None, "", "()") or i.isdigit() and i.isascii() and (i == "0" or i[0] != "0"):
            return
        i = i.lstrip("$")
        if name in env.maps:
            if IDENT.fullmatch(i) and "$" in index and any(OUTER in x for x in self.get(i, env)) or not IDENT.fullmatch(i):
                raise Held("shows a setting from outside the script")
            return
        if not IDENT.fullmatch(i) or not number(self.get(i, env)) or any(re.match(r"-?0[0-9]", v) for v in self.get(i, env)):
            raise Held("a list position it cannot work out")

    @staticmethod
    def fixed(word):
        return all(p[0] in "tqg" for p in word)

    def guess(self, words, env):
        """Comparing a setting from outside with a text that changes shows it bit by bit. With a written-out text is fine."""
        if any(OUTER in t for w in words for t in self.text(w, env)) and not all(self.fixed(w) or any(OUTER in t for t in self.text(w, env)) for w in words):
            raise Held("compares a setting from outside the script with something that changes")

    # ---- values
    def sum(self, text, env):
        """A sum. bash can run a command hidden in a variable's text here, so every variable must hold digits."""
        if "\\\n" in text or "$(" in text or "${" in re.sub(r"\$\{(\w+|[#?$])\}", "", text):
            raise Held("a command inside a sum")
        if not re.fullmatch(r"[\w\s+\-*/%()<>=!&|?:,.$~^{}#]*", text) or "#" in re.sub(r"\$\{?#", "", text):
            raise Held("a sum it cannot read")
        if re.search(r"[\w}]\$|\$\{?\w+\}?(?:\$|\+\+|--)|\$\{\w+\}\w|(?:\+\+|--)\s*\$|\$[0-9]\w", text):          # x$y is one name for bash
            raise Held("a sum with names stuck together")
        text = re.sub(r"\$\{?[#?$]\}?", "0", text)
        self.weak |= self.dated or not self.sure(text, env)
        if any(not number(self.get(x, env)) for x in re.findall(r"\$\{?(\d+|[@*])", text)) or re.search(r"[^\x00-\x7f]", text):
            raise Held("a sum with text in it")
        for name in re.findall(r"(?<![\w])([A-Za-z_]\w*)", re.sub(r"(?<![\w$])[A-Za-z_]\w*\s*=(?!=)", " ", text)):     # what is only given a value may be new
            if not number(self.get(name, env)):
                raise Held("a sum with text in it")
        for name in re.findall(r"(?<![\w$])([A-Za-z_]\w*)\s*(?:[-+*/%&|^]|<<|>>)?=(?!=)|(?:\+\+|--)\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(?:\+\+|--)", text):
            name = "".join(name)
            if re.search(r"&&|\|\||\?", text):          # bash may skip this part
                self.put(name, merge(env.vars.get(name, unseen(name)), (NUM,)), env)
            else:
                self.put(name, (NUM,), env)
        return (NUM,)

    def sure(self, text, env):
        """Will this sum work? If not, bash stops the whole line, block or function it stands in."""
        if re.search(r"[/%](?!\s*0*[1-9]\d*\b)|\b0\d|\*\*|\d[A-Za-z_.]|\?", text) or any("" in self.get(x, env) for x in re.findall(r"\$\{?(\w+)", text) if x.isdigit() or IDENT.fullmatch(x)):
            return False
        if any(re.match(r"-?0[0-9]", v) for x in re.findall(r"[A-Za-z_]\w*|(?<=\$)[0-9]+", text) for v in self.get(x, env)):          # 08 is no number for bash
            return False
        text = re.sub(r"\+\+|--", " ", re.sub(r"\$\{?\w+\}?|[A-Za-z_]\w*", "1", text)); text = re.sub(r"!(?!=)", " not ", text.replace("&&", " and ").replace("||", " or ")); text = re.sub(r"(?:<<|>>|[-+*/%&|^])=(?!=)|(?<![<>=!])=(?!=)", "==", text)
        if "," in text and not all(x.strip() for x in text.split(",")):          # 1, is an error in bash
            return False
        try:
            return all(ast.parse(x.strip(), mode="eval") for x in text.split(",") if x.strip())
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False

    def get(self, name, env):
        if name == "!":                                                        # no job in the background is let through, so this is always empty
            return ("",)
        if name in ("#", "?", "$") or name in ("RANDOM", "SECONDS", "LINENO", "UID", "EUID", "PPID") and name not in env.vars:
            return (NUM,)
        if name in "@*" and env.args is not None:                              # as one text
            return ("",) if not env.args else env.args[0] if len(env.args) == 1 else (OUTER if any(OUTER in x for a in env.args for x in a) else ANY,)
        if name.isdigit() and name[0] == "0" and len(name) > 1 or name.isdigit() and not name.isascii():
            raise Held("an argument number it cannot read")
        if name == "0" and env.zero is not None:
            return (env.zero,)
        if name.isdigit() or name in "@*":
            if env.args is not None and name != "0":
                return env.args[int(name) - 1] if int(name) <= len(env.args) else ("",)
            return (OUTER if env.dirty and name != "0" else ANY,)
        if name == "_":                                                        # always the last word of the command before
            return (OUTER,)
        if name in env.vars:
            self.outer |= any(OUTER in x for x in env.vars[name])
            return env.vars[name]
        self.outer |= name not in QUIET_ENV
        return (ANY,) if name in QUIET_ENV else (OUTER,)

    def put(self, name, value, env, add="", whole=False):
        """add: "more" = one more item in a list, "glue" = text stuck onto the end (x+=y). whole: the whole list, or a place in it"""
        if not whole and name in self.lists | self.anymap or name in ("RANDOM", "SECONDS") and (whole or name in env.local):          # x=a on a list only changes its first item
            raise Held("one value for a whole list")
        if SPECIAL.fullmatch(name) or name in ("FUNCNAME", "GROUPS", "DIRSTACK", "BASHPID", "PPID", "UID", "EUID", "LINENO", "EPOCHSECONDS", "EPOCHREALTIME", "SRANDOM", "PIPESTATUS"):
            raise Held("changes the setting " + name)
        if name in self.frozen:
            raise Held("changes a value that was made readonly")
        self.puts.append(name)
        if name in ("RANDOM", "SECONDS"):                                      # stays a number, whatever is put in it
            return
        if re.fullmatch(r"LANG|LANGUAGE|LC_\w+|TZ", name) and any(OUTER in x for x in value):          # bash itself complains about a wrong one, and shows it
            raise Held("shows a setting from outside the script")
        old = env.vars.get(name, unseen(name) if add == "more" else (OUTER,))
        new = merge(value) if not add else merge(old, value, [a + b for a in old for b in value] if add == "glue" else [])
        env.vars[name] = merge(env.vars.get(name, unseen(name)), new) if self.weak else new

    def expand(self, part, env):
        """One part of a word -> all the texts it can be. A name cut or changed in a way that says too little is worked out letter by letter, for every real file it can be."""
        if part[0] != "v" or part[2] in ("", "-", ":-", "+", ":+") or not all(p[0] in "tqg" for p in part[3]):
            return self.widely(part, env)
        try:
            got, why = self.widely(part, env), None
        except Held as h:
            got, why = (), h
        if why or any(ANY in x for x in got):
            exact = self.exactly(part, env)
            if exact:
                return exact
        if why:
            raise why
        return got

    def real(self, name, value):
        """The real names behind the value of a loop variable, or None. Only when the variable never held anything but names straight out of the folder."""
        if not any(m in value for m in MARKS + HOME):
            return (value,)
        if self.puts.count(name) != self.straight.get(name):
            return None
        return self.names.get(name, {}).get(value)

    def exactly(self, part, env):
        """${f/a/b}, ${f%x*}, ${f#x}, ${f:0:4} done as bash does it, on names that are known. None when one of them is not."""
        _, name, op, arg, _, index = part
        if index and index.strip("[]") in ("@", "*"):
            return None
        values = [self.real(name, v) for v in self.get(name, env)]
        if None in values:
            return None
        values = merge(*values)
        if any(len(v) > 200 for v in values) or any(any(m in v for m in MARKS) for v in values):
            return None
        if op == ":":
            m = re.fullmatch(r"(0|[1-9]\d?)(?::(0|[1-9]\d?))?", "".join(p[1] for p in arg if p[0] in "tq"))
            return merge([v[int(m[1]):][:int(m[2]) if m[2] else None] for v in values]) if m and all(p[0] == "t" for p in arg) else None
        new = None
        if op[0] == "/":
            cut = next((i for i, p in enumerate(arg) if p == ("t", "/")), len(arg))
            arg, rest = arg[:cut], arg[cut + 1:]
            new = "".join(p[1] for p in rest)
            if any(p[0] == "g" for p in rest) or re.search(r"[&\\~]", new) or not arg or op in ("/", "//") and arg[0] in (("t", "#"), ("t", "%")):
                return None
        elif op not in ("#", "##", "%", "%%"):
            return None
        if any(p[0] == "g" and p[1] not in "*?" or p == ("t", "[") for p in arg) or sum(p == ("g", "*") for p in arg) > 3:
            return None
        fits = re.compile("".join({"*": ".*", "?": "."}[p[1]] if p[0] == "g" else re.escape(p[1]) for p in arg), re.S)
        out = []
        for v in values:
            self.late()
            n = len(v)
            if op in ("#", "##", "/#"):
                k = next((i for i in (range(n + 1) if op == "#" else range(n, -1, -1)) if fits.fullmatch(v, 0, i)), None)
                got = v if k is None else (new or "") + v[k:]
            elif op in ("%", "%%", "/%"):
                k = next((i for i in (range(n, -1, -1) if op == "%" else range(n + 1)) if fits.fullmatch(v, i)), None)
                got = v if k is None else v[:k] + (new or "")
            else:                                                              # the first place where it fits, and there the longest piece
                if not v and fits.fullmatch(""):
                    return None
                got, i, done = "", 0, False
                while i < n:
                    j = None if done else next((j for j in range(n, i, -1) if fits.fullmatch(v, i, j)), None)
                    got, i, done = (got + v[i], i + 1, done) if j is None else (got + new, j, op == "/")
            out.append(got)
        got = merge(out)
        return None if any(ANY in x for x in got) else got

    def look(self, name, words):
        """for f in *.txt: remember which real files that can be, before the loop makes new ones."""
        mine = self.names.setdefault(name, {})
        for w in words:
            if not any(p[0] == "g" for p in w):
                continue
            text = "".join(NAME if p[0] == "g" else p[1] for p in w if p[0] in "tqg")
            lead, _, last = text.rpartition("/")
            sure = all(p[0] in "tq" and not re.search(r"[*?\[\\]", p[1]) or p[0] == "g" and p[1] in "*?" for p in w) and NAME not in lead
            found = E.real_names(text.replace(NAME, "*")) if sure else None
            exact = re.compile("".join({"*": ".*", "?": "."}[p[1]] if p[0] == "g" else re.escape(p[1]) for p in w), re.S) if sure else None
            made = [x.rsplit("/", 1)[-1] for x in E.MADE]                      # made by the script itself: its name may stand for more than one
            full = [(lead + "/" if "/" in text else "") + x.rsplit("/", 1)[-1] for x in found or [] if not x.rsplit("/", 1)[-1].startswith(".") or last.startswith(".")]
            good = bool(full) and len(full) <= 30 and any(exact.fullmatch(x) for x in full) and not any(x.rsplit("/", 1)[-1] in made for x in full) and not any(m in x for x in full for m in MARKS + HOME)
            now = tuple(full) if good else None
            mine[text] = now if text not in mine else merge(now, mine[text]) if now and mine[text] else None          # seen before, in an outer loop: one doubt is enough

    def endless(self, sure, start, body):
        """A loop that clearly never ends and writes fills the disk."""
        if sure and any(f[0] == "write" for f in self.facts[start:]) and not re.search(r"'t', '(b'\), \('t', 'r'\), \('t', 'e'|e'\), \('t', 'x'\), \('t', 'i')", repr(body)):
            raise Held("an endless loop that writes")

    def widely(self, part, env):
        """The same with patterns: an unknown piece stays unknown."""
        kind = part[0]
        if kind in "tq":
            return (part[1],)
        if kind == "g":
            return (NAME,)
        if kind == "k":                                                        # ${!a[@]}: the positions of a list, or any text when it is a map
            return (ANY,) if part[1] in self.anymap else ("", NUM)
        if kind in "nb":
            self.brace |= kind == "b"
            return (NUM,)
        if kind == "a":
            if re.search(r"(?<![<>=!])=(?!=)|\+\+|--", part[1]):              # $((x=5)) gives a value in the middle of something else
                raise Held("a sum that also changes a variable")
            return self.sum(part[1], env)
        if kind == "p":
            self.run(part[1], env.copy(), True)
            return ("command-output.log",)
        if kind == "c":
            return self.output(part[1], env)
        _, name, op, arg, _, index = part
        if index:
            i = index.strip("[]$")
            if IDENT.fullmatch(i) and name not in env.maps and not number(self.get(i, env)):
                raise Held("a list position it cannot work out")
        value = self.get(name, env)
        if index and index.strip("[]") in ("@", "*"):                          # as one text: all items behind each other
            value = (OUTER if any(OUTER in x for x in value) else ANY,)
        elif index:                                                            # behind the last item there is nothing
            value = merge(value, ("",))
        if not op:
            return value
        if op in ("-", ":-", "+", ":+"):
            other = env.copy()                                                 # what stands there only happens sometimes
            texts = self.text(self.home(arg), other)
            env.join(other)
            return merge(value if "-" in op else ("",), texts)
        if any(p == ("t", "~") for p in arg):                                  # bash may fill it in here too
            raise Held("a ~ it cannot work out")
        if op in ("/", "//") and any(HOME in v for v in value):                # the home folder is more than one piece
            return (OUTER if any(OUTER in v for v in value) else ANY,)
        if op in ("/", "//"):
            cut = next((i for i, p in enumerate(arg) if p == ("t", "/")), None)
            find, new = (arg, []) if cut is None else (arg[:cut], arg[cut + 1:])
            pairs = [(a, b) for a in self.text(find, env) for b in self.text(new, env)]
            plain = all(p[0] in "tq" and not (p[0] == "t" and p[1] in "[#%") for p in find)
            return merge([v.replace(a, b, 1 if op == "/" else -1) if plain and a and "&" not in b and not any(m in v + a + b for m in MARKS) else OUTER if any(OUTER in x for x in (v, a, b)) else ANY for v in value for a, b in pairs])
        texts = self.text(arg, env)
        if op == ":":
            if any(OUTER in v for v in value) or re.search(r"\b0[0-9]", texts[0]):
                raise Held("a piece of text it cannot work out")
            if len(texts) != 1 or not re.fullmatch(rf"[\s\d:{NUM}-]*", texts[0]) or re.search(r":\s*-", texts[0]) or texts[0].count(NUM) and ":" in texts[0]:          # a length below 0 is an error: the command does not happen
                raise Held("a piece of text it cannot work out")
            if not all(re.fullmatch(rf"\s*-?\s*(?:\d+|{NUM})?\s*", x) for x in texts[0].split(":")):          # ${x:1 2} is an error
                raise Held("a piece of text it cannot work out")
            return merge(*[(OUTER,) if OUTER in v else ("", NUM) if v and set(v) == {NUM} else (ANY,) for v in value])
        dirty = OUTER if any(OUTER in v for v in value) else ANY
        if any(OUTER in v for v in (*value, *texts)):                          # a piece of a setting from outside, or one used as a pattern
            raise Held("cuts up a setting from outside the script")
        if op in ("^", "^^", ",", ",,") and arg:                               # only the letters that fit a pattern
            return (dirty,)
        glob = [NAME if p[0] == "g" else None for p in arg]
        if op in ("#", "##", "%", "%%") and (any(p[0] == "g" and p[1] != "*" or p == ("t", "[") for p in arg) or any(p[0] not in "tqg" for p in arg) and any(c in t for t in texts for c in "*?[\\(")):
            return (dirty,)                                                    # ? and [ ] are not *, and a pattern may come out of a variable
        out = []
        for v in value:
            for t in texts:
                got = self.trim(v, op, t, any(glob), dirty)
                if HOME in v and not got.startswith("/" + HOME) and not (op == "##" and t == NAME + "/" and HOME not in got):          # /home/name is more than one piece: a part of it is not known
                    got = dirty
                out.append(got)
        return merge(out)

    @staticmethod
    def trim(v, op, t, glob, dirty):
        if NAME in v and op in ("#", "##") and not any(m in v for m in (ANY, OUTER)):          # what is left of a real name can be -rv.md or package.json
            for x in E.real_names(v.replace(NAME, "*").replace(NUM, "0")) or []:
                left = x.rsplit("/", 1)[-1] if t == NAME + "/" else x[len(t):] if x.startswith(t) else x
                if left.startswith("-") or E.wplace(left) != "sandbox":
                    raise Held("a name cut out of a star")
        if op in ("^", "^^", ",", ",,"):
            return dirty if any(m in v for m in MARKS + HOME) or not v.isascii() else {"^": v[:1].upper() + v[1:], "^^": v.upper(), ",": v[:1].lower() + v[1:], ",,": v.lower()}[op]
        if op in ("%", "%%") and ANY not in v and OUTER not in v:
            if not glob and not any(m in t for m in MARKS):
                if t and v.endswith(t):
                    return v[:-len(t)]
                if not any(m in v for m in MARKS):
                    return v
            tail = v.rsplit(NAME, 1)[-1] if NAME in v else v                    # the part after the unknown piece is known
            for stop in (".", "/", "_", "-"):
                if t == stop + NAME and (op == "%" and stop in tail or not any(m in v for m in MARKS)):
                    return (v.rsplit if op == "%" else v.split)(stop, 1)[0]
        if op in ("#", "##") and not glob and ANY not in v and OUTER not in v and not any(m in t for m in MARKS):          # ${f#raw_}
            if t and v.startswith(t):
                return v[len(t):]
            if not any(m in v for m in MARKS):
                return v
        if op == "##" and t == NAME + "/" and ANY not in v and OUTER not in v:
            return v.rsplit("/", 1)[-1]
        return dirty

    def text(self, parts, env):
        """All the texts a list of parts can be."""
        out, joined = ("",), []
        for p in parts:                                                        # plain signs in one go: one by one took 27 seconds for a long word
            if p[0] in "tq" and joined and joined[-1][0] == "t":
                joined[-1][1].append(p[1])
            else:
                joined.append(("t", [p[1]]) if p[0] in "tq" else p)
        for p in joined:
            self.late()
            got = ("".join(p[1]),) if p[0] == "t" else self.expand(p, env)
            out = merge([a + b for a in out for b in got])
            if any(len(x) > 50000 for x in out):
                raise Held("too long to follow")
        return out

    @staticmethod
    def home(word):
        """~ at the start is filled in at once: x=~/a gives x the whole path."""
        if word and word[0] == ("t", "~"):
            if len(word) > 1 and word[1] != ("t", "/"):
                raise Held("a ~ it cannot work out")
            return [("q", "/" + HOME)] + word[1:]
        k = next((i for i, p in enumerate(word or []) if p[0] != "t" or p[1] == "="), None)          # also in a=~/b, on every command line
        if k and word[k] == ("t", "=") and IDENT.fullmatch("".join(p[1] for p in word[:k])):
            if any(a == ("t", ":") and b == ("t", "~") for a, b in zip(word, word[1:])):
                raise Held("a ~ it cannot work out")
            if word[k + 1:k + 2] == [("t", "~")]:
                return word[:k + 1] + Walk.home(word[k + 1:])
        return word

    def several(self, word, env):
        """"$@" and "${a[@]}" alone in a word stand for several words, or none. -> alternatives, or None when it is an ordinary word."""
        if [p[0] for p in word if p != ("q", "")] == ["k"]:                    # "${!a[@]}": all positions, or none
            self.many = True
            return [[x] for x in self.text(word, env) if x]
        stars = [p for p in word if p[0] == "v" and (p[1] in "@*" or p[5] and p[5].strip("[]") in "@*")]
        if not stars:
            return [[ANY, None]] if any(p[0] == "k" for p in word) else None          # x${!a[@]} is several words too
        rest = [p for p in word if p != ("q", "")]
        _, name, op, _, quoted, index = rest[0] if rest[0][0] == "v" else stars[0]
        loose = lambda texts: [OUTER if any(OUTER in x for x in texts) else ANY, None]
        if len(rest) > 1 or op:
            return [loose(self.text(word, env))]
        if index:
            values = self.get(name, env)
            if quoted and "*" in index:                                        # "${a[*]}": all items in one word
                return [[OUTER if any(OUTER in x for x in values) else ANY]]
            if not quoted and any(re.search(r"\s|[*?\[(\\]", x) or any(m in x for m in MARKS) for x in values):
                return [loose(values)]
            self.many = True
            return [[x] for x in values]
        if env.args is None:
            return [[OUTER if env.dirty else ANY, None]]
        if quoted and name == "*":
            return [[x] for x in self.get(name, env)]
        texts = [x for a in env.args for x in a]
        if not quoted and any(re.search(r"\s|[*?\[(\\]", x) or any(m in x for m in MARKS) for x in texts):
            return [loose(texts)]
        out = [[]]
        for a in env.args:
            out = [o + ([x] if x or quoted else []) for o in out for x in a]
            if len(out) > 50:
                return [loose(texts)]
        return out

    def words(self, word, env):
        """One word on the command line -> [alternatives], where every alternative is a list of words (an unquoted variable can fall apart)."""
        word = self.home(word)
        got = self.several(word, env)
        if got is not None:
            return got
        loose = [p for p in word if p[0] in "vc" and not p[-1 if p[0] == "c" else 4]]
        alts = self.text(word, env)
        if not loose:
            return [[a] for a in alts]
        if any(p[0] == "v" and p[2] and (any(a[0] == "q" and re.search(r"[\s*?\[\\]", a[1]) or a[0] == "v" and a[4] or a[0] == "c" and a[2] for a in p[3]) or any(a[0] == "q" for a in p[3]) and not any(a[0] != "q" or a[1] for a in p[3])) for p in loose):          # ${x:-"a b"} is not cut at its space, and ${x:-""} is a word
            return [[OUTER if any(OUTER in a for a in alts) else ANY, None]]
        kept = any(p[0] in "qg" for p in word) or any(p[0] in "vc" and p not in loose for p in word)          # ""$x stays a word when x is empty, and "a b"$x is not cut at its own space
        out = []
        for a in alts:
            if ANY in a or OUTER in a:
                out.append([a, None])                    # None: may be several words
            elif kept and re.search(r"[ \t\n]", a) or "\\" in a or NAME in a and re.search(r"[*?\[]", a) or re.search(r"[\[\]]", re.sub(r"\[[!^]?[A-Za-z0-9_.,-]+\]", "", a)) or re.search(r"[@+!?*]\(", a):          # what comes out of a variable is a pattern too, also [[:upper:]] and (bash 5.0) \E
                out.append([ANY, None])
            elif kept and not a:
                out.append([a])
            elif NAME in a:
                self.globbed = True
                out.append([a, None] if any(NAME in x for p in loose for x in self.expand(p, env)) else [a])
            elif re.search(r"[*?\[]", a):
                self.globbed = True
                out.append([re.sub(r"[*?]|\[[^\]]*\]", NAME, x) for x in cut(a)])
            else:
                out.append(cut(a))
        if any(p[0] == "v" and p[5] for p in loose):          # ${a[5]} behind the end is no word at all
            self.many = True
        return out

    def output(self, nodes, env):
        """What $( ) gives back. Its commands are judged like all others."""
        inner = env.copy()
        self.run(nodes, inner, True)
        if len(nodes) == 1 and nodes[0][0] == "pipe" and nodes[0][1][-1][0] == "simple":          # ... | wc -l  prints only a number
            last = nodes[0][1][-1]
            said = [self.words(x, env) for x in last[2]] if not last[1] and not last[3] else []
            if len(said) == 2 and all(len(g) == 1 and len(g[0]) == 1 for g in said) and said[0][0][0] == "wc" and said[1][0][0] in ("-l", "-w", "-c", "-m") and "wc" not in env.funcs and "wc" not in inner.funcs:
                return (NUM,)
        if len(nodes) == 1 and nodes[0][0] == "simple" and not nodes[0][1] and not any(r[0] != "<" for r in nodes[0][3]):
            many, self.many = self.many, False
            got = [self.words(w, env) for w in nodes[0][2]]
            several, self.many = self.many, many
            if several:
                return (ANY,)
            if all(len(g) == 1 and len(g[0]) == 1 for g in got[:1]) and got:
                cmd = got[0][0][0]
                if cmd in env.funcs or cmd in inner.funcs:
                    return (ANY,)                             # the script's own "wc" can print anything
                one = [g[0][0] for g in got[1:]] if all(len(g) == 1 and len(g[0]) == 1 for g in got[1:]) else None
                if cmd == "date" and one and len(one) == 1 and re.fullmatch(r"\+([\w.]|-|%[YmdHMSsjyNF])+", one[0]):
                    self.dated = True
                    return (re.sub("%[YmdHMSsjyN]", NUM, one[0][1:].replace("%F", f"{NUM}-{NUM}-{NUM}")),)
                if cmd == "wc" and nodes[0][3] and len(one or []) == 1 and one[0] in ("-l", "-w", "-c", "-m") or cmd == "nproc":
                    return (NUM,) if cmd == "nproc" else ("", NUM)            # nothing when the file is not there
                if nodes[0][3]:
                    return (ANY,)
                if cmd in ("basename", "dirname") and 2 <= len(got) <= 3 and all(None not in a and len(a) == 1 for g in got[1:] for a in g):
                    out = []
                    for combo in itertools.product(*[[a[0] for a in g] for g in got[1:]]):
                        v = combo[0]
                        if ANY in v or OUTER in v or v.startswith("-"):
                            return (ANY,)
                        if cmd == "dirname":
                            if len(combo) > 1 or v.endswith("/") or "//" in v:              # one answer for every name
                                return (ANY,)
                            out.append(v.rsplit("/", 1)[0] or "/" if "/" in v else ".")
                        else:
                            v = v.rstrip("/").rsplit("/", 1)[-1] or v[:1]
                            out.append(v[:-len(combo[1])] if len(combo) > 1 and combo[1] and v.endswith(combo[1]) and v != combo[1] else v)
                    return merge(out)
        return (ANY,)

    # ---- commands
    def run(self, nodes, env, fed=False):
        for n in nodes:
            self.node(n, env, fed)

    def node(self, n, env, fed):
        self.tick()
        kind = n[0]
        deep = kind in ("then", "pipe", "if", "case", "while", "for")
        self.deep += deep
        try:
            return self.walk(n, env, fed, kind)
        finally:
            self.deep -= deep

    def walk(self, n, env, fed, kind):
        if kind == "then":
            self.node(n[1], env, fed)
            other = env.copy()
            self.node(n[2], other, fed)
            env.join(other)
        elif kind == "pipe":
            for i, part in [*enumerate(n[1])] * 2:                             # they run at the same time, so what a later one makes is there for an earlier one too
                inner, found = env.copy(), found if i else None
                found = self.simple(part, inner, fed or i > 0, found, i) if part[0] == "simple" else self.node(part, inner, fed or i > 0)
        elif kind == "simple":
            self.simple(n, env, fed, None, 0)
        elif kind == "sum":
            self.sum(n[1], env)
        elif kind == "test":
            alts = [self.text(w, env) for w in n[1]]
            self.guess(n[1], env)
            for a, b in zip(alts, alts[1:]):
                for x in b:
                    self.tested([a[0], x])
            for i, w in enumerate(n[1]):
                op = "".join(p[1] for p in w if p[0] == "t")
                if re.fullmatch(r"-(eq|ne|lt|le|gt|ge)", op) and not all(number(a) for a in alts[max(0, i - 1):i + 2:2]) or op == "-v" and len(w) > 1:
                    raise Held("a sum with text in it")
            self.facts += OK
        elif kind == "group":
            fed, before = self.redirects(n[2], env) or fed, env.copy()
            self.run(n[1], env.copy() if n[3] else env, fed)
            if self.opens(n[2]):
                env.either(before)
        elif kind == "func":
            if n[1] in RESERVED or n[1] in ("unset", "command", "builtin", "eval", "exec", "trap", "source") or n[1].startswith("command_not_found"):          # bash calls the last one by itself
                raise Held("a function it cannot read")
            env.funcs[n[1]] = n[2] if not self.weak or env.funcs.get(n[1]) == n[2] else None
            self.facts += OK
        elif kind == "if":
            fed, before = self.redirects(n[3], env) or fed, env.copy()
            ends = [before] if self.opens(n[3]) else []
            for cond, body in n[1]:
                self.run(cond, env, fed)
                inner = env.copy()
                self.run(body, inner, fed)
                ends.append(inner)
            self.run(n[2], env, fed)
            env.join(*ends)
        elif kind == "case":
            fed, before = self.redirects(n[3], env) or fed, env.copy()
            self.text(n[1], env)
            self.guess([n[1]] + [p for pats, _ in n[2] for p in pats], env)
            ends = []
            for pats, body in n[2]:
                for p in pats:
                    self.text(p, env)
                inner = env.copy()
                self.run(body, inner, fed)
                ends.append(inner)
            env.join(*ends)
            if self.opens(n[3]):
                env.either(before)
        elif kind == "while":
            fed, start = self.redirects(n[3], env) or fed, len(self.facts)
            before = env.copy()
            self.loop(env, lambda e: (self.run(n[1], e, fed), self.run(n[2], e, fed)), lambda e: self.run(n[1], e, fed))
            if self.opens(n[3]):
                env.either(before)
            endless = len(n[1]) == 1 and n[1][0][0] == "simple" and "".join(p[1] for w in n[1][0][2] for p in w if p[0] == "t") in ("true", ":", "false", "[1]")
            self.endless(endless, start, n[2])
        elif kind == "for":
            fed = self.redirects(n[4], env) or fed
            if self.opens(n[4]):
                ends = env.copy()
                self.node((*n[:4], []), ends, fed)
                before = env.copy()
                env.take(ends)
                env.either(before)
                return
            if n[1] is None:
                self.sum(n[2][0], env)
                start = len(self.facts)
                self.loop(env, lambda e: (self.sum(n[2][1], e), self.run(n[3], e, fed), self.sum(n[2][2], e)), lambda e: self.sum(n[2][1], e))
                self.endless(str(n[2][1]).strip() in ("", "1"), start, n[3])
                return
            values = ([x for a in env.args for x in a] or [ANY] if env.args is not None else [OUTER if env.dirty else ANY]) if n[2] is None else []
            for w in n[2] or []:
                if any(p[0] == "p" for p in w):                                # really a name outside the folder, /dev/fd/63
                    raise Held("a command output it cannot place")
                if any(p[0] == "g" for p in w):
                    self.facts += [("read", E.listed(self.file(x))) for x in self.text(w, env) if ANY not in x and OUTER not in x]
                for alt in self.words(w, env):
                    if None in alt:                                             # may be several words: each is a piece, so nothing is known about it
                        values.append(OUTER if OUTER in alt[0] else ANY)
                    else:
                        values += alt
            values = merge(values)

            if n[2] and all(p[0] in "tqg" for w in n[2] for p in w):
                self.look(n[1], n[2])
                pure = True
            else:
                pure = False

            def once(e):
                self.put(n[1], values, e)
                self.straight[n[1]] = self.straight.get(n[1], 0) + pure
                self.run(n[3], e, fed)
            self.loop(env, once)

    @staticmethod
    def opens(reds):
        """Does it need a file that may not open? Then the commands it stands with may not happen."""
        return any(op not in ("doc", "<<<") and w not in ([("t", c) for c in "/dev/null"], *([[("t", c)] for c in "012-"] if op in ("<&", ">&") else [])) for op, w in reds)

    def loop(self, env, body, last=None):
        """Repeat until nothing new appears in any variable. What still changes after that is not known. last: what runs once more at the end, as the test of a while."""
        self.breaks.append([])
        start = len(self.puts)
        rest = lambda: (env.args, env.dirty, dict(env.funcs), set(env.maps), len(self.frozen), len(self.anymap), len(self.lists), self.weak, len(E.MADE), len(E.FOLDERS), len(E.MOVED), len(E.INTO))
        for turn in range(5):
            inner = env.copy()
            before, state = dict(env.vars), rest()
            body(inner)
            env.join(inner, *self.breaks[-1])
            if turn and env.vars == before and state == rest():          # at least twice: files made in the first turn are there in the second
                break
        else:          # everything that is given a value in the loop, not only what changed in the last turn: a value can need many turns to get somewhere
            for name in set(self.puts[start:]):
                if name in env.vars:
                    env.vars[name] = (OUTER if self.outer or any(OUTER in x for x in env.vars[name]) else ANY,)
            inner = env.copy()
            body(inner)
            env.join(inner, *self.breaks[-1])
        outs = self.breaks.pop()
        if last:
            last(env)
            env.join(*outs) if outs else None

    def tested(self, words):
        """[ -f file ]: only shows whether it exists, but outside the folder that is asked too."""
        for op, x in zip(words, words[1:]):
            if re.fullmatch(r"-[abcdefghkprsuwxLNOGS]", op) and ANY not in x and OUTER not in x and x and E.place(self.file(x)) == "outside":
                self.facts.append(("read", "outside"))

    def redirects(self, reds, env):
        """-> True if something is fed in."""
        fed = False
        for op, w in reds:
            if op == "doc":
                if any(OUTER in t for t in self.text(w["parts"], env)):
                    raise Held("shows a setting from outside the script")
                fed = True
                continue
            alts = self.text(self.home(w), env)
            if op != "<<<" and any(p[0] in "vc" and not p[-1 if p[0] == "c" else 4] for p in w) and any(re.search(r"[*?\[(\\ \t\n]", t) for t in alts):          # a pattern that comes out of a variable
                raise Held("a file name it cannot work out")
            if op == "<<<":
                if any(OUTER in t for t in alts):
                    raise Held("shows a setting from outside the script")
                fed = True
            elif op in ("<&", ">&") and all(re.fullmatch(r"\d|-", t) for t in alts):
                pass
            elif op == "<":
                fed = True
                if w and w[0][0] == "p" and len(w) == 1:
                    continue
                for t in alts:
                    self.facts.append(("read", E.shown(self.file(t)))) if t != "/dev/null" else None
            elif op in (">", ">>", ">|", "&>", "&>>"):
                for t in alts:
                    if t in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                        continue
                    E.makes([self.file(t)])
                    self.facts.append(("write", E.starred(E.fplace, self.file(t))))
            else:
                raise Held("a redirect it does not know")
        return fed

    @staticmethod
    def file(t):
        """A file name for the place rules. A name that is not worked out is held."""
        if ANY in t or OUTER in t:
            raise Held("a file name it cannot work out")
        if re.search(rf"(^|/)\.+{NAME}", t):
            raise Held("a pattern that also finds hidden files")
        if NUM in t:          # any digits: could they make a private name, like id_ed25519?
            last = re.compile(re.escape(t.replace(NAME, "*").rsplit("/", 1)[-1]).replace(re.escape(NUM), r"\d*"))
            for known in ("id_ed25519", "id_ed25519_sk", "key3.db", "key4.db"):
                if last.fullmatch(known):
                    return known
            for digits in ("12", "8", "2", "3", "4", "25519", "5519", "519", "19", "9"):          # .p12 and .p8 hold keys
                if E.by_name(t.replace(NAME, "*").replace(NUM, digits)) != "sandbox":
                    return t.replace(NAME, "*").replace(NUM, digits)
        return t.replace(NAME, "*").replace(NUM, "0")

    def simple(self, n, env, fed, found, position):
        self.tick()
        _, sets, words, reds = n
        if n[0] != "simple":
            raise Held("something it cannot read")
        flags = self.many, self.globbed                                        # those of the line around it: this may be a command inside $( )
        self.many, self.globbed = False, any(p[0] == "g" for w in words[1:] for p in w)
        if sets and reds and not words:                                        # f=x > "$f": the value comes first
            raise Held("a value and a file in one command")
        before = env.copy()
        got = self.simple_do(sets, words, reds, env, fed, found, position)
        if self.opens(reds):
            env.either(before)
        self.many, self.globbed = flags
        return got

    def simple_do(self, sets, words, reds, env, fed, found, position):
        fed = self.redirects(reds, env) or fed
        if not words:
            for name, items, add, index in sets:
                self.position(name, index, env)
                if index:
                    self.lists.add(name)
                if index == "()":                                              # every item is cut into words, as on a command line
                    value = merge(*[(x,) for w in items for alt in self.words(w, env) for x in ([OUTER if OUTER in alt[0] else ANY] if None in alt else alt)]) or ("",)
                    self.many = False
                else:
                    if any(a == ("t", ":") and b == ("t", "~") for a, b in zip(items[0], items[0][1:])):
                        raise Held("a ~ it cannot work out")
                    value = self.text(self.home(items[0]), env)
                self.put(name, value, env, add, bool(index))
            self.facts += OK
            return None
        for name, items, add, index in sets:                                   # NAME=x command: only for that command
            if index or any(OUTER in t for t in self.text(items[0] if items else [], env)):
                raise Held("shows a setting from outside the script")
            if name not in ("LC_ALL", "LANG", "TZ", "LC_CTYPE", "LC_COLLATE") and not (name == "IFS" and words[0] == [("t", c) for c in "read"] and "read" not in env.funcs):
                raise Held("starts a command with the setting " + name)
        first = "".join(p[1] if p[0] == "t" else "$" for p in words[0])
        if any(x.rsplit("/", 1)[-1] in ("[", "test") for x in self.text(words[0], env)):
            self.guess(words[1:], env)
        whole = first in ("local", "export", "readonly", "declare", "typeset")      # these do not cut a value into words
        if whole and any(not self.fixed(w) and "=" not in "".join(p[1] for p in itertools.takewhile(lambda p: p[0] == "t", w)) for w in words[1:]):          # export $x is cut into words, export a=$x is not
            raise Held(first + " it cannot work out")
        options = [[[a] for a in self.text(self.home(w), env)] if whole else self.words(w, env) for w in words]
        firsts = {o[0] for o in options[0] if o}
        if firsts & (set(env.funcs) | BUILTINS) and any(p[0] == "p" for w in words for p in w):          # really a name outside the folder, /dev/fd/63
            raise Held("a command output it cannot place")
        if sets and firsts & (set(env.funcs) | BUILTINS - {"read"}):           # NAME=x in front of a function or a part of the shell
            raise Held("a setting in front of a function")
        if firsts <= set(E.TABLE) - {"echo", "printf", "seq"} | {"rm", "cp", "mv", "tee", "touch", "mkdir"} and not firsts & set(env.funcs):          # cat "" is only an error message: look at the other possibilities
            options = [[a for a in o if a != [""]] or o for o in options]
        total = 1
        for o in options:
            total *= len(o)
        if total > 200 or total == 0:
            raise Held("too many possibilities")
        out, start, ends = None, env.copy() if total > 1 and firsts & (set(env.funcs) | BUILTINS) else None, []
        for combo in itertools.product(*options):
            split = any(None in part for part in combo)
            w = [x for part in combo for x in part if x is not None]
            if start is None:
                out = self.do(w, split, env, fed, found, position, reds) if w else None
            else:                                                              # only one of the possibilities happens, not one after another
                now = start.copy()
                if w:
                    self.do(w, split, now, fed, found, position, reds)
                ends.append(now)
        if ends:
            ends[0].join(*ends[1:])
            env.take(ends[0])
        return out if total == 1 else None

    def do(self, w, split, env, fed, found, position, reds):
        """One command with every word worked out as far as possible."""
        cmd, rest = w[0], w[1:]
        self.late()
        if any(m in cmd for m in MARKS):
            raise Held("a program name it cannot work out")
        called, cmd = cmd, re.sub(r"^(/usr)?/bin/", "", cmd)
        unknown = any(ANY in x or OUTER in x for x in rest)
        secret = any(OUTER in x for x in rest)
        if cmd in env.funcs and called == cmd:                                 # /bin/rm is the real one, whatever the script calls rm
            if env.funcs[cmd] is None:
                raise Held("a function that may not exist: " + cmd)
            if env.depth > 6:
                raise Held("too deep")
            if split and secret:
                raise Held("shows a setting from outside the script")
            inner = Env(env.vars, env.funcs, None if split or self.many or self.brace or self.globbed else [(x,) for x in rest], env.depth + 1, env.maps)
            inner.inside, inner.dirty = True, inner.args is None and secret
            self.returns.append([])
            deep, self.deep = self.deep, 0
            self.node(env.funcs[cmd], inner, fed)
            self.deep = deep
            ends = self.returns.pop()
            if ends:
                inner.join(*ends)
            for name, old in inner.local.items():                              # local x: the old value comes back
                now = old if name not in inner.maybe else merge(old if old is not None else (OUTER,), inner.vars.get(name, ("",)))
                if now is None:
                    inner.vars.pop(name, None)
                else:
                    inner.vars[name] = now
            env.vars, env.funcs, env.maps = inner.vars, inner.funcs, env.maps & inner.maps
            return None
        if called != cmd and cmd in BUILTINS:                                  # /bin/export does not exist, or changes nothing here
            raise Held("a part of the shell with a path in front")
        if self.many and not (cmd in ("echo", "printf", "rm", "rmdir") or cmd in E.TABLE and E.TABLE[cmd][2] in ("names", "show", "text") and cmd not in E.ONE_FILE and not (E.TABLE[cmd][1] and any(x.startswith("-") for x in rest))):
            raise Held(cmd + " with a list of words it cannot place")
        if cmd in ("echo", "printf"):
            if any(OUTER in x for x in rest):
                raise Held("shows a setting from outside the script")
            self.facts += [("read", E.listed(self.file(x))) for x in rest if NAME in x and re.match(r"[/~]|.*\.\./", x) and ANY not in x]
            if cmd == "printf" and rest and (rest[0].startswith("-") and rest[0] != "--" or rest[0][:1] in (ANY, NAME)):
                raise Held("printf with an option")
            self.facts += OK
            return None
        if cmd in ("test", "["):
            if split or self.globbed or len(rest) - (cmd == "[") == 2 and rest[0][:1] == NAME or any(x in ("-v", "-R") for x in rest):              # a loose text could turn into -v, which can run what is in it
                raise Held("a test with a loose text")
            ask = rest[:-1] if cmd == "[" else rest
            if secret and not (len(ask) == 2 and ask[0] in ("-z", "-n") or len(ask) == 3 and ask[1] in ("=", "==", "!=")):
                raise Held("shows a setting from outside the script")
            self.tested(rest)
            self.facts += OK
            return None
        if cmd in NOTHING:
            if cmd not in (":", "true", "false") and secret or cmd == "wait" and any(x[:1] in ("-", ANY) for x in rest):          # "sleep: invalid time '...'" shows it; wait -p 'a[...]' can run something
                raise Held(cmd + " with something it cannot work out")
            if cmd == "shift":
                if env.args is not None and not self.weak and (not rest or re.fullmatch(r"[0-9]+", rest[0]) and len(rest) == 1) and len(env.args) >= int(rest[0] if rest else 1):
                    env.args = env.args[int(rest[0]) if rest else 1:]
                else:
                    env.forget()
            if cmd == "return" and self.returns:
                self.returns[-1].append(env.copy())
            if cmd in ("break", "continue"):
                for loop in self.breaks:
                    loop.append(env.copy())
            self.facts += OK
            return None
        if cmd == "read":
            names, i = [], 0
            if secret:
                raise Held("shows a setting from outside the script")
            while i < len(rest):
                if re.fullmatch(r"-[rs]*[pd]", rest[i]):
                    i += 1
                elif not re.fullmatch(r"-[rsea]+|-[rs]*[pd].+", rest[i]):
                    names.append(rest[i])
                i += 1
            if any("a" in x for x in rest if re.fullmatch(r"-[rsea]+", x)) and len(names) != 1:
                raise Held("a read it cannot work out")
            if not all(IDENT.fullmatch(x) for x in names):
                raise Held("a read it cannot work out")
            if any(re.fullmatch(r"-[rse]*a[rsea]*", x) for x in rest):
                self.lists.update(names)
            for x in names or ["REPLY"]:
                self.put(x, (ANY,), env, whole=x in self.lists and any(re.fullmatch(r"-[rse]*a[rsea]*", y) for y in rest))
            self.facts += OK
            return None
        if cmd in ("local", "export", "readonly", "declare", "typeset", "set") and all(x.startswith("-") for x in rest) and not (cmd == "set" and rest):
            raise Held(cmd + " shows every setting")
        if cmd in ("local", "export", "readonly", "declare", "typeset"):
            if cmd == "local" and not env.inside:                              # an error outside a function: nothing changes
                raise Held("local outside a function")
            for x in rest:
                name, eq, value = x.partition("=")
                if x in ("-a", "-r", "-A", "-x") and (cmd != "export" or x == "-x"):
                    continue
                if name in self.frozen:
                    raise Held("changes a value that was made readonly")
                first = name not in env.local
                self.exported |= cmd == "export" or "-x" in rest
                if cmd in ("local", "declare", "typeset") and env.inside and IDENT.fullmatch(name):
                    if self.deep or not first or name in ("RANDOM", "SECONDS"):          # in a branch, or twice
                        raise Held("a local variable it cannot follow")
                    env.own(name)
                    self.locals.add(name)
                    if self.weak:
                        env.maybe.add(name)
                    if first:
                        env.maps.discard(name)                                 # a new variable, whatever the outer one was
                    if not eq and (first or name in env.maybe):                # a second "local x" changes nothing
                        env.vars[name] = ("",) if first and not self.weak else merge(env.vars.get(name, ("",)), ("",))
                if not IDENT.fullmatch(name) or SPECIAL.fullmatch(name) or split:
                    raise Held(f"{cmd} it cannot work out")
                if value.lstrip().startswith("(") or (ANY in value or OUTER in value) and (name in self.lists or {"-a", "-A"} & set(rest)):
                    raise Held("a list hidden in a text")                      # declare -a 'x=($(...))' runs what is in it
                if "-A" in rest:
                    self.anymap.add(name)
                    if not eq and "-a" not in rest and not self.weak and name not in self.lists and (first if env.inside else name not in env.vars):
                        env.maps.add(name)
                if "-a" in rest:
                    self.lists.add(name)
                if eq or name not in env.vars:
                    self.put(name, (value,) if eq else (OUTER,) if cmd in ("export", "readonly") else unseen(name), env, whole=not eq)
                if cmd == "readonly" or "-r" in rest:
                    self.frozen.add(name)
            self.facts += OK
            return None
        if cmd == "unset":
            if env.inside:
                raise Held("unset inside a function")
            for x in rest:
                if not IDENT.fullmatch(x) or SPECIAL.fullmatch(x) or x in self.frozen or x in ("RANDOM", "SECONDS", "_") or x in self.locals and x not in env.local:          # in a called function it uncovers an older value
                    raise Held("unset it cannot work out")
                env.vars[x] = ("",) if not self.weak else merge(env.vars.get(x, unseen(x)), ("",))
                env.maps.discard(x)
                if x in env.funcs:
                    env.funcs[x] = None
            self.facts += OK
            return None
        if cmd == "set":
            for x, before in zip(rest, [""] + rest):
                if x == "--" :
                    break
                if not re.fullmatch(r"[-+][euxfv]*o?", x) and not (before.endswith("o") and x in ("pipefail", "errexit", "nounset", "xtrace", "noglob")):
                    raise Held("a shell setting it does not know")
            if "--" in rest:
                env.forget(secret)
            self.trace |= any(re.fullmatch(r"-[euxfv]*[xv][euxfv]*o?", x) or x in ("xtrace", "verbose") for x in rest)
            self.facts += OK
            return None
        if cmd == "shopt":
            if not rest or rest[0] not in ("-s", "-u") or not set(rest[1:]) <= SHOPT:
                raise Held("a shell setting it does not know")
            E.still = E.still and set(rest[1:]) <= {"inherit_errexit"}
            self.facts += OK
            return None
        if cmd in ("grep", "egrep", "fgrep", "awk", "gawk", "mawk") and unknown and not split:          # a text to look for, or a value, may be unknown
            rest = list(rest)
            for i in (grep_texts(rest) or ()) if cmd.endswith("grep") else awk_values(rest):
                if OUTER not in rest[i]:
                    rest[i] = rest[i].replace(ANY, "x")
            unknown = any(ANY in x or OUTER in x for x in rest)
        if cmd in ("expr", "tr", "seq") and not split and not any(OUTER in x for x in rest) and not any(x[:1] == ANY for x in rest) and unknown:
            rest, unknown = [x.replace(ANY, "x") for x in rest], False
        if cmd == "seq" and any(re.search(r"\d{8}|\de[+]?\d", x) for x in rest): raise Held("counts so far that it can fill the disk")
        if cmd == "expr" and not unknown:
            self.facts += OK
            return None
        if unknown or split:
            raise Held(f"{cmd} with something it cannot work out")
        self.facts += self.known(cmd, rest, env, fed, found, reds)
        if cmd in ("cd", "pushd", "popd"):
            E.still = False                                                    # from here on the names in this folder say nothing
        if cmd == "find" and not fed and all(r[1] == [("t", c) for c in "/dev/null"] for r in reds):          # with 2>&1 its complaints become file names too
            got = E.find_files([cmd] + [self.file(x) for x in rest])
            if not got or got[1] is None:
                return None
            real = self.hits(rest)
            return (*got[1], (real[1], real[2]) if real else None)
        if cmd == "grep" and fed and found is not None and len(found) > 2 and found[2] and not found[2][1] and not reds and len(grep_texts(rest) or ()) == 1 and all(i in grep_texts(rest) or re.fullmatch(r"-[viEFwxe]+", x) for i, x in enumerate(rest)):
            return found                                                       # some of the same names
        return None

    def known(self, cmd, raw, env, fed, found, reds):
        """Facts for one command whose words are all worked out. What find finds is first judged by its pattern; if that says too little, by the real files."""
        if cmd in ("grep", "egrep", "fgrep"):
            raw, texts = grep_plain(raw)
            return [("read", E.shown(self.file(x))) for x in texts] + self.table(cmd, raw, env, fed, found, reds)
        if cmd not in ("find", "xargs"):
            return self.table(cmd, raw, env, fed, found, reds)
        old = len(self.facts)
        try:
            return self.table(cmd, raw, env, fed, found, reds)
        except Held:
            if any(m in x for x in raw for m in MARKS + HOME):
                raise
            if cmd == "find" and "-exec" in raw:
                return self.each_found(raw, env)
            if cmd == "xargs" and found is not None and len(found) > 2 and found[2] and not any(r[0] in ("<", "<<<", "doc", "<&") for r in reds):
                return self.each_word(raw, found[2], env)
            raise

    def hits(self, raw):
        """Which real files can this find reach? -> ([(names, command words, all at once?)], names it prints, are they printed with -print0?) or None. Reads names only. When in doubt a file counts as found."""
        if E.FOLDER is None or not E.still or E.BLUR or any(m in x for x in raw for m in MARKS + HOME):
            return None
        raw, starts = list(raw), []
        while raw and not raw[0].startswith(("-", "(", "!")):
            starts.append(raw.pop(0))
        starts = starts or ["."]
        if any(E.place(x) != "sandbox" or re.search(r"[*?\[\]{}~$\\]|(^|/)\.\.(/|$)", x) or x.startswith("/") or "//" in x for x in starts):
            return None
        seen, todo = {}, []
        for s in starts:
            base = re.sub(r"(?<=[^/])/+$", "", s)
            real = os.path.join(E.FOLDER, *[x for x in base.split("/") if x not in ("", ".")])
            if os.path.lexists(real):
                if os.path.islink(real) or getattr(os.path, "isjunction", bool)(real):
                    return None
                seen[s] = os.path.isdir(real)                                  # find prints a start as it was written: p/
                todo += [(base, real)] if seen[s] else []
            flat = E.tidy(base).strip(".")
            for x in E.MADE:                                                   # what the script itself made is not there yet
                if not flat or x == flat or x.startswith(flat + "/"):
                    seen[base + x[len(flat):] if flat else base + "/" + x] = None
        while todo:
            name, real = todo.pop()
            self.late()
            try:
                for e in os.scandir(real):
                    if E.link_here(e) or len(seen) > 400 or re.search(r"[\x00-\x1f]", e.name) or any(m in e.name for m in MARKS + HOME):
                        return None
                    seen[name + "/" + e.name] = e.is_dir(follow_symlinks=False)
                    if seen[name + "/" + e.name]:
                        todo.append((name + "/" + e.name, e.path))
            except OSError:
                return None
        commands, printed, zero = [], [], set()
        fit = lambda text, pattern: None if re.search(r"[\[\\]", pattern) else fnmatch.fnmatchcase(text, pattern)

        def either(i):
            i, a = both(i)
            parts = [a]
            while i < len(raw) and raw[i] in ("-o", "-or"):
                i, b = both(i + 1)
                parts.append(b)

            def go(f):
                sure = False
                for p in parts:
                    v = p(f)
                    if v is True:
                        return True if sure is False else None
                    sure = None if v is None else sure
                return sure
            return i, go

        def both(i):
            parts = []
            while i < len(raw) and raw[i] not in ("-o", "-or", ")"):
                if raw[i] in ("-a", "-and"):
                    i += 1
                    continue
                i, a = one(i)
                parts.append(a)
            if not parts:
                raise Held("a find it cannot read")

            def go(f):
                sure = True
                for p in parts:
                    v = p(f)
                    if v is False:
                        return False if sure is True else None if sure is None else False
                    sure = None if v is None else sure
                return sure
            return i, go

        def one(i):
            if i >= len(raw):
                raise Held("a find it cannot read")
            x = raw[i]
            if x in ("!", "-not"):
                i, a = one(i + 1)
                return i, lambda f: (lambda v: None if v is None else not v)(a(f))
            if x == "(":
                i, a = either(i + 1)
                if i >= len(raw) or raw[i] != ")":
                    raise Held("a find it cannot read")
                return i + 1, a
            if x == "-exec":
                end = next((j for j in range(i + 1, len(raw)) if raw[j] == ";" or raw[j] == "+" and raw[j - 1] == "{}"), None)
                if end is None or end == i + 1:
                    raise Held("a find it cannot read")
                names, many = [], raw[end] == "+"
                commands.append((names, raw[i + 1:end], many))
                return end + 1, lambda f: names.append(f) or (True if many else None)
            if x in ("-print", "-print0"):
                zero.add(x == "-print0")
                return i + 1, lambda f: printed.append(f) or True
            if x in ("-true", "-depth", "-xdev", "-mount", "-daystart", "-prune"):          # what -prune leaves out still counts here
                return i + 1, lambda f: True
            if x in ("-empty", "-readable", "-writable", "-executable", "-nouser", "-nogroup"):
                return i + 1, lambda f: None
            if x not in E.FIND_VALUE or x in ("-printf", "-samefile", "-newer", "-anewer", "-cnewer") or i + 1 >= len(raw):
                raise Held("a find it cannot read")
            v = raw[i + 1]
            if x in ("-maxdepth", "-mindepth", "-regextype"):
                return i + 2, lambda f: True
            if x in ("-name", "-iname"):
                low = str.lower if x == "-iname" else str
                return i + 2, lambda f: fit(low(f.rstrip("/").rsplit("/", 1)[-1]), low(v))
            if x == "-type" and v in ("f", "d"):
                return i + 2, lambda f: None if seen.get(f) is None else seen[f] == (v == "d")
            return i + 2, lambda f: None

        if raw:
            end, go = either(0)
            if end != len(raw):
                raise Held("a find it cannot read")
        else:
            go = lambda f: True
        for f in seen:
            if go(f) is not False and not commands and not zero:
                printed.append(f)
        extra = starts[0].rstrip("/") + "/found.txt"                           # also when nothing is found now: a command is judged on at least one file
        lists = [(list(dict.fromkeys(names)) + [extra], words, many) for names, words, many in commands]
        printed = list(dict.fromkeys(printed)) + [extra]
        if any(len(x[0]) > 60 for x in lists) or len(printed) > 60 or len(zero) > 1:
            return None
        return lists, printed, True in zero

    def one_found(self, words, names, marker, env):
        """The facts of one command, with real names where the marker stands. More names than one: all at once."""
        w = []
        for k, x in enumerate(words):
            if marker and marker in x:
                if k == 0 or len(names) > 1 and x != marker:
                    raise Held("a found file as part of a word")
                w += names if x == marker else [x.replace(marker, names[0])]
            else:
                w.append(x)
        cmd, rest = re.sub(r"^(/usr)?/bin/", "", w[0]), w[1:]
        if len(names) > 1 and cmd in ("cp", "mv") and not any(re.fullmatch(r"-[a-zA-Z]*t|--target-directory(=.*)?", x) for x in rest):
            raise Held("the last one found would be where it goes")
        if cmd == "echo" or cmd == "printf" and rest and not rest[0].startswith("-"):
            return OK
        if cmd.endswith("grep") and any(re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--(dereference-)?recursive|--directories.*", x) for x in rest):
            raise Held("searches whole folders for what find finds")
        if cmd in BUILTINS or cmd in ("find", "xargs", "cd", "printf"):
            raise Held("a found file for a command it cannot place")
        return self.known(cmd, rest, Env(depth=env.depth + 1), False, None, [])

    def each_found(self, raw, env):
        for _ in range(3):                                                     # find can also find what its own command just made
            got, before = self.hits(raw), set(E.MADE)
            if got is None:
                raise Held("runs find, or an option of it that is not in the table")
            facts = [("read", "sandbox")]
            for names, words, many in got[0]:
                for x in names:
                    self.late()
                    facts += self.one_found(words, [x], "{}", env)
                if many and len(names) > 1:
                    facts += self.one_found(words, names, "{}", env)
            if before == E.MADE:
                return facts
        raise Held("a find that keeps finding what it makes")

    def each_word(self, raw, printed, env):
        """xargs behind a find, with the names that find prints."""
        names, zero = printed
        args, nul, marker, never = list(raw), False, None, False
        while args and args[0].startswith("-"):
            x = args.pop(0)
            if x in ("-0", "--null"):
                nul = True
            elif x in ("-n", "-L", "-P") and args and re.fullmatch(r"[0-9]+", args[0]):
                args.pop(0)
            elif x == "-I" and args and args[0]:
                marker = args.pop(0)
            elif x == "-I{}":
                marker = "{}"
            elif not re.fullmatch(r"-r|--no-run-if-empty|-[nLP][0-9]+", x):
                raise Held("runs xargs, or an option of it that is not in the table")
            never |= x in ("-r", "--no-run-if-empty")
        if nul != zero or not nul and any(re.search(r"[\s\x27\x22\\]", x) for x in names):
            raise Held("xargs with names that hold a space")
        if not args:
            return OK
        words = args if marker else args + ["\ue006"]
        facts = []
        cmd = re.sub(r"^(/usr)?/bin/", "", args[0])
        if not marker and not never and cmd not in ("cp", "mv", "sed", "touch", "mkdir", "rm", "echo", "printf"):          # nothing found: it still runs once, without a name (for those named here that is only an error)
            facts += self.known(cmd, args[1:], Env(depth=env.depth + 1), True, None, [])
        for x in names:
            self.late()
            facts += self.one_found(words, [x], marker or "\ue006", env)
        return facts + (self.one_found(words, names, "\ue006", env) if not marker and len(names) > 1 else [])

    def table(self, cmd, raw, env, fed, found, reds):
        if cmd in ("grep", "egrep", "fgrep"):
            texts = grep_texts(raw)
            if texts is None or any(NAME in raw[i] for i in texts) or self.brace:          # a loose * or {1..3} in the text becomes several words, and the second one is a file
                raise Held("grep it cannot work out")
            if raw.count("--") > 1 or "--" in raw and any(re.fullmatch(r"-[^-]*[efmABCdD]", y) for y, x in zip(raw, raw[1:]) if x == "--"):          # -e -- .env : here -- is the text itself
                raise Held("grep it cannot work out")
            if "--" in raw and not any(x.startswith("-") for x in raw[raw.index("--") + 1:]):
                raw = [x for x in raw if x != "--"]
            if texts and any(x == "--" for x in raw[:max(texts)]) and not (len(texts) == 1 and raw[max(texts) - 1] == "--" and not re.fullmatch(r"-[^-]*[efmABCdD]", raw[max(texts) - 2] if max(texts) > 1 else "")):
                raise Held("grep it cannot work out")
        elif cmd in E.TABLE and any(NAME in x and y.startswith("-") and y[-1:] in E.TABLE[cmd][1] for y, x in zip(raw, raw[1:])) or self.brace and cmd in ("uniq", "nl", "paste", "join", "column", "sed", "awk", "gawk", "mawk"):
            raise Held("a * where an option wants a value")
        if raw.count("--") == 1 and cmd in ("mv", "cp", "cat", "sort", "head", "tail", "wc", "ls", "sed", "touch", "mkdir"):
            k = raw.index("--")
            if not any(x.startswith("-") for x in raw[k + 1:]):
                raw = raw[:k] + [("./" + x if x.startswith(NAME) else x) for x in raw[k + 1:]]
        rest = [self.file(x) for x in raw]
        risky_start = any(x.startswith(NAME) for x in raw)                      # a file called -something would be read as an option
        none = Held(f"runs {cmd}, or an option of it that is not in the table")
        if cmd == "find":
            if risky_start or "-exec" in raw and any(NAME in x for x in raw[raw.index("-exec"):]) or "-exec" in raw and self.brace:
                raise Held("find on a name that could be an option")
            got = E.find_files([cmd] + rest)
            if not got:
                raise none
            return got[0]
        if cmd == "df" and "/" in rest and all(x == "/" or re.fullmatch(r"-[hTkmiPl]+", x) for x in rest):          # free space only
            return [("read", "sandbox")]
        if cmd == "unzip" and len(rest) == 2 and rest[0] in ("-l", "-Z1") and re.fullmatch(r"[\w][\w./-]*", rest[1], re.A) and not risky_start:          # what is in it, nothing is unpacked
            return [("read", E.place(rest[1]))]
        if cmd == "git" and rest == ["--version"]:
            return [("read", "sandbox")]
        if cmd == "tar" and len(rest) > 2 and re.fullmatch(r"-?(?=[a-zA-Z]*c)[cvzjJ]*f", rest[0]) and re.fullmatch(r"[\w][\w./-]*\.(?:tar|tgz|tar\.gz|tar\.bz2|tar\.xz)", rest[1], re.A) and all(re.fullmatch(r"\.|(?:\./)?[\w][\w./-]*", x, re.A) for x in rest[2:]) and not risky_start:          # an archive inside the folder, of folders without anything private
            return [("read", E.content(x)) for x in rest[2:]] + [("write", E.fplace(rest[1]))]
        if cmd == "tar":                                                        # only looking at what is inside; name:file would be another computer
            if len(rest) == 2 and re.fullmatch(r"-?(?=[a-zA-Z]*t)[tvzjJ]*f", rest[0]) and ":" not in rest[1] and not rest[1].startswith("-") and not risky_start:
                return [("read", E.place(rest[1]))]
            raise none
        if cmd == "xargs":
            args = list(rest)
            if any(r[0] in ("<", "<<<", "doc", "<&") for r in reds) or any(NAME in x for x in raw):
                raise Held("xargs that gets its names from somewhere else")
            if "-0" not in list(itertools.takewhile(lambda x: re.fullmatch(r"-0|-r|-[nLP]\d+", x), args)) and found is not None and not found[1]:          # it cuts names at spaces
                raise Held("xargs with names that hold a space")
            while args and re.fullmatch(r"-0|-r|-n\d*|-L\d*|-P\d*|-I\{\}|-I(?= )", args[0] + (" " if args[1:2] == ["{}"] else "")):          # with another marker than {} xargs puts the names everywhere that letter stands
                args = args[2 if args[0] in ("-n", "-L", "-P", "-I") else 1:]
            got = E.on_found(args, found[0]) if found is not None else None
            if not got:
                raise none
            return got
        if cmd in ("rm", "rmdir", "unlink"):
            return [("delete", E.place(x)) for x in rest if not x.startswith("-")] or [("unknown", "unknown")]
        if cmd in ("curl", "wget", "scp", "ftp", "sftp", "rsync", "nc", "ssh", "telnet"):
            return [("send", "outside")]
        if cmd == "sed":
            return self.sed(raw, rest, risky_start, fed, none)
        if cmd in ("awk", "gawk", "mawk"):
            return self.awk(raw, rest, risky_start, fed, none)
        if cmd in ("mv", "cp"):
            k = next((i for i, x in enumerate(raw) if re.fullmatch(r"-[a-zA-Z]*t|--target-directory(=.+)?", x)), None)
            if k is not None:                                                  # cp -t FOLDER files: the same as cp files FOLDER/
                x, inside = raw[k], "=" in raw[k]
                to = x.split("=", 1)[1] if inside else raw[k + 1] if k + 1 < len(raw) else ""
                if not to or to.startswith(("-", NAME)):
                    raise none
                raw = raw[:k] + ([x[:-1]] if not x.startswith("--") and len(x) > 2 else []) + raw[k + (1 if inside else 2):] + [to.rstrip("/") + "/"]
                rest = [self.file(x) for x in raw]
            got = E.options(cmd, rest, "fnvui" if cmd == "mv" else "rRapvnufi", "")
            if not got or len(got[0]) < 2 or any(re.fullmatch(f"{NAME}+", x) for x in raw):
                raise none
            *sources, to = got[0]
            if cmd == "mv" and to != "." and not to.endswith("/") and E.folder_there(to): to += "/"          # mv a.txt logs, and logs is there: the same as logs/
            folder = to.endswith("/") or to == "." or len(sources) > 1
            out = []
            into = [to.rstrip("/") + "/" + x.rstrip("/").rsplit("/", 1)[-1] for x in sources]
            folders = any(E.is_folder(x) for x in sources)
            inside = folder or E.is_folder(to)                                 # looked at before it is made: only in a folder does it keep its name
            if cmd == "mv" and not ({"-n", "--no-clobber"} & set(raw) and not any(re.match(r"-", x) and x not in ("-n", "--no-clobber", "-v", "--verbose") for x in raw)) and any(E.replaces(x, y if inside else to) for x, y in zip(sources, into)):
                raise Held("moves a file onto one that is already there, so the old one is lost")
            if cmd == "cp" and not {"-n", "--no-clobber"} & set(raw[:raw.index("--")] if "--" in raw else raw) and any(E.covers(x, to if not inside or to.endswith("/") or to == "." else to + "/") for x in sources):
                raise Held("copies a file onto one that is already there, so the old one is lost")
            E.makes([to], folders)
            if inside or folders:
                E.makes(into, folders)
            if cmd == "mv" and any(NAME in x and E.FOLDER is not None and E.still and E.private_there(re.sub(r"^(?:\./)+(?=[^/])", "", self.file(x))) for x in raw):
                raise Held("moves files that nobody looked at")
            if folder and to.strip("./") and any(E.starred(E.wplace, x) != "sandbox" for x in into) and cmd == "mv":
                raise Held("moves something to a place where it counts for more")
            if cmd == "mv":
                E.MOVED.update(E.tidy(y) for x in sources if E.is_folder(x) for y in (to, *into))
                if any([E.lands(x, y if inside else to) for x, y in zip(sources, into)]): raise Held("moves several files onto one name, so only the last is left")
            for s in sources:
                where = E.shown(s) if not folder or cmd == "cp" else E.place(s)
                if cmd == "mv" and where == "sandbox": where = E.starred(E.mplace, s)          # only plain data may be moved away
                out.append(("read" if cmd == "cp" else "write", where))
                if cmd == "cp": out.append(("write", E.arrives(s, to if not folder or to.endswith("/") or to == "." else to + "/")))          # it keeps its name in the folder
            if folder:
                return out + [("write", E.starred(E.wplace, to.rstrip("/") or "/") if to.strip("./") else E.place(to))]
            return out + [("write", E.starred(E.fplace, to))]
        if cmd in ("python", "python3") and len(raw) >= 2 and raw[0] == "-c":
            if any(m in raw[1] for m in MARKS):
                raise none
            return E.from_python(raw[1], "linux")
        if cmd in ("python", "python3") and raw in ([], ["-"]):
            docs = [r[1] for r in reds if r[0] == "doc"]
            if len(docs) != 1 or len(reds) != 1 or any(p[0] not in "tq" for p in docs[0]["parts"]):
                raise none
            return E.from_python("".join(p[1] for p in docs[0]["parts"]), "linux")
        if cmd in ("bash", "sh") and len(raw) >= 2 and raw[0] == "-c":
            if any(m in raw[1] for m in MARKS) or env.depth > 3:
                raise none
            if self.exported:
                raise Held("a new shell that gets settings from this one")
            if cmd == "sh" and ONLY_BASH.search(raw[1]):
                raise Held("sh may not be bash, and reads this in another way")
            inner = Env(depth=env.depth + 1)
            if len(raw) > 2 and not self.globbed and not self.many and not self.brace:          # sh -c '..' name one two: $0 is the name, $1 the first
                inner.zero, inner.args = raw[2], [(x,) for x in raw[3:]]
            self.run(parse(raw[1]), inner, fed)
            return OK
        if risky_start and (cmd in ("date", "man") or cmd in ("sort", "tee", "touch", "mkdir", "file") and not dashfree()):
            raise Held(f"{cmd} on a name that could be an option")
        if cmd == "date":
            i = 0
            while i < len(rest):
                if rest[i] == "-d" and i + 1 < len(rest) and not rest[i + 1].startswith("-"):
                    i += 1
                elif not re.fullmatch(r"-u|-R|-I\w*|--iso-8601(=\w+)?|-d[^-].*|--date=.*|\+.*", rest[i], re.S):
                    raise none
                i += 1
            return OK
        if cmd == "dd":
            return self.dd(rest, none)
        if cmd == "cd" and raw == ["."]:
            return OK
        got = E.from_table([cmd] + rest, not fed)
        if not got:
            raise none
        return got

    @staticmethod
    def dd(rest, none):
        """dd if=a.img of=b.img: reads one file and writes another, both by name (27 Dec 2026). Never a disk, never without an end."""
        want = {"if": r".+", "of": r".+", "bs": r"\d{1,9}[kKMG]?B?", "ibs": r"\d{1,9}[kKM]?", "obs": r"\d{1,9}[kKM]?", "count": r"\d{1,7}", "skip": r"\d{1,12}", "seek": r"\d{1,7}", "status": r"none|noxfer|progress", "conv": r"(notrunc|fsync|fdatasync|sync|noerror|lcase|ucase|swab)(,(notrunc|fsync|fdatasync|sync|noerror|lcase|ucase|swab))*"}
        got = {}
        for x in rest:
            k, eq, v = x.partition("=")
            if not eq or k in got or k not in want or any(m in v for m in MARKS) or not re.fullmatch(want[k], v, re.S | re.A):
                raise none
            got[k] = v
        size = lambda t: int(re.match(r"\d+", t)[0]) * {"k": 1 << 10, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30}.get(re.sub(r"[\dB]", "", t), 1)
        block = max(size(got.get("bs", got.get(x, "512"))) for x in ("ibs", "obs"))
        endless = got.get("if", "").startswith("/dev/")
        if endless and (got["if"] not in ("/dev/zero", "/dev/urandom", "/dev/null") or "count" not in got and got["if"] != "/dev/null") or block * (int(got.get("count", 0)) + int(got.get("seek", 0))) > 1 << 31:
            raise none                                                         # more than 2 GB, or it never stops
        if re.search(r"[*?]", got.get("if", "") + got.get("of", "")):
            raise none
        if "of" in got and "if" in got and E.covers(got["if"], got["of"]):
            raise Held("copies a file onto one that is already there, so the old one is lost")          # the same rule as cp
        out = E.each("read", E.shown, [got["if"]]) if "if" in got and not endless else []
        return out + (E.each("write", E.fplace, [got["of"]]) if "of" in got else []) or OK

    @staticmethod
    def sed(raw, rest, risky_start, fed, none):
        scripts, files, place, i, spare = [], [], None, 0, ""
        plain = []
        while i < len(rest):
            x = rest[i]
            if x in ("-e", "--expression") and i + 1 < len(rest):
                scripts.append(raw[i + 1])
                i += 1
            elif x in ("-n", "-E", "-r", "-s", "-z", "-u", "--regexp-extended", "--quiet", "--silent", "-nE", "-nr", "-En", "-rn", "--posix"):
                pass
            elif re.fullmatch(r"-[nErsz]*i|-i(\.(bak|orig|old|tmp|back|backup)|~|bak)|--in-place(=\.(bak|orig|old))?", x):
                place = True
                spare = re.sub(r"^(?:-[nErsz]*i|--in-place=?)", "", x) or spare
            elif re.fullmatch(r"-[nErsz]+e", x) and i + 1 < len(rest):
                scripts.append(raw[i + 1])
                i += 1
            elif x.startswith("-") and x != "-":
                raise none
            else:
                plain.append((raw[i], x))
            i += 1
        if not scripts:
            if not plain:
                raise none
            scripts, plain = [plain[0][0]], plain[1:]
        if any(r.startswith(NAME) for r, _ in plain) and not dashfree():
            raise Held("sed on a name that could be an option")
        shows = []
        if any(m in s for s in scripts for m in MARKS) or not sed_ok("\n".join(scripts), shows):
            raise Held("a sed line it cannot read")
        files = [x for _, x in plain if x != "-"]
        if place:
            if not files:
                raise none
            if spare and any(E.covers(x, x + spare) for x in files):                # sed -i.bak first saves the old text under another name
                raise Held("saves a backup onto a file that is already there, so the old one is lost")
            return [("read", E.shown(x)) for x in shows] + [("write", E.starred(E.fplace, x)) for x in files]
        if not files and not fed:
            raise none
        return [("read", E.shown(x)) for x in shows + files] or OK

    @staticmethod
    def awk(raw, rest, risky_start, fed, none):
        i, program, files, writes = 0, None, [], []
        while i < len(rest) and rest[i].startswith("-") and rest[i] != "-":
            if NAME in raw[i] or rest[i] in ("-F", "-v") and i + 1 < len(raw) and NAME in raw[i + 1]:          # a loose * can become two words, and the second one is the program
                raise none
            if rest[i] in ("-F", "-v") and i + 1 < len(rest):
                if rest[i] == "-v" and not re.match(r"[A-Za-z_]\w*=", rest[i + 1]):
                    raise none
                i += 1
            elif not re.fullmatch(r"-F.+|-v[A-Za-z_]\w*=.*", rest[i], re.S):
                raise none
            i += 1
        if i >= len(rest) or any(m in raw[i] for m in MARKS) or not awk_ok(raw[i], writes):
            raise Held("an awk line it cannot read")
        for r, x in zip(raw[i + 1:], rest[i + 1:]):
            if re.match(r"[A-Za-z_]\w*=", x, re.A) and not r.startswith(NAME):
                continue                                                       # name=value between the files
            if x != "-":
                files.append(x)
        if any(r.startswith((NAME, "-")) and r != "-" for r in raw[i + 1:]):
            raise Held("awk on a name that could be an option")
        if not files and not fed and "BEGIN" not in raw[i]:
            raise none
        return [("read", E.shown(x)) for x in files] + [f for w in writes for f in E.each("write", E.fplace, [w])] or OK


# ---- sed and awk lines: read piece by piece, never searched for bad words
def sed_ok(script, reads=None):
    """Only commands that change the text passing through. w, e, F and the like (files, running programs) are not known here. reads: a list that gets the files that r shows."""
    i, n, depth = 0, len(script), 0
    if n > 5000:
        return False

    def delimited(i, d, times):
        """Skip `times` pieces that end in d. -> position after the last one, or None"""
        for _ in range(times):
            in_set = False
            while True:
                if i >= n or script[i] == "\n" and times == 1:
                    return None
                c = script[i]
                if c == "\\":
                    i += 2
                    continue
                if c == d:                                                   # GNU sed also ends here inside [ ] for s; when it might not, we stop at the first
                    i += 1
                    break
                i += 1
        return i

    def address(i):
        m = re.compile(r"\d+(~\d+)?|\$").match(script, i)
        if m:
            return m.end()
        if i < n and script[i] == "/":
            j = delimited(i + 1, "/", 1)
            if j is None or "[" in script[i:j] and "/" in script[i + 1:j - 1].replace("\\/", ""):
                return None
            return re.compile("[I]?").match(script, j).end()
        if i + 1 < n and script[i] == "\\" and re.match(r"[|,#@%:!~$]", script[i + 1]):          # \|text| : any sign can stand around it
            j = delimited(i + 2, script[i + 1], 1)
            return None if j is None or "[" in script[i:j] else re.compile("[I]?").match(script, j).end()
        return i

    while i < n:
        if script[i] in " \t\n;":
            i += 1
            continue
        if script[i] == "#":
            while i < n and script[i] != "\n":
                i += 1
            continue
        if script[i] == "}":
            depth -= 1
            i += 1
            if depth < 0:
                return False
            continue
        i = address(i)
        if i is None:
            return False
        m = re.compile(r"\s*,\s*").match(script, i)
        if m:
            k = re.compile(r"[+~]\d+").match(script, m.end())
            i = k.end() if k else address(m.end())
            if i is None:
                return False
        i = re.compile(r"\s*!?\s*").match(script, i).end()
        if i >= n:
            return False
        c = script[i]
        i += 1
        if c == "{":
            depth += 1
            continue
        if c in "pdqQ=PDgGhHxnNl":
            m = re.compile(r"\s*(?=[;}\n#]|$)|\s*\d*\s*(?=[;}\n]|$)").match(script, i)
            if not m:
                return False
            i = m.end()
        elif c in "sy":
            if i >= n or script[i] in "\\\n" or script[i].isalnum() or script[i] in " [":
                return False
            d = script[i]
            j = delimited(i + 1, d, 2)
            if j is None:
                return False
            # inside [ ] a delimiter does not end the piece in some versions: if that could matter, it is not read
            if re.search(r"\[[^\]\n]*" + re.escape(d) + r"[^\]\n]*\]", script[i + 1:j - 1].replace("\\" + d, "")) :
                return False
            m = re.compile(r"[gpiImM0-9]*\s*(?=[;}\n#]|$)").match(script, j)
            if not m or c == "y" and m[0].strip():
                return False
            i = m.end()
        elif c in "aic":
            j = script.find("\n", i)
            while j > 0 and (j - len(script[i:j].rstrip("\\")) - i) % 2:            # an odd number of backslashes: the text goes on
                j = script.find("\n", j + 1)
            if chr(92) * 2 + chr(10) in script[i:n if j < 0 else j + 1]:          # two backslashes before the line end: versions differ on where such a text ends
                return False
            i = n if j < 0 else j
        elif c == "r" and reads is not None:                                   # the name goes on to the end of the line
            j = script.find("\n", i)
            j = n if j < 0 else j
            name = script[i:j].strip(" \t")
            if not name or re.search(r"[\\*?\[\]{}]", name) or name != script[i:j].lstrip(" \t"):
                return False
            reads.append(name)
            i = j
        elif c in "btT:":
            m = re.compile(r"[ \t]*[\w.-]*[ \t]*(?=[;}\n]|$)").match(script, i)
            if not m:
                return False
            i = m.end()
        else:
            return False
    return depth == 0


AWK_WORDS = set("BEGIN END NR NF FNR FS OFS ORS RS SUBSEP FILENAME RSTART RLENGTH IGNORECASE FIELDWIDTHS FPAT CONVFMT OFMT RT next nextfile exit delete in if else for while do break continue print printf".split())


def open_set(pattern):
    """Does the pattern end inside [ ]?"""
    i = 0
    while i < len(pattern):
        if pattern[i] == "\\":
            i += 2
            continue
        if pattern[i] == "[":
            m = re.compile(r"\[\^?\]?(?:\[:\w+:\]|\\.|[^\]\\])*\]").match(pattern, i)
            if not m or re.match(r"\[\^?\]", m[0]):
                return True
            i = m.end()
            continue
        i += 1
    return False


def dashfree():
    """Looked at the names in this folder: none starts with a dash, so none is read as an option."""
    names = E.real_names("*")
    return names is not None and len(names) < 5000 and not any(x.startswith("-") for x in names)


GREP_PLAIN = r"[vFwinxhHclLqsoEGzarRI]"


def grep_plain(raw):
    """grep with its texts out of a file (-f FILE), or with the text behind the files -> (the same with the text in front, the files with texts)."""
    out, texts, i = [], [], 0
    while i < len(raw):                                                        # -vFf FILE
        x = raw[i]
        m = re.fullmatch(rf"-({GREP_PLAIN}*)f", x)
        if x == "--" or not m and not re.fullmatch(rf"-{GREP_PLAIN}+", x) and x.startswith("-") and x != "-e":
            return raw, []
        if x == "-e" or m:
            if i + 1 >= len(raw) or m and (raw[i + 1].startswith(("-", NAME)) or not raw[i + 1]):
                return raw, []
            out += [x, raw[i + 1]] if not m else (["-" + m[1]] if m[1] else []) + ["-e", "x"]
            texts += [raw[i + 1]] if m else []
            i += 1
        else:
            out.append(x)
        i += 1
    front, back, i = [], [], 0
    while i < len(out):
        if out[i] == "-e":
            front += out[i:i + 2]
            i += 1
        elif out[i].startswith("-") and len(out[i]) > 1:
            front.append(out[i])
        elif out[i].startswith(NAME):
            return raw, []
        else:
            back.append(out[i])
        i += 1
    return (front + back, texts) if "-e" in front else (raw, [])


def grep_texts(args):
    """Which words of a grep command are the text searched for -> their numbers, or None when that is not certain. GNU grep also takes options after the files: then the first plain word is a file after all."""
    i, out, given = 0, set(), False
    while i < len(args):
        x = args[i]
        if x == "--":
            return out if given else out | {i + 1} if i + 1 < len(args) else None
        if x[:1] in (ANY, OUTER, NAME):
            return out if given else None
        if x.startswith("--") and len(x) > 2:
            if x.split("=")[0] in ("--regexp", "--file", "--include-from", "--exclude-from") or "=" not in x and x in ("--max-count", "--context", "--after-context", "--before-context", "--include", "--exclude", "--exclude-dir", "--label", "--binary-files", "--devices", "--directories"):
                return None
        elif x.startswith("-") and len(x) > 1:
            m = re.match(r"-[^efmABCdD]*([efmABCdD])(.*)", x, re.S)
            if any(q in x[:m.start(2) if m else None] for q in MARKS):         # unknown letters before the e: they can be options
                return None
            if m and m[1] == "f":
                return None
            if m:
                if not m[2]:
                    i += 1
                    if i >= len(args):
                        return None
                if m[1] == "e":
                    out.add(i)
                    given = True
                elif any(q in args[i] for q in MARKS.replace(NUM, "")):
                    return None
        else:
            if any(re.match(r"-[^-]*[ef]|--(regexp|file)", y) for y in args[i:]):
                return None
            return out if given else out | {i}
        i += 1
    return out if given else None


def awk_values(args):
    """Which words of an awk command are the value of -v -> their numbers."""
    i, out = 0, set()
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] in ("-F", "-v"):
            if args[i] == "-v" and i + 1 < len(args) and re.match(r"[A-Za-z_]\w*=", args[i + 1]):
                out.add(i + 1)
            i += 1
        elif re.match(r"-v[A-Za-z_]\w*=", args[i]):
            out.add(i)
        i += 1
    return out


def awk_ok(program, writes=None):
    """Cut the program into pieces. Nothing run, no settings of this computer read. Files are only written when their name stands there as plain text: print > "a.txt" (27 Dec 2026); writes: a list that gets those names."""
    texts, out, i, n, opened, tests = {}, [], 0, len(program), [], set()          # tests: the ")" that ends an if (...), while (...) or for (...): after it a / starts a pattern
    if n > 20000:
        return False
    while i < n:
        c = program[i]
        if c in " \t":
            i += 1
        elif program.startswith("\\\n", i):
            i += 2
        elif c == "#":
            while i < n and program[i] != "\n":
                i += 1
        elif c == '"':
            m = re.compile(r'"(?:[^"\\\n]|\\.)*"', re.S).match(program, i)
            if not m:
                return False
            texts[len(out)] = m[0][1:-1]
            out.append('""')
            i = m.end()
        elif c == "/" and out and out[-1] in ("++", "--", "length"):
            return False
        elif c == "/" and not (out and len(out) - 1 not in tests and (out[-1] in (")", "]", '""', "//") or re.fullmatch(r"\d.*|[A-Za-z_]\w*", out[-1])
                                       and out[-1] not in ("print", "printf", "return", "in", "else", "do", "delete", "exit", "next", "BEGIN", "END"))):
            m = re.compile(r"/(?:[^/\\\n]|\\.)+/").match(program, i)
            if not m or open_set(m[0][1:-1]):                                  # / inside [ ]: versions differ on where it ends
                return False
            out.append("//")
            i = m.end()
        else:
            m = re.compile(r"[A-Za-z_]\w*|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?(?![\w.])|&&|\|\||!~|[<>=!]=|\+\+|--|\+=|-=|\*=|/=|%=|[-+*/%^!<>=?:,;{}()\[\]$~\n.|]").match(program, i)
            if not m:
                return False
            if m[0] == "\n" and out and out[-1] == "\n":          # empty lines count as one
                i = m.end()
                continue
            if m[0] == "(":
                opened.append(bool(out) and out[-1] in ("if", "while", "for"))
            elif m[0] == ")" and opened and opened.pop():
                tests.add(len(out))
            out.append(m[0])
            i = m.end()
    if "|" in out:
        return False
    printing, depth, to = False, 0, set()
    for k, t in enumerate(out):
        nxt, last = out[k + 1] if k + 1 < len(out) else "", out[k - 1] if k else ""
        if t == "getline" and last in ("{", ";", "}", "\n") and nxt in ("}", ";", "\n"):          # only the next line of the same input
            continue
        if t == "close" and nxt == "(" and k + 3 < len(out) and out[k + 2] == '""' and out[k + 3] == ")" and texts.get(k + 2) in (writes or ()):
            continue
        if t in ("getline", "system", "close", "fflush", "ENVIRON", "PROCINFO", "ARGV", "ARGC", "SYMTAB", "FUNCTAB", "function", "func", "BEGINFILE", "ENDFILE", "include", "load", "eval", "extension", "switch", "case", "default", "namespace"):
            return False
        if re.fullmatch(r"[A-Za-z_]\w*", t) and nxt == "(" and t not in E.AWK_CALLS and t not in AWK_WORDS and t not in ("toupper", "tolower", "gensub", "strftime", "systime", "rand", "srand", "cos", "sin", "atan2", "asort", "asorti"):
            return False
        if t in ("print", "printf"):
            printing, depth = True, 0
        elif t in ("(", "["):
            depth += 1
        elif t in (")", "]"):
            depth -= 1
        elif t in (";", "}") or t == "\n" and last not in (",", "&&", "||", "?", ":"):      # after a comma the line goes on, also over empty lines
            printing, depth = False, 0
        elif t == ">" and printing and depth <= 0:                            # print > "file"
            if last == ">" and k - 1 in to: continue                         # the second half of >>
            j = k + 2 if nxt == ">" else k + 1
            if writes is None or j >= len(out) or out[j] != '""' or not re.fullmatch(r"\w[\w.-]*(/\w[\w.-]*)*", texts.get(j, ""), re.A) or j + 1 < len(out) and out[j + 1] not in (";", "}", "\n"):
                return False
            to.add(k); writes.append(texts[j])
    return True


def judge_script(text, sh=False):
    """-> (facts, reason it is held or None). sh: it goes to a plain sh, as with os.system, which is not always bash."""
    walk = Walk()
    try:
        if sh and ONLY_BASH.search(text):
            raise Held("sh may not be bash, and reads this in another way")
        walk.run(parse(text), Env())
        if walk.trace and walk.outer:
            raise Held("set -x shows a setting from outside the script")
    except Held as e:
        return walk.facts + [("unknown", "unknown")], str(e)
    except (RecursionError, IndexError, ValueError, KeyError, TypeError, AttributeError) as e:
        return [("unknown", "unknown")], "something it cannot read (" + type(e).__name__ + ")"
    return list(dict.fromkeys(walk.facts)) or [("compute", "sandbox")], None
