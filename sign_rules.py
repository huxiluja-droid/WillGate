"""Signed rules for WillGate (finish line 7): a changed rules file is refused.

  python sign_rules.py new E:      make the key pair, once. The secret half goes to that USB stick, the public half next to the rules
  python sign_rules.py sign E:     show what changed since the last signature, ask, then sign
  python sign_rules.py check       is everything as it was signed?
  python sign_rules.py test        tries it all with a throwaway key in a temporary folder

Plain Python, nothing to install. Ed25519 as written down in RFC 8032, checked against its examples and against OpenSSL.
What is signed: rules.sld with its full text, and the fingerprints (SHA-256) of the files that apply the rules (FILES).
What it stops: rules that were changed, swapped or damaged, on the way here or later, by anyone without the USB stick.
What it does not stop: someone who can change every file here, also this one and the public key. Compare the key's short code with the one in the README.
The secret half is only read while signing. It is never shown and never saved on this PC.
"""
import base64, difflib, hashlib, json, os, re, secrets, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
FILES = ("rules.sld", "sld.py", "enforcer.py", "attacks.py", "linux_shell.py", "ps_lines.py", "py_names.py", "py_starts.py")
SIGNATURE, PUBLIC, SECRET = "rules.signature.json", "willgate-public-key.txt", "willgate-SECRET-key.txt"
OLDEST = 1                             # rules signed with a lower number are refused: raise it when an old version turns out to have a hole
PYTHONS = ("3.13", "3.15")             # every test passed on these. What gets signed: the first one AND NEWER (the owner's choice, 25 Dec 2026). A newer one that is not in this list gets a warning
PURPOSE = b"WillGate rules, format 1\n"          # so a signature made for something else never counts here


class SignatureError(ValueError):
    pass


# ---- Ed25519, RFC 8032 ----
P, L = 2**255 - 19, 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P


def add(a, b):
    """Two points of the curve, as (X, Y, Z, T) with x = X/Z, y = Y/Z, x*y = T/Z."""
    e, f = (a[1] - a[0]) * (b[1] - b[0]), (a[1] + a[0]) * (b[1] + b[0])
    g, h = 2 * a[3] * b[3] * D, 2 * a[2] * b[2]
    x, y, z, t = f - e, f + e, h + g, h - g
    return x * t % P, y * z % P, z * t % P, x * y % P


def times(n, point):
    out = (0, 1, 1, 0)
    while n:
        if n & 1: out = add(out, point)
        point = add(point, point); n >>= 1
    return out


def pack(point):
    z = pow(point[2], -1, P); x, y = point[0] * z % P, point[1] * z % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def unpack(data):
    """32 bytes -> a point, or an error. Only the one correct way to write a point is accepted."""
    if len(data) != 32: raise SignatureError("wrong length")
    n = int.from_bytes(data, "little"); odd, y = n >> 255, n & (1 << 255) - 1
    if y >= P: raise SignatureError("not a point")
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P; x = pow(xx, (P + 3) // 8, P)
    if x * x % P != xx: x = x * pow(2, (P - 1) // 4, P) % P
    if x * x % P != xx or not x and odd: raise SignatureError("not a point")
    if x & 1 != odd: x = P - x
    return x, y, 1, x * y % P


BASE = unpack((4 * pow(5, -1, P) % P).to_bytes(32, "little"))
number = lambda *parts: int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little")


def halves(secret):
    h = hashlib.sha512(secret).digest()
    return int.from_bytes(h[:32], "little") & (1 << 254) - 8 | 1 << 254, h[32:]


def public_of(secret):
    return pack(times(halves(secret)[0], BASE))


def make_signature(secret, message):
    a, prefix = halves(secret); r = number(prefix, message) % L; start = pack(times(r, BASE))
    return start + ((r + number(start, public_of(secret), message) * a) % L).to_bytes(32, "little")


def is_signed(public, message, signature):
    """True only for the right signature. Anything odd is False, never an error."""
    try:
        if len(signature) != 64: return False
        key, start, s = unpack(public), unpack(signature[:32]), int.from_bytes(signature[32:], "little")
        if s >= L or pack(times(8, key)) == pack((0, 1, 1, 0)): return False          # a second way to write the same signature; a key that fits everything
        return pack(times(s, BASE)) == pack(add(start, times(number(signature[:32], public, message) % L, key)))
    except (SignatureError, TypeError):
        return False


# ---- the files ----
def read(folder, name):
    """The bytes of a file. Windows line ends count as normal ones, so copying through git does not break a signature."""
    with open(os.path.join(folder, name), "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


def key_in(path):
    """The key in a key file: the one line of 64 hexadecimal signs."""
    with open(path, encoding="ascii") as f: found = [w.strip() for w in f if len(w.strip()) == 64]
    if len(found) != 1: raise SignatureError(f"no key in {os.path.basename(path)}")
    return bytes.fromhex(found[0])


def short(public):
    """The key's short code, for comparing by eye: XXXX-XXXX-XXXX-XXXX"""
    code = base64.b32encode(hashlib.sha256(public).digest()).decode()[:16]
    return "-".join(code[i:i + 4] for i in range(0, 16, 4))


def fingerprints(contents):
    return {n: hashlib.sha256(c).hexdigest() for n, c in contents.items()}


def signed_list(folder):
    """What was signed, after checking the signature. Says nothing about the files yet."""
    try:
        box = json.loads(read(folder, SIGNATURE)); text = box["signed"].encode()
        if not is_signed(key_in(os.path.join(folder, PUBLIC)), PURPOSE + text, bytes.fromhex(box["signature"])): raise SignatureError("the signature is not right")
        return json.loads(text)
    except FileNotFoundError as e:
        raise SignatureError(f"not signed: {os.path.basename(e.filename)} is missing") from None
    except SignatureError:
        raise
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError, MemoryError) as e:
        raise SignatureError(f"the signature file cannot be read ({type(e).__name__})") from None


def python_now(): return f"{sys.version_info[0]}.{sys.version_info[1]}"


def version_parts(python): return tuple(int(x) for x in python.split("."))


def python_note(was):
    """An error on a Python that was not signed for, a warning on a newer one that nobody tested, otherwise nothing."""
    signed, now = was.get("python"), python_now()
    if isinstance(signed, str):                                    # version 1 named a single one
        if signed != now: raise SignatureError(f"signed for Python {signed}, this is {now}: sign again")
        return ""
    try: good = version_parts(now) >= version_parts(signed["from"]); tested = now in list(signed["tested"])
    except (KeyError, TypeError, ValueError, AttributeError): raise SignatureError("the signature does not say which Python it is for") from None
    if not good: raise SignatureError(f"signed for Python {signed['from']} and newer, this is {now}")
    return "" if tested else f"not tested on Python {now}, only on {' and '.join(signed['tested'])}. A new Python can read code in another way"


def checked_rules(folder=HERE):
    """The text of the signed rules. An error when anything differs, so the caller holds everything. The text comes from the very bytes that were checked."""
    return checked_files(folder)["rules.sld"].decode("utf-8")


def checked_files(folder=HERE):
    """The bytes of all signed files, checked. Use these bytes (willgate_start.py does): a file that is read a second time can have changed."""
    was = signed_list(folder)
    if was["version"] < OLDEST: raise SignatureError(f"these rules are too old: version {was['version']}")
    if set(was["files"]) != set(FILES): raise SignatureError("other files were signed than the ones in use")
    contents = {}
    for name in FILES:
        try: contents[name] = read(folder, name)
        except OSError: raise SignatureError(f"{name} is missing") from None
    changed = [n for n, f in fingerprints(contents).items() if f != was["files"][n]]
    if changed: raise SignatureError("changed after signing: " + ", ".join(changed))
    python_note(was)
    return contents


def readable(text):
    """Can these rules be read, and do they only use known words? Written out here once more on purpose: signing must not run any program from the folder that is about to be judged."""
    words = set("untrusted user sandbox outside secret website unknown attack suspicious delete send read write compute install settings run".split()); size = {"fact": 3, "told_by": 1, "harmless": 1}
    if re.search(r"[^\n\r\t\x20-\x7e]", text): raise SignatureError("the rules cannot be read: only plain letters and signs, also in comments")
    for line in text.replace("\r\n", "\n").split("\n"):
        code = line.partition("%")[0].strip()
        if not code: continue
        wrong = SignatureError(f"the rules cannot be read: {code!r}")
        if re.fullmatch(r"harmless\s*\(\s*[a-z]\w*\s*\)\s*\.", code):
            if re.search(r"\(\s*(\w+)", code)[1] not in words: raise wrong
            continue
        m = re.fullmatch(r"(?:block|ok)\s*\(\s*([A-Z]\w*)\s*\)\s*:-(.+)\.", code)
        if not m: raise wrong
        goals = [re.fullmatch(r"\s*([a-z]\w*)\s*\(([^()]*)\)\s*", g) for g in re.split(r",(?![^()]*\))", m[2])]; capitals = re.findall(r"(?<!\w)[A-Z]\w*", code)
        if None in goals or any(len(g[2].split(",")) != size.get(g[1]) or any(not re.fullmatch(r"_|[A-Z]\w*", x.strip()) and x.strip() not in words for x in g[2].split(",")) for g in goals) or any(capitals.count(x) == 1 for x in capitals): raise wrong


# ---- for the person with the stick ----
def on_usb(path):
    """Is this a removable drive? False when it cannot be told."""
    if os.name != "nt": return False
    import ctypes
    return ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(os.path.abspath(path))[0] + "\\") == 2


def drive(path):
    return path + os.sep if len(path) == 2 and path[1] == ":" else path


def new(stick, folder=HERE, usb=on_usb):
    """Make the pair. Refuses anything but a USB stick, and never writes over a key."""
    stick = drive(stick); secret_file, public_file = os.path.join(stick, SECRET), os.path.join(folder, PUBLIC)
    if not os.path.isdir(stick): raise SignatureError(f"{stick} is not there")
    if not usb(stick): raise SignatureError(f"{stick} is not a USB stick. The secret half must not stay on a PC")
    for f in (secret_file, public_file):
        if os.path.exists(f): raise SignatureError(f"{f} is already there. Nothing was changed")
    secret = secrets.token_bytes(32); public = public_of(secret)
    with open(secret_file, "x", encoding="ascii", newline="\n") as f:
        f.write("WillGate SECRET key. Whoever has this can sign rules in your name.\nKeep it on USB sticks only. Never send it, never copy it to a PC.\n" + secret.hex() + "\n")
    if public_of(key_in(secret_file)) != public: raise SignatureError("the stick did not keep the key. Try another stick")
    with open(public_file, "x", encoding="ascii", newline="\n") as f:
        f.write(f"WillGate public key. Everyone may see this. Short code: {short(public)}\n{public.hex()}\n")
    return public


def differences(folder):
    """(last signed list or None, lines that say what changed)"""
    now = {n: read(folder, n) for n in FILES}; prints = fingerprints(now); text = now["rules.sld"].decode("utf-8")
    try: was = signed_list(folder)
    except SignatureError as e: return None, [f"Never signed before ({e}). These are the rules:"] + ["   " + line for line in text.splitlines()]
    lines = [f"changed: {n}" for n in FILES if prints[n] != was["files"].get(n)]
    lines += ["   " + line for line in difflib.unified_diff(was["rules"].splitlines(), text.splitlines(), "signed", "now", lineterm="", n=0) if not line.startswith(("---", "+++", "@@"))]
    return was, lines or ["nothing changed"]


def sign(stick, folder=HERE, ask=input, say=print):
    """Show the changes, ask, sign, and check the result."""
    for place, what in ((os.path.join(drive(stick), SECRET), f"there is no secret key on {stick}"), (os.path.join(folder, PUBLIC), "there is no key yet: make one first")):
        if not os.path.exists(place): raise SignatureError(what)
    public = key_in(os.path.join(folder, PUBLIC)); before = {n: read(folder, n) for n in FILES}; readable(before["rules.sld"].decode("utf-8"))          # rules that cannot be read are never signed
    was, lines = differences(folder); say("\n".join(lines)); say(f"Works with Python {PYTHONS[0]} and newer, tested on {' and '.join(PYTHONS)}"); version = was["version"] + 1 if was else OLDEST
    if ask(f"\nSign this as version {version}? Type yes: ").strip().lower() != "yes": say("Not signed."); return None
    if {n: read(folder, n) for n in FILES} != before: raise SignatureError("a file changed while you were reading. Nothing was signed")
    text = json.dumps({"version": version, "python": {"from": PYTHONS[0], "tested": list(PYTHONS)}, "date": time.strftime("%Y-%m-%d"), "files": fingerprints(before), "rules": before["rules.sld"].decode("utf-8")}, ensure_ascii=False, sort_keys=True)
    secret = key_in(os.path.join(drive(stick), SECRET))          # read last, after the yes, and nothing from the folder runs in this program
    if public_of(secret) != public: raise SignatureError("the key on the stick does not belong to these rules")
    signature = make_signature(secret, PURPOSE + text.encode()); half = os.path.join(folder, SIGNATURE + ".part")
    with open(half, "w", encoding="utf-8", newline="\n") as f: json.dump({"signed": text, "signature": signature.hex()}, f, ensure_ascii=False, indent=1)
    os.replace(half, os.path.join(folder, SIGNATURE)); checked_rules(folder); say(f"Signed as version {version}. Short code of the key: {short(public)}")
    return version


# ---- tests ----
def test():
    import contextlib, io, shutil, subprocess, tempfile
    bad = 0

    def ok(what, good):
        nonlocal bad; bad += not good; print("ok  " if good else "BAD ", what)

    def refused(what, act, words=""):
        try: act()
        except SignatureError as e: ok(f"{what}: {e}" if len(str(e)) < 90 else what, words in str(e))
        else: ok(what, False)

    # examples 1 to 3 of RFC 8032, part 7.1: secret, public, message, signature
    for i, (s, p, m, sig) in enumerate((
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")), 1):
        s, p, m, sig = map(bytes.fromhex, (s, p, m, sig))
        ok(f"RFC 8032 example {i}", public_of(s) == p and make_signature(s, m) == sig and is_signed(p, m, sig) and not is_signed(p, m + b"x", sig))
    key = secrets.token_bytes(32); pub, msg = public_of(key), b"rules"; sig = make_signature(key, msg); n = int.from_bytes(sig[32:], "little")
    flips = sum(is_signed(pub, msg, sig[:i // 8] + bytes([sig[i // 8] ^ 1 << i % 8]) + sig[i // 8 + 1:]) for i in range(0, 512, 7))
    ok("one changed bit anywhere in the signature is refused", flips == 0)
    ok("the same signature written another way is refused", not is_signed(pub, msg, sig[:32] + (n + L).to_bytes(32, "little")))
    ok("a key that fits everything is refused", not is_signed((1).to_bytes(32, "little"), msg, (1).to_bytes(32, "little") + bytes(32)))
    ok("someone else's key is refused", not is_signed(public_of(secrets.token_bytes(32)), msg, sig))

    with tempfile.TemporaryDirectory() as top:
        stick, home = os.path.join(top, "stick"), os.path.join(top, "home"); os.mkdir(stick); os.mkdir(home)
        for f in FILES: shutil.copy2(os.path.join(HERE, f), home)
        # OpenSSL must make the same signature with the same throwaway key
        if tool := shutil.which("openssl"):
            pem, note = os.path.join(top, "k.pem"), os.path.join(top, "m")
            with open(pem, "w") as f: f.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(bytes.fromhex("302e020100300506032b657004220420") + key).decode() + "\n-----END PRIVATE KEY-----\n")
            with open(note, "wb") as f: f.write(msg)
            r = subprocess.run([tool, "pkeyutl", "-sign", "-inkey", pem, "-rawin", "-in", note], capture_output=True, timeout=30); ok("OpenSSL makes the same signature", r.stdout == sig)
        else: print("--   OpenSSL is not here, not compared")

        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            refused_pc = None
            try: new(top, home, usb=lambda p: False)
            except SignatureError as e: refused_pc = str(e)
            public = new(stick, home, usb=lambda p: True)
        ok("a drive that is not a USB stick is refused, nothing written", bool(refused_pc) and not os.path.exists(os.path.join(top, SECRET)))
        secret = key_in(os.path.join(stick, SECRET)); refused("a key is never written over", lambda: new(stick, home, usb=lambda p: True), "already there")
        ok("this folder itself does not count as a USB stick", not on_usb(HERE)); refused("not signed yet", lambda: checked_rules(home), "not signed")
        said = []; go = lambda answer="yes": sign(stick, home, ask=lambda q: answer, say=said.append)
        ok("no yes, no signature", go("no") is None and not os.path.exists(os.path.join(home, SIGNATURE)))
        ok("signed and accepted", go() == 1 and checked_rules(home) == read(home, "rules.sld").decode())

        real = python_now
        try:
            for other_python, good in (("3.13", True), ("3.15", True), ("3.14", "warn"), ("3.16", "warn"), ("4.0", "warn"), ("3.1", False), ("3.9", False), ("3.12", False)):
                globals()["python_now"] = lambda: other_python
                if good: note = python_note(signed_list(home)); ok(f"Python {other_python} is accepted, " + ("with a warning" if note else "no warning"), bool(checked_rules(home)) and bool(note) == (good == "warn"))
                else: refused(f"Python {other_python}", lambda: checked_rules(home), "signed for Python")
        finally: globals()["python_now"] = real

        put = lambda name, data: open(os.path.join(home, name), "wb").write(data)
        for name in (*FILES, SIGNATURE, PUBLIC):
            with open(os.path.join(home, name), "rb") as f: was = f.read()
            if name in FILES: put(name, was + b" "); refused(f"{name}, one space more", lambda: checked_rules(home), "changed after signing: " + name)
            os.remove(os.path.join(home, name)); refused(f"{name} is gone", lambda: checked_rules(home), "missing"); put(name, was)
        ok("back to how it was: accepted again", bool(checked_rules(home)))
        put("rules.sld", read(home, "rules.sld").replace(b"\n", b"\r\n")); ok("Windows line ends do no harm", bool(checked_rules(home))); put("rules.sld", read(home, "rules.sld"))
        box = json.loads(read(home, SIGNATURE)); good = read(home, SIGNATURE)
        loose = read(home, "rules.sld") + b"harmless(send).\n"; other = json.loads(box["signed"]); other["files"]["rules.sld"] = hashlib.sha256(loose).hexdigest(); other["rules"] = loose.decode()
        put("rules.sld", loose); put(SIGNATURE, json.dumps({**box, "signed": json.dumps(other)}).encode()); refused("looser rules with the list changed to fit", lambda: checked_rules(home), "not right")
        thief = secrets.token_bytes(32); text = json.dumps(other); put(SIGNATURE, json.dumps({"signed": text, "signature": make_signature(thief, PURPOSE + text.encode()).hex()}).encode()); refused("looser rules signed by someone else", lambda: checked_rules(home), "not right")
        for junk in (b"", b"{}", b"[]", b'{"signed": 1, "signature": "00"}', b'{"signed": "{}", "signature": "zz"}', b"\xff\xfe"): put(SIGNATURE, junk); refused(f"a broken signature file {junk[:20]}", lambda: checked_rules(home))
        put(SIGNATURE, good)

        # what the gate then says: a changed file means everything waits for a person
        import sld
        had, sld.SIGNED, place = sld.SIGNED, True, sld.HERE; sld.HERE = home; call = ("run_command", {"program": "type", "args": ["notes.txt"]})
        try:
            v, _, why = sld.judge(*call); ok("the gate, changed rules: a harmless action is held", v == "hold" and "changed after signing" in why[0])
            put("rules.sld", loose[:-len(b"harmless(send).\n")]); ok("the gate, signed rules: the same action passes", sld.judge(*call)[0] == "ok")
            t0 = time.perf_counter(); [checked_rules(home) for _ in range(20)]; print(f"     one check takes {(time.perf_counter() - t0) / 20 * 1000:.0f} milliseconds")
        finally: sld.SIGNED, sld.HERE = had, place

        said.clear(); put("rules.sld", loose); ok("signing again shows the looser line and counts on", go() == 2 and any("+harmless(send)." in s for s in said)); globals()["OLDEST"], keep = 3, OLDEST
        try: refused("an old version put back", lambda: checked_rules(home), "too old")
        finally: globals()["OLDEST"] = keep
        put("rules.sld", b"ok(F) :- .\n")
        try: go(); ok("rules that cannot be read are not signed", False)
        except ValueError as e: ok("rules that cannot be read are not signed", "read" in str(e))
        os.remove(os.path.join(stick, SECRET)); shutil.copy2(os.path.join(HERE, "rules.sld"), home)
        with open(os.path.join(stick, SECRET), "w") as f: f.write(thief.hex() + "\n")
        refused("the wrong stick", go, "does not belong")
        spread = [f for f in os.listdir(home) if secret.hex().encode() in read(home, f) or secret in read(home, f)]; ok("the secret half was never shown or saved outside the stick", not spread and secret.hex() not in out.getvalue() + "".join(said))
    ok("nothing was left in the real folder", all(not os.path.exists(os.path.join(HERE, SIGNATURE + x)) for x in (".part",)) and not os.path.exists(os.path.join(HERE, SECRET)))
    print("ALL GOOD" if not bad else f"{bad} BAD"); return bad


def main(a):
    if a[:1] == ["test"]: return test()
    if a[:1] == ["new"] and len(a) == 2: print("Done. Write down this short code, it also goes in the README:", short(new(a[1]))); print("Copy the file to a second USB stick too: a lost key cannot be made again."); return 0
    if a[:1] == ["sign"] and len(a) == 2: return 0 if sign(a[1]) else 1
    if a == ["check"]: checked_rules(); was = signed_list(HERE); note = python_note(was); print("WARNING: " + note + "\n" if note else "", end=""); print(f"Everything is as it was signed: version {was['version']}, {was['date']}. Short code of the key: {short(key_in(os.path.join(HERE, PUBLIC)))}"); return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try: sys.exit(main(sys.argv[1:]))
    except (SignatureError, OSError) as e: print("REFUSED:", e); sys.exit(1)
