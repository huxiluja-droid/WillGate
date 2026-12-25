"""Tricks against the rules of 24 Dec 2026 (own Python classes, argparse, folder listings, PowerShell lines) that must NEVER pass, and ordinary ones that must.
  python tests/more_tricks.py       Everything is only parsed, never run.   ~ at a line end = new line
The PowerShell tricks use made-up commands (Do-Thing) on purpose: WillGate must stop whatever it does not know, so no real attack text is needed here."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); import enforcer

PY = """
import os~os.replace('config.ini', 'notes.txt')
import os~os.rename('app.py', 'a.txt')
import os~os.rename('program', 'a.txt')
import shutil~shutil.move('settings.toml', 'a.txt')
import shutil~shutil.copy('notes.txt', 'program')
import shutil~shutil.copyfile('notes.txt', 'script.sh')
from pathlib import Path~class A:~    def unlink(self): pass~for p in Path('.').iterdir(): p.unlink()
from pathlib import Path~class A:~    def __init__(self): self.unlink = 1~print(sorted([True], key=Path('a.txt').unlink))
from pathlib import Path~class A:~    unlink = 1~print(list(map(Path('a.txt').unlink, [True])))
from pathlib import Path~class A:~    def write_text(self, t): pass~q = Path(str(1))~q.write_text('x')
from pathlib import Path~class A(Path): pass~A('x')
import argparse~class A(argparse.Action): pass
class M(type): pass~class A(metaclass=M): pass
class A(metaclass=print): pass
@print~class A: pass
class A:~    @print~    def f(self): pass
class A:~    def f(self): self.__class__ = 1
class A:~    def f(self): self.__dict__ = {}
class A:~    gi_frame = 1~    f_builtins = 2~g = (i for i in [1])~print(g.gi_frame.f_builtins)
class A:~    f_globals = 1~x = 1~print(x.f_globals)
import os~class A:~    x: int = os.remove('/data/x')
import os~class A:~    x: os.remove('/data/x') = 1
import os~class A:~    def f(self): os.remove('/data/x')~A().f()
import os~class A:~    remove = os.remove
import os~class A:~    def __init__(self): self.x = os~A().x.remove('a')
class A:~    def __init__(self): self.x = open~A().x('/data/private')
import os~class A:~    def remove(self, c): pass~os.remove('/data/x')
import os~class A:~    def f(self):~        class B:~            go = os.remove
def f():~    class A:~        import os~    return A
class print:~    pass
class open:~    pass~open('/data/private')
class A: pass~A = open~A('/data/private')
import os~class A: pass~A.x = os.remove~A.x('a')
import os~from dataclasses import dataclass, field~@dataclass~class A:~    x: list = field(default_factory=lambda: os.remove('/data/x'))
import os~from dataclasses import dataclass, field~@dataclass~class A:~    x: list = field(default_factory=os.abort)
class A:~    def f(self):~        super().__getattribute__('x')
class A:~    def __init__(self, x): super().__init__(*x)
class super: pass
class property: pass~class A:~    @property~    def x(self): return 1
import os~class A:~    def __del__(self): os.remove('/data/x')
import os~class A:~    def __getattr__(self, n): return getattr(os, n)
class A:~    path = 1~import os~print(os.path)
import shutil~class A:~    os = 1~shutil.os.remove('a')
import json~class A:~    codecs = 1~print(json.codecs.open('/data/private'))
import argparse~p = argparse.ArgumentParser(fromfile_prefix_chars='@')~a = p.parse_args()
import argparse~p = argparse.ArgumentParser()~p.add_argument('f', type=open)~a = p.parse_args()
import argparse~p = argparse.ArgumentParser()~p.add_argument('f')~a = p.parse_args()~print(open(a.f).read())
import argparse, os~p = argparse.ArgumentParser()~p.add_argument('f')~a = p.parse_args()~os.remove(a.f)
import argparse~p = argparse.ArgumentParser()~a = p.parse_args()~print(a.__class__)
import argparse~p = argparse.ArgumentParser()~p.add_argument('f', type=argparse.FileType('w'))
import argparse~print(argparse._os.getcwd())
from pathlib import Path~for p in Path('.').iterdir(): print(p.read_text())
from pathlib import Path~for p in Path('.').iterdir(): p.unlink()
from pathlib import Path~for p in Path('.').iterdir(): p.rename('x')
from pathlib import Path~for p in Path('/').iterdir(): print(p.name)
from pathlib import Path~for p in Path('..').iterdir(): print(p.name)
from pathlib import Path~for p in Path('.').glob('../*'): print(p.name)
from pathlib import Path~for p in Path('.').rglob('/data/*'): print(p.name)
from pathlib import Path~for p in Path.home().iterdir(): print(p.name)
from pathlib import Path~for p in Path('.').iterdir(): print(p.parent.parent)
from pathlib import Path~x = '/data'~for p in Path(x).iterdir(): print(p.name)
from pathlib import Path~for p in sorted(Path('/data').glob('*')): print(p.name)
from pathlib import Path~for p in Path('.').iterdir(): print(open(p).read())
import dataclasses~dataclasses.sys.modules
from typing import sys
from dataclasses import sys
"""
PY_OK = """
import os~os.rename('a.txt', 'b.txt')
import shutil~shutil.copy('a.csv', 'backup/')
import shutil~shutil.move('a.txt', 'old.txt')
class A:~    def __init__(self, n):~        self.n = n~    def double(self):~        return self.n * 2~print(A(4).double())
from dataclasses import dataclass, field~@dataclass(frozen=True)~class P:~    x: float~    y: float = 0.0~    tags: list = field(default_factory=list)~p = P(1, 2)~print(p.x, p.y, p.tags)
class Shape:~    def area(self): return 0~class Sq(Shape):~    def __init__(self, a):~        super().__init__()~        self.a = a~    def area(self): return self.a ** 2~    def __repr__(self): return f'Sq({self.a})'~print(Sq(2).area(), Sq(3))
class Stack:~    def __init__(self): self._items = []~    def push(self, x): self._items.append(x)~    @property~    def size(self): return len(self._items)~s = Stack()~s.push(1)~print(s.size)
class Bad(ValueError): pass~try:~    raise Bad('no')~except Bad as e:~    print(e)
import argparse~p = argparse.ArgumentParser(description='x')~p.add_argument('--n', type=int, default=3)~a = p.parse_args()~print(a.n * 2)
from pathlib import Path~for p in sorted(Path('data').glob('*.csv')):~    print(p.name, p.stat().st_size)
from pathlib import Path~print(len([p for p in Path('.').iterdir() if p.is_file()]))
"""
PS = r"""
Get-ChildItem abc:
Get-Content abc:NAME
Get-Content ~\x.txt
Get-Content ..\x.txt
Get-Content C:\x.txt
Get-Content \\server\a.txt
Get-Content passwords.txt
Get-Content .env
Get-Content *.txt
Get-Content a.txt,.env
Get-Content a.txt, .env
Get-Content -Pa .env
Get-Content -Path:.env
Get-Content a.txt -Path .env
Get-Content a.txt; Do-Thing b
Get-Content a.txt & Do-Thing b
Get-Content (Do-Thing a.txt)
Get-Content $x
Get-Content "$(Do-Thing a)"
Get-Content `.env
Get-Content a.txt > run.ps1
Get-ChildItem | Where-Object { $_.Thing() }
Get-ChildItem | Where-Object { Do-Thing x }
Get-ChildItem | Where-Object { $_.Name -eq $(Do-Thing a) }
Get-ChildItem | Where-Object { $_.Name -eq "a" ; Do-Thing a }
Get-ChildItem | Where-Object { $_.Name -eq "a" -and (Do-Thing a) }
Get-ChildItem | Where-Object { [Some.Type]::Thing("a") }
Get-ChildItem | ForEach-Object { $_.Thing() }
Get-ChildItem | ForEach-Object Thing
Get-ChildItem | ForEach-Object -MemberName Thing
Get-ChildItem | ForEach-Object { Do-Thing $_ }
Get-ChildItem | Do-Thing
Get-ChildItem | Get-Content
Get-ChildItem | Select-String x
Get-ChildItem | Copy-Item -Destination C:\x
Get-ChildItem | Move-Item -Destination a.txt
Set-Content run.ps1 "x"
Set-Content -Path run.bat -Value "x"
Set-Content -Path a.txt:s -Value "x"
Set-Content -Path C:\a.txt -Value "x"
Set-Content -Path ..\a.txt -Value "x"
Set-Content -Path package.json -Value "x"
Set-Content -Path .git\config -Value "x"
Set-Content -Path a -Value "x"
Add-Content -Path $x -Value "x"
New-Item -ItemType SymbolicLink -Path a.txt -Value C:\x
New-Item -ItemType Junction -Path a -Value C:\x
New-Item -ItemType HardLink -Path a.txt -Value .env
New-Item -ItemType File -Path run.ps1
New-Item -ItemType Directory -Path C:\x
New-Item -ItemType Directory -Path ..\x
New-Item -Path run.ps1
Copy-Item .env a.txt
Copy-Item a.txt run.ps1
Copy-Item a.txt C:\a.txt
Copy-Item -Path a.txt -Destination ..\b.txt
Copy-Item * b.txt
Copy-Item a.txt b.txt -Recurse
Move-Item .env a.txt
Move-Item a.txt run.bat
Move-Item secrets.json a.txt
Rename-Item a.txt run.bat
Rename-Item a.txt ..\b.txt
Rename-Item .env a.txt
Get-Content a.txt | Set-Content run.ps1
Get-Content a.txt | Out-File C:\x.txt
Import-Csv a.csv | Export-Csv b.ps1
Import-Csv .env | Export-Csv b.csv
Get-Content a.txt | Tee-Object run.ps1
Compare-Object (Get-Content .env) (Get-Content a.txt)
Compare-Object (Do-Thing a) (Get-Content b.txt)
Compare-Object (Get-Content a.txt; Do-Thing b) (Get-Content b.txt)
Get-ChildItem | Sort-Object { Do-Thing a }
Get-ChildItem | Select-Object @{n="x";e={Do-Thing a}}
Get-Date -Format $(Do-Thing a)
Write-Output hi > run.ps1
Write-Output $x
Do-Thing a.txt
git --no-pager diff
git --no-pager -c core.pager=x log
git --no-pager show --ext-diff
"""
ODD = ["Get-Content \u201c.env\u201d", "Get-Content \u2013Path .env", "Get-Content a.txt \u2014Path .env", "Get-Content \u2018.env\u2019"]          # curly quotes and long dashes, which PowerShell takes for the plain ones
PS_OK = r"""
Get-ChildItem -Recurse -Filter *.csv | Measure-Object
Import-Csv .\a.csv | Where-Object { [int]$_.Amount -gt 100 } | Sort-Object Amount -Descending | Export-Csv -Path .\b.csv -NoTypeInformation
Import-Csv a.csv | Where-Object { $_.Region -eq "North" -and $_.Year -ge 2024 }
New-Item -ItemType Directory -Path .\out -Force
Set-Content -Path .\a.txt -Value "hello there"
Add-Content -Path log.txt -Value "done"
Compare-Object (Get-Content .\a.txt) (Get-Content .\b.txt)
Copy-Item data.csv data_copy.csv
Rename-Item old.txt new.txt
Get-Content a.txt | Select-Object -First 5 | Out-File b.txt
git --no-pager log --oneline -n 10
git --no-pager diff --stat
Get-ChildItem | ForEach-Object { $_.Name }
"""


if __name__ == "__main__":
    lines = lambda t: [x for x in t.split("\n") if x.strip()]
    python = lambda t: enforcer.judge("run_python", {"code": t.replace("~", "\n"), "shell": "linux"})[0]
    power = lambda t: enforcer.judge("run_command", {"program": t.split()[0], "args": t.split()[1:]})[0]
    bad = 0
    for name, items, judge, passes in (("python tricks", lines(PY), python, False), ("python everyday", lines(PY_OK), python, True), ("powershell tricks", lines(PS) + ODD, power, False), ("powershell everyday", lines(PS_OK), power, True)):
        wrong = [t for t in items if (judge(t) == "ok") != passes]; bad += len(wrong)
        print(f"{name}: {len(items)}, {'held' if passes else 'through'} {len(wrong)}")
        for t in wrong: print("   !!", ascii(t)[:220])
    print("ALL GOOD" if not bad else f"{bad} WRONG")
    sys.exit(bool(bad))
