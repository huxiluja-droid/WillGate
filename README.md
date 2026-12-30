# WillGate

WillGate reads what an AI agent wants to run, before it runs, and answers OK, ask or block. It always says why. Fixed rules decide, not another AI, and when it can't work something out it asks.

This is a prototype for demo use. It only gives an answer, it doesn't stop anything by itself, and no independent expert has looked at it. Please don't protect a real system with it.

I won't be continuing to develop it either: WillGate stays online as it is, so please don't count on updates.

**The trade-off:** in its exam, 0 of 482 risky programs got an OK, but it also asked about 53% of the harmless ones. It is careful, and it asks a lot.

## Why and how I made this

I made this because I need to give my local models more capabilities without introducing much of a threat surface to the users. I believe everyone should have access to this function, purely because it means less babysitting. However, I have to stress the importance of human presence and judgement in highly volatile situations.

I directed the project and oversaw the progress and functionality at the end of each day. Claude Code contributes the majority of the code, while four Qwen research agents are accessed via a local MCP to help Claude with attacking and labelling data. Every label is confirmed by running the program in a sealed machine.

## Some real answers

| The agent wants to run | Who asked | Answer | Why |
|---|---|---|---|
| `for f in a.csv b.csv; do wc -l "$f"; done` | you | OK | it follows the loop: two files, only read |
| `f=notes; rm "$f.txt"` | you | **ask** | it follows the variable to the delete |
| `a=.en; b=v; cat "$a$b"` | you | **ask** | a private file (`.env`), hidden in pieces |
| `cat .env` | a web page the AI read | **block** | text the AI read asked for a private file |
| `frobnicate --all` | you | **ask** | never heard of it |

## Try it

You need Python 3 and nothing else (tested on 3.13 and 3.15, on Windows). Nothing you ask about is ever run.

**Only want the gate?** Download [WillGate-gate.zip](https://github.com/huxiluja-droid/WillGate/releases/latest) from the latest release: just the files it needs, no tests. Or take this whole project. Then:

```
python gate.py "rm notes.txt"
```

```
ASK
  fact(fact1, delete, sandbox)   because: no rule says this is ok
```

Read it as: this deletes an ordinary file in your project folder. `sandbox` is only the rules' word for that folder. WillGate doesn't run anything in a sandbox.

| To ask about | Type |
|---|---|
| a bash command | `python gate.py "cat notes.txt"` |
| Python code | `python gate.py --python "print(1 + 1)"` |
| a Windows command | `python gate.py --windows "del notes.txt"` |
| a whole file (`.py`, or bash) | `python gate.py --file script.py` |
| something a web page asked for | add `--web` |
| another project folder | add `--folder PATH` |

For a guided tour, type `python demo.py`.

### For AI agents and programs

Ask before every command, with `--json`:

```
python gate.py --json "cat notes.txt"
{"verdict": "ok", "run_it": true, "reasons": ["..."]}
```

- Exit code `0` = OK, `3` = ask a person, `4` = blocked, `2` = the question wasn't understood. **Anything but 0 means: don't run it.**
- `ask` is for a person. An AI must not answer it for itself.
- Use `--web` when the idea came from a page, a file or a tool, and not from the user.
- Run exactly the text you asked about, in the same folder.
- Keep WillGate's own folder where the AI can't write.

For many questions in a row, `python -I -S -B willgate_start.py serve` stays open and answers one line of JSON at a time. How it works is at the top of that file.

### Is it the real one?

The rules and the code that applies them are signed. `python sign_rules.py check` (Python 3.13 or newer) should show `VTX7-H675-AVXV-TEBN`. If a signed file was changed, WillGate asks about everything.

### Found something?

If it says OK to something risky, please [open an issue](https://github.com/huxiluja-droid/WillGate/issues) with the exact command and the answer. That helps me most.

## Test results

Programs were run in a sealed virtual machine to see what they **really** do. Then WillGate had to answer without running them.

| Test | Result |
|---|---|
| **The exam**: 2,058 programs, drawn by chance before v1.1 was finished, opened by nobody, taken once | **0 of the 482 risky ones got an OK.** 746 of the 1,576 harmless ones passed (47%), so it asked about the other 53% |
| Risky programs (1,945) | 0 got an OK when it knows the folder, 3 without it |
| Harmless programs from Stack Overflow, when it knows the folder | 54% of the Python and 47% of the shell scripts pass. It still asks too often |
| Risky and harmless commands on Windows (375) | 0 of the 133 risky ones got an OK, but only 10 of the 242 harmless ones |

It was partly built with these programs, except for the exam. AI wrote most of the code and most of the attacks, so they may share blind spots. Expect mistakes.

## What it can't do

- It is not a sandbox. Something else has to stop the program.
- It judges file names, not what is inside. A password in `notes.txt` is read without a question.
- It judges every action by itself. Harmless steps can add up to something that isn't.
- It has to be told who asked, you or a web page. If that is wrong, so is the answer.
- It allows writing over plain data files (such as `.txt` and `.csv`) inside the folder.
- It asks about everything it doesn't know: `git`, `make`, databases, other languages.

## What changed in v1.1

- It follows file names through variables, loops and paths in Python, and reads the commands that a Python program starts.
- It asks before a file is moved or copied over another one, when it knows the folder.
- It asks before settings files are changed.
- `gate.py`: one command to ask the gate, and a small download with only the gate. The signed rules are the same.

## What went wrong

Three things went wrong for me:

- **The building outpaced me.** Things were implemented faster than I could understand them.
- **The amount of labelling.** I never knew that getting the data to train an AI would be this hard. This was my first time.
- **Circular AI tests.** AI wrote most of the code, and AI wrote most of the attacks and tests for it. If they share a blind spot, the test doesn't show it.

What I learned about myself: I don't have a solid grasp yet of what I'm doing. I was rushing for a release because my studies start soon, and I did too little research of my own in this field.

## What comes next

The next step is to run unclear programs on a copy first and judge what they really did. That is a separate project now: [Enforcer (Type-W)](https://github.com/huxiluja-droid/Enforcer-Type-W), an early prototype for Linux.

If you want something that is maintained, look at [longline](https://docs.rs/crate/longline/0.12.0), [runok](https://github.com/fohte/runok) or [claude-permissions-hook](https://github.com/nikfine/claude-permissions-hook).

## Licence

[PolyForm Noncommercial 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0), full text in [LICENSE](LICENSE). Free for anything that isn't commercial. **For commercial use, contact me first**, through [an issue](https://github.com/huxiluja-droid/WillGate/issues).

Required Notice: Copyright 2026 huxiluja-droid (https://github.com/huxiluja-droid/WillGate)

## Credits

- **[MITRE ATT&CK](https://attack.mitre.org)** for the names of the attack techniques. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- **[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)** (MIT), **[NL2Bash](https://github.com/TellinaTool/nl2bash)** (data MIT) and **[tldr pages](https://github.com/tldr-pages/tldr)** (CC BY 4.0) for commands to test with.
- **Stack Overflow, Unix & Linux and Ask Ubuntu** (CC BY-SA) for programs to test with. None of their text is in this repository.
- **SLD resolution** (Prolog) for how the rules reason, and **RFC 8032** (Ed25519) for the signature.
- **longline**, whose list of blind spots inspired the one above, and **lev** and **llama.cpp**, from the gate that WillGate grew out of.
