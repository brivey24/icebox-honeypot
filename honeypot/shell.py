"""The fake computer.

INPUT:  one line of text the attacker typed.
OUTPUT: the text a real server might have printed.

Important: this file never runs a command. It has no `import os` or
`import subprocess`. "Files" are entries in a Python dictionary, so deleting one
only removes it from that dictionary.

web/engine.js is the same logic in JavaScript (for the online demo).
tests/test_honeypot.py checks that the two always agree.
"""
import json
import re
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"
WORLD = json.loads((WEB / "world.json").read_text(encoding="utf-8"))


def split_outside_quotes(text, separators):
    """'a; echo "b;c"' -> [('', 'a'), (';', 'echo "b;c"')]. Quoted parts stay whole."""
    pieces, current, quote, sep, i = [], "", "", "", 0
    while i < len(text):
        ch = text[i]
        if quote:                       # inside quotes: just look for the closing one
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        else:
            hit = next((s for s in separators if text.startswith(s, i)), None)
            if hit:                     # found a separator: finish this piece
                pieces.append((sep, current.strip()))
                current, sep, i = "", hit, i + len(hit)
                continue
        current += ch
        i += 1
    pieces.append((sep, current.strip()))
    return pieces


def words_of(text):
    """Split into words, keeping quoted text together and dropping the quotes."""
    found = re.findall(r"\"[^\"]*\"|'[^']*'|[^\s\"']+", text)
    return [w[1:-1] if w[0] in "\"'" and len(w) > 1 else w for w in found]


class FakeShell:
    """One attacker's private copy of the fake server."""

    def __init__(self):
        self.files = dict(WORLD["files"])   # path -> contents (a copy per attacker)
        self.dirs = set(WORLD["dirs"])
        self.cwd = "/root"                  # current folder
        self.history = []
        self.closed = False
        self.ok = True                      # did the last command succeed?

    # ---- helpers -------------------------------------------------------
    def path(self, p):
        """Turn 'notes.txt', '../etc' or '~' into a full path like '/etc'."""
        if p == "~" or p.startswith("~/"):
            p = "/root" + p[1:]
        if not p.startswith("/"):
            p = self.cwd + "/" + p
        parts = []
        for piece in p.split("/"):
            if piece == "..":
                parts = parts[:-1]
            elif piece not in ("", "."):
                parts.append(piece)
        return "/" + "/".join(parts)

    def children(self, folder):
        """Names directly inside a folder."""
        prefix = "/" if folder == "/" else folder + "/"
        everything = list(self.files) + list(self.dirs)
        return sorted({p[len(prefix):].split("/")[0]
                       for p in everything if p.startswith(prefix) and p != folder})

    def fail(self, message):
        self.ok = False
        return message

    # ---- the main entry point -------------------------------------------
    def run(self, line, fallback=None):
        """Answer one typed line. Returns (output, who_answered).

        fallback(command, shell) is called for commands we have no script for.
        That is where Opus plugs in.
        """
        self.history.append(line)
        outputs, answered_by = [], "script"
        for sep, part in split_outside_quotes(line, ["&&", "||", ";"]):
            if not part:
                continue
            if (sep == "&&" and not self.ok) or (sep == "||" and self.ok):
                continue                    # same rule real bash uses
            self.ok = True
            out = self.one(part)
            if out is None:                 # None means "no script for this"
                out = fallback(part, self) if fallback else None
                if out is None:
                    out = self.fail(f"-bash: {words_of(part)[0]}: command not found")
                else:
                    answered_by = "opus"
            if out:
                outputs.append(out)
            if self.closed:
                break
        return "\n".join(outputs), answered_by

    def one(self, part):
        """One command, including > redirects and | pipes."""
        part = re.sub(r"\s*(2>&1|[12&]?>\s*/dev/null)", "", part).strip().rstrip("&").strip()
        pipes = [p for _, p in split_outside_quotes(part, ["|"])]
        redirect = split_outside_quotes(pipes[-1], [">>", ">"])
        target = None
        if len(redirect) == 2:
            pipes[-1], target = redirect[0][1], redirect[1]
        out = self.simple(pipes[0]) if pipes[0] else ""
        if out is None:
            return None
        for p in pipes[1:]:
            out = self.filter(p, out)
            if out is None:
                return None
        if target:
            where = self.path(target[1])
            old = self.files.get(where, "")
            self.files[where] = old + "\n" + out if target[0] == ">>" and old else out
            return ""
        return out

    def filter(self, part, text):
        """The right-hand side of a pipe: grep, head, tail, wc."""
        w = words_of(part)
        if not w:
            return text
        lines = text.split("\n")
        if w[0] == "grep":
            args = [a for a in w[1:] if not a.startswith("-")]
            needle = args[0].lower() if args else ""
            return "\n".join(l for l in lines if needle in l.lower())
        if w[0] in ("head", "tail"):
            n = next((int(m[1]) for a in w[1:] if (m := re.match(r"^-?n?(\d+)$", a))), 10)
            return "\n".join(lines[:n] if w[0] == "head" else lines[-n:] if n else [])
        if w[0] == "wc":
            return str(len(lines))
        if w[0] in ("sh", "bash"):
            return ""                       # "curl ... | sh": pretend it worked
        return None

    def simple(self, part):
        """A single plain command such as 'cat notes.txt'."""
        w = words_of(part)
        if not w:
            return ""
        cmd, args = w[0], [a for a in w[1:] if not a.startswith("-")]
        flags = "".join(a for a in w[1:] if a.startswith("-"))
        if cmd == "sudo":
            return self.simple(part[4:].strip())
        cmd = WORLD["aliases"].get(cmd, cmd)
        if cmd in WORLD["static"]:
            return WORLD["static"][cmd]
        if cmd == "uname":
            return ("Linux icebox-01 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux"
                    if "a" in flags else "Linux")
        if cmd == "pwd":
            return self.cwd
        if cmd == "echo":
            return " ".join(w[1:])
        if cmd in ("exit", "logout"):
            self.closed = True
            return "logout"
        if cmd == "cd":
            where = self.path(args[0] if args else "~")
            if where not in self.dirs:
                return self.fail(f"-bash: cd: {args[0]}: No such file or directory")
            self.cwd = where
            return ""
        if cmd == "ls":
            return self.ls(args[0] if args else ".", flags)
        if cmd in ("cat", "less", "more", "head", "tail"):
            return self.cat(args)
        if cmd == "grep" and len(args) >= 2:
            return self.filter("grep " + args[0], self.cat(args[1:]))
        if cmd == "history":
            if "c" in flags:
                self.history = []
                return ""
            return "\n".join(f"{i + 1:5}  {h}" for i, h in enumerate(self.history))
        if cmd in ("wget", "curl"):
            return self.download(cmd, args, flags)
        if cmd in ("mkdir", "touch"):
            for a in args:
                if cmd == "mkdir":
                    self.dirs.add(self.path(a))
                else:
                    self.files.setdefault(self.path(a), "")
            return ""
        if cmd == "rm":
            return self.rm(args, flags)
        if cmd in ("chmod", "chown", "useradd", "adduser", "export", "unset", "kill", "pkill", "sleep"):
            return ""                       # these print nothing when they work
        if cmd == "crontab":
            return "0 3 * * * /var/backups/nightly.sh" if "l" in flags else ""
        if cmd.startswith("./") or cmd.startswith("/tmp/"):
            if self.path(cmd) in self.files:
                return ""
            return self.fail(f"-bash: {cmd}: No such file or directory")
        return None                         # no script: let the fallback try

    # ---- longer commands --------------------------------------------------
    def ls(self, target, flags):
        where = self.path(target)
        if where in self.files:
            return target
        if where not in self.dirs:
            return self.fail(f"ls: cannot access '{target}': No such file or directory")
        names = [n for n in self.children(where) if "a" in flags or not n.startswith(".")]
        if "l" not in flags:
            return "  ".join(names)
        rows = []
        for n in names:
            full = self.path(where + "/" + n)
            kind, size = ("drwxr-xr-x", 4096) if full in self.dirs else ("-rw-r--r--", len(self.files[full]))
            rows.append(f"{kind} 1 root root {size:6} Dec 22 06:40 {n}")
        return "\n".join(rows)

    def cat(self, names):
        out = []
        for n in names:
            where = self.path(n)
            if where in self.files:
                out.append(self.files[where])
            elif where in self.dirs:
                out.append(self.fail(f"cat: {n}: Is a directory"))
            else:
                out.append(self.fail(f"cat: {n}: No such file or directory"))
        return "\n".join(out)

    def rm(self, names, flags):
        out = []
        for n in names:
            where = self.path(n)
            if where in self.dirs and "r" not in flags:
                out.append(self.fail(f"rm: cannot remove '{n}': Is a directory"))
                continue
            inside = "/" if where == "/" else where + "/"
            gone = [f for f in self.files if f == where or f.startswith(inside)]
            if not gone and where not in self.dirs and "f" not in flags:
                out.append(self.fail(f"rm: cannot remove '{n}': No such file or directory"))
            for f in gone:
                del self.files[f]
            self.dirs = {d for d in self.dirs if d != where and not d.startswith(inside)} | {"/"}
            if self.cwd not in self.dirs:
                self.cwd = "/"
        return "\n".join(out)

    def download(self, cmd, args, flags):
        """Pretend to download. We record the address but never visit it."""
        url = next((a for a in args if "." in a), None)
        if not url:
            return self.fail(f"{cmd}: missing URL")
        name = url.rstrip("/").split("/")[-1] or "index.html"
        if cmd == "curl" and "O" not in flags and "o" not in flags:
            return ""
        self.files[self.path(name)] = "\u007fELF"
        return f"'{name}' saved [184320/184320]" if cmd == "wget" else ""
