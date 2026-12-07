"""What a logged command line changes (F5 of the 2026-12-06 attack simulation).

sudo logs the command, not its effect: `sudo bash -c 'echo ... >> /etc/passwd'`
adds a UID 0 account without useradd ever logging a line. Without auditd the
command line is all Bastion sees, so rules read it for writes to sensitive
paths and for setuid bits.

This is a best-effort reading of untrusted text, never a shell parser and never
executed: tokens are split on whitespace and shell separators, quotes are
stripped, and every scan is linear in the (capped) input. It errs towards
reporting: `cat /etc/passwd` is not a write, `echo x > /etc/passwd` is.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MAX_TEXT = 4096
MAX_TOKENS = 512

_SEPARATORS = frozenset({";", "&&", "||", "|", "&", "(", ")", "{", "}", "then", "do", "else"})
_WRAPPERS = frozenset({"sudo", "env", "nohup", "exec", "command", "nice", "ionice", "stdbuf",
                       "time", "timeout", "doas", "xargs", "busybox"})  # fmt: skip
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash"})
# Programs whose path arguments are all written.
_WRITES_ALL_PATHS = frozenset({"tee", "vi", "vim", "nvim", "nano", "ed", "emacs", "pico",
                               "joe", "sudoedit", "truncate", "chattr", "touch", "rm", "unlink",
                               "shred", "chmod", "chown", "chgrp", "setfacl", "mkdir",
                               "crontab"})  # fmt: skip
# Programs whose last path argument is the destination.
_WRITES_LAST_PATH = frozenset({"cp", "mv", "install", "ln", "rsync", "scp"})
# Editors with an implied file.
_IMPLIED = {"visudo": "/etc/sudoers", "vipw": "/etc/passwd", "vigr": "/etc/group"}
_SPLIT = re.compile(r"(;|&&|\|\||\||\n)")
_QUOTES = "'\"`"


def _tokens(command: str) -> list[str]:
    text = _SPLIT.sub(r" \1 ", command[:MAX_TEXT])
    out = []
    for raw in text.split()[:MAX_TOKENS]:
        token = raw.strip(_QUOTES)
        if token:
            out.append(token)
    return out


def _segments(tokens: list[str]) -> list[list[str]]:
    """Simple commands: split at separators and at `sh -c` (its script is a command too)."""
    segments: list[list[str]] = [[]]
    for token in tokens:
        if token in _SEPARATORS or (
            token == "-c" and segments[-1] and _base(segments[-1][0]) in _SHELLS  # noqa: S105
        ):
            segments.append([])
        else:
            segments[-1].append(token)
    return [s for s in segments if s]


def _base(token: str) -> str:
    return token.rsplit("/", 1)[-1]


def _strip_wrappers(seg: list[str]) -> list[str]:
    i = 0
    while i < len(seg):
        word = seg[i]
        name = _base(word)
        if name in _WRAPPERS or word.startswith("-") or ("=" in word and not word.startswith("/")):
            i += 1
            if name == "timeout" and i < len(seg) and seg[i][:1].isdigit():
                i += 1
            continue
        if name.isdigit():
            i += 1
            continue
        break
    return seg[i:]


def _redirect_targets(seg: list[str]) -> tuple[list[str], list[str]]:
    """(the segment without redirections, the files written by `>`/`>>`)."""
    words: list[str] = []
    targets: list[str] = []
    skip = False
    for i, token in enumerate(seg):
        if skip:
            skip = False
            continue
        pos = token.find(">")
        if pos == -1:
            words.append(token)
            continue
        if pos > 0 and not token[:pos].rstrip("&").isdigit() and token[:pos] != "&":
            words.append(token[:pos])  # `echo x>/etc/passwd`
        rest = token[pos:].lstrip(">|&").strip(_QUOTES)
        if rest:
            targets.append(rest)
        elif i + 1 < len(seg):
            targets.append(seg[i + 1].strip(_QUOTES))
            skip = True
    return words, targets


@dataclass(frozen=True)
class Change:
    """One file a command writes, and the program that writes it."""

    path: str
    program: str


def written_files(command: str | None) -> list[Change]:
    """Files a command line writes to, as far as the text shows."""
    if not command:
        return []
    changes: list[Change] = []
    for seg in _segments(_tokens(command)):
        words, redirects = _redirect_targets(seg)
        words = _strip_wrappers(words)
        program = _base(words[0]) if words else "shell"
        changes.extend(Change(t, program) for t in redirects if t.startswith("/"))
        if not words:
            continue
        args = words[1:]
        paths = [a for a in args if a.startswith("/")]
        if program in _IMPLIED and not paths:
            changes.append(Change(_IMPLIED[program], program))
        elif program in _WRITES_ALL_PATHS or program in _IMPLIED:
            changes.extend(Change(p, program) for p in paths)
        elif program in _WRITES_LAST_PATH and paths:
            changes.append(Change(paths[-1], program))
        elif program == "sed" and any(a.startswith("-i") or a == "--in-place" for a in args):
            changes.extend(Change(p, program) for p in paths)
        elif program == "dd":
            changes.extend(Change(a[3:], program) for a in args if a.startswith("of=/"))
        elif program in ("usermod", "useradd", "groupadd", "gpasswd") and paths:
            continue  # these log their own lines
    return changes


def writes_under(command: str | None, prefixes: tuple[str, ...]) -> Change | None:
    """The first write to a path equal to or under one of `prefixes`."""
    for change in written_files(command):
        path = change.path.rstrip("/")
        for prefix in prefixes:
            p = prefix.rstrip("/")
            if path == p or path.startswith(p + "/") or (prefix.endswith("*") and
                                                         path.startswith(prefix[:-1])):  # fmt: skip
                return change
    return None


_OCTAL_SPECIAL = re.compile(r"\A[0-7]?([2-7])[0-7]{3}\Z")  # setuid (4) or setgid (2) bit
_SYMBOLIC_SPECIAL = re.compile(r"\A[ugoa]*[+=][rwxXt]*s")


def setuid_targets(command: str | None) -> list[str]:
    """Files a `chmod` in the command makes setuid/setgid (`4755`, `u+s`, `g+s`)."""
    if not command:
        return []
    out: list[str] = []
    for seg in _segments(_tokens(command)):
        words, _ = _redirect_targets(seg)
        words = _strip_wrappers(words)
        if not words or _base(words[0]) != "chmod":
            continue
        args = [a for a in words[1:] if not a.startswith("--")]
        modes = [a for a in args if not a.startswith("/")]
        special = any(
            (m := _OCTAL_SPECIAL.match(mode)) and int(m.group(1)) & 6 for mode in modes
        ) or any(_SYMBOLIC_SPECIAL.match(mode) for part in modes for mode in part.split(","))
        if special:
            out.extend(a for a in args if a.startswith("/"))
    return out
