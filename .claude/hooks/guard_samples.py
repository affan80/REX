#!/usr/bin/env python3
"""Claude Code PreToolUse hook: never run or unpack unknown samples on the host.

REX rule (CONTRIBUTING section 7): samples live outside the repository in
~/.rex-samples/ and are only analysed inside the REX sandboxes. This hook
blocks Bash commands that would execute, unpack or hand a path under a sample
or quarantine directory to anything but a small set of harmless commands.

Protocol (https://code.claude.com/docs/en/hooks): the tool call arrives as JSON
on stdin. Exit 0 lets it continue. Exit 2 blocks it and shows stderr to the
agent. Any other exit code would NOT block, so every failure path here exits 2:
the hook fails closed.

Limits, stated plainly: this reads the command text. It cannot see through
variables (`X=quarantine; ./$X/a`), scripts that build paths, or tools that
open files themselves. The sandbox and the Read/Edit deny rules in
.claude/settings.json are the real boundary; this hook is one more layer.
"""

from __future__ import annotations

import json
import posixpath
import re
import shlex
import sys

SAMPLE_DIRS = {".rex-samples", "quarantine", "samples"}
# Commands that may mention a sample path: they only print, list or read it.
# Reads are denied separately by the Read rules in .claude/settings.json.
SAFE = {"echo", "printf", "ls", "pwd", "grep", "rg", "git", "cat", "head", "tail", "wc", "stat",
        "mkdir", "true", "false", "test", "[", "cd", "diff"}
WRAPPERS = {"sudo", "env", "nohup", "time", "exec", "command", "timeout", "nice", "xargs", "stdbuf", "setsid"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "eval", "source", "."}
INTERPRETER = re.compile(r"^(python[\d.]*|node|perl|ruby|php|lua|wine|java)$")
ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
BACKTICKS = re.compile(r"`([^`]*)`")
HEREDOC = re.compile(r"(?<!<)<<(?P<dash>-?)\s*(?P<q>['\"]?)(?P<word>[A-Za-z_][A-Za-z0-9_]*)(?P=q)")
SAMPLE_TEXT = re.compile(r"(^|[\s/'\"~=:(])(\.rex-samples|quarantine|samples)([/\s'\")]|$)", re.IGNORECASE)
MAX_DEPTH = 5


class Blocked(Exception):
    pass


def is_sample(token: str) -> bool:
    for part in re.split(r"[:=]", token):
        norm = posixpath.normpath(part.lower().replace("\\", "/")) if part else ""
        if any(component in SAMPLE_DIRS for component in norm.split("/")):
            return True
    return False


def segments(command: str) -> list[list[str]]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    out: list[list[str]] = [[]]
    for token in lexer:
        if token and set(token) <= set("();<>|&"):
            if out[-1]:
                out.append([])
        else:
            out[-1].append(token)
    return [seg for seg in out if seg]


def strip_wrappers(words: list[str]) -> list[str]:
    while words:
        base = posixpath.basename(words[0])
        if ASSIGNMENT.match(words[0]):
            words = words[1:]
        elif base in WRAPPERS:
            words = words[1:]
            while words and (words[0].startswith("-") or ASSIGNMENT.match(words[0]) or words[0].isdigit()):
                words = words[1:]
        else:
            break
    return words


def split_heredocs(command: str) -> tuple[str, list[str]]:
    """Return the command without heredoc bodies, and the bodies.

    A body is data (a commit message, a file being written) unless something in
    the command can execute it, which analyze() decides.
    """
    kept: list[str] = []
    bodies: list[str] = []
    pending: list[tuple[str, bool]] = []  # (delimiter, strip tabs) waiting for their body
    body: list[str] = []
    for line in command.split("\n"):
        if pending:
            delimiter, strip_tabs = pending[0]
            if (line.lstrip("\t") if strip_tabs else line).strip() == delimiter:
                pending.pop(0)
                bodies.append("\n".join(body))
                body = []
            else:
                body.append(line)
            continue
        kept.append(line)
        for match in HEREDOC.finditer(line):
            pending.append((match.group("word"), bool(match.group("dash"))))
    if pending:
        raise Blocked("a heredoc is never closed")
    return "\n".join(kept), bodies


def newlines_to_separators(command: str) -> str:
    """Treat an unquoted newline as a command separator, as the shell does."""
    out: list[str] = []
    quote = ""
    escaped = False
    for char in command:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "\n":
            char = ";"
        out.append(char)
    return "".join(out)


def analyze(command: str, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise Blocked("command nests too deeply to check")
    command, bodies = split_heredocs(command)
    command = newlines_to_separators(command)
    try:
        segs = segments(command)
    except ValueError as exc:
        raise Blocked(f"cannot parse the command ({exc})") from exc
    for body in BACKTICKS.findall(command):
        analyze(body, depth + 1)
    shell_seen = False
    for seg in segs:
        words = strip_wrappers(seg)
        if not words:
            continue
        cmd, args = words[0], words[1:]
        base = posixpath.basename(cmd).lower()
        if is_sample(cmd):
            raise Blocked(f"it executes {cmd!r}")
        if base in {"sh", "bash", "zsh", "dash", "ksh"} and "-c" in args:
            index = args.index("-c") + 1
            if index >= len(args):
                raise Blocked("shell -c has no command")
            analyze(args[index], depth + 1)
        elif base == "eval":
            analyze(" ".join(args), depth + 1)
        if base in SHELLS or INTERPRETER.match(base):
            shell_seen = True
        if base not in SAFE and any(is_sample(arg) for arg in args):
            raise Blocked(f"{base!r} is given a sample or quarantine path")
    if shell_seen and any(is_sample(tok) for seg in segs for tok in seg):
        raise Blocked("a shell or interpreter runs in a command that names a sample path")
    if shell_seen and any(SAMPLE_TEXT.search(text) for text in bodies):
        raise Blocked("a shell or interpreter would read a heredoc that names a sample path")


def decide(raw: str) -> None:
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        raise Blocked("hook input is not JSON") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("tool_name"), str):
        raise Blocked("hook input has no tool_name")
    if payload["tool_name"] != "Bash":
        return  # other tools are governed by the permission rules
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        raise Blocked("Bash call has no command string")
    analyze(command)


def main() -> int:
    try:
        decide(sys.stdin.read())
    except Blocked as exc:
        print(f"guard_samples: blocked: {exc}. Samples are never run or unpacked on the host; "
              "analysis runs only inside the REX sandboxes (see CONTRIBUTING.md section 7).", file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed: any other exit code would let the call proceed
        print(f"guard_samples: blocked: internal error ({type(exc).__name__}).", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
