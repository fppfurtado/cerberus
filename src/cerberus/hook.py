"""`cerberus hook claude-code` and `cerberus hook antigravity` — keep direct database clients off
declared connections.

Reads one Claude Code hook event on stdin (shapes from the Claude Code hooks reference,
https://code.claude.com/docs/en/hooks, read 2026-11-15 and 2026-11-19):

- ``PreToolUse`` for ``Bash``: deny a command that names a declared connection's host or one of its
  ``hook_match`` strings unless that part of the command is itself a ``cerberus`` invocation; the
  reason names the connection and the command to use instead. Also deny a command that names a
  protected path (below), a ``cerberus`` invocation included.
- ``PreToolUse`` for the file tools (``Read`` / ``Edit`` / ``Write`` / ``MultiEdit`` /
  ``NotebookEdit``): deny a path that is a protected file or lies under a protected directory.
- ``PreToolUse`` for ``Grep``: deny a search path (the event's ``cwd`` when the input names none) that
  is protected, or that contains a protected path.
- ``PostToolUseFailure`` for ``Bash``: when the error shows an authentication failure naming a declared
  host (a script file holding the host, which the pre-tool match cannot see), add the same pointer as
  context.

Protected paths (Spec v1.3): each connection's password file and ``deny_paths`` entries, plus the
default password file path whenever there is a configuration directory (Spec v1.8). A missing, unreadable or non-TOML connections file leaves only the
default path protected; a TOML file with an invalid declaration still protects every string the hook
can read from it. With no home directory (Spec v1.8), the hook protects what it can still locate and spells
no path through ``~``. Anything the rules above do not select passes untouched.

A denial says what matched (Spec v1.7). An event the hook cannot read, or a failure inside it, is denied
for a tool it serves and answered with nothing otherwise; the hook never prints a traceback.

The Antigravity mode (Spec v1.9) reads agy's ``PreToolUse`` event (camelCase: ``hookEventName``, ``cwd``,
``toolCall.name``/``toolCall.args``; agy's hooks reference and payloads recorded from agy 1.6.2), maps it to
the Claude Code shape above, makes the same decisions, and answers ``{"decision": "deny", "reason": …}`` or
``{}``: agy parses stdout strictly, so it always gets a JSON object.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path

from cerberus import config

SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n&]")
_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_AUTH_FAILURE = re.compile(
    r"password authentication failed|no password supplied|fe_sendauth|authentication failed",
    re.IGNORECASE,
)
_FILE_TOOLS = {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit"}
# Where a spelled path counts as named (Spec v1.3, Hook): start, whitespace, a quote, `=`, `:`, `(` or a
# shell operator before it; end, whitespace, a quote, `/`, `)` or a shell operator after it.
_BEFORE = r"(?:^|(?<=[\s'\"=:(;&|<>`]))"
_AFTER = r"(?=$|[\s'\"/);&|<>`])"

_CREDENTIAL = "this path holds a cerberus credential; it is read only by cerberus or its own tool"


@dataclass(frozen=True)
class _Target:
    """A declared connection as the hook sees it: what names it in a command, and the pointer."""

    name: str
    hosts: tuple[str, ...]
    hook_match: tuple[str, ...]
    pointer: str

    def matched(self, segment: str) -> str | None:
        """What in ``segment`` names this connection, as the denial states it (Spec v1.7)."""
        if any(h in segment for h in self.hosts):
            return "its host"
        for m in self.hook_match:
            if m in segment:
                return f"{m!r}, one of its hook_match strings"
        return None


def _pointer(name: str, cls: str | None) -> str:
    if cls not in config.CLASSES:
        return (f"{name!r} is a declared cerberus connection, but the connections file is invalid, so no "
                "cerberus command works until it is fixed (`cerberus doctor` names the error); a direct "
                "database client may not reach it.")
    if cls == "writable":
        use = f"cerberus run-script {name} <file>"
    else:
        use = f'cerberus query {name} "<sql>"'
    return (f"{name!r} is a declared cerberus connection; a direct database client may not reach "
            f"it. Use: {use}")


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str) and v]
    return []


def _load() -> tuple[list[_Target], list[Path]]:
    """The connections to route and the paths to protect, from whatever the hook can read."""
    try:
        protected = [config.default_passfile()]
    except Exception:  # noqa: BLE001 — Spec v1.8: no configuration directory, nothing to locate
        protected = []
    try:
        connections = config.load_all()
    except Exception:  # noqa: BLE001 — Spec v1.7: any unreadable file falls back, never denies all
        return _load_leniently(protected)
    targets = []
    for c in connections.values():
        targets.append(_Target(c.name, tuple(h for h in (c.host,) if h), c.hook_match,
                               _pointer(c.name, c.cls)))
        protected.append(c.passfile)
        protected.extend(c.deny_paths)
    return targets, protected


def _load_leniently(protected: list[Path]) -> tuple[list[_Target], list[Path]]:
    """An invalid declaration still protects every string it shows (Spec v1.3)."""
    try:
        raw = config.load_raw_connections()
    except Exception:  # noqa: BLE001 — not TOML, not UTF-8, unreadable: only the default path
        return [], protected
    targets = []
    for name, body in raw:
        hosts, hook_match = tuple(_strings(body.get("host"))), tuple(_strings(body.get("hook_match")))
        if hosts or hook_match:
            targets.append(_Target(name, hosts, hook_match, _pointer(name, None)))
        for p in (*_strings(body.get("passfile")), *_strings(body.get("deny_paths"))):
            path = config.expand(p) if config.is_anchored(p) else None
            if path is not None:  # a ~ path with no home to expand it names no file (Spec v1.8)
                protected.append(path)
    return targets, protected


def _resolved(paths: list[Path]) -> set[Path]:
    out = set()
    for p in paths:
        out.add(Path(os.path.abspath(p)))
        out.add(p.resolve())
    return out


def _within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _event_path(raw: str, cwd: str | None) -> Path:
    path = config.expand(raw) or Path(raw)  # with no home, ~ stays a literal name (Spec v1.8)
    if not path.is_absolute() and cwd:
        path = Path(cwd) / path
    return path.resolve()


def _spellings(path: Path) -> set[str]:
    """The ways a command may write ``path``: as is, resolved, and through ``~``/``$HOME``/XDG."""
    forms = {str(path), os.path.abspath(path), str(path.resolve())}
    home = config.home()
    xdg = os.environ.get("XDG_CONFIG_HOME") or (str(home / ".config") if home else None)
    bases = [(str(home), ("~", "$HOME", "${HOME}"))] if home else []  # no home, no home spellings (v1.8)
    if xdg:
        bases.append((xdg, ("$XDG_CONFIG_HOME", "${XDG_CONFIG_HOME}")))
    out = set(forms)
    for form in forms:
        for base, names in bases:
            if form == base:
                out.update(names)
            elif form.startswith(base.rstrip("/") + "/"):
                rest = form[len(base.rstrip("/")) + 1:]
                out.update(f"{n}/{rest}" for n in names)
    return {s for s in out if s}


def _names(command: str, spelling: str) -> bool:
    return re.search(_BEFORE + re.escape(spelling) + _AFTER, command) is not None


def _names_protected_path(command: str, protected: list[Path]) -> Path | None:
    """The protected path ``command`` names, or None."""
    for path in protected:
        if any(_names(command, s) for s in _spellings(path)):
            return path
        parent, name = path.parent, path.name
        if name and re.search(r"(?:^|(?<=[\s'\"=:(;&|<>`/]))" + re.escape(name) + _AFTER, command):
            if any(_names(command, s) for s in _spellings(parent)):
                return path
    return None


def program_words(command: str) -> list[str]:
    """The command's words from its program on: environment assignments, ``env``, ``command``,
    ``exec`` and ``uv run`` dropped. Shared with ``doctor``'s registration check, so the two read a
    ``cerberus`` invocation the same way."""
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    while words and (_ASSIGNMENT.match(words[0]) or words[0] in ("env", "command", "exec")):
        words = words[1:]
    if words[:2] == ["uv", "run"]:
        words = words[2:]
    return words


def _is_cerberus(segment: str) -> bool:
    words = program_words(segment)
    return bool(words) and Path(words[0]).name == "cerberus"


def _bash_denial(command: str, targets: list[_Target]) -> str | None:
    for segment in SEGMENT_SPLIT.split(command):
        for target in targets:
            what = target.matched(segment)
            if what and not _is_cerberus(segment):
                return f"{target.pointer} (matched: {what})"
    return None


class _Unreadable(Exception):
    """An event whose shape the hook cannot check (Spec v1.7)."""


def _text(tool_input: dict, key: str) -> str | None:
    value = tool_input.get(key)
    if value is not None and not isinstance(value, str):
        raise _Unreadable(f"{key} is not a string")
    return value


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}}


def decide(event: dict) -> dict | None:
    """The hook's answer for one event, or None to answer nothing."""
    targets, protected = _load()
    name = event.get("hook_event_name")
    tool = event.get("tool_name")
    tool_input = event.get("tool_input")
    if tool_input is None:
        tool_input = {}
    if not isinstance(tool_input, dict):
        raise _Unreadable("tool_input is not an object")
    if name == "PreToolUse" and not isinstance(tool, str):
        raise _Unreadable("tool_name is missing or not a string")
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None

    if name == "PreToolUse" and tool == "Bash":
        command = _text(tool_input, "command") or ""
        named = _names_protected_path(command, protected)
        if named is not None:
            return _deny(f"{_CREDENTIAL}; this command names it ({named})")
        reason = _bash_denial(command, targets)
        return _deny(reason) if reason else None

    if name == "PreToolUse" and tool in _FILE_TOOLS:
        raw = _text(tool_input, "file_path") or _text(tool_input, "notebook_path")
        if isinstance(raw, str) and raw:
            path = _event_path(raw, cwd)
            if any(_within(path, p) for p in _resolved(protected)):
                return _deny(_CREDENTIAL)
        return None

    if name == "PreToolUse" and tool == "Grep":
        raw = _text(tool_input, "path") or cwd
        if not raw:
            raise _Unreadable("no search path and no working directory")
        search = _event_path(raw, cwd)
        if any(_within(search, p) or _within(p, search) for p in _resolved(protected)):
            return _deny(_CREDENTIAL + "; this search would read it — search a narrower path")
        return None

    if name == "PostToolUseFailure" and tool == "Bash":
        error = str(event.get("error", ""))
        if _AUTH_FAILURE.search(error):
            for target in targets:
                if any(m in error for m in (*target.hosts, *target.hook_match)):
                    return {"hookSpecificOutput": {"hookEventName": "PostToolUseFailure",
                                                   "additionalContext": target.pointer}}
    return None


_SERVED = _FILE_TOOLS | {"Bash", "Grep"}


def _unchecked(event: dict, exc: Exception) -> dict | None:
    """An event the hook could not check: a pre-tool event for a tool it serves, or whose tool it
    cannot read, is denied; anything else gets no answer (Spec v1.7)."""
    tool = event.get("tool_name")
    if event.get("hook_event_name") != "PreToolUse":
        return None
    if isinstance(tool, str) and tool not in _SERVED:
        return None
    return _deny(f"cerberus could not check this tool call ({type(exc).__name__}), so it is refused. "
                 "If it recurs, run `cerberus doctor` and report the class above")


# agy's tool names -> the Claude Code tool whose decisions they take (Spec v1.9): the names agy 1.6.2 emits
# (`run_command`, `read_file`, `write_file`, `edit_file`), the ones its reference and older builds use, and
# `grep_search` where a runner exposes it.
AGY_TOOLS = {
    "run_command": "Bash",
    "read_file": "Read", "view_file": "Read",
    "write_file": "Write", "write_to_file": "Write",
    "edit_file": "Edit", "replace_file_content": "Edit", "multi_replace_file_content": "Edit",
    "grep_search": "Grep",
}
_AGY_FILE_KEYS = ("Path", "TargetFile", "AbsolutePath")
_AGY_SEARCH_KEYS = ("SearchPath", "Path")


def _agy_strings(args: dict, keys: tuple[str, ...]) -> list[str]:
    """Every non-empty path the event carries under ``keys``; a non-string one is unreadable."""
    found = []
    for key in keys:
        value = args.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise _Unreadable(f"{key} is not a string")
        if value:
            found.append(value)
    return found


def _agy_events(event: dict) -> list[dict]:
    """The Claude Code-shaped events an agy event stands for: one per path it carries (Spec v1.9: each is
    checked), one for a command, none for a tool or event the mode does not serve."""
    if event.get("hookEventName") != "PreToolUse":
        return []
    call = event.get("toolCall")
    if not isinstance(call, dict):
        raise _Unreadable("toolCall is not an object")
    name = call.get("name")
    if not isinstance(name, str):
        raise _Unreadable("toolCall.name is missing or not a string")
    tool = AGY_TOOLS.get(name)
    if tool is None:
        return []
    args = call.get("args")
    if not isinstance(args, dict):  # absent or null is not an object either (Spec v1.9)
        raise _Unreadable("toolCall.args is not an object")
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    base = {"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": cwd}
    if tool == "Bash":
        command = args.get("CommandLine")
        if command is not None and not isinstance(command, str):
            raise _Unreadable("CommandLine is not a string")
        return [{**base, "tool_input": {"command": command or ""}}]
    if tool == "Grep":
        paths = _agy_strings(args, _AGY_SEARCH_KEYS)
        if any(not (config.expand(p) or Path(p)).is_absolute() for p in paths) and not cwd:
            raise _Unreadable("a relative path and no working directory")
        paths = paths or ([cwd] if cwd else [])
        if not paths:
            raise _Unreadable("no search path and no working directory")
        return [{**base, "tool_input": {"path": p}} for p in paths]
    paths = _agy_strings(args, _AGY_FILE_KEYS)
    if any(not (config.expand(p) or Path(p)).is_absolute() for p in paths) and not cwd:
        raise _Unreadable("a relative path and no working directory")
    return [{**base, "tool_input": {"file_path": p}} for p in paths]


def _agy_answer(claude_answer: dict | None) -> dict:
    if claude_answer is None:
        return {}
    reason = claude_answer["hookSpecificOutput"]["permissionDecisionReason"]
    return {"decision": "deny", "reason": reason}


def decide_antigravity(event: dict) -> dict:
    """The Antigravity mode's answer for one agy event: a deny, or ``{}`` (Spec v1.9)."""
    for each in _agy_events(event):
        answer = decide(each)
        if answer is not None:
            return _agy_answer(answer)
    return {}


def _unchecked_antigravity(event: dict, exc: Exception) -> dict:
    """An agy event the hook could not check: denied on a pre-tool event for a served tool, or whose tool
    name it cannot read; ``{}`` otherwise (Spec v1.9)."""
    if event.get("hookEventName") != "PreToolUse":
        return {}
    call = event.get("toolCall")
    name = call.get("name") if isinstance(call, dict) else None
    if isinstance(name, str) and name not in AGY_TOOLS:
        return {}
    return _agy_answer(_deny(f"cerberus could not check this tool call ({type(exc).__name__}), so it is "
                             "refused. If it recurs, run `cerberus doctor` and report the class above"))


def main(stdin=None, harness: str = "claude-code") -> int:
    stream = stdin or sys.stdin
    agy = harness == "antigravity"
    try:
        event = json.load(stream)
    except Exception:  # noqa: BLE001 — not JSON, too deep, unreadable: no tool to answer for
        if agy:
            print("{}")
        return 0
    answer = None
    if isinstance(event, dict):
        try:
            answer = decide_antigravity(event) if agy else decide(event)
        except Exception as exc:  # noqa: BLE001 — Spec v1.7: never a traceback, fail closed on a served tool
            answer = _unchecked_antigravity(event, exc) if agy else _unchecked(event, exc)
    elif agy:
        answer = {}
    if answer is not None:
        print(json.dumps(answer))
    return 0
