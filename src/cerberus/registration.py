"""Whether the Claude Code hook is registered for every event and tool it serves (Spec v1.3, PR13), and,
where agy is in use, whether its user hooks file registers the Antigravity mode (Spec v1.9).

Reads the two settings scopes that apply to every session of the user: the user settings
(``settings.json`` in ``$CLAUDE_CONFIG_DIR``, ``~/.claude`` when unset) and the managed settings file.
Project, local and plugin settings are not read (a stated residual). Matcher rules follow the Claude
Code hooks reference (https://code.claude.com/docs/en/hooks, read 2026-11-19).
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

from cerberus.hook import SEGMENT_SPLIT, program_words

REQUIRED = (
    ("PreToolUse", "Bash"),
    ("PreToolUse", "Read"),
    ("PreToolUse", "Edit"),
    ("PreToolUse", "Write"),
    ("PreToolUse", "NotebookEdit"),
    ("PreToolUse", "Grep"),
    ("PostToolUseFailure", "Bash"),
)
MANAGED_SETTINGS = (
    Path("/etc/claude-code/managed-settings.json"),
    Path("/Library/Application Support/ClaudeCode/managed-settings.json"),
)
_EXACT_LIST = re.compile(r"^[A-Za-z0-9_\-, |]+$")


def user_settings() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or str(Path.home() / ".claude")
    return Path(base).expanduser() / "settings.json"


def _read(path: Path) -> tuple[dict | None, str | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        return None, f"{path}: unreadable ({type(exc).__name__})"
    return (data, None) if isinstance(data, dict) else (None, f"{path}: not a JSON object")


def matcher_selects(matcher: object, tool: str) -> bool:
    if matcher is None or matcher == "" or matcher == "*":
        return True
    if not isinstance(matcher, str):
        return False
    if _EXACT_LIST.match(matcher):
        return tool in {m.strip() for m in re.split(r"[|,]", matcher) if m.strip()}
    try:
        return re.search(matcher, tool) is not None
    except re.error:
        return False


def runs_hook(command: object, harness: str = "claude-code") -> bool:
    """True when a segment of ``command`` runs ``cerberus hook <harness>`` (Spec v1.4, v1.9)."""
    if not isinstance(command, str):
        return False
    for segment in SEGMENT_SPLIT.split(command):
        words = program_words(segment)
        if words[:1] and Path(words[0]).name == "cerberus" and words[1:] == ["hook", harness]:
            if _executable(words[0]):
                return True
    return False


def _executable(program: str) -> bool:
    """The named program exists and is executable: a guarded registration whose binary is gone runs
    `exit 0`, so the hook never runs (Spec v1.4)."""
    if "/" in program:
        path = Path(os.path.expandvars(program)).expanduser()
        return path.is_file() and os.access(path, os.X_OK)
    return shutil.which(program) is not None


def _registered(settings: dict) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return found
    for event, tool in REQUIRED:
        groups = hooks.get(event)
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict) or not matcher_selects(group.get("matcher"), tool):
                continue
            entries = group.get("hooks")
            if isinstance(entries, list) and any(
                isinstance(h, dict) and h.get("type", "command") == "command" and runs_hook(h.get("command"))
                for h in entries
            ):
                found.add((event, tool))
    return found


def report() -> dict[str, object]:
    problems: list[str] = []
    user, err = _read(user_settings())
    if err:
        problems.append(err)
    managed: dict | None = None
    for path in MANAGED_SETTINGS:
        managed, err = _read(path)
        if err:
            problems.append(err)
        if managed is not None:
            break

    from_managed = _registered(managed) if managed else set()
    from_user = _registered(user) if user else set()
    managed_only = bool(managed and managed.get("allowManagedHooksOnly") is True)
    if managed_only and from_user - from_managed:
        problems.append("managed settings allow only managed hooks; the user-settings registration does not run")
        from_user = set()
    for scope, data in (("user", user), ("managed", managed)):
        if data and data.get("disableAllHooks") is True:
            problems.append(f"{scope} settings set disableAllHooks")

    registered = from_user | from_managed
    pairs = {f"{event}:{tool}": (event, tool) in registered for event, tool in REQUIRED}
    missing = [k for k, ok in pairs.items() if not ok]
    if missing:
        problems.append("not registered for " + ", ".join(missing))
    return {"ok": not problems, "registered": pairs, "problems": problems}


# ---- Antigravity (Spec v1.9) -------------------------------------------------------------------------------
# The names agy 1.6.2 emits for the tools the Antigravity mode serves; the hook also serves their aliases,
# which doctor does not require.
AGY_REQUIRED = ("run_command", "read_file", "write_file", "edit_file")


def agy_config_dir() -> Path:
    return Path.home() / ".gemini" / "config"


def agy_in_use() -> bool:
    """agy is in use when it is on PATH or its configuration directory exists (Spec v1.9)."""
    if shutil.which("agy") is not None:
        return True
    try:
        return agy_config_dir().is_dir()
    except (RuntimeError, KeyError):
        return False  # no home directory: no configuration directory to find
    except OSError:
        return True  # it exists but cannot be inspected: report it, unreadable (Python 3.12 raises EACCES)


def agy_matcher_selects(matcher: object, tool: str) -> bool:
    """agy's matcher: a regular expression read as a full match; `*` and "" match every tool; an omitted,
    non-string or uncompilable one selects nothing (Spec v1.9)."""
    if not isinstance(matcher, str):
        return False
    if matcher in ("", "*"):
        return True
    try:
        return re.fullmatch(matcher, tool) is not None
    except re.error:
        return False


def _agy_registered(hooks: dict) -> set[str]:
    found: set[str] = set()
    for spec in hooks.values():
        if not isinstance(spec, dict):
            continue
        enabled = spec.get("enabled", True)
        if enabled is not True:  # `false` disables; a non-boolean skips the hook (Spec v1.9)
            continue
        groups = spec.get("PreToolUse")
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            entries = group.get("hooks")
            if not isinstance(entries, list) or not any(
                isinstance(h, dict) and h.get("type", "command") == "command"
                and runs_hook(h.get("command"), "antigravity")
                for h in entries
            ):
                continue
            found.update(t for t in AGY_REQUIRED if agy_matcher_selects(group.get("matcher"), t))
    return found


def agy_report() -> dict[str, object] | None:
    """The Antigravity registration, or None when agy is not in use (Spec v1.9)."""
    if not agy_in_use():
        return None
    problems: list[str] = []
    try:
        path = agy_config_dir() / "hooks.json"
    except (RuntimeError, KeyError):
        problems.append("no home directory, so agy's hooks file (~/.gemini/config/hooks.json) cannot be located")
        return {"ok": False, "registered": dict.fromkeys(AGY_REQUIRED, False), "problems": problems}
    hooks, err = _read(path)
    if err:
        problems.append(err)
    elif hooks is None:
        problems.append(f"{path}: missing")
    found = _agy_registered(hooks) if hooks else set()
    registered = {tool: tool in found for tool in AGY_REQUIRED}
    missing = [t for t, ok in registered.items() if not ok]
    if missing and not problems:
        problems.append("not registered for " + ", ".join(missing))
    return {"ok": not problems, "registered": registered, "problems": problems}
