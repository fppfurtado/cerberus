"""Credential custody: where a connection's password file may live, and the doctor's checks.

cerberus hands the driver an explicit password file and an empty password, so libpq never falls back
to ``~/.pgpass``, ``PGPASSFILE`` or ``PGPASSWORD``; it never prompts.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

from cerberus import registration
from cerberus.config import Connection, default_passfile, load_all
from cerberus.refusal import Refusal


@dataclass(frozen=True)
class PassEntry:
    host: str
    port: str
    dbname: str
    user: str
    password: str

    def matches(self, conn: Connection) -> bool:
        def field(pattern: str, value: str) -> bool:
            return pattern == "*" or pattern == value

        return (
            field(self.host, conn.host)
            and field(self.port, str(conn.port))
            and field(self.dbname, conn.dbname)
            and field(self.user, conn.user)
        )


def _split(line: str) -> list[str]:
    """Split one libpq password-file line on unescaped colons, undoing ``\\:`` and ``\\\\``."""
    fields, current, escaped = [], [], False
    for ch in line:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ":" and len(fields) < 4:
            fields.append("".join(current))
            current = []
        else:
            current.append(ch)
    fields.append("".join(current))
    return fields


def read_passfile(path: Path) -> list[PassEntry]:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    entries = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = _split(line)
        if len(fields) == 5:
            entries.append(PassEntry(*fields))
    return entries


def inside_working_tree(path: Path) -> bool:
    """True when ``path`` (symlinks followed) sits inside a git working tree."""
    resolved = path.expanduser().resolve()
    for parent in [resolved, *resolved.parents]:
        if (parent / ".git").exists():
            return True
    return False


def check_passfile(conn: Connection) -> Path:
    """Return the resolved password file for ``conn``, or refuse where custody does not hold."""
    if inside_working_tree(conn.passfile):
        raise Refusal(
            "custody.passfile-in-working-tree",
            f"connection {conn.name!r}: its password file resolves to a path inside a git working "
            "tree; move it to the private configuration directory",
        )
    return conn.passfile.expanduser().resolve()


def driver_credentials(conn: Connection) -> dict[str, str]:
    """libpq parameters that confine the credential lookup to the custody file."""
    return {"password": "", "passfile": str(check_passfile(conn))}


def user_pgpass() -> Path:
    return Path.home() / ".pgpass"


def _holder(connection: str, path: Path) -> dict[str, object]:
    """A declared other holder of a connection's password (``deny_paths``, Spec v1.3)."""
    entry: dict[str, object] = {"connection": connection, "location": str(path), "exists": path.exists()}
    problems = []
    if not entry["exists"]:
        problems.append("missing: the declaration protects nothing at this path")
    if inside_working_tree(path):
        problems.append("inside a git working tree")
    if path.is_file() and stat.S_IMODE(os.stat(path).st_mode) & 0o077:
        problems.append("readable by group or others")
    entry["ok"] = not problems
    if problems:
        entry["problems"] = problems
    return entry


def _hook_match_naming_protected_paths(connections) -> list[dict[str, str]]:
    """Bare ``hook_match`` names (no ``/``) of a path the hook already protects (Spec v1.7): the last
    component of a protected path or of a file under a protected directory. Reported, not unclean: the
    path rule covers the holder at word boundaries, while a substring denies every command that merely
    mentions the name. A string with a ``/`` is left alone: it can catch a spelling the path rule does
    not see (a path relative to the home directory)."""
    protected = [default_passfile()]
    for conn in connections.values():
        protected.append(conn.passfile)
        protected.extend(conn.deny_paths)
    named: list[tuple[str, Path]] = []
    for path in protected:
        named.append((path.name, path))
        if path.is_dir():
            try:
                named.extend((child.name, child) for child in path.rglob("*") if child.is_file())
            except OSError:
                pass
    found = []
    for conn in connections.values():
        for string in conn.hook_match:
            text = string.strip()
            if not text or "/" in text:
                continue
            hit = next((p for name, p in named if text == name), None)
            if hit is not None:
                found.append({"connection": conn.name, "string": string, "path": str(hit)})
    return found


def doctor() -> dict[str, object]:
    """Custody report. Prints no secret: passwords are compared in memory only."""
    connections = load_all()
    pgpass = read_passfile(user_pgpass())

    passfiles = []
    custody_passwords: set[str] = set()
    for conn in connections.values():
        entry: dict[str, object] = {"connection": conn.name, "location": str(conn.passfile)}
        if inside_working_tree(conn.passfile):
            entry.update(ok=False, problem="inside a git working tree")
        elif not conn.passfile.exists():
            entry.update(ok=False, problem="missing")
        else:
            mode = stat.S_IMODE(os.stat(conn.passfile).st_mode)
            entry["mode"] = f"{mode:04o}"
            entry["ok"] = mode & 0o077 == 0
            if not entry["ok"]:
                entry["problem"] = "readable by group or others"
            custody_passwords.update(
                e.password for e in read_passfile(conn.passfile) if e.matches(conn)
            )
        passfiles.append(entry)

    still_in_pgpass = sorted(
        conn.name for conn in connections.values() if any(e.matches(conn) for e in pgpass)
    )
    sharing = sorted({e.host for e in pgpass if e.password in custody_passwords})
    holders = [_holder(conn.name, path) for conn in connections.values() for path in conn.deny_paths]
    hook = registration.report()
    agy_hook = registration.agy_report()
    clean = (all(p["ok"] for p in passfiles) and all(h["ok"] for h in holders) and not still_in_pgpass
             and not sharing and hook["ok"] and (agy_hook is None or agy_hook["ok"]))
    report = {
        "clean": clean,
        "passfiles": passfiles,
        "connections_in_pgpass": still_in_pgpass,
        "pgpass_hosts_sharing_custody_password": sharing,
        "other_holders": holders,
        "hook": hook,
        "hook_match_naming_protected_paths": _hook_match_naming_protected_paths(connections),
    }
    if agy_hook is not None:
        report["antigravity_hook"] = agy_hook
    return report
