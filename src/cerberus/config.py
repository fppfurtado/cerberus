"""Connection declarations, read only from the private configuration directory.

The connections file lives at ``$XDG_CONFIG_HOME/cerberus/connections.toml`` (``~/.config`` when
``XDG_CONFIG_HOME`` is unset). Nothing is read from the current directory or any repository.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from cerberus.refusal import Refusal

CLASSES = ("server-enforced", "client-requested", "writable")
DEFAULT_TIMEOUT_MS = 30000
DEFAULT_ENCODING = "UTF8"
# The keys a declaration may hold (Spec v1.7): any other key is a typo the policy would silently lose.
TOP_KEYS = frozenset({"connection"})
CONNECTION_KEYS = frozenset({"host", "port", "dbname", "user", "class", "timeout_ms", "client_encoding",
                             "search_path", "passfile", "hook_match", "deny_paths", "policy"})
POLICY_KEYS = frozenset({"allow_functions", "deny_relations", "columns"})


def _unknown(keys, known: frozenset[str], where: str) -> None:
    extra = sorted(str(k) for k in keys if k not in known)
    if extra:
        raise Refusal("config.invalid", f"{where}: unknown key {extra[0]!r} "
                      f"(known: {', '.join(sorted(known))})")


def _is_sql_ascii(encoding: str) -> bool:
    """PostgreSQL reads an encoding name ignoring case and punctuation (``sql_ascii``, ``SQL-ASCII``)."""
    return "".join(ch for ch in encoding.lower() if ch.isalnum()) == "sqlascii"


def home() -> Path | None:
    """The home directory, or None when this process cannot determine one (no ``HOME`` and no passwd
    entry, Spec v1.8)."""
    try:
        return Path.home()
    except (RuntimeError, KeyError):
        return None


def expand(path: str | Path) -> Path | None:
    """``path`` with a leading ``~`` expanded, or None when it needs a home this process cannot determine."""
    try:
        return Path(path).expanduser()
    except (RuntimeError, KeyError):
        return None


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = xdg or (str(h / ".config") if (h := home()) else None)
    path = expand(base) if base else None
    if path is None:
        why = ("XDG_CONFIG_HOME starts with a ~ whose home directory cannot be determined" if xdg else
               "XDG_CONFIG_HOME is unset or empty and the home directory cannot be determined")
        raise Refusal("config.missing", f"no configuration directory: {why}")
    return path / "cerberus"


def connections_file() -> Path:
    return config_dir() / "connections.toml"


def default_passfile() -> Path:
    return config_dir() / "pgpass"


def is_anchored(path: str) -> bool:
    """A ``deny_paths`` entry must not depend on a working directory: absolute, or under ``~``."""
    return path.startswith("/") or path == "~" or path.startswith("~/")


@dataclass(frozen=True)
class Connection:
    name: str
    host: str
    port: int
    dbname: str
    user: str
    cls: str
    timeout_ms: int
    client_encoding: str
    search_path: tuple[str, ...] | None
    passfile: Path
    allow_functions: frozenset[str] = frozenset()
    deny_relations: frozenset[str] = frozenset()
    columns: dict[str, frozenset[str]] = field(default_factory=dict)
    hook_match: tuple[str, ...] = ()
    deny_paths: tuple[Path, ...] = ()


def _load_raw() -> dict:
    path = connections_file()
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except (FileNotFoundError, NotADirectoryError):  # no file there: a path component is not a directory
        raise Refusal(
            "config.missing",
            "no connections file in the private configuration directory "
            "($XDG_CONFIG_HOME/cerberus/connections.toml)",
        ) from None
    except tomllib.TOMLDecodeError as exc:
        raise Refusal("config.invalid", f"the connections file is not valid TOML: {exc}") from None
    except UnicodeDecodeError:
        raise Refusal("config.invalid", "the connections file is not UTF-8 text") from None
    except OSError as exc:  # a directory, no permission, an I/O error (Spec v1.8)
        raise Refusal("config.invalid", f"the connections file cannot be read ({type(exc).__name__}"
                      + (f": {exc.strerror}" if exc.strerror else "") + ")") from None


def _parse(name: str, raw: dict) -> Connection:
    def need(key: str, kind: type):
        value = raw.get(key)
        if not isinstance(value, kind) or isinstance(value, bool):
            raise Refusal("config.invalid", f"connection {name!r}: '{key}' must be a {kind.__name__}")
        return value

    if not isinstance(raw, dict):
        raise Refusal("config.invalid", f"connection {name!r} must be one [connection.{name}] table")
    _unknown(raw, CONNECTION_KEYS, f"connection {name!r}")
    cls = need("class", str)
    if cls not in CLASSES:
        raise Refusal(
            "config.invalid", f"connection {name!r}: 'class' must be one of {', '.join(CLASSES)}"
        )
    timeout_ms = raw.get("timeout_ms", DEFAULT_TIMEOUT_MS)
    if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) or timeout_ms <= 0:
        raise Refusal("config.invalid", f"connection {name!r}: 'timeout_ms' must be a positive integer")
    encoding = raw.get("client_encoding", DEFAULT_ENCODING)
    if not isinstance(encoding, str):
        raise Refusal("config.invalid", f"connection {name!r}: 'client_encoding' must be a str")
    if _is_sql_ascii(encoding) or encoding.strip().lower() == "auto":
        raise Refusal(
            "config.invalid",
            f"connection {name!r}: 'client_encoding' may not be SQL_ASCII or auto: cerberus reads every "
            "value and catalog name as text decoded in an encoding the declaration names, whatever the "
            "caller's locale",
        )
    search_path = raw.get("search_path")
    if search_path is not None:
        if not isinstance(search_path, list) or not all(isinstance(s, str) for s in search_path):
            raise Refusal("config.invalid", f"connection {name!r}: 'search_path' must be a list of str")
        search_path = tuple(search_path)
    passfile = raw.get("passfile")
    if passfile is not None and not (isinstance(passfile, str) and is_anchored(passfile)):
        raise Refusal("config.invalid", f"connection {name!r}: 'passfile' must be an absolute path or start with ~")
    hook_match = raw.get("hook_match", [])
    if not isinstance(hook_match, list) or not all(isinstance(m, str) and m for m in hook_match):
        raise Refusal("config.invalid", f"connection {name!r}: 'hook_match' must be a list of str")
    deny_paths = raw.get("deny_paths", [])
    if not isinstance(deny_paths, list) or not all(
        isinstance(d, str) and is_anchored(d) for d in deny_paths
    ):
        raise Refusal(
            "config.invalid",
            f"connection {name!r}: 'deny_paths' must be a list of absolute paths or paths starting with ~",
        )
    policy = raw.get("policy", {})
    if not isinstance(policy, dict):
        raise Refusal("config.invalid", f"connection {name!r}: 'policy' must be a table")
    _unknown(policy, POLICY_KEYS, f"connection {name!r}, [policy]")
    allow = policy.get("allow_functions", [])
    if not isinstance(allow, list) or not all(isinstance(f, str) and "." in f for f in allow):
        raise Refusal(
            "config.invalid",
            f"connection {name!r}: 'policy.allow_functions' must be a list of \"schema.function\"",
        )
    deny = policy.get("deny_relations", [])
    if not isinstance(deny, list) or not all(isinstance(r, str) and "." in r for r in deny):
        raise Refusal(
            "config.invalid",
            f"connection {name!r}: 'policy.deny_relations' must be a list of \"schema.relation\"",
        )
    columns = policy.get("columns", {})
    if not isinstance(columns, dict) or not all(
        "." in table and isinstance(cols, list) and all(isinstance(c, str) for c in cols)
        for table, cols in columns.items()
    ):
        raise Refusal(
            "config.invalid",
            f"connection {name!r}: 'policy.columns' must map \"schema.table\" to a list of columns",
        )
    def located(path: str) -> Path:
        out = expand(path)
        if out is None:
            raise Refusal("config.invalid", f"connection {name!r}: {path!r} starts with ~, and the home "
                          "directory cannot be determined")
        return out

    return Connection(
        name=name,
        host=need("host", str),
        port=need("port", int),
        dbname=need("dbname", str),
        user=need("user", str),
        cls=cls,
        timeout_ms=timeout_ms,
        client_encoding=encoding,
        search_path=search_path,
        passfile=located(passfile) if passfile else default_passfile(),
        allow_functions=frozenset(allow),
        deny_relations=frozenset(deny),
        columns={table: frozenset(cols) for table, cols in columns.items()},
        hook_match=tuple(hook_match),
        deny_paths=tuple(located(d) for d in deny_paths),
    )


def load_raw_connections() -> list[tuple[str, dict]]:
    """Every table a connection could be read from, as parsed TOML, unvalidated (the hook's fallback):
    ``[connection.NAME]``, each table of ``[[connection.NAME]]``, and each table of a ``connection``
    array, named by its index (Spec v1.7: an invalid file still protects every string it shows)."""
    raw = _load_raw().get("connection", {})
    if isinstance(raw, list):
        raw = {f"connection[{i}]": body for i, body in enumerate(raw)}  # each item read as below
    if not isinstance(raw, dict):
        return []
    found: list[tuple[str, dict]] = []

    def take(name: str, value: object, depth: int = 0) -> None:
        if isinstance(value, dict):
            found.append((name, value))
        elif isinstance(value, list) and depth < 32:
            for item in value:
                take(name, item, depth + 1)

    for name, body in raw.items():
        take(str(name), body)
    return found


def load_all() -> dict[str, Connection]:
    document = _load_raw()
    _unknown(document, TOP_KEYS, "the connections file")
    raw = document.get("connection", {})
    if not isinstance(raw, dict):
        raise Refusal("config.invalid", "the connections file must hold [connection.NAME] tables")
    return {name: _parse(name, body) for name, body in raw.items()}


def load(name: str) -> Connection:
    connections = load_all()
    if name not in connections:
        raise Refusal("config.unknown-connection", f"no declared connection named {name!r}")
    return connections[name]
