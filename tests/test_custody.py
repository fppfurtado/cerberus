"""SP-T2: connection declarations and credential custody."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from cerberus import cli, config, custody, registration
from cerberus.refusal import Refusal
from cerberus.session import open_connection
from conftest import Cluster

SECRET = "synthetic-test-only"


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An isolated HOME and XDG config directory; nothing from the developer's own."""
    home = tmp_path / "home"
    (home / ".config" / "cerberus").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.setattr(registration, "MANAGED_SETTINGS", (tmp_path / "managed-settings.json",))
    # The developer's own agy would make doctor read agy's hooks (Spec v1.9): keep it off PATH, and keep the
    # cerberus that doctor resolves reachable from a directory of its own, since agy and cerberus may share one.
    found = shutil.which("cerberus")
    path = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and not (Path(d) / "agy").exists()]
    if found:
        own = tmp_path / "cerberus-bin"
        own.mkdir()
        (own / "cerberus").symlink_to(Path(found).resolve())  # a relative PATH entry would dangle
        path.insert(0, str(own))
    monkeypatch.setenv("PATH", os.pathsep.join(path))
    return home


def register_hook(home: Path) -> None:
    """The deployment's registration, as the dotfiles settings template writes it."""
    command = {"type": "command", "command": "cerberus hook claude-code"}
    settings = {"hooks": {
        "PreToolUse": [{"matcher": "Bash|Read|Edit|Write|NotebookEdit|Grep", "hooks": [command]}],
        "PostToolUseFailure": [{"matcher": "Bash", "hooks": [command]}],
    }}
    (home / ".claude").mkdir(exist_ok=True)
    (home / ".claude" / "settings.json").write_text(json.dumps(settings))


def write_connections(home: Path, body: str) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(body)


def write_secret_file(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(line + "\n" for line in lines))
    path.chmod(0o600)


def declare_primary(home: Path, cluster: Cluster, passfile: Path | None = None) -> None:
    extra = f'passfile = "{passfile}"\n' if passfile else ""
    write_connections(
        home,
        f"""
[connection.synth]
host = "{cluster.primary.host}"
port = {cluster.primary.port}
dbname = "{cluster.primary.dbname}"
user = "{cluster.primary.user}"
class = "client-requested"
{extra}""",
    )


def pass_line(cluster: Cluster, password: str = SECRET, host: str | None = None) -> str:
    p = cluster.primary
    return f"{host or p.host}:{p.port}:{p.dbname}:{p.user}:{password}"


# --- declarations come from the private file only -------------------------------------------------


def test_declaration_fields_are_read_from_the_private_file(home: Path) -> None:
    write_connections(
        home,
        """
[connection.full]
host = "db.example.invalid"
port = 6543
dbname = "inventory"
user = "reader"
class = "server-enforced"
timeout_ms = 1500
client_encoding = "LATIN1"
search_path = ["app", "public"]

[connection.minimal]
host = "db.example.invalid"
port = 5432
dbname = "inventory"
user = "reader"
class = "writable"
""",
    )
    full = config.load("full")
    assert (full.host, full.port, full.dbname, full.user) == ("db.example.invalid", 6543, "inventory", "reader")
    assert (full.cls, full.timeout_ms, full.client_encoding) == ("server-enforced", 1500, "LATIN1")
    assert full.search_path == ("app", "public")
    assert full.passfile == home / ".config" / "cerberus" / "pgpass"

    minimal = config.load("minimal")
    assert (minimal.timeout_ms, minimal.client_encoding, minimal.search_path) == (30000, "UTF8", None)


def test_a_connections_file_in_the_current_repository_is_not_read(
    home: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / "cerberus").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    planted = '[connection.planted]\nhost="h"\nport=1\ndbname="d"\nuser="u"\nclass="writable"\n'
    (repo / "connections.toml").write_text(planted)
    (repo / "cerberus" / "connections.toml").write_text(planted)
    monkeypatch.chdir(repo)

    with pytest.raises(Refusal) as missing:
        config.load("planted")
    assert missing.value.rule == "config.missing"

    write_connections(home, "")
    with pytest.raises(Refusal) as unknown:
        config.load("planted")
    assert unknown.value.rule == "config.unknown-connection"


def test_an_invalid_class_is_refused(home: Path) -> None:
    write_connections(
        home, '[connection.x]\nhost="h"\nport=1\ndbname="d"\nuser="u"\nclass="read-only"\n'
    )
    with pytest.raises(Refusal) as refused:
        config.load("x")
    assert refused.value.rule == "config.invalid"


# --- the password file may not live inside a working tree -----------------------------------------


@pytest.mark.parametrize("via_symlink", [False, True])
def test_a_password_file_inside_a_working_tree_is_refused(
    home: Path, tmp_path: Path, cluster: Cluster, via_symlink: bool
) -> None:
    repo = tmp_path / "work-repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    inside = repo / "secrets" / "pgpass"
    write_secret_file(inside, [pass_line(cluster)])
    passfile = inside
    if via_symlink:
        passfile = home / "linked-pgpass"
        passfile.symlink_to(inside)
    declare_primary(home, cluster, passfile)

    with pytest.raises(Refusal) as refused:
        open_connection(config.load("synth"))
    assert refused.value.rule == "custody.passfile-in-working-tree"
    assert "working tree" in refused.value.detail
    assert str(repo) not in refused.value.detail
    assert str(passfile) not in refused.value.detail


# --- only the custody file is a credential source -------------------------------------------------


def test_pgpass_pgpassword_and_pgpassfile_are_not_read(
    home: Path, tmp_path: Path, cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_secret_file(home / ".pgpass", [pass_line(cluster)])
    elsewhere = tmp_path / "elsewhere-pgpass"
    write_secret_file(elsewhere, [pass_line(cluster)])
    monkeypatch.setenv("PGPASSWORD", SECRET)
    monkeypatch.setenv("PGPASSFILE", str(elsewhere))
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [])  # custody holds no entry
    declare_primary(home, cluster)

    with pytest.raises(Refusal) as refused:
        open_connection(config.load("synth"))
    assert refused.value.rule == "connection.failed"
    assert SECRET not in refused.value.detail


def test_the_custody_file_is_the_credential_source(home: Path, cluster: Cluster) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    with open_connection(config.load("synth")) as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1


# --- doctor ---------------------------------------------------------------------------------------


def run_doctor(capsys: pytest.CaptureFixture[str]) -> tuple[int, dict, str]:
    code = cli.main(["doctor"])
    out = capsys.readouterr().out
    return code, json.loads(out), out


def test_doctor_reports_pgpass_leftovers_and_shared_passwords_without_secrets(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    write_secret_file(
        home / ".pgpass",
        [
            pass_line(cluster),  # the declared connection is still here
            pass_line(cluster, host="other.example.invalid"),  # same password, another host
            pass_line(cluster, password="unrelated-password", host="third.example.invalid"),
        ],
    )
    declare_primary(home, cluster)

    code, report, raw = run_doctor(capsys)
    assert code == 1
    assert report["clean"] is False
    assert report["connections_in_pgpass"] == ["synth"]
    assert set(report["pgpass_hosts_sharing_custody_password"]) == {
        cluster.primary.host, "other.example.invalid",
    }
    assert "third.example.invalid" not in raw
    assert SECRET not in raw
    assert "unrelated-password" not in raw


def test_doctor_is_clean_when_custody_holds(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    register_hook(home)
    code, report, raw = run_doctor(capsys)
    assert code == 0, raw
    assert report["clean"] is True
    assert report["passfiles"] == [
        {"connection": "synth", "location": str(home / ".config" / "cerberus" / "pgpass"),
         "mode": "0600", "ok": True},
    ]
    assert SECRET not in raw


def test_doctor_flags_a_password_file_readable_by_others(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    custody_file = home / ".config" / "cerberus" / "pgpass"
    write_secret_file(custody_file, [pass_line(cluster)])
    os.chmod(custody_file, 0o644)
    declare_primary(home, cluster)
    code, report, _ = run_doctor(capsys)
    assert code == 1
    assert report["passfiles"][0]["ok"] is False


def test_password_file_parsing_handles_escapes(tmp_path: Path) -> None:
    f = tmp_path / "p"
    write_secret_file(f, [r"h\:x:5432:*:u:pa\:ss\\word", "# comment", ""])
    [entry] = custody.read_passfile(f)
    assert (entry.host, entry.dbname, entry.password) == ("h:x", "*", "pa:ss\\word")


def test_doctor_reports_other_holders_and_flags_one_in_a_working_tree_or_open_to_others(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    safe = home / "tools" / "wrapper.env"
    write_secret_file(safe, ["PW=x"])
    loose = home / "tools" / "loose.env"
    write_secret_file(loose, ["PW=x"])
    os.chmod(loose, 0o644)
    tree = tmp_path / "repo"
    (tree / ".git").mkdir(parents=True)
    write_secret_file(tree / ".env", ["PW=x"])
    declare_primary(home, cluster)
    path = home / ".config" / "cerberus" / "connections.toml"
    path.write_text(path.read_text().replace(
        "[connection.synth]", f'[connection.synth]\ndeny_paths = ["{safe}", "{loose}", "{tree / ".env"}"]', 1))
    register_hook(home)
    code, report, raw = run_doctor(capsys)
    assert code == 1, raw
    by_location = {h["location"]: h for h in report["other_holders"]}
    assert by_location[str(safe)]["ok"] is True
    assert by_location[str(loose)]["problems"] == ["readable by group or others"]
    assert by_location[str(tree / ".env")]["problems"] == ["inside a git working tree"]
    assert SECRET not in raw


def test_doctor_is_not_clean_while_the_hook_is_unregistered(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    code, report, _ = run_doctor(capsys)
    assert code == 1
    assert report["hook"]["ok"] is False


def test_a_relative_passfile_makes_the_declaration_invalid(home: Path) -> None:
    write_connections(home, """
[connection.x]
host = "h.example.invalid"
port = 5432
dbname = "d"
user = "u"
class = "client-requested"
passfile = "pgpass"
""")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and "passfile" in exc.value.detail


def test_doctor_is_not_clean_when_a_declared_holder_is_missing(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    path = home / ".config" / "cerberus" / "connections.toml"
    typo = home / "tools" / "wrapper-typo.env"
    path.write_text(path.read_text().replace(
        "[connection.synth]", f'[connection.synth]\ndeny_paths = ["{typo}"]', 1))
    register_hook(home)
    code, report, _ = run_doctor(capsys)
    assert code == 1
    assert report["other_holders"][0]["exists"] is False
    assert report["other_holders"][0]["problems"][0].startswith("missing")


# --- Spec v1.7: unknown keys and SQL_ASCII are invalid; doctor reports hook_match naming a holder ---

BASE = """
[connection.x]
host = "h.example.invalid"
port = 5432
dbname = "d"
user = "u"
class = "server-enforced"
"""


@pytest.mark.parametrize(
    ("body", "named"),
    [
        (BASE + 'hook_mach = ["x"]\n', "hook_mach"),
        (BASE + '[connection.x.policy]\ndeny_relation = ["s.t"]\n', "deny_relation"),
        (BASE + '[connection.x.policy.column]\n"s.t" = ["a"]\n', "column"),
        (BASE + '[conection.y]\nhost = "h"\n', "conection"),
    ],
    ids=["connection-key", "policy-key", "policy-columns-table", "top-level-table"],
)
def test_an_unknown_key_makes_the_declaration_invalid_and_is_named(home: Path, body: str, named: str) -> None:
    write_connections(home, body)
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and repr(named) in exc.value.detail


def test_every_known_key_is_accepted(home: Path) -> None:
    write_connections(home, BASE + """timeout_ms = 1000
client_encoding = "LATIN1"
search_path = ["app"]
passfile = "~/p"
hook_match = ["w "]
deny_paths = ["~/h"]
[connection.x.policy]
allow_functions = ["s.f"]
deny_relations = ["s.r"]
[connection.x.policy.columns]
"s.t" = ["a"]
""")
    assert config.load("x").columns == {"s.t": frozenset({"a"})}


@pytest.mark.parametrize("encoding", ["SQL_ASCII", "sql_ascii", "SQL-ASCII", "SqlAscii", "auto", "AUTO"])
def test_sql_ascii_is_refused_as_a_client_encoding(home: Path, encoding: str) -> None:
    write_connections(home, BASE + f'client_encoding = "{encoding}"\n')
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and "SQL_ASCII or auto" in exc.value.detail


@pytest.mark.parametrize(
    "body",
    ['[[connection.x]]\nhost = "h"\n', 'connection.x = 5\n', '[connection]\nx = 1\n'],
    ids=["array-of-tables", "integer", "scalar-in-connection"],
)
def test_a_connection_that_is_not_a_table_is_invalid(home: Path, body: str) -> None:
    write_connections(home, body)
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid"


def test_a_connections_file_not_in_utf8_is_invalid(home: Path) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_bytes(BASE.encode() + b"# caf\xe9\n")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and "UTF-8" in exc.value.detail


def test_doctor_reports_a_hook_match_string_that_names_a_protected_path_and_stays_clean(
    home: Path, cluster: Cluster, capsys: pytest.CaptureFixture[str]
) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    holder_dir = home / ".config" / "vendor-scripts"
    write_secret_file(holder_dir / "network.env", ["PW=x"])
    os.chmod(holder_dir, 0o700)
    cred = home / ".config" / "tool" / "tool.cred"
    write_secret_file(cred, ["x"])
    declare_primary(home, cluster)
    path = home / ".config" / "cerberus" / "connections.toml"
    path.write_text(path.read_text().replace("[connection.synth]", (
        '[connection.synth]\nhook_match = ["run-vendor-scripts ", "network.env", "tool.cred", '
        f'".config/vendor-scripts", "unrelated-name", "env", "ork.env", "pass"]\n'
        f'deny_paths = ["{holder_dir}", "{cred}"]'), 1))
    register_hook(home)
    code, report, raw = run_doctor(capsys)
    assert code == 0 and report["clean"] is True, raw
    flagged = {(f["string"], f["path"]) for f in report["hook_match_naming_protected_paths"]}
    assert flagged == {("network.env", str(holder_dir / "network.env")), ("tool.cred", str(cred))}


# --- Spec v1.8: a file that cannot be read, and no home to find the configuration in -----------------


def _no_home(monkeypatch: pytest.MonkeyPatch) -> None:
    """No ``HOME`` and no passwd entry: the process cannot determine a home directory."""
    import pwd

    def no_entry(uid: int):
        raise KeyError(uid)

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(pwd, "getpwuid", no_entry)


@pytest.mark.parametrize("command", ["connections", "doctor"])
@pytest.mark.parametrize("broken", ["a directory", "no read permission"])
def test_a_connections_file_that_cannot_be_read_is_invalid_naming_the_cause(
    home: Path, capsys: pytest.CaptureFixture[str], broken: str, command: str
) -> None:
    path = home / ".config" / "cerberus" / "connections.toml"
    if broken == "a directory":
        path.mkdir()
        cause = "IsADirectoryError"
    else:
        if os.geteuid() == 0:
            pytest.skip("root reads a file with no permission bits")
        path.write_text(BASE)
        path.chmod(0)
        cause = "PermissionError"
    assert cli.main([command]) == cli.EXIT_REFUSED
    refusal = json.loads(capsys.readouterr().out)
    assert refusal["rule"] == "config.invalid" and cause in refusal["detail"]


def test_with_no_configuration_directory_the_file_is_missing_saying_why(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_home(monkeypatch)
    monkeypatch.delenv("XDG_CONFIG_HOME")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.missing" and "home directory" in exc.value.detail


def test_with_no_home_a_tilde_path_is_invalid_and_an_absolute_one_is_read(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_connections(home, BASE.replace('class = "server-enforced"',
                                         'class = "server-enforced"\ndeny_paths = ["~/tools/x.env"]'))
    _no_home(monkeypatch)
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and "'~/tools/x.env'" in exc.value.detail
    write_connections(home, BASE.replace('class = "server-enforced"',
                                         f'class = "server-enforced"\ndeny_paths = ["{home}/tools/x.env"]'))
    (conn,) = config.load_all().values()
    assert conn.deny_paths == (home / "tools" / "x.env",)
    assert conn.passfile == home / ".config" / "cerberus" / "pgpass"


def test_a_configuration_directory_that_is_a_file_holds_no_connections_file(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = home / ".config" / "cerberus"
    cfg.rmdir()
    cfg.write_text("")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.missing"


def test_with_no_home_a_tilde_xdg_config_home_is_named_as_the_cause(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_home(monkeypatch)
    monkeypatch.setenv("XDG_CONFIG_HOME", "~/cfg")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.missing" and "XDG_CONFIG_HOME starts with a ~" in exc.value.detail


def register_agy_hook(home: Path) -> None:
    """The Antigravity registration (Spec v1.9), as the dotfiles hooks template writes it."""
    hooks = {"cerberus": {"PreToolUse": [{"matcher": "*", "hooks": [
        {"type": "command", "command": "cerberus hook antigravity", "timeout": 10}]}]}}
    (home / ".gemini" / "config").mkdir(parents=True, exist_ok=True)
    (home / ".gemini" / "config" / "hooks.json").write_text(json.dumps(hooks))


def test_doctor_without_agy_has_no_antigravity_key(home: Path, cluster: Cluster, capsys) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    register_hook(home)
    code, report, raw = run_doctor(capsys)
    assert code == 0 and report["clean"] is True, raw
    assert "antigravity_hook" not in report


def test_doctor_with_agy_in_use_and_no_registration_is_not_clean(home: Path, cluster: Cluster, capsys) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    register_hook(home)
    (home / ".gemini" / "config").mkdir(parents=True)
    code, report, raw = run_doctor(capsys)
    assert code != 0 and report["clean"] is False, raw
    assert report["antigravity_hook"]["ok"] is False


def test_doctor_with_agy_registered_is_clean(home: Path, cluster: Cluster, capsys) -> None:
    write_secret_file(home / ".config" / "cerberus" / "pgpass", [pass_line(cluster)])
    declare_primary(home, cluster)
    register_hook(home)
    register_agy_hook(home)
    code, report, raw = run_doctor(capsys)
    assert code == 0 and report["clean"] is True, raw
    assert report["antigravity_hook"] == {
        "ok": True, "registered": dict.fromkeys(registration.AGY_REQUIRED, True), "problems": []}
