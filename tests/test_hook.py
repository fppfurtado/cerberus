"""SP-T9: `cerberus hook claude-code`, replaying recorded event payloads.

Payload shapes follow the Claude Code hooks reference (https://code.claude.com/docs/en/hooks, read
2026-11-15): PreToolUse carries ``tool_name`` / ``tool_input`` (``command`` for Bash, ``file_path``
for Read/Edit/Write); PostToolUseFailure carries the same plus ``error``. A deny is
``hookSpecificOutput.permissionDecision = "deny"`` on exit 0; context on a failure is
``hookSpecificOutput.additionalContext``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

CERBERUS = str(Path(sys.executable).parent / "cerberus")
HOST = "db-replica.example.invalid"
WRITABLE_HOST = "db-scratch.example.invalid"
COMMON = {
    "session_id": "abc123",
    "transcript_path": "/home/user/.claude/projects/x/transcript.jsonl",
    "cwd": "/home/user/project",
    "permission_mode": "default",
    "tool_use_id": "toolu_01ABC123",
}


def pre_bash(command: str) -> dict:
    return {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command, "description": "x", "timeout": 120000,
                           "run_in_background": False}}


def pre_file(tool: str, path: str) -> dict:
    return {**COMMON, "hook_event_name": "PreToolUse", "tool_name": tool,
            "tool_input": {"file_path": path}}


def failed_bash(command: str, error: str) -> dict:
    return {**COMMON, "hook_event_name": "PostToolUseFailure", "tool_name": "Bash",
            "tool_input": {"command": command}, "error": error}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    cfg = home / ".config" / "cerberus"
    cfg.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    (cfg / "connections.toml").write_text(f"""
[connection.replica]
host = "{HOST}"
port = 5432
dbname = "inventory"
user = "reader"
class = "server-enforced"
hook_match = ["inventory-replica-alias"]
deny_paths = ["~/tools/wrapper.env", "~/edge"]

[connection.scratch]
host = "{WRITABLE_HOST}"
port = 5432
dbname = "inventory_test"
user = "writer"
class = "writable"
""")
    (cfg / "pgpass").write_text("x:5432:*:reader:pw\n")
    (home / "tools").mkdir()
    (home / "tools" / "wrapper.env").write_text("PW=x\n")
    (home / "edge").mkdir()
    (home / "edge" / "cred").write_text("x\n")
    return home


def hook(event: dict | str) -> tuple[int, dict | None]:
    payload = event if isinstance(event, str) else json.dumps(event)
    proc = subprocess.run([CERBERUS, "hook", "claude-code"], input=payload, env=dict(os.environ),
                          capture_output=True, text=True, timeout=30)
    return proc.returncode, (json.loads(proc.stdout) if proc.stdout.strip() else None)


def denial(answer: dict | None) -> str:
    assert answer is not None
    out = answer["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "deny"
    return out["permissionDecisionReason"]


@pytest.mark.parametrize(
    "command",
    [
        f"psql -h {HOST} -d inventory -c 'select 1'",
        f"PGPASSWORD=x psql 'host={HOST} dbname=inventory'",
        f"python3 -c \"import psycopg; psycopg.connect(host='{HOST}')\"",
        f"cerberus query replica 'select 1'; psql -h {HOST}",
        "psql service=inventory-replica-alias",
    ],
)
def test_a_direct_client_aimed_at_a_read_connection_is_denied_with_query_pointer(home, command) -> None:
    code, answer = hook(pre_bash(command))
    assert code == 0
    reason = denial(answer)
    assert "'replica'" in reason and "cerberus query replica" in reason


def test_a_direct_client_aimed_at_a_writable_connection_points_to_run_script(home) -> None:
    reason = denial(hook(pre_bash(f"psql -h {WRITABLE_HOST} -f change.sql"))[1])
    assert "cerberus run-script scratch" in reason


@pytest.mark.parametrize(
    "command",
    [
        f"cerberus query replica 'select 1 /* {HOST} */'",
        f"uv run cerberus query replica 'select 1 /* {HOST} */'",
    ],
)
def test_a_cerberus_invocation_naming_the_host_passes(home, command) -> None:
    assert hook(pre_bash(command)) == (0, None)


def test_a_non_cerberus_segment_naming_the_host_is_denied_even_after_a_cerberus_one(home) -> None:
    denial(hook(pre_bash(f"cerberus connections | grep {HOST}"))[1])


@pytest.mark.parametrize("command", ["ls -la", "psql -h other-db.example.invalid -c 'select 1'", "git status"])
def test_a_command_naming_no_declared_connection_gets_no_answer(home, command) -> None:
    assert hook(pre_bash(command)) == (0, None)


@pytest.mark.parametrize("tool", ["Read", "Edit", "Write"])
def test_reading_or_editing_the_credential_file_is_denied(home, tool) -> None:
    reason = denial(hook(pre_file(tool, str(home / ".config" / "cerberus" / "pgpass")))[1])
    assert "credential" in reason


def test_reading_another_file_gets_no_answer(home) -> None:
    assert hook(pre_file("Read", str(home / "notes.txt"))) == (0, None)


def test_a_failed_script_file_with_an_auth_failure_on_a_declared_host_gets_the_pointer(home) -> None:
    error = (f'Exit code 2\npsycopg.OperationalError: connection to server at "{HOST}" (10.0.0.5), '
             'port 5432 failed: fe_sendauth: no password supplied')
    code, answer = hook(failed_bash("python3 report.py", error))
    assert code == 0
    out = answer["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUseFailure"
    assert "cerberus query replica" in out["additionalContext"]


def test_a_failure_without_a_declared_host_gets_no_answer(home) -> None:
    error = 'Exit code 2\nconnection to server at "other.example.invalid" failed: password authentication failed'
    assert hook(failed_bash("python3 report.py", error)) == (0, None)


def test_a_missing_connections_file_blocks_nothing(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").unlink()
    assert hook(pre_bash(f"psql -h {HOST}")) == (0, None)


def test_a_connections_file_that_is_not_toml_blocks_no_host(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text("not [valid toml")
    assert hook(pre_bash(f"psql -h {HOST}")) == (0, None)


def test_malformed_input_blocks_nothing(home) -> None:
    assert hook("not json") == (0, None)


# --- Spec v1.3: protected paths -------------------------------------------------------------------


def pre_grep(path: str | None, cwd: str | None = None) -> dict:
    tool_input = {"pattern": "password"}
    if path is not None:
        tool_input["path"] = path
    event = {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Grep", "tool_input": tool_input}
    if cwd is not None:
        event["cwd"] = cwd
    return event


@pytest.mark.parametrize("command", [
    "cat ~/.config/cerberus/pgpass",
    "cat $HOME/.config/cerberus/pgpass",
    "cat ${HOME}/.config/cerberus/pgpass",
    "cat \"$XDG_CONFIG_HOME/cerberus/pgpass\"",
    "cat ${XDG_CONFIG_HOME}/cerberus/pgpass",
    "cd ~/.config/cerberus && cat pgpass",
    "cd ~/.config/cerberus; head -1 ./pgpass",
    "source ~/tools/wrapper.env",
    "grep -r x ~/edge",
    "ls ~/edge/",
    "cat ~/edge/cred",
    "cerberus run-script scratch ~/tools/wrapper.env",
])
def test_a_shell_command_naming_a_protected_path_is_denied(home, command) -> None:
    assert "credential" in denial(hook(pre_bash(command))[1])


def test_the_absolute_spelling_is_denied(home) -> None:
    denial(hook(pre_bash(f"cat {home}/.config/cerberus/pgpass"))[1])


@pytest.mark.parametrize("command", [
    "cat ~/tools/wrapper.envrc",
    "ls ~/.config/cerberus",
    "cat ~/.config/cerberus/connections.toml",
    "ls ~/edges",
    "echo pgpass",
])
def test_a_shell_command_sharing_only_a_prefix_or_a_word_passes(home, command) -> None:
    assert hook(pre_bash(command)) == (0, None)


@pytest.mark.parametrize("tool", ["Read", "Edit", "Write", "MultiEdit"])
def test_file_tools_on_a_deny_path_file_are_denied(home, tool) -> None:
    denial(hook(pre_file(tool, str(home / "tools" / "wrapper.env")))[1])


def test_a_file_under_a_protected_directory_is_denied(home) -> None:
    denial(hook(pre_file("Read", str(home / "edge" / "cred")))[1])


def test_a_relative_path_resolves_against_the_event_cwd(home) -> None:
    event = {**pre_file("Read", "pgpass"), "cwd": str(home / ".config" / "cerberus")}
    denial(hook(event)[1])


def test_a_symlink_to_a_protected_file_is_denied(home) -> None:
    link = home / "innocent.txt"
    link.symlink_to(home / "tools" / "wrapper.env")
    denial(hook(pre_file("Read", str(link)))[1])


@pytest.mark.parametrize("which", ["config_dir", "home", "file", "deny_dir"])
def test_grep_over_or_into_a_protected_path_is_denied(home, which) -> None:
    path = {"config_dir": home / ".config" / "cerberus", "home": home,
            "file": home / ".config" / "cerberus" / "pgpass", "deny_dir": home / "edge"}[which]
    assert "narrower" in denial(hook(pre_grep(str(path)))[1])


def test_grep_without_a_path_uses_the_event_cwd(home) -> None:
    denial(hook(pre_grep(None, cwd=str(home)))[1])


def test_grep_over_a_directory_without_protected_paths_passes(home) -> None:
    (home / "project").mkdir()
    assert hook(pre_grep(str(home / "project"))) == (0, None)
    assert hook(pre_grep(None, cwd=str(home / "project"))) == (0, None)


# --- Spec v1.3: a broken connections file ---------------------------------------------------------


def test_a_missing_connections_file_still_protects_the_default_password_file(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").unlink()
    denial(hook(pre_file("Read", str(home / ".config" / "cerberus" / "pgpass")))[1])
    denial(hook(pre_bash("cat ~/.config/cerberus/pgpass"))[1])


def test_a_connections_file_that_is_not_toml_still_protects_the_default_password_file(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text("not [valid toml")
    denial(hook(pre_file("Read", str(home / ".config" / "cerberus" / "pgpass")))[1])


def test_an_invalid_declaration_still_protects_what_it_shows(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(f"""
[connection.replica]
host = "{HOST}"
port = "not-a-number"
hook_match = ["inventory-replica-alias", 7]
deny_paths = ["~/tools/wrapper.env", "relative/ignored"]
""")
    reason = denial(hook(pre_bash(f"psql -h {HOST}"))[1])
    assert "'replica'" in reason and "invalid" in reason and "cerberus query" not in reason
    denial(hook(pre_bash("psql service=inventory-replica-alias"))[1])
    denial(hook(pre_file("Read", str(home / "tools" / "wrapper.env")))[1])
    assert hook(pre_bash("ls")) == (0, None)


def test_a_relative_deny_path_makes_the_declaration_invalid(home) -> None:
    from cerberus import config
    from cerberus.refusal import Refusal

    (home / ".config" / "cerberus" / "connections.toml").write_text(f"""
[connection.replica]
host = "{HOST}"
port = 5432
dbname = "inventory"
user = "reader"
class = "server-enforced"
deny_paths = ["tools/wrapper.env"]
""")
    with pytest.raises(Refusal) as exc:
        config.load_all()
    assert exc.value.rule == "config.invalid" and "deny_paths" in exc.value.detail


def test_grep_with_a_relative_path_resolves_against_the_event_cwd(home) -> None:
    denial(hook(pre_grep("pgpass", cwd=str(home / ".config" / "cerberus")))[1])
    (home / "project").mkdir()
    assert hook(pre_grep("src", cwd=str(home / "project"))) == (0, None)


def test_an_invalid_declaration_still_adds_the_pointer_on_a_failed_command(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(f"""
[connection.replica]
host = "{HOST}"
port = "not-a-number"
""")
    error = f'connection to server at "{HOST}" failed: fe_sendauth: no password supplied'
    out = hook(failed_bash("python3 report.py", error))[1]["hookSpecificOutput"]
    assert "'replica'" in out["additionalContext"] and "invalid" in out["additionalContext"]


# --- Spec v1.7: the denial names what matched; an unreadable event fails closed on a served tool ---


def test_a_denial_names_the_hook_match_string_or_the_host_that_matched(home) -> None:
    reason = denial(hook(pre_bash("psql service=inventory-replica-alias"))[1])
    assert "matched: 'inventory-replica-alias', one of its hook_match strings" in reason
    reason = denial(hook(pre_bash(f"psql -h {HOST}"))[1])
    assert "matched: its host" in reason and HOST not in reason.split("matched:")[1]


def test_a_path_denial_names_the_protected_path(home) -> None:
    reason = denial(hook(pre_bash("cat ~/tools/wrapper.env"))[1])
    assert str(home / "tools" / "wrapper.env") in reason


def test_a_holder_named_only_in_deny_paths_does_not_deny_a_command_that_merely_mentions_its_name(
    home,
) -> None:
    """The deployment's v1.7 form: a holder's file lives in ``deny_paths`` only (not ``hook_match``),
    so a command that only mentions its bare name passes (#19), while a read of it is denied."""
    for command in ("grep -c 'wrapper.env' tests/test_gate.py",
                    "python3 - <<'EOF'\nprint('the wrapper.env file holds the password')\nEOF",
                    "git commit -m 'docs: wrapper.env is read by the wrapper only'"):
        assert hook(pre_bash(command)) == (0, None), command
    denial(hook(pre_bash("cd ~/tools && cat wrapper.env"))[1])


DEPLOYED_FORM = """
[connection.replica]
host = "{host}"
port = 5432
dbname = "inventory"
user = "reader"
class = "server-enforced"
hook_match = ["run-vendor-scripts "]
deny_paths = ["~/.config/vendor-scripts", "~/.config/tool/tool.cred"]
"""


def test_the_deployed_form_denies_the_wrapper_and_the_holders_and_passes_mentions(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(DEPLOYED_FORM.format(host=HOST))
    (home / ".config" / "vendor-scripts").mkdir()
    (home / ".config" / "vendor-scripts" / "network.env").write_text("PW=x\n")
    (home / ".config" / "tool").mkdir()
    (home / ".config" / "tool" / "tool.cred").write_text("x\n")
    assert "one of its hook_match strings" in denial(hook(pre_bash("run-vendor-scripts report.sql"))[1])
    denial(hook(pre_bash("cat ~/.config/vendor-scripts/network.env"))[1])
    denial(hook(pre_bash("cat ~/.config/tool/tool.cred"))[1])
    denial(hook(pre_file("Read", str(home / ".config" / "tool" / "tool.cred")))[1])
    for command in ("grep -c 'tool.cred' tests/test_gate.py", "echo network.env",
                    "ls run-vendor-scripts.md"):
        assert hook(pre_bash(command)) == (0, None), command


@pytest.mark.parametrize(
    "event",
    [
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": "x"},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": ["cat", "x"]}},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_input": {"command": "ls"}},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": ["Bash"], "tool_input": {"command": "ls"}},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": ["/etc/x"]}},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": []},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Grep", "tool_input": {"pattern": "x", "path": 7}},
        {"hook_event_name": "PreToolUse", "tool_name": "Grep", "tool_input": {"pattern": "x"}},
    ],
    ids=["bash-input-not-object", "bash-command-not-string", "no-tool-name", "tool-name-not-string",
         "read-path-not-string", "edit-input-not-object", "grep-path-not-string", "grep-no-path-no-cwd"],
)
def test_an_event_the_hook_cannot_read_is_denied_for_a_served_tool_without_a_traceback(home, event) -> None:
    payload = json.dumps(event)
    proc = subprocess.run([CERBERUS, "hook", "claude-code"], input=payload, env=dict(os.environ),
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0 and "Traceback" not in proc.stderr, proc.stderr
    assert "could not check this tool call" in denial(json.loads(proc.stdout))


@pytest.mark.parametrize(
    "event",
    [
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": "x"},
        {**COMMON, "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_input": "x",
         "error": "boom"},
        {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": None},
    ],
    ids=["unserved-tool", "failed-tool-event", "bash-no-input"],
)
def test_an_unreadable_event_for_an_unserved_tool_or_event_gets_no_answer(home, event) -> None:
    assert hook(event) == (0, None)


def test_a_failure_inside_the_hook_fails_closed_on_a_served_tool(home, monkeypatch) -> None:
    import io
    from contextlib import redirect_stdout

    from cerberus import hook as hook_module

    def boom():
        raise RuntimeError("unexpected")

    monkeypatch.setattr(hook_module, "_load", boom)
    out = io.StringIO()
    with redirect_stdout(out):
        assert hook_module.main(io.StringIO(json.dumps(pre_bash("ls")))) == 0
    assert "could not check this tool call (RuntimeError" in denial(json.loads(out.getvalue()))
    out = io.StringIO()
    with redirect_stdout(out):
        assert hook_module.main(io.StringIO(json.dumps(
            {**COMMON, "hook_event_name": "PreToolUse", "tool_name": "Glob", "tool_input": {}}))) == 0
    assert out.getvalue() == ""


@pytest.mark.parametrize(
    "content",
    [b'[[connection.replica]]\nhost = "h"\n', b"[connection]\nx = 1\n", b"connection.replica = 5\n",
     b"# caf\xe9\n[connection.replica]\n"],
    ids=["array-of-tables", "scalar-in-connection", "integer-connection", "not-utf8"],
)
def test_a_connections_file_the_hook_cannot_read_never_makes_it_deny_every_call(home, content) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_bytes(content)
    assert hook(pre_bash("ls")) == (0, None)
    assert hook(pre_file("Read", "/etc/hostname")) == (0, None)
    denial(hook(pre_file("Read", str(home / ".config" / "cerberus" / "pgpass")))[1])


def test_an_event_nested_past_the_parsers_depth_gets_no_answer_and_no_traceback(home) -> None:
    deep = "[" * 200000 + "]" * 200000
    payload = json.dumps(pre_bash("ls"))[:-1] + f', "extra": {deep}}}'
    proc = subprocess.run([CERBERUS, "hook", "claude-code"], input=payload, env=dict(os.environ),
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0 and "Traceback" not in proc.stderr and proc.stdout.strip() == ""


@pytest.mark.parametrize(
    "shape",
    ["[[connection.replica]]\n{body}", "connection = [{{ {inline} }}]\n"],
    ids=["array-of-tables", "connection-array"],
)
def test_a_connection_in_an_array_still_has_its_strings_protected(home, shape) -> None:
    body = f'host = "{HOST}"\nhook_match = ["alias-x"]\ndeny_paths = ["~/tools/wrapper.env"]\n'
    inline = f'host = "{HOST}", hook_match = ["alias-x"], deny_paths = ["~/tools/wrapper.env"]'
    (home / ".config" / "cerberus" / "connections.toml").write_text(shape.format(body=body, inline=inline))
    assert "invalid" in denial(hook(pre_bash(f"psql -h {HOST}"))[1])
    denial(hook(pre_bash("run alias-x"))[1])
    denial(hook(pre_file("Read", str(home / "tools" / "wrapper.env")))[1])
    assert hook(pre_bash("ls")) == (0, None)


def test_a_connection_table_nested_in_arrays_still_has_its_strings_protected(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(
        f'connection.a = [1, {{ host = "h1.example.invalid" }}, [{{ host = "{HOST}" }}]]\n')
    assert "invalid" in denial(hook(pre_bash(f"psql -h {HOST}"))[1])
    denial(hook(pre_bash("psql -h h1.example.invalid"))[1])
    (home / ".config" / "cerberus" / "connections.toml").write_text(f'connection = [[[{{ host = "{HOST}" }}]]]\n')
    denial(hook(pre_bash(f"psql -h {HOST}"))[1])


# --- Spec v1.8: no home directory; a connections file that cannot be read -------------------------

_NO_HOME = """
import pwd, sys
def no_entry(uid):
    raise KeyError(uid)
pwd.getpwuid = no_entry
from cerberus import hook
sys.exit(hook.main())
"""


def hook_without_home(event: dict, xdg: Path | None) -> tuple[int, dict | None, str]:
    """The hook in a process with no ``HOME`` and no passwd entry, so no home directory at all."""
    env = {k: v for k, v in os.environ.items() if k not in ("HOME", "XDG_CONFIG_HOME")}
    if xdg is not None:
        env["XDG_CONFIG_HOME"] = str(xdg)
    proc = subprocess.run([sys.executable, "-c", _NO_HOME], input=json.dumps(event), env=env,
                          capture_output=True, text=True, timeout=30)
    return proc.returncode, (json.loads(proc.stdout) if proc.stdout.strip() else None), proc.stderr


NAMING_NOTHING = [pre_bash("echo hi"), pre_file("Read", "/etc/hostname"), pre_file("Read", "~/notes.md"),
                  pre_grep("/etc")]


@pytest.mark.parametrize("event", NAMING_NOTHING, ids=["bash", "read", "read-tilde", "grep"])
@pytest.mark.parametrize("with_xdg", [False, True], ids=["no-config-dir", "xdg-set"])
def test_without_a_home_a_call_naming_nothing_gets_no_answer(home, event, with_xdg) -> None:
    code, answer, stderr = hook_without_home(event, home / ".config" if with_xdg else None)
    assert (code, answer, stderr) == (0, None, "")


def test_without_a_home_the_hook_still_protects_what_it_can_locate(home) -> None:
    xdg = home / ".config"
    # The fixture's deny_paths start with ~, which names no file here: the declaration is invalid and
    # the lenient reading keeps the host, the hook_match string and the default password file.
    reason = denial(hook_without_home(pre_bash(f"psql -h {HOST}"), xdg)[1])
    assert "'replica'" in reason
    denial(hook_without_home(pre_bash("psql service=inventory-replica-alias"), xdg)[1])
    denial(hook_without_home(pre_file("Read", str(xdg / "cerberus" / "pgpass")), xdg)[1])
    denial(hook_without_home(pre_bash("cat $XDG_CONFIG_HOME/cerberus/" + "pgpass"), xdg)[1])
    denial(hook_without_home(pre_grep(str(xdg)), xdg)[1])


def test_a_connections_file_that_cannot_be_read_still_protects_the_default_password_file(home) -> None:
    path = home / ".config" / "cerberus" / "connections.toml"
    path.unlink()
    path.mkdir()
    denial(hook(pre_file("Read", str(home / ".config" / "cerberus" / "pgpass")))[1])
    assert hook(pre_bash(f"psql -h {HOST}")) == (0, None)
    assert hook(pre_bash("ls")) == (0, None)


# ---- SP-T13: `cerberus hook antigravity` (Spec v1.9) ------------------------------------------------------
# Payloads recorded from agy 1.6.2 (2026-12-22) with their paths substituted: a `PreToolUse` event carries the
# common fields below and `toolCall` with `name` and `args` (`CommandLine` for `run_command`, `Path` for the
# file tools). A deny is `{"decision": "deny", "reason": …}`, no answer is `{}`, always on exit 0.

AGY_COMMON = {
    "artifactDirectoryPath": "/home/user/.gemini/antigravity-cli/brain/0b5d413a",
    "conversationId": "0b5d413a", "rootConversationId": "0b5d413a",
    "cwd": "/home/user/project", "hookEventName": "PreToolUse", "modelName": "gemini-4-neon-low",
    "stepIdx": 3,
    "transcriptPath": "/home/user/.gemini/antigravity-cli/brain/0b5d413a/.system_generated/logs/transcript_full.jsonl",
    "workspacePaths": ["/home/user/project"],
}


def agy_call(name: str, args: object, **extra: object) -> dict:
    return {**AGY_COMMON, "toolCall": {"args": args, "id": "call_1", "name": name}, **extra}


def agy_bash(command: str) -> dict:
    return agy_call("run_command", {"CommandLine": command, "WaitMsBeforeAsync": 5000, "toolSummary": "x"})


def agy_hook(event: dict | str) -> tuple[int, dict, str]:
    payload = event if isinstance(event, str) else json.dumps(event)
    proc = subprocess.run([CERBERUS, "hook", "antigravity"], input=payload, env=dict(os.environ),
                          capture_output=True, text=True, timeout=30)
    return proc.returncode, json.loads(proc.stdout), proc.stderr


def agy_denial(result: tuple[int, dict, str]) -> str:
    code, answer, stderr = result
    assert code == 0 and stderr == ""
    assert set(answer) == {"decision", "reason"} and answer["decision"] == "deny"
    return answer["reason"]


def test_agy_direct_client_is_denied_with_the_same_reason_as_claude_code(home) -> None:
    command = f"psql -h {HOST} -d inventory -c 'select 1'"
    reason = agy_denial(agy_hook(agy_bash(command)))
    assert reason == denial(hook(pre_bash(command))[1])
    assert "cerberus query replica" in reason


def test_agy_writable_connection_points_to_run_script(home) -> None:
    assert "cerberus run-script scratch" in agy_denial(agy_hook(agy_bash(f"psql -h {WRITABLE_HOST} -f c.sql")))


@pytest.mark.parametrize("command", [f"cerberus query replica 'select 1 /* {HOST} */'", "ls -la", "false"])
def test_agy_command_that_matches_nothing_gets_an_empty_object(home, command) -> None:
    assert agy_hook(agy_bash(command)) == (0, {}, "")


def test_agy_shell_naming_the_password_file_is_denied(home) -> None:
    reason = agy_denial(agy_hook(agy_bash("cat ~/.config/cerberus/pgpass")))
    assert "credential" in reason
    assert reason == denial(hook(pre_bash("cat ~/.config/cerberus/pgpass"))[1])


@pytest.mark.parametrize("tool", ["read_file", "write_file", "edit_file", "view_file", "write_to_file",
                                  "replace_file_content", "multi_replace_file_content"])
def test_agy_file_tools_on_the_password_file_are_denied(home, tool) -> None:
    path = str(home / ".config" / "cerberus" / "pgpass")
    assert "credential" in agy_denial(agy_hook(agy_call(tool, {"Path": path})))


@pytest.mark.parametrize("key", ["TargetFile", "AbsolutePath"])
def test_agy_every_path_key_is_checked(home, key) -> None:
    args = {"Path": str(home / "notes.txt"), key: str(home / ".config" / "cerberus" / "pgpass")}
    agy_denial(agy_hook(agy_call("write_file", args)))


def test_agy_a_relative_path_resolves_against_the_event_cwd(home) -> None:
    event = agy_call("read_file", {"Path": "pgpass"}, cwd=str(home / ".config" / "cerberus"))
    agy_denial(agy_hook(event))


def test_agy_a_deny_paths_holder_is_denied_and_a_harmless_file_passes(home) -> None:
    agy_denial(agy_hook(agy_call("read_file", {"Path": str(home / "edge" / "cred")})))
    assert agy_hook(agy_call("read_file", {"Path": str(home / "notes.txt")})) == (0, {}, "")


def test_agy_file_event_with_no_path_key_gets_an_empty_object(home) -> None:
    assert agy_hook(agy_call("read_file", {"Other": "x"})) == (0, {}, "")
    assert agy_hook(agy_call("read_file", {"Path": ""})) == (0, {}, "")


def test_agy_grep_search_over_a_directory_holding_the_password_file_is_denied(home) -> None:
    agy_denial(agy_hook(agy_call("grep_search", {"SearchPath": str(home / ".config"), "Query": "x"})))
    agy_denial(agy_hook(agy_call("grep_search", {"Query": "x"}, cwd=str(home))))
    assert agy_hook(agy_call("grep_search", {"SearchPath": str(home / "tools" / "x"), "Query": "x"})) \
        == (0, {}, "")


@pytest.mark.parametrize(
    "event",
    [
        {**AGY_COMMON, "toolCall": "run_command"},
        {**AGY_COMMON, "toolCall": {"args": {}, "id": "c"}},
        agy_call("run_command", "psql"),
        agy_call("run_command", {"CommandLine": ["psql"]}),
        agy_call("read_file", {"Path": 7}),
        agy_call("write_file", {"Path": "ok.txt", "TargetFile": 7}),
        {k: v for k, v in agy_call("read_file", {"Path": "pgpass"}).items() if k != "cwd"},
        {k: v for k, v in agy_call("grep_search", {"Query": "x"}).items() if k != "cwd"},
    ],
    ids=["toolCall-string", "no-name", "args-string", "command-list", "path-int", "second-key-int",
         "relative-no-cwd", "search-no-path-no-cwd"],
)
def test_agy_unreadable_event_for_a_served_tool_is_denied(home, event) -> None:
    assert "could not check" in agy_denial(agy_hook(event))


def test_agy_unserved_tool_and_other_events_get_an_empty_object(home) -> None:
    assert agy_hook(agy_call("browser_click", "not-an-object")) == (0, {}, "")
    post = {**agy_bash(f"psql -h {HOST}"), "hookEventName": "PostToolUse", "error": ""}
    assert agy_hook(post) == (0, {}, "")
    assert agy_hook({**AGY_COMMON, "hookEventName": "SessionStart"}) == (0, {}, "")


@pytest.mark.parametrize("payload", ["not json", "[1, 2]", "[" * 100000 + "]" * 100000])
def test_agy_input_that_is_not_an_object_gets_an_empty_object(home, payload) -> None:
    assert agy_hook(payload) == (0, {}, "")


def test_agy_the_shell_cwd_argument_is_neither_used_nor_checked(home) -> None:
    event = agy_call("run_command", {"CommandLine": "cat notes.txt", "Cwd": 7})
    assert agy_hook(event) == (0, {}, "")


# Correctness read of #34: null or absent args, a relative search with no cwd.
@pytest.mark.parametrize("event", [
    agy_call("read_file", None),
    {**AGY_COMMON, "toolCall": {"id": "c", "name": "read_file"}},
    {k: v for k, v in agy_call("grep_search", {"SearchPath": ".config"}).items() if k != "cwd"},
], ids=["args-null", "args-absent", "relative-search-no-cwd"])
def test_agy_review_unreadable_shapes_are_denied(home, event) -> None:
    assert "could not check" in agy_denial(agy_hook(event))


def test_agy_relative_search_resolves_against_the_event_cwd(home) -> None:
    agy_denial(agy_hook(agy_call("grep_search", {"SearchPath": ".config"}, cwd=str(home))))


# chain-check of #34: SP-T13 asks for an agy payload per SP-T9 pre-tool clause. Each case below runs the
# same call through both modes and asserts the same decision: the agy mode's reason equals the Claude Code
# mode's, and its `{}` stands where Claude Code gets no answer.

def as_agy(event: dict) -> dict:
    """The agy payload for a Claude Code pre-tool event, in agy 1.6.2's recorded shape."""
    tool, ti = event["tool_name"], event["tool_input"]
    if tool == "Bash":
        call = ("run_command", {"CommandLine": ti["command"], "WaitMsBeforeAsync": 5000, "toolSummary": "x"})
    elif tool == "Grep":
        call = ("grep_search", {k: v for k, v in (("SearchPath", ti.get("path")), ("Query", "x")) if v})
    else:
        call = ({"Read": "read_file", "Edit": "edit_file", "Write": "write_file"}[tool],
                {"Path": ti["file_path"]})
    return agy_call(*call, cwd=event.get("cwd"))


def same_in_both_modes(event: dict, run=None) -> str | None:
    claude = (run or hook)(event)
    agy = (run_agy_without_home if run else agy_hook)(as_agy(event), *(run.args if run else ()))
    assert agy[0] == 0 and claude[0] == 0
    if claude[1] is None:
        assert agy[1] == {}, agy
        return None
    assert agy[1] == {"decision": "deny", "reason": denial(claude[1])}
    return agy[1]["reason"]


@pytest.mark.parametrize("command", [
    "cd ~/tools && cat wrapper.env", "cat ~/tools/./wrapper.env", "ls ~/edge/", "grep -r x ~/edge",
    "cat ~/tools/wrapper.envrc", "ls ~/.config/cerberus", "echo pgpass",
])
def test_agy_parent_directory_and_prefix_clauses_match_claude_code(home, command) -> None:
    same_in_both_modes(pre_bash(command))


@pytest.mark.parametrize("break_it", ["missing", "not-toml"])
def test_agy_a_missing_or_non_toml_connections_file_matches_claude_code(home, break_it) -> None:
    conns = home / ".config" / "cerberus" / "connections.toml"
    conns.unlink() if break_it == "missing" else conns.write_text("not [valid toml")
    assert same_in_both_modes(pre_bash(f"psql -h {HOST}")) is None
    assert "credential" in same_in_both_modes(pre_file("Read", str(home / ".config" / "cerberus" / "pgpass")))
    assert "credential" in same_in_both_modes(pre_bash("cat ~/.config/cerberus/pgpass"))


def test_agy_an_invalid_declaration_matches_claude_code(home) -> None:
    (home / ".config" / "cerberus" / "connections.toml").write_text(f"""
[connection.replica]
host = "{HOST}"
port = "not-a-number"
hook_match = ["inventory-replica-alias", 7]
deny_paths = ["~/tools/wrapper.env", "relative/ignored"]
""")
    assert "invalid" in same_in_both_modes(pre_bash(f"psql -h {HOST}"))
    same_in_both_modes(pre_bash("psql service=inventory-replica-alias"))
    same_in_both_modes(pre_file("Read", str(home / "tools" / "wrapper.env")))
    assert same_in_both_modes(pre_bash("ls")) is None


def test_agy_a_deny_paths_only_holder_matches_claude_code(home) -> None:
    for command in ("grep -c 'wrapper.env' tests/test_gate.py",
                    "git commit -m 'docs: wrapper.env is read by the wrapper only'"):
        assert same_in_both_modes(pre_bash(command)) is None, command
    assert same_in_both_modes(pre_bash("cd ~/tools && cat wrapper.env")) is not None


_NO_HOME_AGY = _NO_HOME.replace("hook.main()", "hook.main(harness='antigravity')")


def run_agy_without_home(event: dict, xdg: Path | None) -> tuple[int, dict, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("HOME", "XDG_CONFIG_HOME")}
    if xdg is not None:
        env["XDG_CONFIG_HOME"] = str(xdg)
    proc = subprocess.run([sys.executable, "-c", _NO_HOME_AGY], input=json.dumps(event), env=env,
                          capture_output=True, text=True, timeout=30)
    return proc.returncode, json.loads(proc.stdout), proc.stderr


class _WithoutHome:
    def __init__(self, xdg: Path | None) -> None:
        self.args = (xdg,)

    def __call__(self, event: dict) -> tuple[int, dict | None]:
        code, answer, _ = hook_without_home(event, *self.args)
        return code, answer


@pytest.mark.parametrize("with_xdg", [False, True], ids=["no-config-dir", "xdg-set"])
def test_agy_without_a_home_matches_claude_code(home, with_xdg) -> None:
    xdg = home / ".config" if with_xdg else None
    run = _WithoutHome(xdg)
    for event in (pre_bash("echo hi"), pre_file("Read", "/etc/hostname")):
        assert same_in_both_modes(event, run) is None
    if with_xdg:
        same_in_both_modes(pre_bash(f"psql -h {HOST}"), run)
        same_in_both_modes(pre_file("Read", str(xdg / "cerberus" / "pgpass")), run)
