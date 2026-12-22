"""Spec v1.3 (SP-T2): `doctor` reports whether the hook is registered for every event and tool it serves."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from cerberus import registration

COMMAND = {"type": "command", "command": "cerberus hook claude-code"}
ALL_PRE = "Bash|Read|Edit|Write|NotebookEdit|Grep"


@pytest.fixture
def claude_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "claude"
    d.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(d))
    monkeypatch.setattr(registration, "MANAGED_SETTINGS", (tmp_path / "managed-settings.json",))
    # A bare `cerberus` resolves on doctor's PATH: give it one that holds exactly one, under test control.
    bin_dir = tmp_path / "path-bin"
    bin_dir.mkdir()
    (bin_dir / "cerberus").write_text("#!/bin/sh\n")
    (bin_dir / "cerberus").chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    return d


def write(path: Path, settings: dict) -> None:
    path.write_text(json.dumps(settings))


def settings(pre_matcher: object = ALL_PRE, command: dict = COMMAND, **extra: object) -> dict:
    pre = {"hooks": [command]}
    if pre_matcher is not None:
        pre["matcher"] = pre_matcher
    return {"hooks": {"PreToolUse": [pre],
                      "PostToolUseFailure": [{"matcher": "Bash", "hooks": [command]}]}, **extra}


def test_every_pair_registered_is_ok(claude_dir: Path) -> None:
    write(claude_dir / "settings.json", settings())
    report = registration.report()
    assert report["ok"] is True, report
    assert all(report["registered"].values())


def test_a_matcher_without_grep_is_not_ok_and_names_the_pair(claude_dir: Path) -> None:
    write(claude_dir / "settings.json", settings("Bash|Read|Edit|Write|NotebookEdit"))
    report = registration.report()
    assert report["ok"] is False
    assert report["registered"]["PreToolUse:Grep"] is False
    assert any("PreToolUse:Grep" in p for p in report["problems"])


@pytest.mark.parametrize("matcher", ["^(Bash|Read|Edit|Write|NotebookEdit|Grep)$", ".*", "*", "", None])
def test_regex_omitted_and_match_all_matchers_select_every_tool(claude_dir: Path, matcher) -> None:
    write(claude_dir / "settings.json", settings(matcher))
    assert registration.report()["ok"] is True


def test_an_exact_list_does_not_match_by_substring(claude_dir: Path) -> None:
    # "Edit" in an exact list must not select NotebookEdit (only a regex is unanchored).
    write(claude_dir / "settings.json", settings("Bash, Read, Edit, Write, Grep"))
    report = registration.report()
    assert report["registered"]["PreToolUse:NotebookEdit"] is False
    assert report["registered"]["PreToolUse:Edit"] is True


@pytest.fixture
def binary(tmp_path: Path) -> Path:
    """An executable named cerberus at an absolute path, as the deployment installs it."""
    path = tmp_path / "bin" / "cerberus"
    path.parent.mkdir()
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)
    return path


@pytest.mark.parametrize("template", [
    "uv run cerberus hook claude-code",
    "{bin} hook claude-code",
    "env FOO=1 cerberus hook claude-code",
    # the deployment's guarded form, as the dotfiles settings template writes it, its binary at a test path
    'test -x "{bin}" || exit 0; exec "{bin}" hook claude-code',
])
def test_command_forms_that_run_the_hook_are_recognized(claude_dir: Path, binary: Path, template: str) -> None:
    command = template.format(bin=binary)
    write(claude_dir / "settings.json", settings(command={"type": "command", "command": command}))
    assert registration.report()["ok"] is True


@pytest.mark.parametrize("template", [
    "cerberus doctor",
    "echo cerberus hook claude-code",
    "cerberus hook",
    "cerberus query x hook claude-code",
    "cerberus hook claude-code --help",
    'test -x "{bin}" || exit 0; exec "{bin}" doctor',
    # the guarded form whose binary is gone runs `exit 0`: the hook never runs (Spec v1.4)
    'test -x "{missing}" || exit 0; exec "{missing}" hook claude-code',
])
def test_other_commands_do_not_count(claude_dir: Path, binary: Path, template: str) -> None:
    command = template.format(bin=binary, missing=binary.parent / "gone" / "cerberus")
    write(claude_dir / "settings.json", settings(command={"type": "command", "command": command}))
    assert registration.report()["ok"] is False


def test_a_binary_spelled_with_home_counts(claude_dir: Path, binary: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(binary.parent.parent))
    command = 'test -x "$HOME/bin/cerberus" || exit 0; exec "$HOME/bin/cerberus" hook claude-code'
    write(claude_dir / "settings.json", settings(command={"type": "command", "command": command}))
    assert registration.report()["ok"] is True


def test_a_bare_name_missing_from_path_does_not_count(claude_dir: Path, monkeypatch) -> None:
    monkeypatch.setenv("PATH", str(claude_dir))  # no cerberus here
    write(claude_dir / "settings.json", settings())
    assert registration.report()["ok"] is False


def test_command_and_exec_prefixes_are_skipped(claude_dir: Path) -> None:
    for command in ("command cerberus hook claude-code", "exec cerberus hook claude-code"):
        write(claude_dir / "settings.json", settings(command={"type": "command", "command": command}))
        assert registration.report()["ok"] is True, command


def test_a_non_executable_binary_does_not_count(claude_dir: Path, binary: Path) -> None:
    binary.chmod(0o644)
    command = f'test -x "{binary}" || exit 0; exec "{binary}" hook claude-code'
    write(claude_dir / "settings.json", settings(command={"type": "command", "command": command}))
    assert registration.report()["ok"] is False


def test_disable_all_hooks_is_not_ok(claude_dir: Path) -> None:
    write(claude_dir / "settings.json", settings(disableAllHooks=True))
    report = registration.report()
    assert report["ok"] is False
    assert any("disableAllHooks" in p for p in report["problems"])


def test_managed_only_hooks_void_a_user_registration(claude_dir: Path, tmp_path: Path) -> None:
    write(claude_dir / "settings.json", settings())
    write(tmp_path / "managed-settings.json", {"allowManagedHooksOnly": True})
    assert registration.report()["ok"] is False


def test_a_managed_registration_counts(claude_dir: Path, tmp_path: Path) -> None:
    write(tmp_path / "managed-settings.json", settings(allowManagedHooksOnly=True))
    assert registration.report()["ok"] is True


def test_no_settings_at_all_is_not_ok(claude_dir: Path) -> None:
    report = registration.report()
    assert report["ok"] is False
    assert not any(report["registered"].values())


def test_unparseable_settings_are_reported(claude_dir: Path) -> None:
    (claude_dir / "settings.json").write_text("{not json")
    report = registration.report()
    assert report["ok"] is False
    assert any("unreadable" in p for p in report["problems"])


def test_disable_all_hooks_in_managed_settings_is_not_ok(claude_dir: Path, tmp_path: Path) -> None:
    write(claude_dir / "settings.json", settings())
    write(tmp_path / "managed-settings.json", {"disableAllHooks": True})
    report = registration.report()
    assert report["ok"] is False
    assert any("managed settings set disableAllHooks" in p for p in report["problems"])


def test_disable_all_hooks_false_is_ok(claude_dir: Path) -> None:
    write(claude_dir / "settings.json", settings(disableAllHooks=False))
    assert registration.report()["ok"] is True


# ---- SP-T13: doctor reads agy's user hooks file (Spec v1.9) -------------------------------------------------

# The deployed form (dotfiles, SP-T14), verbatim with its paths substituted: agy parses stdout strictly, so the
# guard prints `{}` when the binary is gone.
AGY_DEPLOYED = ('test -x "{bin}" || {{ echo \'{{}}\'; exit 0; }}; exec "{bin}" hook antigravity')


@pytest.fixture
def agy_home(claude_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    (home / ".gemini" / "config").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    return home / ".gemini" / "config"


def agy_hooks(matcher: object = "*", command: str = "cerberus hook antigravity", **spec: object) -> dict:
    group: dict = {"hooks": [{"type": "command", "command": command, "timeout": 10}]}
    if matcher is not None:
        group["matcher"] = matcher
    return {"cerberus": {"PreToolUse": [group], **spec}}


def test_agy_not_in_use_reports_nothing(claude_dir: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
    assert registration.agy_report() is None


def test_agy_on_path_alone_counts_as_in_use(claude_dir: Path, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
    bin_dir = Path(registration.shutil.which("cerberus")).parent
    (bin_dir / "agy").write_text("#!/bin/sh\n")
    (bin_dir / "agy").chmod(0o755)
    report = registration.agy_report()
    assert report is not None and not report["ok"] and "missing" in report["problems"][0]


@pytest.mark.parametrize("matcher", ["*", "", "run_command|read_file|write_file|edit_file", ".*_file|run_command"])
def test_agy_every_tool_registered_is_ok(agy_home: Path, matcher: str) -> None:
    write(agy_home / "hooks.json", agy_hooks(matcher))
    assert registration.agy_report() == {"ok": True, "registered": dict.fromkeys(registration.AGY_REQUIRED, True),
                                         "problems": []}


def test_agy_the_deployed_guarded_form_counts(agy_home: Path, binary: Path) -> None:
    write(agy_home / "hooks.json", agy_hooks("*", AGY_DEPLOYED.format(bin=binary)))
    assert registration.agy_report()["ok"]


def test_agy_the_deployed_form_with_its_binary_missing_does_not_count(agy_home: Path, tmp_path: Path) -> None:
    write(agy_home / "hooks.json", agy_hooks("*", AGY_DEPLOYED.format(bin=tmp_path / "gone" / "cerberus")))
    assert not registration.agy_report()["ok"]


def test_agy_a_matcher_selecting_only_run_command_names_the_missing_tools(agy_home: Path) -> None:
    write(agy_home / "hooks.json", agy_hooks("run_command"))
    report = registration.agy_report()
    assert not report["ok"] and report["registered"]["run_command"]
    assert report["problems"] == ["not registered for read_file, write_file, edit_file"]


def test_agy_a_matcher_is_a_full_match_not_a_substring(agy_home: Path) -> None:
    write(agy_home / "hooks.json", agy_hooks("run"))
    assert not any(registration.agy_report()["registered"].values())


@pytest.mark.parametrize("matcher", [None, 7, "("])
def test_agy_an_omitted_non_string_or_invalid_matcher_selects_nothing(agy_home: Path, matcher: object) -> None:
    write(agy_home / "hooks.json", agy_hooks(matcher))
    assert not registration.agy_report()["ok"]


def test_agy_hook_claude_code_in_agy_file_does_not_count(agy_home: Path) -> None:
    write(agy_home / "hooks.json", agy_hooks("*", "cerberus hook claude-code"))
    assert not registration.agy_report()["ok"]


@pytest.mark.parametrize("enabled", [False, "false", 0, None])
def test_agy_a_disabled_or_non_boolean_enabled_hook_does_not_count(agy_home: Path, enabled: object) -> None:
    write(agy_home / "hooks.json", agy_hooks(enabled=enabled))
    assert not registration.agy_report()["ok"]


def test_agy_a_disabled_hook_beside_an_enabled_one_is_ok(agy_home: Path) -> None:
    data = agy_hooks()
    data["cerberus-old"] = {**agy_hooks()["cerberus"], "enabled": False}
    write(agy_home / "hooks.json", data)
    assert registration.agy_report()["ok"]


@pytest.mark.parametrize("content", ["not json", "[1]", None])
def test_agy_a_missing_unparseable_or_non_object_file_is_not_ok(agy_home: Path, content: str | None) -> None:
    if content is not None:
        (agy_home / "hooks.json").write_text(content)
    report = registration.agy_report()
    assert not report["ok"] and report["problems"]


def test_agy_entries_of_the_wrong_type_are_skipped(agy_home: Path) -> None:
    data = {"junk": "x", "other": {"PreToolUse": "x"}, "more": {"PreToolUse": ["x", {"hooks": "x"}]},
            **agy_hooks()}
    write(agy_home / "hooks.json", data)
    assert registration.agy_report()["ok"]


def test_agy_on_path_with_no_home_is_not_ok_and_names_the_cause(claude_dir: Path, monkeypatch) -> None:
    """Correctness read of #34: no home directory and agy on PATH used to raise out of doctor."""
    bin_dir = Path(registration.shutil.which("cerberus")).parent
    (bin_dir / "agy").write_text("#!/bin/sh\n")
    (bin_dir / "agy").chmod(0o755)

    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(registration.Path, "home", staticmethod(no_home))
    report = registration.agy_report()
    assert report["ok"] is False and "no home directory" in report["problems"][0]


def test_agy_config_dir_that_cannot_be_inspected_counts_as_in_use(claude_dir: Path, tmp_path: Path,
                                                                    monkeypatch) -> None:
    """/code-review of #34: Python 3.12's is_dir re-raises EACCES; doctor must report, not raise."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    def denied(self: Path) -> bool:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(registration.Path, "is_dir", denied)
    assert registration.agy_in_use() is True
    report = registration.agy_report()
    assert report is not None and report["ok"] is False
