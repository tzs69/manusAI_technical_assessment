"""Policy decisions only: no command in this module is ever executed."""

from dataclasses import replace
import os

import pytest

from mcp_terminal.config import PolicyOverrides
from mcp_terminal.models import PolicyDecision
from mcp_terminal.security.policy import CommandPolicyEngine


@pytest.fixture
def policy(settings, audit):
    return CommandPolicyEngine(replace(settings, policy_mode="interactive"), audit)


@pytest.fixture
def allowlist_policy(settings, audit):
    overrides = PolicyOverrides(
        allowed_executables=("python.exe", "pytest.exe", "echo", "cmd.exe", "powershell.exe"),
    )
    return CommandPolicyEngine(
        replace(settings, policy_mode="allowlist", policy_overrides=overrides), audit
    )


def assert_allowed(decision):
    assert isinstance(decision, PolicyDecision)
    assert decision.allowed is True
    assert decision.reason is None
    assert decision.rule is None


def assert_denied_and_logged(decision, events, before, source, rule=None):
    assert isinstance(decision, PolicyDecision)
    assert decision.allowed is False
    assert decision.reason
    assert decision.rule
    if rule is not None:
        assert decision.rule == rule
    new_events = events()[before:]
    assert len(new_events) == 1
    event = new_events[0]
    assert event["event"] == "policy.denied"
    assert event["outcome"] == "denied"
    assert event["source"] == source
    assert event["rule"] == decision.rule
    assert event["reason"] == decision.reason
    assert event["ts"]
    assert not {"command", "args", "input", "text"}.intersection(event)


@pytest.mark.parametrize(
    "executable,args",
    [
        ("python.exe", ["--version"]),
        ("python.exe", ["-m", "pytest", "tests/unit"]),
        ("git.exe", ["status", "--short"]),
        ("node.exe", ["--version"]),
        ("npm.cmd", ["test"]),
        ("powershell.exe", ["-NoProfile"]),
        ("cmd.exe", ["/d"]),
        ("pwsh.exe", ["-NoProfile"]),
        ("bash.exe", []),
        ("echo", ["check", "format", "of", "output"]),
        ("pytest.exe", ["-k", "shutdown"]),
        ("python.exe", ["-c", "print('please reboot later')"]),
    ],
)
def test_interactive_allows_dev_commands_and_benign_arguments(
    policy, audit_events, executable, args
):
    before = audit_events()
    assert_allowed(policy.check_command(executable, args))
    assert audit_events() == before


@pytest.mark.parametrize(
    "text",
    [
        "git status --short",
        "python -m pytest tests/unit",
        "npm test",
        "echo check format of output",
        "pytest -k shutdown",
        "python -c \"print('please reboot later')\"",
        "echo ready\r\npytest -q\n",
        "",
        " \t\r\n",
    ],
)
def test_interactive_allows_benign_input(policy, audit_events, text):
    before = audit_events()
    assert_allowed(policy.check_input(text))
    assert audit_events() == before


@pytest.mark.parametrize(
    "executable,args,rule",
    [
        ("sudo", ["id"], "blocked_executable"),
        ("runas", [], "blocked_executable"),
        ("format", ["C:"], "blocked_executable"),
        (r"C:\Windows\System32\FORMAT.EXE", ["C:"], "blocked_executable"),
        ("cmd.exe", ["/c", "format C:"], "blocked_executable"),
        ("powershell.exe", ["-Command", "sudo id"], "blocked_executable"),
        ("powershell.exe", ["-EncodedCommand", ""], "encoded_powershell"),
        ("Start-Process", ["-Verb", "RunAs"], "privilege_elevation"),
        ("reg", ["delete", "HKLM"], "reg_delete_hklm"),
        ("rm", ["-rf", "/"], "rm_root"),
        ("net", ["user"], "net_user"),
    ],
)
def test_static_denied_launches_are_audited(
    policy, audit_events, executable, args, rule
):
    before = len(audit_events())
    decision = policy.check_command(executable, args)
    assert_denied_and_logged(decision, audit_events, before, "command", rule)


@pytest.mark.parametrize(
    "text,rule",
    [
        ("sudo id", "blocked_executable"),
        ("runas", "blocked_executable"),
        ("format C:", "blocked_executable"),
        ("s^udo id", "blocked_executable"),
        ('cmd /c "format C:"', "blocked_executable"),
        ('powershell -Command "sudo id"', "blocked_executable"),
        ("powershell -EncodedCommand", "encoded_powershell"),
        ("Start-Process -Verb RunAs", "privilege_elevation"),
        ("reg delete HKLM", "reg_delete_hklm"),
        ("rm -rf /", "rm_root"),
        ("net user", "net_user"),
    ],
)
def test_supplied_static_denied_input_is_audited(policy, audit_events, text, rule):
    before = len(audit_events())
    decision = policy.check_input(text)
    assert_denied_and_logged(decision, audit_events, before, "input", rule)


@pytest.mark.parametrize("executable", ["python.exe", "pytest.exe"])
def test_allowlist_accepts_native_executable_basename(
    allowlist_policy, settings, executable
):
    path = os.path.join(str(settings.allowed_roots[0]), "tools", executable)
    assert_allowed(allowlist_policy.check_command(path, ["--version"]))


@pytest.mark.parametrize("executable", ["python", "python-helper.exe", "git.exe"])
def test_allowlist_requires_exact_configured_executable(
    allowlist_policy, audit_events, executable
):
    before = len(audit_events())
    decision = allowlist_policy.check_command(executable, [])
    assert_denied_and_logged(decision, audit_events, before, "command", "not_allowlisted")


@pytest.mark.parametrize(
    "executable,args",
    [
        ("cmd.exe", ["/d", "/c", "pytest.exe -k shutdown"]),
        ("powershell.exe", ["-NoProfile", "-Command", "echo check format of output"]),
    ],
)
def test_allowlisted_shell_accepts_allowlisted_benign_payload(
    allowlist_policy, executable, args
):
    assert_allowed(allowlist_policy.check_command(executable, args))


@pytest.mark.parametrize(
    "executable,args,rule",
    [
        ("cmd.exe", ["/c", "git.exe status"], "not_allowlisted"),
        ("powershell.exe", ["-Command", "git.exe status"], "not_allowlisted"),
        ("cmd.exe", ["/c", "format C:"], "blocked_executable"),
        ("powershell.exe", ["-Command", "sudo id"], "blocked_executable"),
        ("powershell.exe", ["-EncodedCommand", ""], "encoded_powershell"),
    ],
)
def test_allowlisted_shell_does_not_exempt_its_payload(
    allowlist_policy, audit_events, executable, args, rule
):
    before = len(audit_events())
    decision = allowlist_policy.check_command(executable, args)
    assert_denied_and_logged(decision, audit_events, before, "command", rule)


def test_allowlist_inspects_each_input_command(allowlist_policy, audit_events):
    assert_allowed(allowlist_policy.check_input("echo ready\npytest.exe -k shutdown"))
    before = len(audit_events())
    decision = allowlist_policy.check_input("echo ready\ngit.exe status")
    assert_denied_and_logged(decision, audit_events, before, "input", "not_allowlisted")


def test_allowlisting_cannot_override_builtin_denial(settings, audit, audit_events):
    overrides = PolicyOverrides(allowed_executables=("sudo",))
    engine = CommandPolicyEngine(
        replace(settings, policy_mode="allowlist", policy_overrides=overrides), audit
    )
    before = len(audit_events())
    decision = engine.check_command("sudo", ["id"])
    assert_denied_and_logged(decision, audit_events, before, "command", "blocked_executable")


def test_custom_rules_extend_builtin_rules(settings, audit, audit_events):
    overrides = PolicyOverrides(
        blocked_executables=("deployment-tool.exe",),
        blocked_patterns=(r"\bproduction-deploy\b",),
    )
    engine = CommandPolicyEngine(replace(settings, policy_overrides=overrides), audit)
    for executable, args, rule in [
        ("deployment-tool.exe", [], "blocked_executable"),
        ("echo", ["production-deploy"], "blocked_pattern:0"),
        ("format", ["C:"], "blocked_executable"),
    ]:
        before = len(audit_events())
        decision = engine.check_command(executable, args)
        assert_denied_and_logged(decision, audit_events, before, "command", rule)


def test_input_size_boundary(settings, audit, audit_events):
    engine = CommandPolicyEngine(replace(settings, max_input_chars=64), audit)
    assert_allowed(engine.check_input("x" * 64))
    before = len(audit_events())
    decision = engine.check_input("x" * 65)
    assert_denied_and_logged(decision, audit_events, before, "input", "input_too_large")


def test_command_size_counts_executable_and_argument_separator(settings, audit, audit_events):
    engine = CommandPolicyEngine(replace(settings, max_input_chars=64), audit)
    assert_allowed(engine.check_command("echo", ["x" * 59]))
    before = len(audit_events())
    decision = engine.check_command("echo", ["x" * 60])
    assert_denied_and_logged(decision, audit_events, before, "command", "input_too_large")


@pytest.mark.parametrize("text", ["echo\x00ready", "echo\x1bready", "echo\x7fready"])
def test_control_characters_in_input_are_denied(policy, audit_events, text):
    before = len(audit_events())
    decision = policy.check_input(text)
    assert_denied_and_logged(decision, audit_events, before, "input", "invalid_input")
