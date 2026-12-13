"""Bounded command policy checks, not a shell parser or an OS sandbox.

Interactive mode permits development tools but retains mandatory deny rules.
Allowlist mode compares exact native basenames (case-insensitively on Windows,
without substituting executable suffixes); it does not constrain an allowed program's
capabilities. Input inspection is deliberately conservative and stateless: it
cannot secure split writes, terminal editing, arbitrary interpreter code, or
commands assembled at runtime. The unprivileged OS token is the real boundary.

Overrides extend, never replace, the built-in deny rules. Custom regexes use a
restricted flat syntax: no groups (except leading flags), alternation, counted
repetition, or backreferences. Repetition is permitted in literal word sequences
with whitespace gaps, or once in a start-anchored pattern. Rejected patterns
abort initialization instead of silently disabling a rule.
"""

from __future__ import annotations

import os
import re
from typing import TYPE_CHECKING, NoReturn

from ..config import Settings
from ..exceptions import SecurityError
from ..models import PolicyDecision

if TYPE_CHECKING:
    from .audit import AuditLogger


_MAX_INPUT = 262_144
_MAX_RULES = 128
_MAX_PATTERN = 512
_MAX_ARGS = 1024
_SUFFIXES = (".exe", ".com", ".bat", ".cmd")
_SEPARATORS = frozenset({";", "|", "&", "\r", "\n", "(", ")"})
_BLOCKED = frozenset({
    "format", "diskpart", "bcdedit", "shutdown", "reboot", "halt",
    "poweroff", "mimikatz", "procdump", "procdump64", "runas", "sudo",
    "su", "gsudo", "psexec", "psexec64", "pkexec", "doas",
})
_SHELLS = frozenset({"powershell", "pwsh", "cmd", "bash", "sh", "zsh", "dash", "ksh"})
_PAYLOAD_FLAGS = frozenset({"-c", "-command", "/c", "/k", "-lc", "-ic"})
_WRAPPERS = frozenset({"env", "xargs", "start", ".", "exec", "command"})
_ENV_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_MAX_SHELL_LAYERS = 8
_WORD_GAPS = re.compile(r"(?:\\b)?[A-Za-z0-9_:-]+(?:\\s[+*][A-Za-z0-9_:-]+)+(?:\\b)?")
# Fixed-width alternatives and word boundaries; no nested or unbounded repeats.
_DEFAULT_PATTERNS = (
    ("credential_dump", re.compile(r"\b(?:mimikatz|sekurlsa|lsadump|comsvcs\.dll)\b", re.I)),
    ("encoded_powershell", re.compile(r"(?<![\w-])[-/]enc(?:odedcommand)?(?=$|[\s:=\"'])", re.I)),
)


def _basename(value: str) -> str:
    """Normalize both Windows and POSIX paths independent of the host OS."""
    name = value.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].casefold()
    for suffix in _SUFFIXES:
        if name.endswith(suffix):
            return name[:-len(suffix)]
    return name


def _allow_name(value: str) -> str:
    # An extension or separator that is literal on this OS must stay literal.
    return os.path.normcase(os.path.basename(value))


class _Separator(str):
    """A shell operator, distinct from a quoted or escaped argument of the same spelling."""


class _ShellWord(str):
    """A decoded word whose original quoting matters if a shell parses it again."""

    spelling: str


def _lex(text: str) -> list[str]:
    """Linear, conservative tokenization of common POSIX/CMD/PowerShell syntax."""
    tokens: list[str] = []
    word: list[str] = []
    quote: str | None = None
    start = i = 0

    def flush() -> None:
        if start < i:
            value, spelling = "".join(word), text[start:i]
            if value != spelling:
                marked = _ShellWord(value)
                marked.spelling = spelling
                value = marked
            tokens.append(value)
            word.clear()

    while i < len(text):
        char = text[i]
        if char in "^`" and i + 1 < len(text):
            # CMD caret / PowerShell backtick escapes and continuations.
            i += 1
            if text[i] not in "\r\n":
                word.append(text[i])
            elif text[i] == "\r" and i + 1 < len(text) and text[i + 1] == "\n":
                i += 1
        elif char == "\\" and i + 1 < len(text) and text[i + 1] in " \t\r\n\"';|&()/":
            i += 1
            if text[i] not in "\r\n":
                word.append(text[i])
            elif text[i] == "\r" and i + 1 < len(text) and text[i + 1] == "\n":
                i += 1
        elif char in "\"'":
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
            else:
                word.append(char)
        elif quote is None and (char.isspace() or char in _SEPARATORS):
            flush()
            start = i + 1
            if char in _SEPARATORS:
                tokens.append(_Separator(char))
        else:
            word.append(char)
        i += 1
    flush()
    return tokens


def _compile_override(pattern: str) -> re.Pattern[str]:
    """Accept a bounded, non-backtracking-explosive subset of Python regex."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > _MAX_PATTERN:
        raise ValueError("Invalid blocked regex length or type")
    body = pattern
    flags = re.match(r"^\(\?[aiu]+\)", body)
    if flags:
        body = body[flags.end():]
    if _WORD_GAPS.fullmatch(body):
        return re.compile(pattern, re.I)
    in_class = False
    escaped = False
    repeats = 0
    for char in body:
        if escaped:
            if char.isdigit() or char in {"g", "N"}:
                raise ValueError("Regex references are unsupported")
            escaped = False
            continue
        if char == "\\":
            escaped = True
        elif char == "[" and not in_class:
            in_class = True
        elif char == "]" and in_class:
            in_class = False
        elif not in_class:
            if char in "()|{}":
                raise ValueError("Complex blocked regex syntax is unsupported")
            if char in "*+?":
                repeats += 1
    if repeats > 1 or (repeats and not (body.startswith("^") or body.startswith(r"\A"))):
        raise ValueError("Regex repetition must be singular and start-anchored")
    return re.compile(pattern, re.I)


class CommandPolicyEngine:
    """Inspect launches and input; every denial emits ``policy.denied``."""

    def __init__(self, settings: Settings, audit: AuditLogger | None = None) -> None:
        if audit is None:
            from .audit import AuditLogger
            audit = AuditLogger(settings)
        self.audit = audit
        self.settings = settings
        self.mode = settings.policy_mode
        if not isinstance(self.mode, str) or self.mode not in {"interactive", "allowlist"}:
            self._invalid_config("Unsupported policy mode")
        limit = settings.max_input_chars
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_INPUT:
            self._invalid_config("Invalid input size bound")
        self.max_input_chars = limit
        overrides = settings.policy_overrides
        try:
            self.allowed_executables = self._names(overrides.allowed_executables, allow=True)
            self.blocked_executables = _BLOCKED | self._names(overrides.blocked_executables)
            patterns = overrides.blocked_patterns
            if not isinstance(patterns, (tuple, list)) or len(patterns) > _MAX_RULES:
                raise ValueError("Invalid blocked pattern collection")
            self.blocked_patterns = tuple(_compile_override(item) for item in patterns)
        except (AttributeError, TypeError, ValueError, re.error) as exc:
            self._invalid_config("Invalid policy overrides", exc)

    @staticmethod
    def _names(values: object, *, allow: bool = False) -> frozenset[str]:
        if not isinstance(values, (tuple, list)) or len(values) > _MAX_RULES:
            raise ValueError("Invalid executable rule collection")
        names: set[str] = set()
        for value in values:
            # Configuration is a basename allow/deny list, not paths or globs.
            if (not isinstance(value, str) or not value or len(value) > 255
                    or value != value.strip() or re.search(r"[\s/\\:*?\"'<>|\x00-\x1f]", value)):
                raise ValueError("Executable rules must be literal basenames")
            name = _allow_name(value) if allow else _basename(value)
            if not name or name in {".", ".."}:
                raise ValueError("Invalid executable basename")
            names.add(name)
        return frozenset(names)

    def _invalid_config(self, reason: str, cause: Exception | None = None) -> NoReturn:
        self.audit.log("policy.denied", "denied", rule="invalid_configuration", reason=reason)
        raise SecurityError(reason, code="POLICY_DENIED", details={"rule": "invalid_configuration"}) from cause

    def _deny(self, reason: str, rule: str, source: str) -> PolicyDecision:
        # Do not copy arbitrary commands, arguments, or stdin secrets into logs.
        self.audit.log("policy.denied", "denied", rule=rule, reason=reason, source=source)
        return PolicyDecision(allowed=False, reason=reason, rule=rule)

    def _validate_text(self, text: object, source: str) -> PolicyDecision | None:
        if not isinstance(text, str):
            return self._deny("Input must be text", "invalid_input", source)
        if len(text) > self.max_input_chars:
            return self._deny("Input exceeds the configured size bound", "input_too_large", source)
        if any((ord(char) < 32 and char not in "\t\r\n") or ord(char) == 127 for char in text):
            return self._deny("Control characters are not accepted as command text", "invalid_input", source)
        return None

    def _executable_rule(self, words: list[str], depth: int = 0) -> str | None:
        """Inspect one command at a time. Only a shell can reinterpret data as shell text."""
        start = 0
        for end, word in enumerate(words):
            if isinstance(word, _Separator):
                if rule := self._segment_rule(words[start:end], depth):
                    return rule
                start = end + 1
        return self._segment_rule(words[start:], depth)

    def _segment_rule(self, words: list[str], depth: int) -> str | None:
        i = 0
        while i < len(words):
            word = words[i]
            i += 1
            if _ENV_ASSIGNMENT.match(word):
                continue
            name = _basename(word)
            unescaped = _basename(re.sub(r"\\([A-Za-z])", r"\1", word))
            if name in self.blocked_executables or unescaped in self.blocked_executables:
                return "blocked_executable"
            if name in _WRAPPERS:
                # Skip common wrapper options, but never treat an ordinary
                # argument to a non-wrapper as another command.
                if name == "start":
                    title_seen = False
                    while i < len(words):
                        option = words[i]
                        if not title_seen and isinstance(option, _ShellWord) and option.spelling.startswith('"'):
                            # CMD treats this as a title; PowerShell's start
                            # alias can instead treat it as the executable.
                            if _basename(option) in self.blocked_executables:
                                return "blocked_executable"
                            title_seen = True
                            i += 1
                        elif option.casefold() in {"/b", "/wait", "/min", "/max", "/i"}:
                            i += 1
                        elif option.casefold() == "/d":
                            i += 2
                        else:
                            break
                while i < len(words) and words[i].startswith("-"):
                    option = words[i]
                    i += 1
                    if (name == "env" and option in {"-u", "--unset", "-C", "--chdir"}
                            or name == "xargs" and option in {"-n", "-P", "-I", "-L", "-s", "-d", "-a"}):
                        i += 1
                continue
            if name not in _SHELLS:
                return None  # The remaining words are arguments to this command.
            while i < len(words):
                switch = words[i].casefold()
                if switch in _PAYLOAD_FLAGS:
                    if i + 1 == len(words):
                        return None
                    if depth >= _MAX_SHELL_LAYERS:
                        return "shell_nesting_limit"
                    payload = words[i + 1]
                    if name in {"cmd", "powershell", "pwsh"} and i + 2 < len(words):
                        # In e.g. cmd /c echo "ok & halt", the ampersand is
                        # still quoted. Do not invent a second command here.
                        payload = " ".join(w.spelling if isinstance(w, _ShellWord) else w for w in words[i + 1:])
                    return self._executable_rule(_lex(payload), depth + 1)
                if not (switch.startswith("-") or (name == "cmd" and switch.startswith("/"))):
                    break
                i += 1
        return None

    def _inspect(self, text: str, source: str, *, argv: list[str] | None = None) -> PolicyDecision | None:
        rule = self._executable_rule(_lex(text) if argv is None else argv)
        if rule:
            reason = "Blocked executable detected" if rule == "blocked_executable" else "Shell nesting limit exceeded"
            return self._deny(reason, rule, source)
        # Pattern and compound rules retain their conservative, full-text scope.
        flat = text.replace("\"", " ").replace("'", " ")
        # An additional view catches POSIX escaped letters. Preserve the original
        # view as well so Windows path separators retain their meaning.
        views = (text, flat, re.sub(r"\\([A-Za-z])", r"\1", flat))
        for view in views:
            tokens = _lex(view)
            lowered = [token.casefold() for token in tokens]
            normalized = " ".join(tokens)
            for rule, pattern in _DEFAULT_PATTERNS:
                if pattern.search(view) or pattern.search(normalized):
                    return self._deny("Built-in dangerous command pattern detected", rule, source)
            for index, pattern in enumerate(self.blocked_patterns):
                if pattern.search(view) or pattern.search(normalized):
                    return self._deny("Configured blocked pattern detected", f"blocked_pattern:{index}", source)
            # Compute segment suffix properties once, rather than rescanning
            # the rest of the line for each token (which would be quadratic).
            recursive_suffix = [False] * (len(tokens) + 1)
            force_suffix = [False] * (len(tokens) + 1)
            root_suffix = [False] * (len(tokens) + 1)
            elevation_suffix = [False] * (len(tokens) + 1)
            for index in range(len(tokens) - 1, -1, -1):
                arg = lowered[index]
                if arg in _SEPARATORS:
                    continue
                short_option = arg.startswith("-") and not arg.startswith("--")
                recursive_suffix[index] = recursive_suffix[index + 1] or arg == "--recursive" or (short_option and "r" in arg)
                force_suffix[index] = force_suffix[index + 1] or arg == "--force" or (short_option and "f" in arg)
                root_suffix[index] = root_suffix[index + 1] or arg.rstrip("/") == "" or arg in {"/*", "/.", "/.."}
                elevation_suffix[index] = elevation_suffix[index + 1] or arg == "-verb:runas" or (arg == "-verb" and index + 1 < len(tokens) and lowered[index + 1] == "runas")
            for index, token in enumerate(lowered):
                name = _basename(token)
                following = lowered[index + 1:index + 3]
                if name == "net" and following and following[0] in {"user", "users", "localgroup"}:
                    return self._deny("Account-management command blocked", "net_user", source)
                if name == "reg" and len(following) >= 2 and following[0] == "delete":
                    key = following[1].replace("/", "\\")
                    if key in {"hklm", "hkey_local_machine"} or key.startswith(("hklm\\", "hkey_local_machine\\")):
                        return self._deny("Machine registry deletion blocked", "reg_delete_hklm", source)
                if name == "start-process" and elevation_suffix[index + 1]:
                    return self._deny("Privilege elevation blocked", "privilege_elevation", source)
                if name == "rm" and recursive_suffix[index + 1] and force_suffix[index + 1] and root_suffix[index + 1]:
                    return self._deny("Recursive forced root deletion blocked", "rm_root", source)
        return None

    def check_command(self, executable: str, args: list[str]) -> PolicyDecision:
        """Check a direct argv launch and any textual shell/interpreter payload."""
        source = "command"
        invalid = self._validate_text(executable, source)
        if invalid is not None:
            return invalid
        if not executable.strip() or executable != executable.strip() or any(char in executable for char in "\r\n;|&<>`^"):
            return self._deny("Invalid executable name", "invalid_executable", source)
        if not isinstance(args, list) or len(args) > _MAX_ARGS:
            return self._deny("Arguments must be a bounded list of strings", "invalid_arguments", source)
        total = len(executable)
        for arg in args:
            invalid = self._validate_text(arg, source)
            if invalid is not None:
                return invalid
            total += len(arg) + 1
            if total > self.max_input_chars:
                return self._deny("Command exceeds the configured size bound", "input_too_large", source)
        name = _basename(executable)
        if not name or name in {".", ".."}:
            return self._deny("Invalid executable basename", "invalid_executable", source)
        if name in self.blocked_executables:
            return self._deny("Executable is blocked", "blocked_executable", source)
        argv = [executable, *args]
        decision = self._inspect(" ".join(argv), source, argv=argv)
        if decision is not None:
            return decision
        if self.mode == "allowlist" and _allow_name(executable) not in self.allowed_executables:
            return self._deny("Executable is not explicitly allowed", "not_allowlisted", source)
        # Strict mode also inspects an allowed shell's command payload. Listing a
        # shell is not an implicit exemption for every command it can launch.
        if self.mode == "allowlist" and name in _SHELLS:
            if name in {"powershell", "pwsh"}:
                startup, payload_flags = {"-nologo", "-noprofile", "-noninteractive"}, {"-c", "-command"}
            elif name == "cmd":
                startup, payload_flags = {"/d", "/q"}, {"/c", "/k"}
            else:
                startup, payload_flags = {"--noprofile", "--norc", "-i"}, {"-c", "-lc", "-ic"}
            for index, arg in enumerate(args):
                switch = arg.casefold() if name in {"pwsh", "powershell", "cmd"} else arg
                if switch in startup:
                    continue
                if switch in payload_flags:
                    payload = " ".join(args[index + 1:])
                    decision = self._allowlisted_input(payload, source)
                    if decision is not None:
                        return decision
                    break
                return self._deny("Unrecognized shell startup argument", "unsupported_syntax", source)
        return PolicyDecision(allowed=True)

    def _allowlisted_input(self, text: str, source: str) -> PolicyDecision | None:
        # Dynamic shell constructs cannot yield a reliable literal basename.
        if any(char in text for char in "$%`^<>\\"):
            # Backslashes in literal Windows paths are handled by _basename;
            # reject only dynamic/escape syntax, not ordinary path separators.
            if any(char in text for char in "$%`^<>") or re.search(r"\\[\s\"';|&()]", text):
                return self._deny("Dynamic shell syntax is unsupported in allowlist input", "unsupported_syntax", source)
        expecting_command = True
        tokens = _lex(text)
        for index, token in enumerate(tokens):
            if isinstance(token, _Separator):
                if token in {"(", ")"}:
                    return self._deny("Compound shell syntax is unsupported", "unsupported_syntax", source)
                expecting_command = True
            elif expecting_command:
                if "=" in token or _allow_name(token) not in self.allowed_executables:
                    return self._deny("Input executable is not explicitly allowed", "not_allowlisted", source)
                if _basename(token) in _SHELLS and index + 1 < len(tokens) and not isinstance(tokens[index + 1], _Separator):
                    return self._deny("Nested shell arguments are unsupported in allowlist input", "unsupported_syntax", source)
                expecting_command = False
        return None

    def check_input(self, text: str) -> PolicyDecision:
        """Inspect one bounded stdin write without claiming cross-write isolation."""
        source = "input"
        invalid = self._validate_text(text, source)
        if invalid is not None:
            return invalid
        decision = self._inspect(text, source)
        if decision is not None:
            return decision
        if self.mode == "allowlist":
            decision = self._allowlisted_input(text, source)
            if decision is not None:
                return decision
        return PolicyDecision(allowed=True)
