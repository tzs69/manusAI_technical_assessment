"""Build bounded child environments without blindly inheriting host secrets.

Passthrough is a trusted administrator opt-in, not an override-policy bypass.
Server control variables are never inherited, even when explicitly configured.
This is launch-time hygiene, not a sandbox for an already running shell.
"""

from __future__ import annotations

import os
import re
from typing import NoReturn

from ..config import Settings
from ..exceptions import SecurityError
from .audit import AuditLogger


# Exact names on POSIX; Windows names are compared and emitted in uppercase.
SAFE_HOST_VARS = frozenset(
    {
        "PATH", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "TMPDIR", "PATHEXT",
        "WINDIR", "OS", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES",
        "LC_COLLATE", "LC_NUMERIC", "LC_TIME", "LC_MONETARY", "TERM", "COLORTERM",
        "TZ", "HOME", "USER", "LOGNAME", "SHELL", "USERPROFILE", "USERNAME",
        "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
        "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
        "PROCESSOR_LEVEL", "PROCESSOR_REVISION",
    }
)

# Protect executable resolution and system/runtime discovery as well as
# interpreter, shell, profiler and dynamic-loader startup injection.
BLOCKED_OVERRIDE_VARS = frozenset(
    {
        "PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "OS", "SHELL",
        "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
        "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432",
        "NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE",
        "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONINSPECT",
        "PYTHONBREAKPOINT", "PYTHONUSERBASE", "PYTHONEXECUTABLE",
        "PYTHONPLATLIBDIR", "PYTHONWARNINGS", "PYTHONPYCACHEPREFIX",
        "__PYVENV_LAUNCHER__", "VIRTUAL_ENV", "VIRTUAL_ENV_PROMPT",
        "PROMPT_COMMAND", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "IFS",
        "CDPATH", "GLOBIGNORE", "ZDOTDIR", "FPATH", "BASH_LOADABLES_PATH",
        "PSMODULEPATH", "PSEXECUTIONPOLICYPREFERENCE",
        "RUBYOPT", "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERLLIB",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
        "JAVA_HOME", "JRE_HOME", "DOTNET_ROOT", "DOTNET_ROOT_X86",
        "DOTNET_ROOT_X64", "DOTNET_ROOT_ARM64", "DOTNET_STARTUP_HOOKS",
        "DOTNET_ADDITIONAL_DEPS", "DOTNET_SHARED_STORE", "DOTNET_HOST_PATH",
        "DOTNET_MULTILEVEL_LOOKUP", "GIT_EXEC_PATH", "GIT_CONFIG",
        "GIT_CONFIG_SYSTEM", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS",
        "SSH_ASKPASS", "OPENSSL_CONF", "OPENSSL_MODULES", "SSLKEYLOGFILE",
        "GCONV_PATH", "LOCPATH", "NLSPATH",
    }
)
BLOCKED_OVERRIDE_PREFIXES = (
    "LD_", "DYLD_", "_RLD_", "LDR_", "COR_", "CORECLR_", "COMPLUS_",
    "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_", "BASH_FUNC_",
)
SECRET_NAME_PARTS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL", "AUTH")
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*", re.ASCII)
MAX_NAME_CHARS = 128
MAX_VALUE_CHARS = 4096
MAX_ENV_VARS = 256
# Includes name=value terminators and the final environment-block terminator.
# UTF-16 code units on Windows, UTF-8 bytes on POSIX.
MAX_ENV_SIZE = 32767


class EnvSanitizer:
    """Construct a fresh, validated environment for each child session.

    Ordinary project settings (including explicitly supplied project secrets)
    may be overridden. Executable resolution and startup injection variables
    cannot. Configured host passthrough can intentionally expose host secrets,
    but cannot expose any MCP_TERM_* server configuration.
    """

    def __init__(self, settings: Settings, audit: AuditLogger | None = None) -> None:
        self.settings = settings
        self.audit = AuditLogger(settings) if audit is None else audit

    def _deny(self, reason: str) -> NoReturn:
        # Do not include names, values, reprs, or exception text: even malformed
        # names can contain credentials. Reasons are internal constant strings.
        self.audit.log("env.denied", "denied", reason=reason)
        raise SecurityError(
            "Environment rejected: " + reason + ".",
            code="ENV_DENIED",
            details={"reason": reason},
        ) from None

    def _validate_pair(self, name: object, value: object, *, host: bool) -> None:
        if not isinstance(name, str):
            self._deny("invalid variable name")
        if len(name) > MAX_NAME_CHARS:
            self._deny("variable name exceeds size limit")
        # Windows supplies ProgramFiles(x86); it is a curated host-only
        # exception, never a relaxation of the override name grammar.
        host_exception = host and os.name == "nt" and name.upper() == "PROGRAMFILES(X86)"
        if ENV_NAME_RE.fullmatch(name) is None and not host_exception:
            self._deny("invalid variable name")
        if not isinstance(value, str):
            self._deny("variable value must be a string")
        if len(value) > (MAX_ENV_SIZE if host else MAX_VALUE_CHARS):
            self._deny("variable value exceeds size limit")
        if "\x00" in value:
            self._deny("variable value contains a null byte")
        # Reject lone surrogates before a backend can raise an exception that
        # exposes raw environment data while encoding the process block.
        try:
            value.encode("utf-16-le" if os.name == "nt" else "utf-8")
        except UnicodeError:
            self._deny("variable value is not encodable")

    def _check_bounds(self, environment: dict[str, str]) -> None:
        if len(environment) > MAX_ENV_VARS:
            self._deny("environment exceeds variable count limit")
        size = 1
        for name, value in environment.items():
            entry = name + "=" + value + "\x00"
            if os.name == "nt":
                size += len(entry.encode("utf-16-le")) // 2
            else:
                size += len(entry.encode("utf-8"))
            if size > MAX_ENV_SIZE:
                self._deny("environment exceeds aggregate size limit")

    def build_env(self, overrides: dict[str, str] | None = None) -> dict[str, str]:
        """Return a fresh bounded environment, or audit and raise ENV_DENIED.

        All override blocking is case-insensitive, including on POSIX. POSIX
        inheritance and project names remain case-sensitive. On Windows every
        output name is canonical uppercase and duplicate override spellings are
        rejected rather than relying on process-backend merge order.
        """
        windows = os.name == "nt"
        if overrides is not None and not isinstance(overrides, dict):
            self._deny("overrides must be a dictionary")
        if overrides is not None and len(overrides) > MAX_ENV_VARS:
            self._deny("overrides exceed variable count limit")

        passthrough: set[str] = set()
        for name in self.settings.env_passthrough:
            # Configuration may also be constructed directly, outside from_env.
            self._validate_pair(name, "", host=True)
            if name.upper().startswith("MCP_TERM_"):
                continue
            passthrough.add(name.upper() if windows else name)
            if len(passthrough) > MAX_ENV_VARS:
                self._deny("passthrough exceeds variable count limit")

        environment: dict[str, str] = {}
        for name, value in os.environ.items():
            upper = name.upper()
            if upper.startswith("MCP_TERM_"):
                continue
            lookup = upper if windows else name
            explicit = lookup in passthrough
            if lookup not in SAFE_HOST_VARS and not explicit:
                continue
            if not explicit and any(part in upper for part in SECRET_NAME_PARTS):
                continue
            self._validate_pair(name, value, host=True)
            if lookup in environment:
                self._deny("duplicate host variable name")
            environment[lookup] = value

        seen: set[str] = set()
        for name, value in (overrides.items() if overrides is not None else ()):
            self._validate_pair(name, value, host=False)
            upper = name.upper()
            if (
                upper.startswith("MCP_TERM_")
                or upper in BLOCKED_OVERRIDE_VARS
                or upper.startswith(BLOCKED_OVERRIDE_PREFIXES)
            ):
                self._deny("protected variable override")
            lookup = upper if windows else name
            if lookup in seen:
                self._deny("duplicate override variable name")
            seen.add(lookup)
            environment[lookup] = value

        self._check_bounds(environment)
        return environment
