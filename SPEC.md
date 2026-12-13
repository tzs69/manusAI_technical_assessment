# SPEC: MCP Server Terminal Controller (`mcp-terminal`)

> **Status:** Locked v1.0 for implementation
> **Stack:** Python 3.12.7 (`.venv\Scripts\python.exe`) + Official `mcp` 2.3.0 SDK (`from mcp.server.mcpserver import MCPServer`, successor to v1 `FastMCP`) + `pywinpty` 3.1.2 (Windows ConPTY) + `starlette`/`uvicorn`
> **Security Posture:** Workspace-Scoped Interactive Mode (auth required by default, CWD jailed, env sanitized, policy enforced, audit logged)

---

## 1. Objectives & Acceptance Criteria

### 1.1 Functional Goals

1. **Persistent Multi-Session Terminal Control:** Create, inspect, list, resize, and terminate multiple concurrent local terminal sessions (interactive shells or direct executables) backed by a real PTY (Windows ConPTY via `pywinpty`).

1. **Incremental Cursor-Based Output Streaming:** Bounded per-session ring buffer with monotonically increasing character cursors (`next_cursor`), truncation detection (`truncated: true`), optional ANSI stripping (default `true` for agent ergonomics), and long-polling (`wait_ms`, `wait_for_regex`) to eliminate busy-polling.

1. **True Interactive Process Control:** Write stdin text/lines to interactive processes (e.g., Python/Node REPLs, confirmation prompts) and send control keys/signals (`ctrl_c`, `ctrl_d`, `ctrl_z`, `enter`, `tab`, `escape`, arrow keys) without killing the parent shell.

1. **Clean Lifecycle & Process-Tree Termination:** Explicit session states (`running`, `exited`, `terminated`, `timed_out`), exit code capture, automatic idle & max-lifetime reaping, and full Windows process-tree cleanup (`taskkill /PID <pid> /T /F`) so child processes never leak as zombies.

1. **Client-Agnostic Dual Transports:** Support both `stdio` (default for local coding agents: Codex, Antigravity/agy, Claude Desktop, Manus Desktop) and `streamable-http` (for URL-based MCP clients and browser login redirects).

### 1.2 Core Security Goals (First-Class Acceptance Criteria)

1. **Unprivileged Execution Boundary (`PrivilegeGuard` — Fail-Closed, OS-Enforced):**
  - **Never rely on prompt instructions or command filtering to enforce the privilege boundary.** The server MUST assume an unprivileged OS user and **refuse to start** if running elevated:
    - **Windows:** Checks Win32 token elevation / `ctypes.windll.shell32.IsUserAnAdmin()` and `SYSTEM` SID; if elevated as Administrator or `SYSTEM`, logs `security.privilege_denied` and aborts startup with a non-zero exit code.
    - **POSIX:** Checks `os.geteuid() == 0` or `os.getuid() == 0`; if `root`, logs `security.privilege_denied` and aborts startup.
  - Child PTY processes inherit only this unprivileged OS token. Command policy blocking of elevation tools (`runas`, `Start-Process -Verb RunAs`, `sudo`, `su`, `gsudo`, `psexec`) is strictly secondary defense-in-depth, not the primary boundary.

1. **Key-Challenge Authentication with Session TTL & 1-Minute Lockout:**
  - Auth is **enabled by default** (`MCP_TERM_AUTH_REQUIRED=true`).
  - Supports **Browser Login / Key Challenge Redirect** (`http://127.0.0.1:<port>/auth/login?challenge_id=...`) in BOTH `streamable-http` and `stdio` modes (via a lightweight localhost-only auth micro-server in `stdio` mode) so the human enters the master key in a browser and the LLM never sees the raw key in chat context.
  - Also supports headless **HMAC-SHA256 Challenge-Response** (`auth_request_challenge` -> `auth_verify(challenge_id, hmac_hex)`) for automated clients/tests without sending the raw key.
  - Successful verification unlocks an authenticated session window for a configurable TTL (`MCP_TERM_AUTH_TTL_SEC`, default `1800` seconds / 30 min).
  - **Failed verification immediately locks out further auth attempts for 60 seconds** (`MCP_TERM_AUTH_MAX_FAILURES=1`, `MCP_TERM_AUTH_LOCKOUT_SEC=60`), returning `retry_after_sec` and rejecting attempts without re-evaluating the key during lockout.

1. **Structured Audit Logging (Core Goal):**
  - Every security-relevant event (`auth.challenge`, `auth.success`, `auth.failed`, `auth.lockout`, `auth.logout`, `auth.expired`, `policy.denied`, `path.denied`, `env.denied`, `session.created`, `session.input`, `session.control`, `session.terminated`, `session.reaped`) is written as structured JSON Lines (JSONL) to a configurable log file (`MCP_TERM_AUDIT_LOG`, default `.mcp_terminal_audit.jsonl`) and/or `stderr` (never `stdout`), with automatic redaction of auth tokens/keys and sensitive patterns.

1. **Workspace CWD Confinement (`PathGuard`):**
  - Sessions can only start in canonicalized existing directories strictly inside `MCP_TERM_ALLOWED_ROOTS` (default: current workspace root).
  - Canonicalizes every requested `cwd` via `os.path.realpath(..., strict=True)` *before* checking `Path.is_relative_to(root)` (never naive string prefix matching, which fails on sibling prefixes like `C:\dev\proj_evil`).
  - Explicitly blocks `..` traversal, symlinks/Windows NTFS junctions pointing outside the root, UNC paths (`\\server\share`), Windows extended/device paths (`\\?\`, `\\.\`), NTFS Alternate Data Streams (`:`), null bytes, and reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`).
  - **Trust Boundary Note:** `PathGuard` strictly enforces the *session launch boundary* at the MCP API layer. In Workspace-Scoped Interactive Mode, once an interactive shell runs, OS-level user permissions/ACLs (not `PathGuard` alone) govern what files that unprivileged shell can access if the user/agent later runs `cd ..` inside the shell. True filesystem chroot/container isolation requires OS sandboxing (listed under Non-Goals).

1. **Environment Hygiene (`EnvSanitizer`):**
  - Child sessions do NOT blindly inherit the host environment. Only an explicit safe allowlist (`PATH`, `SYSTEMROOT`, `COMSPEC`, `TEMP`, `TMP`, `PATHEXT`, `WINDIR`, `OS`, `LANG`, `TERM`, etc.) plus explicitly configured passthrough vars are inherited.
  - User-supplied `env` overrides are validated against a denylist of injection/hijack variables (`NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `COMSPEC`, `PATHEXT`, `PROMPT_COMMAND`, `BASH_ENV`, `ENV`, `PSModulePath`) and key/value size bounds.

1. **Command Policy Enforcement (`CommandPolicyEngine`):**
  - Workspace-scoped interactive default: allows standard shells (`powershell.exe`, `cmd.exe`, `pwsh.exe`, `bash.exe`) and dev commands while enforcing configurable blocked executables/regex patterns (e.g., destructive system commands, privilege escalation, credential dumping patterns) and optional strict allowlist mode (`MCP_TERM_POLICY_MODE=interactive|allowlist`).
  - Policy checks apply to `create_session` commands/args AND `initial_command` / `write_input` line inspection (best-effort defense-in-depth with explicit audit logging).

1. **Resource Bounds & Anti-DoS:**
  - Max concurrent sessions (`MCP_TERM_MAX_SESSIONS`, default `10`).
  - Bounded ring buffer per session (`MCP_TERM_MAX_BUFFER_CHARS`, default `524288` chars / ~512KB).
  - Bounded input length per call (`MCP_TERM_MAX_INPUT_CHARS`, default `16384`), bounded `cols`/`rows` (`20..300` x `5..120`), bounded `wait_ms` (`0..30000`).
  - Automatic idle timeout (`MCP_TERM_IDLE_TIMEOUT_SEC`, default `900`) and max session lifetime (`MCP_TERM_MAX_LIFETIME_SEC`, default `3600`).

1. **HTTP Transport Hardening:**
  - Binds to `127.0.0.1` by default.
  - Enforces `Origin` and `Host` allowlist validation (prevents DNS rebinding and cross-site CSRF from malicious browser tabs, per MCP specification).
  - Constant-time Bearer token check on `/mcp` requests; unauthenticated requests return `401` with `WWW-Authenticate: Bearer` and login redirect URL.

### 1.3 Non-Goals

- Cloud-hosted runtime or remote multi-host deployment (localhost execution on the local machine is sufficient for the E2E POC).

- Full VT100/curses 2D framebuffer emulation (`vim`, `htop` full-screen rendering).

- OS/container-level sandboxing (Docker, Hyper-V, Windows AppContainer)—application-level defense-in-depth and its trust boundary are explicitly documented in `README.md`.

- Multi-user identity provider / external OAuth2 IdP integration.

- Session persistence across server process restarts.

---

## 2. Repository Structure & Parallel Subtask Ownership

> **Subtask Coordination Rule:** Every parallel track owns ONLY its designated files. `config.py` and `models.py` are shared foundation contracts frozen before parallel work starts.

```
C:\dev\manusAI_technical_assessment\
├── SPEC.md                              # [Foundation - Supervisor]
├── pyproject.toml                       # [Foundation - Supervisor]
├── .env.example                         # [Foundation - Supervisor]
├── README.md                            # [Track D - Docs & E2E]
├── src/
│   └── mcp_terminal/
│       ├── __init__.py                  # [Foundation]
│       ├── __main__.py                  # [Track C]
│       ├── exceptions.py                # [Foundation - Frozen contract]
│       ├── config.py                    # [Foundation - Frozen contract]
│       ├── models.py                    # [Foundation - Frozen contract]
│       ├── backend/                     # [Track A - Core Terminal Engine]
│       │   ├── __init__.py
│       │   ├── base.py                  # ProcessHandle / ProcessBackend protocols
│       │   ├── pty_backend.py           # Windows ConPTY (pywinpty) + POSIX fallback
│       │   └── process_tree.py          # Windows taskkill /T /F + POSIX pgid cleanup
│       ├── sessions/                    # [Track A - Core Terminal Engine]
│       │   ├── __init__.py
│       │   ├── ring_buffer.py           # CursorRingBuffer + strip_ansi()
│       │   ├── session.py               # TerminalSession state machine + async reader/waiters
│       │   └── manager.py               # SessionManager + reaper loop + graceful shutdown
│       ├── security/                    # [Track B - Security, Auth & Audit]
│       │   ├── __init__.py
│       │   ├── privilege.py             # PrivilegeGuard (fail-closed non-root/non-Admin check)
│       │   ├── audit.py                 # AuditLogger (JSONL + stderr + secret redaction)
│       │   ├── path_guard.py            # PathGuard (canonicalize, jail, symlink/UNC/device checks)
│       │   ├── env_sanitizer.py         # EnvSanitizer (allowlist + blocked overrides)
│       │   ├── policy.py                # CommandPolicyEngine (interactive denylist + allowlist mode)
│       │   └── auth.py                  # AuthManager (challenges, HMAC/key verify, TTL, 60s lockout)
│       └── server/                      # [Track C - MCP Server & Transports]
│           ├── __init__.py
│           ├── auth_http.py             # Starlette routes for /auth/login, /auth/challenge, /auth/verify, /auth/logout
│           ├── http_security.py         # ASGI middleware (Origin/Host guard, Bearer auth, body limit)
│           ├── mcp_app.py               # FastMCP app registering all tools & resources
│           └── cli.py                   # CLI parser & stdio/http runner (incl. localhost auth server for stdio)
└── tests/                               # [Track D - Tests & Security Verification]
    ├── conftest.py
    ├── unit/
    │   ├── test_ring_buffer.py
    │   ├── test_path_guard.py
    │   ├── test_env_sanitizer.py
    │   ├── test_policy.py
    │   ├── test_auth.py
    │   └── test_audit.py
    ├── integration/
    │   ├── test_pty_sessions.py
    │   └── test_process_tree.py
    ├── security/
    │   └── test_security_suite.py
    └── e2e/
        ├── test_mcp_stdio.py
        └── test_mcp_http.py
```

---

## 3. Configuration Contract (`config.py`)

All settings load from environment variables (with sensible secure defaults) and optional JSON policy file:

| Env Var | Default | Description |
| --- | --- | --- |
| `MCP_TERM_ALLOWED_ROOTS` | Workspace CWD | Path-separator (`;` on Win, `:` on POSIX) list of allowed root dirs |
| `MCP_TERM_DEFAULT_SHELL` | `powershell.exe` (Win) / `/bin/bash` (POSIX) | Default shell when `command` is omitted in `create_session` |
| `MCP_TERM_MAX_SESSIONS` | `10` | Max active (running) concurrent sessions |
| `MCP_TERM_MAX_RETAINED_SESSIONS` | `50` | Max total sessions kept in memory including exited/terminated |
| `MCP_TERM_MAX_BUFFER_CHARS` | `524288` | Per-session ring buffer capacity in characters (~512KB) |
| `MCP_TERM_MAX_INPUT_CHARS` | `16384` | Max chars per `write_input` call |
| `MCP_TERM_IDLE_TIMEOUT_SEC` | `900` | Default idle timeout before session auto-termination |
| `MCP_TERM_MAX_LIFETIME_SEC` | `3600` | Hard max lifetime for any session |
| `MCP_TERM_POLICY_MODE` | `interactive` | `interactive` (workspace mode + denylist) or `allowlist` (strict executable allowlist) |
| `MCP_TERM_POLICY_FILE` | *(none)* | Optional path to JSON policy overrides (`allowed_executables`, `blocked_executables`, `blocked_patterns`, `allowed_env_passthrough`) |
| `MCP_TERM_ENV_PASSTHROUGH` | *(empty)* | Comma-separated extra host env var names permitted to pass through |
| `MCP_TERM_AUTH_REQUIRED` | `true` | Require authenticated grant for terminal tools & resources |
| `MCP_TERM_AUTH_KEY` | *(auto-generated, logged to stderr)* | Master key / passphrase for browser login & HMAC challenge |
| `MCP_TERM_AUTH_TTL_SEC` | `1800` | Authenticated session duration (seconds) after passing challenge |
| `MCP_TERM_AUTH_LOCKOUT_SEC` | `60` | Lockout duration (seconds) after failed auth |
| `MCP_TERM_AUTH_MAX_FAILURES` | `1` | Failed attempts before lockout triggers |
| `MCP_TERM_AUTH_HTTP_PORT` | `0` (ephemeral) | Localhost auth login server port in `stdio` mode (`0` = OS picks free port) |
| `MCP_TERM_AUDIT_LOG` | `.mcp_terminal_audit.jsonl` | Path to JSONL audit log file (empty string disables file output) |
| `MCP_TERM_AUDIT_STDERR` | `false` | Also mirror audit events to `stderr` |
| `MCP_TERM_HTTP_HOST` | `127.0.0.1` | Bind host for `streamable-http` transport |
| `MCP_TERM_HTTP_PORT` | `8765` | Bind port for `streamable-http` transport |
| `MCP_TERM_ALLOWED_ORIGINS` | `http://127.0.0.1,http://localhost` | Comma-separated allowed Origin prefixes for HTTP mode |

---

## 4. Shared Models & Interfaces (`models.py` & Module Contracts)

### 4.1 Enums & Core Models

- `SessionStatus(str, Enum)`: `"running" | "exited" | "terminated" | "timed_out"`

- `ControlKey(str, Enum)`: `"ctrl_c" | "ctrl_d" | "ctrl_z" | "enter" | "tab" | "escape" | "up" | "down" | "left" | "right" | "backspace"`

- `SessionSummary`:
  - `session_id: str`
  - `name: str | None`
  - `status: SessionStatus`
  - `command: str`
  - `cwd: str`
  - `pid: int | None`
  - `cols: int`
  - `rows: int`
  - `exit_code: int | None`
  - `created_at: str` (ISO-8601 UTC)
  - `last_activity_at: str` (ISO-8601 UTC)
  - `ended_at: str | None`
  - `buffer_start_cursor: int`
  - `buffer_end_cursor: int`
  - `idle_timeout_sec: int`

- `OutputChunk`:
  - `session_id: str`
  - `output: str`
  - `start_cursor: int`
  - `next_cursor: int`
  - `truncated: bool`
  - `matched_regex: bool | None`
  - `status: SessionStatus`
  - `exit_code: int | None`

- `AuthStatusResult`:
  - `auth_required: bool`
  - `authenticated: bool`
  - `expires_at: str | None`
  - `remaining_sec: int`
  - `locked: bool`
  - `retry_after_sec: int`
  - `login_url: str | None`

- `AuthChallengeResult`:
  - `challenge_id: str`
  - `nonce: str`
  - `expires_at: str`
  - `login_url: str | None`
  - `instructions: str`

- `PolicyDecision`:
  - `allowed: bool`
  - `reason: str | None`
  - `rule: str | None`

### 4.2 Module Interface Contracts

#### Track A — `backend/` & `sessions/`

1. **`CursorRingBuffer(capacity: int)`** (`sessions/ring_buffer.py`):
  - `append(data: str) -> int` (returns new `end_cursor`)
    - `read(cursor: int | None = None, max_chars: int = 32768) -> tuple[str, int, int, bool]` -> `(text, actual_start_cursor, next_cursor, truncated)`
      - If `cursor is None`, starts from `start_cursor` (oldest retained).
      - If `cursor < start_cursor`, sets `truncated = True` and starts from `start_cursor`.
      - If `cursor >= end_cursor`, returns `("", end_cursor, end_cursor, False)`.
  - Properties: `start_cursor: int`, `end_cursor: int`, `size: int`.
  - `strip_ansi(text: str) -> str`: strips CSI, OSC, ESC sequences and normalizes `\r\n` -> `\n` cleanly.

1. **`ProcessHandle` & `ProcessBackend`** (`backend/base.py`, `backend/pty_backend.py`):
  - `spawn(argv: list[str], cwd: str, env: dict[str, str], cols: int, rows: int) -> ProcessHandle`
    - `ProcessHandle`:
      - `pid: int`
      - `read(max_chars: int = 4096) -> str` (blocking read called from dedicated reader thread; returns `""` / raises `EOFError` on exit)
      - `write(data: str) -> None`
      - `resize(cols: int, rows: int) -> None`
      - `is_alive() -> bool`
      - `exit_code() -> int | None`
      - `terminate(grace_ms: int = 1000) -> int | None` (uses `process_tree.kill_process_tree(pid, grace_ms)`!)

1. **`kill_process_tree(pid: int, grace_ms: int = 1000) -> None`** (`backend/process_tree.py`):
  - On Windows: first attempt graceful close if applicable, then run `taskkill /PID <pid> /T /F` (with `CREATE_NO_WINDOW`) to guarantee full tree termination; verify process no longer exists.
  - On POSIX: `os.killpg` `SIGTERM`, wait `grace_ms`, then `SIGKILL`.

1. **`TerminalSession`** (`sessions/session.py`):
  - Dedicated daemon reader thread reads PTY chunks into `CursorRingBuffer` and notifies an `asyncio.Condition` / thread-safe event waiter on every new chunk or exit!
  - `async read_output(cursor: int | None, max_chars: int, wait_ms: int, wait_for_regex: str | None, strip_ansi_codes: bool) -> OutputChunk`
  - `async write_input(data: str, append_newline: bool, wait_ms: int, strip_ansi_codes: bool) -> OutputChunk | None`
  - `async send_control(key: ControlKey) -> None` (maps `ctrl_c` -> `\x03`, `ctrl_d` -> `\x04`, `ctrl_z` -> `\x1a`, `enter` -> `\r`, `tab` -> `\t`, `escape` -> `\x1b`, arrows -> ANSI sequences)
  - `resize(cols: int, rows: int) -> None`
  - `async terminate(grace_ms: int = 1000, reason: SessionStatus = SessionStatus.TERMINATED) -> SessionSummary`
  - `summary() -> SessionSummary`

1. **`SessionManager`** (`sessions/manager.py`):
  - Injected with `Settings`, `ProcessBackend`, `privilege_guard`, `path_guard`, `env_sanitizer`, `policy_engine`, `audit_logger` (use `typing.Protocol` interfaces inside `sessions/manager.py` so Track A has zero import dependency on Track B and zero circular dependencies).
  - Exact Track B methods invoked by `SessionManager`:
    - `privilege_guard.assert_unprivileged(audit=audit_logger) -> None` (raises `PrivilegeError`)
    - `path_guard.validate_cwd(cwd: str | None) -> Path` (raises `SecurityError`)
    - `env_sanitizer.build_env(overrides: dict[str, str] | None = None) -> dict[str, str]` (raises `SecurityError`)
    - `policy_engine.check_command(executable: str, args: list[str]) -> PolicyDecision`
    - `policy_engine.check_input(text: str) -> PolicyDecision`
    - `audit_logger.log(event: str, outcome: str, **fields) -> dict[str, Any]`
  - Enforces `max_sessions` (active running sessions), checks `PrivilegeGuard` before spawn, validates CWD via `PathGuard`, validates command & inputs via `CommandPolicyEngine` (raising `SecurityError(code="POLICY_DENIED", ...)` if `not decision.allowed`), builds safe env via `EnvSanitizer`, and logs all actions via `AuditLogger`.
  - Background `asyncio` reaper task checks `idle_timeout_sec` and `max_lifetime_sec` every 5 seconds and terminates expired sessions with status `TIMED_OUT` + audit log `session.reaped`.
  - `async shutdown()` terminates all active sessions cleanly.

#### Track B — `security/`

0. **`PrivilegeGuard`** (`security/privilege.py`):
  - `is_privileged() -> tuple[bool, str]` (detects Windows Administrator/SYSTEM elevation or POSIX `uid/euid == 0`).
  - `assert_unprivileged(audit: AuditLogger | None = None) -> None` (raises `PrivilegeError` and logs `security.privilege_denied` if privileged; invoked at server startup AND inside `SessionManager.create_session`).

1. **`AuditLogger`** (`security/audit.py`):
  - `log(event: str, outcome: str, **fields) -> dict`: writes thread-safe JSONL line `{ts, event, outcome, ...}` with recursive secret redaction (keys matching `token|secret|password|key|authorization|hmac` and bearer strings). Never writes to `stdout`.

1. **`PathGuard`** (`security/path_guard.py`):
    - `validate_cwd(cwd: str | None) -> Path`:
      - Defaults to first allowed root if `None`.
      - Rejects UNC (`\\...`), Windows device paths (`\\?\`, `\\.\`), null bytes, reserved device names.
      - Resolves symlinks & Windows junctions (`os.path.realpath(..., strict=True)`).
      - Verifies resolved path is an existing directory and `resolved == root or root in resolved.parents` for at least one allowed root.
      - Raises `SecurityError(code="PATH_DENIED", message=...)` and logs `path.denied`.

1. **`EnvSanitizer`** (`security/env_sanitizer.py`):
    - `build_env(overrides: dict[str, str] | None = None) -> dict[str, str]`:
      - Starts from curated safe host allowlist + `settings.env_passthrough`.
      - Strips any host env var matching secret patterns (`*KEY*`, `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*CREDENTIAL*`, `*AUTH*`) unless explicitly in `env_passthrough`.
      - Validates every override key against blocked injection list (`NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `LD_PRELOAD`, `COMSPEC`, `PATHEXT`, etc.), valid env var name regex, and max value length (4096).
      - Raises `SecurityError(code="ENV_DENIED", message=...)` and logs `env.denied`.

1. **`CommandPolicyEngine`** (`security/policy.py`):
  - `check_command(executable: str, args: list[str]) -> PolicyDecision`
  - `check_input(text: str) -> PolicyDecision`
  - Default `interactive` mode blocks clearly dangerous/destructive system patterns (e.g., `format`, `diskpart`, `bcdedit`, `reg delete HKLM`, `rm -rf /`, `shutdown`, `net user`, `mimikatz`, encoded PowerShell obfuscation `-enc`/`-encodedcommand` by default, etc.) and supports custom JSON overrides.
  - `allowlist` mode permits only explicitly listed executable basenames.
  - Logs `policy.denied` on any denial.

1. **`AuthManager`** (`security/auth.py`):
  - `status(client_id: str = "default", token: str | None = None) -> AuthStatusResult`
  - `create_challenge(client_id: str = "default") -> AuthChallengeResult` (generates `challenge_id` + 32-byte hex `nonce`, expires in 120s)
    - `verify_key(challenge_id: str, supplied_key: str, client_id: str = "default") -> tuple[bool, str | None, str]`
      - Used by the localhost browser login form (`POST /auth/login`).
      - Checks lockout FIRST -> if locked, returns `(False, None, f"Locked out. Retry after {remaining}s")` and logs `auth.lockout`.
      - Validates `challenge_id` exists, not expired, single-use (consumed on attempt!).
      - Constant-time compare `hmac.compare_digest(supplied_key, master_key)`.
      - On failure: increments failure counter -> triggers **60s lockout** once `failures >= max_failures`, logs `auth.failed` + `auth.lockout`.
      - On success: resets failure counter, mints cryptographic Bearer token (`secrets.token_urlsafe(32)`), sets active grant for `client_id` with `expires_at = now + auth_ttl_sec`, logs `auth.success`, returns `(True, token, "Authenticated")`.
    - `verify_hmac(challenge_id: str, hmac_hex: str, client_id: str = "default") -> tuple[bool, str | None, str]`
      - Same lockout, single-use challenge, and grant minting rules, comparing against `HMAC-SHA256(master_key.encode(), nonce.encode()).hexdigest()`.
    - `is_authenticated(client_id: str = "default", bearer_token: str | None = None) -> bool`
      - Checks active grant for `client_id` OR matching non-expired `bearer_token` (constant-time lookup). Auto-expires stale grants and logs `auth.expired`.
    - `require_authenticated(client_id: str = "default", bearer_token: str | None = None) -> None`
      - Raises `AuthRequiredError` (carrying fresh `login_url` & lockout state) when not authenticated.
  - `revoke(client_id: str = "default", bearer_token: str | None = None) -> None`

---

## 5. MCP Tool & Resource Specifications (`server/mcp_app.py`)

> **SDK Note (`mcp` 2.3.0):** Use `from mcp.server.mcpserver import MCPServer` (in `mcp` 2.x, `FastMCP` was renamed to `MCPServer` with the same `@server.tool()`, `@server.resource()`, `@server.custom_route()`, `run_stdio_async()`, and `streamable_http_app(...)` APIs). All tests and CLI invocations should use `.venv\Scripts\python.exe`.

### 5.1 Auth Tools (Always Accessible)

1. `auth_status()` -> Returns `AuthStatusResult` (whether authenticated, remaining TTL seconds, lockout status, and `login_url`).

1. `auth_request_challenge()` -> Creates a single-use challenge (`challenge_id`, `nonce`, `expires_at`, `login_url`) so the user can authenticate in their browser OR via HMAC.

1. `auth_verify(challenge_id: str, hmac_response: str)` -> Verifies `HMAC-SHA256(master_key, nonce)` (never accepts plaintext master key in tool arguments to avoid LLM context leakage). On failure, triggers 60s lockout.

1. `auth_logout()` -> Immediately revokes the active authenticated session.

### 5.2 Terminal Tools (Auth-Gated When `MCP_TERM_AUTH_REQUIRED=true`)

1. `create_session(command: str | None = None, args: list[str] | None = None, cwd: str | None = None, env: dict[str, str] | None = None, cols: int = 120, rows: int = 36, idle_timeout_sec: int | None = None, name: str | None = None, initial_command: str | None = None, wait_ms: int = 500, strip_ansi: bool = True)`
  - Creates a new PTY terminal session. If `command` is omitted, spawns default shell. If `initial_command` is supplied, writes it + newline and waits up to `wait_ms` for initial output.
  - Returns `{ session: SessionSummary, initial_output: OutputChunk }`.

1. `write_input(session_id: str, input: str, append_newline: bool = True, wait_ms: int = 300, strip_ansi: bool = True)`
  - Sends input to a running session's PTY stdin. If `wait_ms > 0`, reads incremental output produced after the write.
  - Returns `{ written_chars: int, output: OutputChunk }`.

1. `read_output(session_id: str, cursor: int | None = None, max_chars: int = 32768, wait_ms: int = 0, wait_for_regex: str | None = None, strip_ansi: bool = True)`
  - Incremental cursor-based read with optional long-poll (`wait_ms <= 30000`) and regex stop condition (`wait_for_regex`).
  - Returns `OutputChunk`.

1. `send_control(session_id: str, key: ControlKey, wait_ms: int = 200, strip_ansi: bool = True)`
  - Sends control key/signal (`ctrl_c`, `ctrl_d`, `ctrl_z`, `enter`, `tab`, `escape`, arrows) and optionally returns immediate output.

1. `resize_session(session_id: str, cols: int, rows: int)`
  - Resizes the PTY window (`20 <= cols <= 300`, `5 <= rows <= 120`).

1. `get_session(session_id: str)`
  - Returns full `SessionSummary` (live status, exit code, PID, CWD, cursors, timestamps).

1. `list_sessions(include_exited: bool = True)`
  - Returns `{ active_count: int, max_sessions: int, sessions: list[SessionSummary] }`.

1. `terminate_session(session_id: str, grace_ms: int = 1000, remove: bool = False)`
  - Gracefully terminates and force-kills the full process tree. Returns final `SessionSummary`.

### 5.3 MCP Resources (Auth-Gated)

- `terminal://sessions` -> JSON list of all sessions

- `terminal://sessions/{session_id}/status` -> JSON status for a single session

---

## 6. Browser Login / Key Challenge HTTP Endpoints (`server/auth_http.py`)

Mounted on the main Starlette app in `streamable-http` mode AND on a localhost-only daemon HTTP server (`127.0.0.1:<port>`) in `stdio` mode:

- `GET /` -> `302` redirect to `/auth/login`

- `GET /auth/login?challenge_id=<id>` -> Clean self-contained HTML login page displaying:
  - Lockout banner with live countdown if currently locked out (`429` status on submit)
  - Active challenge ID (auto-generates one if omitted)
  - Password input field for the Master Key
  - Active session status & TTL countdown if already authenticated

- `POST /auth/login` -> Form handler verifying key via `AuthManager.verify_key(...)`:
  - Failure -> HTTP `429` (with `Retry-After: 60`) showing 60-second lockout message
  - Success -> HTTP `200` confirmation page showing session expiry TTL, copyable Bearer token (for HTTP MCP clients), and "You may return to your MCP client" notice

- `POST /auth/challenge` -> JSON API creating a challenge

- `POST /auth/verify` -> JSON API verifying HMAC challenge response (returns `{ authenticated, token, expires_at }` or `429` with `Retry-After`)

- `POST /auth/logout` -> Revokes active grant

- `GET /health` -> `{ status: "ok", transport: "..." }` (no sensitive details leaked)

---

## 7. Security & E2E Testing Checklist (`tests/`)

| Suite | Mandatory Test Cases |
| --- | --- |
| **Unit (`tests/unit/`)** | RingBuffer wraparound, cursor bounds, truncation flag, ANSI stripping; PathGuard traversal/UNC/device/symlink; EnvSanitizer secret stripping & blocked overrides; PolicyEngine interactive & allowlist rules; AuthManager challenge expiry, single-use, HMAC verify, TTL expiration, **exact 60s lockout on failure**; AuditLogger JSONL format & secret redaction |
| **Integration (`tests/integration/`)** | Persistent shell state (`cd` + env var across commands); interactive Python REPL multi-turn `write_input` + `read_output`; `wait_for_regex`; `send_control("ctrl_c")` recovers shell; `resize_session`; clean non-zero `exit_code` capture; **Windows child process-tree termination verified via OS PID check**; idle timeout auto-reap |
| **Security (`tests/security/`)** | Path escape (`../../Windows`, Windows directory junction outside root, UNC `\\127.0.0.1\c$`); host secret env var (`TEST_FAKE_API_KEY`) does NOT leak into child session; blocked `NODE_OPTIONS`/`PYTHONSTARTUP` rejected; blocked command rejected & logged in JSONL audit file; max sessions cap enforced; 2MB output flood stays bounded & reports `truncated=true`; unauthenticated tool calls rejected; failed auth triggers 60s lockout & blocks valid key during lockout; HTTP forged `Origin: https://evil.example` -> `403`; HTTP missing/bad Bearer token -> `401` |
| **E2E (`tests/e2e/`)** | Official MCP Python `ClientSession` over `stdio` (full auth challenge + session lifecycle); Official MCP Python `ClientSession` over `streamable-http` (401 -> `/auth/login` -> Bearer token -> interactive session -> terminate) |

---

## 8. Time-Boxed Execution Schedule (Target Finish: ~19:20)

1. **Foundation (`config.py`, `models.py`, `pyproject.toml`)** — 10 min (Supervisor)

1. **Parallel Implementation:**
  - **Track A (`backend/` + `sessions/`)** — 45 min
  - **Track B (`security/`)** — 45 min

1. **Track C (`server/` — FastMCP tools, localhost auth login page, stdio & Streamable HTTP transports)** — 35 min

1. **Track D (Unit + PTY Integration + Security Attack Suite + Protocol E2E)** — 40 min

1. **Live Agent Registration & Demo (Codex/agy/MCP Inspector + optional Manus) + README polish + Git push** — 30 min

---

## 9. Supervisor Code Review, Pre-Commit Gate & Subtask Feedback Protocol

All commits go directly to `main` at verified checkpoints approved by the overarching Supervisor task.

### 9.1 Review & Pre-Commit Gate Junctures
1. **Checkpoint 1 (Foundation):** Frozen `SPEC.md`, `pyproject.toml`, `config.py`, `models.py`, `exceptions.py`.
2. **Checkpoint 2 (Core Engine + Security):** After parallel **Track A** and **Track B** complete.
3. **Checkpoint 3 (MCP Server & Transports):** After **Track C** wires `MCPServer`, `/auth/login`, `stdio`, and `streamable-http`.
4. **Checkpoint 4 (Verification & Final Delivery):** After **Track D** completes unit, PTY integration, security attack suite, protocol E2E, live client validation, and `README.md`.

### 9.2 Mandatory Checks at Every Checkpoint
- **Import & Dependency Hygiene:** Clean imports across `mcp_terminal.*`, zero circular dependencies, strict adherence to Track file ownership and `SPEC.md` contracts.
- **Security Audit (Uploaded Skills):**
  - `security-review`: secrets management, input validation, auth/session handling, XSS/CSRF/CSP on `/auth/login`, rate limiting / 60s lockout, redacted error messages & logs.
  - `sharp-edges`: secure-by-default config, zero/empty/negative edge cases, constant-time comparisons (`hmac.compare_digest`), no silent-failure bypasses, fail-closed privilege guard.
  - `semgrep` static analysis (when available on the host, always `--metrics=off`) plus Python AST / static security checks.
- **Correctness & Runtime Safety:** No `stdout` pollution (critical for `stdio` JSON-RPC), thread-safe ring buffer & waiters, guaranteed Windows process-tree cleanup, passing tests.
- **Git Cleanliness:** No committed `.venv`, `.env`, `.mcp_terminal_audit*.jsonl`, `REVIEW_TRACK_*.md`, or scan output folders.

### 9.3 Parked Subtask Feedback Files (`.md`)
When the Supervisor spots vulnerabilities, broken logic, circular dependencies, or spec drift, the commit checkpoint is **held** and actionable findings + remediation instructions are parked in the respective track's working directory:

| Track | Work Area | Parked Review Memo Path |
| :--- | :--- | :--- |
| **Track A** | `src/mcp_terminal/backend/`, `src/mcp_terminal/sessions/` | `src/mcp_terminal/sessions/REVIEW_TRACK_A.md` |
| **Track B** | `src/mcp_terminal/security/` | `src/mcp_terminal/security/REVIEW_TRACK_B.md` |
| **Track C** | `src/mcp_terminal/server/` | `src/mcp_terminal/server/REVIEW_TRACK_C.md` |
| **Track D** | `tests/`, `README.md` | `tests/REVIEW_TRACK_D.md` |

**Subtask Rectification Rule:** When asked to fix review feedback, a track subtask reads its parked `REVIEW_TRACK_*.md`, fixes every listed finding, re-verifies its module, and deletes (or marks resolved) the memo before handing back to the Supervisor for re-check. All `REVIEW_TRACK_*.md` files are listed in `.gitignore` so they are never committed to `main`.

### 9.4 Commit Checkpoint Output
When all checks pass, the Supervisor notifies the user with:
- A brief verification summary (checks run + pass/fail status).
- A ready-to-use **Conventional Commit message** for committing directly to `main`.
