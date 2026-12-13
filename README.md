# MCP terminal controller

Give a local MCP client a persistent terminal, not a fresh shell on every tool call. The client can start a Python REPL, send it several lines, interrupt a foreground operation, and keep using the same interpreter. Output is bounded and cursor-indexed so the client can resume reading without replaying the whole transcript.

## Run it on Windows

Use a **non-elevated** PowerShell on a Windows machine with ConPTY support. The assessment checkout uses Python 3.12.7, the official MCP Python SDK 2.3.0, and pywinpty 3.1.2. From the repository root:

```powershell
# Fresh checkout only. If the project venv is already installed, skip to MCP_TERM_ALLOWED_ROOTS.
py -3.12 -m venv .venv
# No py launcher? Run this INSTEAD of the line above (adjust the python.exe path if needed):
# & "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe" -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e '.[dev]'

$env:MCP_TERM_ALLOWED_ROOTS = (Get-Location).Path
.\.venv\Scripts\python.exe -m mcp_terminal --transport streamable-http
```

In a second PowerShell, run `Invoke-RestMethod http://127.0.0.1:8765/health`. Expect `status: ok` and `transport: streamable-http`. Open **<http://127.0.0.1:8765/auth/login>** in a browser. Enter the master key from the launching terminal’s **stderr**, then give the issued bearer to a local HTTP MCP client as `Authorization: Bearer <token>` on **`http://127.0.0.1:8765/mcp`**. A browser tab alone is not an MCP client. Stop the server with Ctrl-C.

For **stdio**, the client launches `.venv\Scripts\python.exe -m mcp_terminal --transport stdio` itself; don’t start a second copy by hand. stdout is reserved for MCP messages. The protected tools report `AUTH_REQUIRED` with a login URL until the operator signs in through that subprocess’s loopback sidecar. If the client hides stderr, set `MCP_TERM_AUTH_KEY` through its trusted launch environment instead. Keep keys, bearers and generated-key diagnostics out of prompts, screenshots, repositories and shared logs.

## What to try in a client

After login, make these tool calls in order. Replace `SID` with the `session.session_id` from the first result. The example uses PowerShell so `42` appears in the terminal output, not in the submitted command.

| Tool | Arguments |
|---|---|
| `create_session` | `{"command":"powershell.exe","args":["-NoLogo","-NoProfile"],"name":"demo"}` |
| `write_input` | `{"session_id":"SID","input":"$n = 6; Write-Output ('answer: ' + ($n * 7))","wait_ms":0}` |
| `read_output` | `{"session_id":"SID","cursor":0,"wait_for_regex":"answer: 42","wait_ms":8000}` |
| `get_session` | `{"session_id":"SID"}` |
| `terminate_session` | `{"session_id":"SID"}` |

Keep `next_cursor` from each read. The cursor counts **raw characters**, not bytes or the length of ANSI-stripped output. A stale cursor returns the oldest retained text with `truncated: true`. A write can wake a reader on PTY echo before the command has finished; match computed output or a completion marker instead of treating the first chunk as completion.

## Architecture and trust boundary

`MCP client → stdio or loopback HTTP → tool/resource authentication → SessionManager → OS PTY`. The server adapter translates MCP calls into session operations. `SessionManager` checks the process identity, launch directory, environment and command policy before spawning. A reader thread per session feeds a bounded ring buffer and wakes waiting clients. The reaper terminates idle or over-age sessions; shutdown terminates live trees. Windows uses ConPTY, Job Objects and process-tree termination. A POSIX PTY backend is included; the Windows suite is the verification target. Sessions live in memory and do not survive a server restart.

- **The OS account is the privilege boundary.** Startup and session creation refuse elevated Windows tokens, SYSTEM, POSIX root or an indeterminate privilege check. Use a dedicated low-privilege account or stronger OS sandbox when running untrusted work.
- **The workspace rule applies at launch.** `PathGuard` resolves real directories and checks their ancestry, including junction targets. It is not a chroot: an interactive process can subsequently access whatever the OS user can. `EnvSanitizer` starts with a curated host environment; overrides cannot change protected executable-search or startup variables. Opting a host secret into passthrough deliberately gives it to the child.
- **Command policy is defense in depth.** Interactive mode permits normal development tools and checks blocked commands at launch and on stdin. Allowlist mode limits executable basenames and inspects supported shell payloads. An allowed interpreter still runs code as the OS user. This is a local **single-operator** service, not session isolation between mutually untrusted users.
- **HTTP is loopback only.** Host and Origin checks protect the MCP endpoint and login routes. Browser form writes require same-origin provenance. Login pages use nonce-based CSP, no-store and anti-framing headers. This is not a public OAuth endpoint: do not publish or tunnel it to connect a cloud-only client.
- **Audit and cleanup.** JSON Lines events record auth decisions, denials and session lifecycle without raw terminal input/output, command arguments or bearer tokens. Treat audit files as sensitive operational metadata. `auth_logout` revokes a grant; it does **not** terminate processes. Terminate sessions explicitly before logout.

### Browser and headless authentication

| | How to unlock | How to stop access |
|---|---|---|
| **stdio** | Call `auth_request_challenge` and open its `login_url` locally. A successful browser form submission unlocks that server’s stdio grant. A trusted headless client can call `auth_verify` with `challenge_id` and `hmac_response` instead. | Call `auth_logout`. The next protected tool returns `AUTH_REQUIRED`. |
| **HTTP** | An unauthenticated `/mcp` request returns `401`, `WWW-Authenticate: Bearer` and a `login_url`. Submit the browser form and copy its bearer. For headless use, `POST` JSON `{}` to `/auth/challenge`, then `POST` `{"challenge_id":"…","hmac_response":"…"}` to `/auth/verify`; read `token` from the successful response. | Call `auth_logout` through MCP, or `POST /auth/logout` with the bearer. Reusing the revoked bearer returns `401`. |

The proof is `hmac.new(master_key.encode('utf-8'), nonce.encode('utf-8'), hashlib.sha256).hexdigest()` in Python. Use the **nonce string as supplied**, not its decoded bytes. The 120-second challenge is single-use; an incorrect proof consumes it. The default first failure locks new authentication attempts for **60 seconds**, including attempts with the correct key. Honor `Retry-After` on HTTP `429`. The default successful grant lasts 30 minutes. The raw master key belongs in the local browser form or a trusted headless program, never in `auth_verify` arguments.

## MCP reference

| Tool | Purpose and important inputs |
|---|---|
| `auth_status` | Inspect authentication, expiry, lockout and login URL. |
| `auth_request_challenge` | Issue a challenge ID, nonce, expiry and browser link. |
| `auth_verify` | Submit `challenge_id` and `hmac_response`; returns grant status, not a bearer. |
| `auth_logout` | Revoke the current grant. |
| `create_session` | Set `command` and `args`, or omit them for the default shell. Optional `cwd`, `env`, `name`, `initial_command`, size, idle timeout and initial wait. Returns `session` and `initial_output`. |
| `write_input` | Write `input` to `session_id`; `append_newline` defaults to true. `wait_ms: 0` sends without waiting. |
| `read_output` | Read from `cursor` (omit for oldest retained), limit with `max_chars`, or wait up to `30000` ms for output or `wait_for_regex`. Lookaround and backreferences are unsupported. |
| `send_control` | Send `ctrl_c`, `ctrl_d`, `ctrl_z`, `enter`, `tab`, `escape`, `backspace` or an arrow (`up`, `down`, `left`, `right`). |
| `resize_session` | Change `cols` (20–300) and `rows` (5–120). |
| `get_session` | Inspect status, PID, exit code, timestamps and retained cursor range. |
| `list_sessions` | Get capacity, active count and summaries; `include_exited: false` returns running sessions only. |
| `terminate_session` | Stop the entire tree. Optional `grace_ms`; `remove: true` also discards the retained record. |

The authenticated JSON resources are `terminal://sessions` (array of summaries) and `terminal://sessions/{session_id}/status` (one summary). Terminal states are `running`, `exited`, `terminated`, and `timed_out`. See [SPEC.md](SPEC.md) for the full models and [MCP transports](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports) for protocol background.

## Configuration

Set variables in the **server process environment**. [.env.example](.env.example) documents names; the server does not load `.env` automatically. A supplied CLI flag overrides its environment setting; run `python -m mcp_terminal --help` using the project interpreter for the supported flags.

| Environment variable | Default | Meaning |
|---|---|---|
| `MCP_TERM_ALLOWED_ROOTS` | Server working directory | Existing launch roots; separate with `;` on Windows or `:` on POSIX. A missing session `cwd` uses the first root. |
| `MCP_TERM_DEFAULT_SHELL` | `powershell.exe` on Windows; `$SHELL` or `/bin/bash` on POSIX | Used when `command` is omitted. |
| `MCP_TERM_MAX_SESSIONS` | `10` | Maximum running sessions (1–100), also bounded by retention capacity. |
| `MCP_TERM_MAX_RETAINED_SESSIONS` | `50` | Maximum records including completed sessions (1–500). |
| `MCP_TERM_MAX_BUFFER_CHARS` | `524288` | Raw characters retained per session (4096–16777216). |
| `MCP_TERM_MAX_INPUT_CHARS` | `16384` | Input characters per write (64–262144). |
| `MCP_TERM_IDLE_TIMEOUT_SEC` | `900` | Default inactivity limit in seconds (5–86400). |
| `MCP_TERM_MAX_LIFETIME_SEC` | `3600` | Hard lifetime in seconds (10–86400), independent of activity. |
| `MCP_TERM_POLICY_MODE` | `interactive` | `interactive` or `allowlist`. An empty executable allowlist allows no launches. |
| `MCP_TERM_POLICY_FILE` | Unset | JSON arrays: `allowed_executables`, `blocked_executables`, `blocked_patterns`, `allowed_env_passthrough`. Custom blocks extend built-ins. |
| `MCP_TERM_ENV_PASSTHROUGH` | Empty | Comma-separated extra host variable names; merged with policy-file passthrough. |
| `MCP_TERM_AUTH_REQUIRED` | `true` | Require authentication. Keep the default for real use. |
| `MCP_TERM_AUTH_KEY` | Generated if auth is required | Shared master key. Only an auto-generated key is printed to stderr. |
| `MCP_TERM_AUTH_TTL_SEC` | `1800` | Grant duration (5–86400 seconds). |
| `MCP_TERM_AUTH_LOCKOUT_SEC` | `60` | Lockout duration (1–3600 seconds). |
| `MCP_TERM_AUTH_MAX_FAILURES` | `1` | Failures before shared lockout (1–20). |
| `MCP_TERM_AUTH_HTTP_PORT` | `0` | stdio sidecar port. `0` lets the OS choose. |
| `MCP_TERM_AUDIT_LOG` | `.mcp_terminal_audit.jsonl` under first root | JSONL destination. Explicit empty string disables file output. |
| `MCP_TERM_AUDIT_STDERR` | `false` | Also copy redacted audit events to stderr. |
| `MCP_TERM_HTTP_HOST` | `127.0.0.1` | HTTP bind address: `127.0.0.1`, `localhost` or `::1`. |
| `MCP_TERM_HTTP_PORT` | `8765` | Streamable HTTP port (1–65535), distinct from the stdio sidecar port. |
| `MCP_TERM_ALLOWED_ORIGINS` | `http://127.0.0.1,http://localhost` | Comma-separated exact loopback origins. An omitted origin port takes the listener port; no wildcard origins. |

## Verify the implementation

```powershell
.\.venv\Scripts\python.exe -m pytest                                 # complete suite
.\.venv\Scripts\python.exe -m pytest tests/security                  # core + HTTP boundary checks
.\.venv\Scripts\python.exe -m pytest tests/e2e                       # real stdio + loopback HTTP clients
.\.venv\Scripts\python.exe tests/verify_windows_cleanup.py          # complete suite + Windows leak check
```

Run as an ordinary user. The integration suite uses a real NTFS junction, a ConPTY process tree and OS process handles. The transport E2Es use the official Python `ClientSession` and synthetic credentials, not a mocked terminal or a live account in any desktop client.

## Register a local MCP client

These Windows examples assume this checkout is at `C:/dev/manusAI_technical_assessment`. Change **both** the interpreter path and allowed root if yours differs. The Python interpreter launches directly; no activation script or shell wrapper is needed. Use local execution on this machine. These are setup examples, not claims that the five clients were each run during testing. After connecting, ask the client for `auth_status`, follow the loopback login link, then try the demo above.

### Codex CLI

Merge this entry into `%USERPROFILE%\.codex\config.toml` and restart the local client. See the [Codex MCP configuration reference](https://developers.openai.com/codex/mcp/).

```toml
[mcp_servers.mcp_terminal]
command = "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe"
args = ["-m", "mcp_terminal", "--transport", "stdio"]
cwd = "C:/dev/manusAI_technical_assessment"

[mcp_servers.mcp_terminal.env]
MCP_TERM_ALLOWED_ROOTS = "C:/dev/manusAI_technical_assessment"
```

### Antigravity CLI (`agy`)

With the [Antigravity CLI](https://antigravity.google/docs/mcp/) installed, register the stdio command and check that it appears in the list:

```powershell
agy mcp add --type stdio --env "MCP_TERM_ALLOWED_ROOTS=C:/dev/manusAI_technical_assessment" mcp-terminal -- "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe" -m mcp_terminal --transport stdio
agy mcp list
```

### Claude Desktop

Merge the `mcp-terminal` entry below into `%APPDATA%\Claude\claude_desktop_config.json`; preserve other servers. Fully quit and reopen Claude Desktop. This is the [local Desktop configuration](https://modelcontextprotocol.io/docs/learn/connect-local-servers), not a Claude web connector.

```json
{
  "mcpServers": {
    "mcp-terminal": {
      "command": "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_terminal", "--transport", "stdio"],
      "env": {"MCP_TERM_ALLOWED_ROOTS": "C:/dev/manusAI_technical_assessment"}
    }
  }
}
```

### Manus Desktop / Studio — Work locally

Use the native local connector flow **on the computer holding the checkout**, in a Manus task environment that provides `manus-config`. Save this draft as `local-mcp-draft.json` in a private directory:

```json
{
  "description": "Local terminal sessions under my Windows user; launches start in the assessment workspace.",
  "mcpServers": {
    "mcp-terminal": {
      "command": "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe",
      "args": ["-m", "mcp_terminal", "--transport", "stdio"],
      "env": {"MCP_TERM_ALLOWED_ROOTS": "C:/dev/manusAI_technical_assessment"}
    }
  }
}
```

```powershell
manus-config connector create --file .\local-mcp-draft.json
```

Review the host’s connector-creation request, then enable the resulting connector for the local task if needed. The installed CLI’s `manus-config connector create --help` documents this **draft** format; it is not a desktop settings-file path. [Manus Desktop local execution](https://manus.im/docs/features/desktop) and the [remote Custom MCP connector](https://manus.im/docs/integrations/custom-mcp) are different. A remote connector cannot reach this PC via `127.0.0.1`.

### MCP Inspector

With Node.js/npm available, launch the [Inspector v2 Web UI](https://github.com/modelcontextprotocol/inspector) locally. `npx` may prompt to download the Inspector. Keep the printed Inspector access URL private.

```powershell
npx @modelcontextprotocol/inspector --web -e "MCP_TERM_ALLOWED_ROOTS=C:/dev/manusAI_technical_assessment" -- "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe" -m mcp_terminal --transport stdio
```

Connect the stdio server in Inspector, open **Tools**, and call `auth_request_challenge`. The returned URL is the **terminal login**, not the Inspector UI. Complete login there and return to Inspector to call `create_session`.
