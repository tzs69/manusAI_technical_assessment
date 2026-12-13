# Manual acceptance test: Codex CLI → MCP → Windows PowerShell

**Pass condition:** In one Codex conversation, a protected MCP call is denied before login. After browser login, two separate writes to one PowerShell process produce `answer: 42` and `next: 7`. After termination and logout, the protected call is denied again. Record what you actually see; a server name in `/mcp` or a passing pytest run is not proof of this demo.

## 1. Check the existing installation

Open a normal **Windows PowerShell** window as your usual user, not Administrator. Use local Windows Codex, not a WSL or cloud session.

```powershell
Set-Location C:\dev\manusAI_technical_assessment
codex.cmd --version
.\.venv\Scripts\python.exe -B -m mcp_terminal --help
```

On the assessment machine, the installed CLI reported `codex-cli 0.144.6`. The second command should list `--transport {stdio,streamable-http}` and exit. It does **not** start a server. If the venv is missing on a fresh checkout, use [the README quickstart](../../README.md#run-it-on-windows) to install it first. If the venv works, leave it alone.

## 2. Register the server and start Codex

There is no Marketplace plugin to install and no HTTP service to start. **Register one local stdio MCP server; Codex starts it and performs the protocol handshake.** Use a temporary project-scoped entry so other projects keep their settings. From the repository root:

```powershell
New-Item -ItemType Directory -Force .codex | Out-Null
notepad .\.codex\config.toml
```

Merge the following into that file, save it as `config.toml` (not `.txt`), and close Notepad. If you already have an equivalent user-level entry, use that entry instead of adding a duplicate; place `env_vars` in its **server table**, before the `.env` table. Never put the key itself in TOML or pass it to `codex mcp add --env`.

```toml
[mcp_servers.mcp_terminal]
command = "C:/dev/manusAI_technical_assessment/.venv/Scripts/python.exe"
args = ["-m", "mcp_terminal", "--transport", "stdio"]
cwd = "C:/dev/manusAI_technical_assessment"
env_vars = ["MCP_TERM_AUTH_KEY"]

[mcp_servers.mcp_terminal.env]
MCP_TERM_ALLOWED_ROOTS = "C:/dev/manusAI_technical_assessment"
MCP_TERM_AUTH_REQUIRED = "true"
```

In the **same PowerShell window**, enter a new, strong **demo-only** passphrase at the hidden prompt. Keep it handy for the browser step. This forwards the value from the local Codex process to the server without putting the value in your shell history, command arguments, or config file. It is still a process environment variable: use a throwaway secret and do not ask an agent to inspect the environment.

```powershell
$demoKey = Read-Host 'Choose a temporary MCP login passphrase' -AsSecureString
try {
    $env:MCP_TERM_AUTH_KEY = [System.Net.NetworkCredential]::new('', $demoKey).Password
    codex.cmd --no-daemon
} finally {
    Remove-Item Env:MCP_TERM_AUTH_KEY -ErrorAction SilentlyContinue
    $demoKey.Dispose()
}
```

`--no-daemon` bypasses Codex’s shared background app-server daemon so this run spawns a fresh `mcp_terminal` subprocess directly with the current code and forwarded `MCP_TERM_AUTH_KEY`.

Use Codex’s normal account sign-in if prompted. Trust this checkout only if you recognize it; project-scoped configuration is loaded for **trusted projects**. If you just granted project trust and the server did not appear, exit Codex and repeat the launch block. Inside the Codex interface, type **`/mcp`**. Look for `mcp_terminal` and tools such as `auth_status`, `create_session`, `write_input`, and `read_output`. Keep normal approval settings; approve only the expected demo calls. **Codex sign-in, Codex tool approval, and this server’s browser login are three different things.**

## 3. Prove the initial denial, then authenticate

Paste this as your **first prompt in Codex**:

> Use only the `mcp_terminal` MCP server for this test, not your built-in shell, terminal, scripts, or file tools. Call `auth_status`, then call `list_sessions` even if status says I am not authenticated. Show me the actual error code and the returned local login link, then stop. Do not inspect my environment or logs, submit credentials, or authenticate on my behalf.

**Look for:** actual tool calls attributed to `mcp_terminal`; `authenticated: false`; and `AUTH_REQUIRED` from `list_sessions`. A connection/startup error is **not** the expected denial. If you see `authenticated: true` before this step, call `auth_logout` and repeat the prompt.

Open the link yourself. It should be `http://127.0.0.1:<port>/auth/login?...`; the port is selected for **this** stdio process and is **not necessarily 8765**. Enter the demo passphrase **only in that browser form**. When it confirms authentication, return to the same Codex conversation. Do not copy a bearer token into Codex, paste the key into chat, run `codex mcp login`, or restart Codex: stdio already has its grant. If the challenge expired, ask for a new `auth_request_challenge` link. If a wrong passphrase caused a lockout, wait the indicated interval (default 60 seconds) before requesting a fresh challenge.

## 4. Prove that Codex controls one persistent terminal

Paste this as your **second prompt**:

```text
Continue using only mcp_terminal MCP tools. Do not use your built-in shell and do not show a simulated transcript. If a tool fails, report that result and stop rather than inventing an answer.

1. Call auth_status. If authenticated is not true, stop.
2. Call create_session with command powershell.exe, args ["-NoLogo", "-NoProfile"], and name codex-e2e. Keep the returned session_id (SID) and PID. Do not create a second session.
3. Call write_input on SID, append_newline=true, wait_ms=0, with this exact input:
   $n = 6; Write-Output ('answer: ' + ($n * 7))
4. Call read_output on SID with cursor=0, wait_ms=8000 and wait_for_regex="answer: 42". Check matched_regex and actual output. Save the returned next_cursor.
5. In a separate write_input on the SAME SID, append_newline=true, wait_ms=0, send:
   Write-Output ('next: ' + ($n + 1))
6. Call read_output on SID from the saved next_cursor, wait_ms=8000, wait_for_regex="next: 7". Check matched_regex and actual output again.
7. Call get_session on SID and list_sessions with include_exited=false. Report whether that same SID/PID is still running. Leave it running for my final check.
```

**Look for:** expand the MCP tool calls/results if your UI supports it. The first `read_output` result must contain **`answer: 42` in `output`**; the second must contain **`next: 7` in `output`**, with `matched_regex: true` both times. The marker in the *request* or assistant prose proves nothing. PowerShell echoes input, but neither input line contains its computed answer. The second write never reassigns `$n`, so `next: 7` on the same SID proves state persisted. The second read should start at the first read’s `next_cursor`. If a read times out, inspect its actual output before retrying; do not count `matched_regex: false` as a pass.

## 5. Terminate, log out, and verify revocation

Paste this as your **final prompt**:

> Using only `mcp_terminal`, call `terminate_session` on the same SID with `remove=false`. Check that its returned status is `terminated`. Call `list_sessions` with `include_exited=false` and confirm that SID is absent. Then call `auth_logout`, followed by `list_sessions` again. Report the actual final error code. Do not reauthenticate. Summarize the two observed output markers, whether SID/PID stayed the same, the terminal state, and both auth denials. Omit secrets, tokens, nonces and login URLs from the summary.

**Look for:** `terminated` → no demo SID in the active list → `authenticated: false` → `AUTH_REQUIRED`. A stopped process alone does not prove logout; the **last protected call** does. If the demo stopped midway, terminate the known SID before logging out if possible, then exit the client.

Copy this receipt for the supervisor and replace each blank with an **observation**, not an expectation:

```text
Client & browser version:              Transport: stdio
Server discovered:                     Pre-login protected error:
Browser login HTTP status / auth_status:
Read 1 output / matched_regex:          Read 2 output / matched_regex:
Same SID and PID across writes:         Cursor reused:
Terminal final state / active list:     Post-logout protected error:
Overall: PASS / FAIL / BLOCKED          Date/time:
```

Exit Codex normally so PowerShell clears its demo key. If the registration was only for this test, remove **only the entry you added** from `.codex/config.toml`; do not remove other settings or commit that local file. Keep screenshots cropped to tool names, computed output, status and error codes. Exclude the login page, challenge URLs, keys, bearers, and nonces. The supervisor can use the redacted receipt to decide the final checkpoint.

Registration reference: [OpenAI’s Codex MCP configuration](https://developers.openai.com/codex/mcp/) (`stdio`, `env_vars`, and trusted project configuration).
