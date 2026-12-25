# A.X.I.S. Core (FastAPI + Supabase + pgvector)

The Core back-end of A.X.I.S.: accounts, projects, canvases, rules, developer API keys, Slack/GitHub OAuth,
document upload and the `/rag/*` endpoints used by developers' coding agents.
The React app is kept in `Axis_Frontend-main/` (git-ignored, not part of this repo) and talks only to this service.

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate   # if the folder was moved, delete .venv first (venvs hold absolute paths)
pip install -r requirements.txt
cp .env.example .env            # fill in the Supabase / Gemini / OAuth values (the app reads it automatically; real env vars override it)
```

1. Supabase dashboard: enable the `vector` extension. Optionally turn off "Allow new users to sign up" (see *Accounts*).
2. Run `supabase/migrations/0001..0006` in order (SQL editor or `supabase db push`). See *Database* below; 0006 reshapes existing tables.
3. In `.env`, URL-encode special characters in the `DATABASE_URL` password (`@` becomes `%40`).
4. Generate `TOKEN_VAULT_KEY`: `python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"`.

```bash
uvicorn app.main:app --reload --port 8000
curl localhost:8000/health        # interactive API docs: http://localhost:8000/docs
```

If you have the frontend, start it with `VITE_CORE_API_URL=http://localhost:8000` (see `Axis_Frontend-main/README.md`).

## Tests

No Supabase, Gemini or Slack account needed: the suite uses fake servers and a local Postgres 16 with pgvector
(see `tests/conftest.py`, variable `TEST_PG`).

```bash
docker run -d --name axis-test-pg -e POSTGRES_HOST_AUTH_METHOD=trust -p 5544:5432 pgvector/pgvector:pg16
TEST_PG='postgresql://postgres@127.0.0.1:5544/{db}' EMBEDDER=hash python3 -m pytest tests
```

## Database

The schema follows the development ER diagram (`diagrams/erd.jpeg`, class diagram `diagrams/uml_axis - for_dev.jpeg`, table list in
`axis-agent-context/docs/schema-alignment.md`). Migrations are numbered and never edited once applied; schema changes go in a new file.

Running `0006_align_dev_schema.sql` in the Supabase SQL editor:
1. Make sure `0001` to `0005` are already applied (`python scripts/check_env.py` lists the tables).
2. Optional but wise on a database with real data: Dashboard, Database, Backups, or `pg_dump` first. 0006 renames and drops columns and drops `audit_event`.
3. Dashboard, SQL Editor, New query. Paste the whole content of `supabase/migrations/0006_align_dev_schema.sql` and press Run. Run it once only (it is not repeatable);
   it is one transaction, so an error changes nothing.
4. Check: `select count(*) from check_log;` and `select count(*) from pr_check;` work, and `python scripts/check_env.py` reports all tables present.
5. Deploy the matching backend code (it no longer knows `app_user` or `audit_event`) and restart uvicorn.

## Accounts and API keys

- **Leads / managers** have accounts (Supabase Auth) and use the web app. `POST /auth/signup` is currently public and
  creates a new, empty organization per sign-up; disabling sign-ups in the Supabase dashboard does NOT stop it,
  because Core creates users through the admin API. A lead adds a colleague to the same organization with `POST /auth/members`.
- **Developers have no accounts.** A lead creates an API key per developer in the app (Developer Access) or with
  `POST /projects/{pid}/keys`. The secret (`axis_live_...`) is shown once; only its hash and last 4 characters are stored.
  Revoke with `POST /projects/{pid}/keys/{id}/revoke`. Maximum 10 active keys per project.
- A developer's agent authenticates with `Authorization: Bearer axis_live_...` on the agent endpoints:

```bash
curl -X POST localhost:8000/rag/context -H "Authorization: Bearer $AXIS_KEY" -H 'content-type: application/json' -d '{"query":"add a payments endpoint"}'
curl -X POST localhost:8000/rag/check   -H "Authorization: Bearer $AXIS_KEY" -H 'content-type: application/json' -d '{"request":"store passwords in plain text"}'
```

`/rag/check` returns `allow` or `confirm` (plus a yes/no `question` and a `checkId`); the agent reports the answer to `/rag/decision`, passing `check_id` when it has it.
Every context request and check is stored in `check_log`; the app's Audit view is built from `check_log`, `hitl_decision`, `drift_alert`, `canvas_version` and `api_key`.

## Slack and GitHub sign-in (OAuth)

Both need an OAuth app whose redirect URL points at this server, so `PUBLIC_BASE_URL` in `.env` must be an address the browser can reach.

1. **Public address.** Slack needs `https`. In development use a tunnel: `ngrok config add-authtoken <token>` once, then `ngrok http 8000`
   (a free ngrok account includes one fixed domain: `ngrok http --url=<your-domain> 8000`). Set `PUBLIC_BASE_URL=https://<address>` with no trailing slash.
   GitHub also accepts `http://localhost:8000`.
2. **Slack:** sign in at https://api.slack.com/apps (you need a Slack workspace), Create New App, From a manifest, with the user scopes
   `channels:read, groups:read, channels:history, groups:history, users:read`. Copy the Client ID and Secret (Basic Information) into
   `SLACK_CLIENT_ID` / `SLACK_CLIENT_SECRET`. Add `<PUBLIC_BASE_URL>/oauth/callback/slack` under OAuth & Permissions, Redirect URLs.
3. **GitHub:** Settings, Developer settings, OAuth Apps, New. Callback URL `<PUBLIC_BASE_URL>/oauth/callback/github`. Copy the Client ID and a new
   Client Secret into `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`.
4. Restart the server and run `python scripts/check_env.py`. It prints the exact redirect URLs to register. Then use Connect Slack / Connect GitHub in the app.

Keep the tunnel running while connecting (an "endpoint is offline" / ERR_NGROK_3200 page after approving means ngrok is not running).
If the tunnel address changes, update `PUBLIC_BASE_URL`, the redirect URLs in the Slack/GitHub apps, and restart.

## Accounts

Leads and managers sign up and sign in through Core (`/auth/signup`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/me`). Also:
- `POST /auth/forgot-password` `{email, redirectTo?}`: emails a reset link (always 204). The link opens the app's reset page (`redirectTo`, or `<first CORS origin>/reset-password`); that address must be in Supabase's redirect allow-list.
- `POST /auth/reset-password` `{accessToken, password}`: the page sends the token from the link with the new password; all sessions are ended.
- `DELETE /auth/me` `{password}`: deletes the account after the password is entered again. If colleagues remain, the organization keeps its data (API keys move to a colleague); if it was the last member, the organization is deleted.

## MCP server

`POST /mcp` is a FastMCP server (streamable HTTP, `app/mcp_server.py`), mounted inside the Core app. Login is the developer key,
`Authorization: Bearer axis_live_...`, checked on every call. Four tools:

| Tool | What it does |
|---|---|
| `axis_get_context` | the active rules that matter for a task |
| `axis_check_request` | does a request break a rule? On a conflict the developer gets a native yes/no prompt (MCP elicitation, older and newer clients); a client without prompts gets `needs_confirmation` and the agent asks in chat |
| `axis_record_decision` | saves the yes/no answer (chat fallback; also used for file-change conflicts) |
| `axis_check_file_change` | structural check: does a file change add a dependency the architecture canvas does not allow? |

Tool logic is in `app/services/agent_tools.py` and shared with `/rag/context`, `/rag/check`, `/rag/decision` and `/rag/file-check`.
The structural check needs `data.codePaths` (a list such as `["src/db"]`) on the components of the structural canvas; without it the check
stays silent. The frontend does not offer that field yet. Its Developer Access snippets still show `http://localhost:8443/mcp`; Core serves `/mcp` on its own port (`http://localhost:8000/mcp`).

## Connect a coding agent (Claude Code)

Goal: every prompt you type is checked by A.X.I.S. first; on a conflict the agent asks you yes/no and the answer is logged.

1. In the app, open Developer Access and create an API key (`axis_live_...`, shown once).
2. Give Claude Code the address and key (shell profile or the terminal you start it from):
   ```bash
   export AXIS_URL=http://localhost:8000      # or your ngrok https address
   export AXIS_KEY=axis_live_...
   ```
3. Add the MCP server (tools: `axis_get_context`, `axis_check_request`, `axis_record_decision`, `axis_check_file_change`):
   ```bash
   claude mcp add --transport http axis "$AXIS_URL/mcp" --header "Authorization: Bearer $AXIS_KEY"
   ```
4. Add the hook so every prompt is checked automatically, in `.claude/settings.json` (project) or `~/.claude/settings.json`:
   ```json
   { "hooks": { "UserPromptSubmit": [ { "hooks": [ { "type": "command",
       "command": "python3 /absolute/path/to/Axis_Core/scripts/hooks/axis_claude_hook.py" } ] } ] } }
   ```
5. Optional, the structural check before the agent edits a file (needs `codePaths` on the structural canvas, see above). Register the same script for both events:
   ```json
   { "hooks": {
       "PreToolUse":  [ { "matcher": "Write|Edit|MultiEdit", "hooks": [ { "type": "command", "command": "python3 /absolute/path/to/Axis_Core/scripts/hooks/axis_claude_pretool_hook.py" } ] } ],
       "PostToolUse": [ { "matcher": "Write|Edit|MultiEdit", "hooks": [ { "type": "command", "command": "python3 /absolute/path/to/Axis_Core/scripts/hooks/axis_claude_pretool_hook.py" } ] } ] } }
   ```
   A conflict makes Claude Code show its own yes/no prompt; a "yes" is recorded afterwards. A "no" is not recorded (the tool never runs), but the check stays in the audit log.
6. Try a prompt that breaks one of your rules. Claude should ask the yes/no question before doing anything. Check the audit view for the logged decision.

The hooks never block: if A.X.I.S. is slow or down (4 s limit), the prompt or edit goes through.

### Other agents
- Antigravity: `scripts/hooks/axis_antigravity_hook.py` for `PreInvocation` and `PreToolUse` in `.agents/hooks.json`, plus the MCP server in its MCP settings. Written from Antigravity's hooks page and NOT yet run inside Antigravity.
- Cursor: add the MCP server and copy `scripts/hooks/cursor-axis.mdc` to `.cursor/rules/`, so the agent calls the tools itself. No Cursor hook script yet: Cursor's hook output format could not be verified (its docs page redirected to another site).

## Status

- Done: everything above, rule extraction from documents and Slack/GitHub evidence (each rule keeps its exact source quote), supersession, drift alerts from GitHub pull requests, audit log.
- MCP: the FastMCP server, the Claude Code hooks and the structural check are tested against a real MCP client; they have not been run in a real Claude Code, Cursor or Antigravity session yet.
- Not covered by automated tests: real Gemini output, real Slack/GitHub OAuth, real Supabase Auth, a real GitHub pull request payload (drift needs `meta.headSha`, `meta.path`, `meta.line` and a PR number from the connector).

## Notes
- Check your setup any time with `python scripts/check_env.py` inside the activated venv (prints no secrets).
- Supabase free projects pause after about a week without activity; resume it from the dashboard if the app can't reach the database.
- The database must be UTF-8 (Supabase is).
- `GEMINI_MODEL` must be a model id that exists for your key: check Google AI Studio.
- Use the Session pooler (5432) or Direct connection for `DATABASE_URL`.
- Local-only agent notes live in `axis-agent-context/` and are git-ignored.
