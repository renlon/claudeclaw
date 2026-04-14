# ClaudeClaw Fork: Security Hardening Design

**Date:** 2026-04-13
**Scope:** Local macOS only, Discord as primary message channel
**Goal:** Prevent the daemon from damaging the host OS, leaking data, or being abused by unauthorized users

---

## Threat Model

This runs on your Mac. The threats we care about:

1. **Claude escapes its project directory** — reads/writes ~/.ssh, /etc, or other sensitive paths
2. **Unauthorized Discord users** — someone in the server triggers Claude to act on your machine
3. **Prompt injection via Discord** — a crafted message tricks Claude into running destructive commands
4. **Web dashboard abuse** — local malware or another user on the Mac accesses the unauthenticated dashboard
5. **Credential theft** — tokens sitting in plaintext on disk

What we do NOT care about for this design:

- Telegram support (Discord only)
- Production/server deployment
- Container isolation or chroot sandboxing
- Complex multi-tier auth systems

---

## Design

### 1. User Allowlist with Roles

**What:** Only approved Discord users can interact with the bot. Each gets a role.

**Config in settings.json:**
```json
{
  "discord": {
    "users": {
      "123456789": { "name": "dragon", "role": "admin" },
      "987654321": { "name": "teammate", "role": "operator" },
      "555555555": { "name": "viewer", "role": "viewer" }
    }
  }
}
```

**Roles:**

| Role | Can chat | --dangerously-skip-permissions | Can bind projects | Can install plugins |
|------|----------|-------------------------------|-------------------|-------------------|
| admin | yes | yes (skipped) | any path | yes |
| operator | yes | yes (skipped) | registered paths only | no |
| viewer | yes | no (permissions enforced) | no | no |

- Unknown Discord user IDs get no response at all.
- Role checked at the top of message handling, before any processing.
- `--dangerously-skip-permissions` stays on by default for admin/operator (needed for autonomous daemon use case). Viewers get the full permission system enforced.

---

### 2. Runtime Path Validation

**What:** Replace prompt-only directory scoping with real enforcement. Before any Claude tool execution touches the filesystem or runs a shell command, validate that paths stay within the bound project directory.

**How:**

Intercept tool calls in the system prompt and add a pre-execution validator:

- Resolve all file paths to absolute, follow symlinks, then check they start with the allowed project directory.
- For Bash tool calls, parse the command string for path arguments. Reject commands that reference paths outside the project dir.
- Reject obvious escape patterns: `cd /`, `../../../`, `/etc`, `~/`, `$HOME`, absolute paths outside project root.
- Allowlist safe global commands: `git`, `npm`, `bun`, `node`, `python3` (but their file arguments still get path-checked).

**Scoping by security level:**

| Level | Behavior |
|-------|----------|
| locked | Read-only tools only (Read, Grep, Glob) |
| strict | No Bash, no WebSearch, no WebFetch + path validation |
| moderate (default) | All tools + path validation enforced |
| unrestricted | All tools, no path restriction (admin only) |

The key difference from upstream: `moderate` now has real path enforcement, not just a prompt asking Claude to behave.

---

### 3. Multi-Session Discord with @mentions

**What:** Support multiple independent Claude Code sessions in a single Discord channel. Users tag a session by name using a project prefix.

**How it works:**

Sessions are named and bound to project directories via a project registry:

```json
{
  "projects": {
    "my-app": "/Users/dragon/projects/my-app",
    "api": "/Users/dragon/projects/api-server",
    "docs": "/Users/dragon/projects/documentation"
  }
}
```

**Message routing:**

Users address a session by prefixing their message with the project name:

```
@ClaudeClaw my-app: fix the login bug
@ClaudeClaw api: add rate limiting to /users endpoint
@ClaudeClaw docs: update the API reference for v2
```

Routing logic:
1. Parse the message for a `<project-name>:` prefix
2. If matched and project exists in registry -> route to that project's session
3. If no prefix -> route to a default session (the daemon's cwd, like current behavior)
4. If prefix doesn't match any registered project -> reply with error listing registered projects

**Session lifecycle per project:**
- First message to a project creates a new Claude Code session (--output-format json to capture session_id)
- Subsequent messages resume that session (--resume session_id)
- Each project gets its own queue (serial within project, parallel across projects)
- Sessions stored in .claude/claudeclaw/sessions.json with project mapping

**Per-invocation cwd:**
```typescript
const proc = Bun.spawn(args, {
  cwd: session.projectDir,  // NOT the daemon's cwd
  stdout: "pipe",
  stderr: "pipe",
  env: buildChildEnv(baseEnv, model, api),
});
```

**Binding projects:**
- **Registry (primary):** Edit settings.json or use `claudeclaw config add-project my-app /path/to/repo`
- **Ad-hoc (admin only):** `@ClaudeClaw !project new-thing /Users/dragon/projects/new-thing` binds a new project from Discord. Admin role required.

**Path validation integration:** Each session's bound project directory is the root for path validation (layer 2). Claude in the my-app session cannot access files in /Users/dragon/projects/api-server.

---

### 4. Web Dashboard Auth

**What:** Simple token-based auth to prevent unauthorized local access.

**How:**
- Random 32-byte hex API token generated on first run, stored in macOS Keychain
- Login page shown at GET / if no valid session cookie
- User enters the token (retrievable via `claudeclaw config show-web-token`)
- Server sets HttpOnly; SameSite=Strict session cookie (24h TTL)
- All /api/* endpoints require either Bearer token header or valid session cookie
- GET /api/health remains unauthenticated (for monitoring)
- Startup warning if host is set to anything other than 127.0.0.1

---

### 5. Credential Storage

**What:** Get tokens out of plaintext settings.json.

**Lookup order:**
1. Environment variable (e.g. CLAUDECLAW_DISCORD_TOKEN) — takes precedence
2. macOS Keychain — primary storage for local use

**Keychain details:**
- Service: claudeclaw
- Accounts: discord-token, api-key, web-auth-token
- Use macOS `security` CLI to read/write (no extra dependencies)

**settings.json after migration:** contains only non-secret config (roles, project registry, security level, model preferences). Zero tokens.

**Migration:** `claudeclaw config migrate-tokens` reads existing plaintext tokens, stores in keychain, removes from settings.json.

---

### 6. Plugin Management

**What:** Keep the 9 vetted default plugins, prevent arbitrary new ones.

**Default plugins (all reviewed and passed security audit 2026-04-13):**

| Plugin | Source | Verdict |
|--------|--------|---------|
| dev-browser | SawyerHood/dev-browser | SAFE |
| claude-mem | thedotmack/claude-mem | SAFE |
| superpowers-marketplace | obra/superpowers-marketplace | SAFE |
| ralph-loop | anthropics/claude-plugins-official | SAFE |
| hookify | anthropics/claude-plugins-official | SAFE |
| code-review | anthropics/claude-plugins-official | SAFE |
| pr-review-toolkit | anthropics/claude-plugins-official | SAFE |
| commit-commands | anthropics/claude-plugins-official | SAFE |
| plugin-dev | anthropics/claude-plugins-official | SAFE |

**Changes from upstream:**
- Pin to specific commit SHAs — no silent upstream updates
- Show the list on first run and require confirmation before installing
- Future plugins must be in trusted-plugins.json (ships with fork) or explicitly approved by admin
- `claudeclaw install-plugin <repo>`: allowlisted repos get quick confirm; unknown repos show full file contents + warning, require admin role

**Skill installation** (install-skill):
- Same allowlist model: trusted repos install with confirmation, unknown repos show full content preview + require admin

---

### 7. Minor Hardening

- Replace the one `execSync` in Discord intent classifier (discord.ts:308) with `Bun.spawn` — user text already passes via stdin (low risk), but Bun.spawn eliminates any shell interpretation
- Add CSP header to web dashboard: default-src 'self'; script-src 'unsafe-inline'
- Add CORS header: Access-Control-Allow-Origin: null
- Remove Telegram support code from the fork (reduces attack surface, simplifies codebase)

---

## What We're NOT Doing

- No container/chroot isolation — runtime path validation is sufficient for local Mac use
- No encrypted-file credential storage — keychain is better, env vars cover the rest
- No complex OAuth/SSO for the web dashboard — a single API token is enough for localhost
- No rate limiting on the web UI — localhost-only behind auth
- No plugin signing/verification — pinned SHAs + review-before-install is enough

---

## Implementation Order

1. **User allowlist + roles** — blocks unauthorized users immediately
2. **Runtime path validation** — prevents Claude from escaping project directories
3. **Multi-session Discord with @mentions** — the main UX feature
4. **Web dashboard auth** — simple token auth
5. **Credential storage migration** — keychain + env var
6. **Plugin management** — pin SHAs, add first-run confirmation, allowlist
7. **Minor hardening** — Bun.spawn swap, CSP/CORS headers, remove Telegram code
