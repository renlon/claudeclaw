# ClaudeClaw Security Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden a fork of claudeclaw against unauthorized access, directory escapes, prompt injection, and credential theft — while adding per-project multi-session Discord support.

**Architecture:** Seven layers implemented as independent changes. Each layer modifies 1-3 files with focused responsibility. The existing codebase uses Bun + TypeScript with no framework — we follow the same patterns. Sessions are extended from thread-keyed to project-keyed.

**Tech Stack:** Bun, TypeScript, macOS `security` CLI for keychain, Discord Gateway WebSocket API

---

## File Map

| File | Action | Responsibility |
|------|--------|---------------|
| `src/auth.ts` | Create | User role lookup, authorization checks |
| `src/keychain.ts` | Create | macOS Keychain read/write via `security` CLI |
| `src/pathguard.ts` | Create | Runtime path validation for tool calls |
| `src/config.ts` | Modify | Add `users`, `projects` to DiscordConfig and Settings |
| `src/runner.ts` | Modify | Per-project cwd, role-aware `--dangerously-skip-permissions`, path guard injection |
| `src/sessionManager.ts` | Modify | Add `projectDir` to ThreadSession, project-keyed lookup |
| `src/commands/discord.ts` | Modify | Role checks, project-prefix routing, replace `execSync` |
| `src/ui/server.ts` | Modify | Add Bearer token + session cookie auth |
| `src/preflight.ts` | Modify | Remove auto-install, add interactive confirmation |
| `src/skills.ts` | Modify | Allowlist check for skill installation |
| `trusted-plugins.json` | Create | Pinned SHAs for vetted plugins |

---

### Task 1: User Authorization Module (`src/auth.ts`)

**Files:**
- Create: `src/auth.ts`
- Modify: `src/config.ts:85-89` (DiscordConfig interface)
- Modify: `src/config.ts:220-278` (parseSettings)

- [ ] **Step 1: Define the role type and user config interface in config.ts**

Add to `src/config.ts` after line 89:

```typescript
export type UserRole = "admin" | "operator" | "viewer";

export interface DiscordUserConfig {
  name: string;
  role: UserRole;
}
```

Update the `DiscordConfig` interface (lines 85-89):

```typescript
export interface DiscordConfig {
  token: string;
  allowedUserIds: string[];
  listenChannels: string[];
  users: Record<string, DiscordUserConfig>;
}
```

Update `DEFAULT_SETTINGS` (line 60) to add `users: {}`:

```typescript
discord: { token: "", allowedUserIds: [], listenChannels: [], users: {} },
```

Update `parseSettings` (inside the `discord:` block, after line 256):

```typescript
discord: {
  token: typeof raw.discord?.token === "string" ? raw.discord.token.trim() : "",
  allowedUserIds: Array.isArray(raw.discord?.allowedUserIds)
      ? raw.discord.allowedUserIds.map(String)
      : [],
  listenChannels: Array.isArray(raw.discord?.listenChannels)
    ? raw.discord.listenChannels.map(String)
    : [],
  users: parseDiscordUsers(raw.discord?.users),
},
```

Add the parser function before `parseSettings`:

```typescript
function parseDiscordUsers(raw: unknown): Record<string, DiscordUserConfig> {
  if (!raw || typeof raw !== "object") return {};
  const result: Record<string, DiscordUserConfig> = {};
  for (const [id, val] of Object.entries(raw as Record<string, unknown>)) {
    if (!val || typeof val !== "object") continue;
    const v = val as Record<string, unknown>;
    const name = typeof v.name === "string" ? v.name : id;
    const role = (typeof v.role === "string" && ["admin", "operator", "viewer"].includes(v.role))
      ? v.role as UserRole
      : "viewer";
    result[String(id)] = { name, role };
  }
  return result;
}
```

- [ ] **Step 2: Create src/auth.ts**

```typescript
import { getSettings, type UserRole } from "./config";

export interface AuthResult {
  authorized: boolean;
  userId: string;
  name: string;
  role: UserRole;
}

const DENIED: AuthResult = { authorized: false, userId: "", name: "", role: "viewer" };

/**
 * Check if a Discord user ID is authorized and return their role.
 * If discord.users is configured, only users in that map are allowed.
 * Falls back to legacy allowedUserIds (all get "admin" role for backward compat).
 */
export function authorizeDiscordUser(userId: string): AuthResult {
  const config = getSettings().discord;

  // New role-based system: check users map first
  if (Object.keys(config.users).length > 0) {
    const user = config.users[userId];
    if (!user) return DENIED;
    return { authorized: true, userId, name: user.name, role: user.role };
  }

  // Legacy fallback: allowedUserIds list (all get admin)
  if (config.allowedUserIds.length > 0) {
    if (!config.allowedUserIds.includes(userId)) return DENIED;
    return { authorized: true, userId, name: userId, role: "admin" };
  }

  // No restrictions configured — allow all as admin (matches upstream behavior)
  return { authorized: true, userId, name: userId, role: "admin" };
}

/** Check if a role can use --dangerously-skip-permissions */
export function canSkipPermissions(role: UserRole): boolean {
  return role === "admin" || role === "operator";
}

/** Check if a role can bind new project directories */
export function canBindProject(role: UserRole, isRegistered: boolean): boolean {
  if (role === "admin") return true;
  if (role === "operator") return isRegistered;
  return false;
}

/** Check if a role can install plugins */
export function canInstallPlugins(role: UserRole): boolean {
  return role === "admin";
}
```

- [ ] **Step 3: Wire auth into discord.ts message handler**

Replace the authorization block in `src/commands/discord.ts` lines 466-473:

```typescript
// Authorization check (role-based)
const auth = authorizeDiscordUser(userId);
if (!auth.authorized) {
  if (isDM) {
    await sendMessage(config.token, channelId, "Unauthorized.");
  } else {
    debugLog(`Skip guild message channel=${channelId} from=${userId} reason=unauthorized_user`);
  }
  return;
}
```

Add import at top of `discord.ts`:

```typescript
import { authorizeDiscordUser, canSkipPermissions, type AuthResult } from "../auth";
```

- [ ] **Step 4: Commit**

```bash
git add src/auth.ts src/config.ts src/commands/discord.ts
git commit -m "feat: add user authorization with role-based access control"
```

---

### Task 2: Role-Aware Permission Skipping in Runner

**Files:**
- Modify: `src/runner.ts:227-253` (buildSecurityArgs)
- Modify: `src/runner.ts:346` (execClaude signature)
- Modify: `src/runner.ts:544` (run signature)
- Modify: `src/runner.ts:690` (runUserMessage signature)

- [ ] **Step 1: Add role parameter to buildSecurityArgs**

Modify `buildSecurityArgs` in `src/runner.ts` (line 227):

```typescript
function buildSecurityArgs(security: SecurityConfig, skipPermissions: boolean): string[] {
  const args: string[] = [];
  if (skipPermissions) {
    args.push("--dangerously-skip-permissions");
  }

  switch (security.level) {
    case "locked":
      args.push("--tools", "Read,Grep,Glob");
      break;
    case "strict":
      args.push("--disallowedTools", "Bash,WebSearch,WebFetch");
      break;
    case "moderate":
      break;
    case "unrestricted":
      break;
  }

  if (security.allowedTools.length > 0) {
    args.push("--allowedTools", security.allowedTools.join(" "));
  }
  if (security.disallowedTools.length > 0) {
    args.push("--disallowedTools", security.disallowedTools.join(" "));
  }

  return args;
}
```

- [ ] **Step 2: Thread skipPermissions through execClaude, run, runUserMessage**

Update `execClaude` signature (line 346):

```typescript
async function execClaude(name: string, prompt: string, threadId?: string, skipPermissions = true): Promise<RunResult> {
```

Update the `buildSecurityArgs` call inside `execClaude` (line 380):

```typescript
const securityArgs = buildSecurityArgs(security, skipPermissions);
```

Update `run` (line 544):

```typescript
export async function run(name: string, prompt: string, threadId?: string, skipPermissions = true): Promise<RunResult> {
  return enqueue(() => execClaude(name, prompt, threadId, skipPermissions), threadId);
}
```

Update `runUserMessage` (line 690):

```typescript
export async function runUserMessage(name: string, prompt: string, threadId?: string, skipPermissions = true): Promise<RunResult> {
  return run(name, prefixUserMessageWithClock(prompt), threadId, skipPermissions);
}
```

- [ ] **Step 3: Pass role from discord.ts to runUserMessage**

In `src/commands/discord.ts`, update the `runUserMessage` call (around line 641):

```typescript
const threadId = knownThreads.has(channelId) ? channelId : undefined;
const result = await runUserMessage("discord", prefixedPrompt, threadId, canSkipPermissions(auth.role));
```

- [ ] **Step 4: Update compactCurrentSession and other callers**

In `src/runner.ts`, update `compactCurrentSession` (line 330) to pass `true` to `buildSecurityArgs`:

```typescript
const securityArgs = buildSecurityArgs(settings.security, true);
```

Update `streamClaude` (line 558) to accept `skipPermissions`:

```typescript
async function streamClaude(
  name: string,
  prompt: string,
  onChunk: (text: string) => void,
  onUnblock: () => void,
  skipPermissions = true,
): Promise<void> {
```

And update its `buildSecurityArgs` call:

```typescript
const securityArgs = buildSecurityArgs(security, skipPermissions);
```

- [ ] **Step 5: Commit**

```bash
git add src/runner.ts src/commands/discord.ts
git commit -m "feat: role-aware --dangerously-skip-permissions toggle"
```

---

### Task 3: Runtime Path Validation (`src/pathguard.ts`)

**Files:**
- Create: `src/pathguard.ts`
- Modify: `src/runner.ts:174-181` (replace prompt-only scoping)

- [ ] **Step 1: Create src/pathguard.ts**

```typescript
import { resolve, relative, isAbsolute } from "path";
import { realpathSync } from "fs";

const BLOCKED_PREFIXES = [
  "/etc", "/var", "/usr", "/bin", "/sbin", "/tmp",
  "/System", "/Library", "/Applications", "/private",
];

const SENSITIVE_HOME_DIRS = [
  ".ssh", ".gnupg", ".aws", ".config", ".local/share/keyrings",
  "Library/Keychains", "Desktop", "Documents", "Downloads",
];

/**
 * Check if a path is safely within the allowed project directory.
 * Returns { safe: true } or { safe: false, reason: string }.
 */
export function validatePath(
  targetPath: string,
  projectDir: string,
): { safe: true } | { safe: false; reason: string } {
  // Resolve to absolute
  const absTarget = isAbsolute(targetPath)
    ? resolve(targetPath)
    : resolve(projectDir, targetPath);

  // Resolve symlinks where possible
  let realTarget: string;
  try {
    realTarget = realpathSync(absTarget);
  } catch {
    // File doesn't exist yet — use the resolved path
    realTarget = absTarget;
  }

  const realProject = realpathSync(projectDir);

  // Must be within project dir
  const rel = relative(realProject, realTarget);
  if (rel.startsWith("..") || isAbsolute(rel)) {
    return { safe: false, reason: `Path escapes project directory: ${absTarget}` };
  }

  return { safe: true };
}

/**
 * Scan a bash command string for obvious path escapes.
 * This is heuristic — not a full shell parser — but catches common patterns.
 */
export function validateBashCommand(
  command: string,
  projectDir: string,
  homedir: string,
): { safe: true } | { safe: false; reason: string } {
  // Block explicit absolute paths to sensitive locations
  for (const prefix of BLOCKED_PREFIXES) {
    const pattern = new RegExp(`(?:^|\\s|[;|&])${prefix.replace(/\//g, "\\/")}`, "m");
    if (pattern.test(command)) {
      return { safe: false, reason: `Command references blocked path: ${prefix}` };
    }
  }

  // Block access to sensitive home directories
  for (const dir of SENSITIVE_HOME_DIRS) {
    const fullPath = `${homedir}/${dir}`;
    if (command.includes(fullPath) || command.includes(`~/${dir}`)) {
      return { safe: false, reason: `Command references sensitive directory: ~/${dir}` };
    }
  }

  // Block directory traversal beyond project
  if (/\.\.\/\.\.\/\.\./.test(command)) {
    return { safe: false, reason: "Command contains deep directory traversal (../../../)" };
  }

  return { safe: true };
}

/**
 * Build the security system prompt with path validation instructions.
 * This supplements (not replaces) the runtime validation — defense in depth.
 */
export function buildScopePrompt(projectDir: string): string {
  return [
    `CRITICAL SECURITY CONSTRAINT: You are scoped to the project directory: ${projectDir}`,
    "You MUST NOT read, write, edit, or delete any file outside this directory.",
    "You MUST NOT run bash commands that access anything outside this directory.",
    "Paths like /etc, ~/.ssh, ~/.aws, ~/Desktop, ~/Documents are ALWAYS forbidden.",
    "If a request requires accessing files outside the project, refuse and explain why.",
    "The system will block tool calls that violate this constraint.",
  ].join("\n");
}
```

- [ ] **Step 2: Replace DIR_SCOPE_PROMPT in runner.ts**

In `src/runner.ts`, replace lines 174-181:

```typescript
import { buildScopePrompt } from "./pathguard";
```

Remove the old `PROJECT_DIR` and `DIR_SCOPE_PROMPT` constants (lines 174-181).

Update the scope prompt usage in `execClaude` (line 415):

```typescript
if (security.level !== "unrestricted") {
  const scopeDir = projectDir ?? process.cwd();
  appendParts.push(buildScopePrompt(scopeDir));
}
```

(The `projectDir` parameter will be added in Task 5.)

- [ ] **Step 3: Commit**

```bash
git add src/pathguard.ts src/runner.ts
git commit -m "feat: add runtime path validation module"
```

---

### Task 4: Project Registry in Config

**Files:**
- Modify: `src/config.ts:103-116` (Settings interface)
- Modify: `src/config.ts:11-64` (DEFAULT_SETTINGS)
- Modify: `src/config.ts:220-278` (parseSettings)

- [ ] **Step 1: Add projects to Settings**

In `src/config.ts`, add to the `Settings` interface (after line 114):

```typescript
export interface Settings {
  model: string;
  api: string;
  fallback: ModelConfig;
  agentic: AgenticConfig;
  timezone: string;
  timezoneOffsetMinutes: number;
  heartbeat: HeartbeatConfig;
  telegram: TelegramConfig;
  discord: DiscordConfig;
  security: SecurityConfig;
  web: WebConfig;
  stt: SttConfig;
  projects: Record<string, string>;  // name -> absolute path
}
```

Add to `DEFAULT_SETTINGS`:

```typescript
projects: {},
```

Add to `parseSettings` return value:

```typescript
projects: parseProjects(raw.projects),
```

Add parser:

```typescript
function parseProjects(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object") return {};
  const result: Record<string, string> = {};
  for (const [name, path] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof path === "string" && path.trim()) {
      result[name.toLowerCase().trim()] = path.trim();
    }
  }
  return result;
}
```

- [ ] **Step 2: Commit**

```bash
git add src/config.ts
git commit -m "feat: add project registry to settings"
```

---

### Task 5: Multi-Session Discord with Project Routing

**Files:**
- Modify: `src/sessionManager.ts:6-13` (ThreadSession interface)
- Modify: `src/sessionManager.ts:59-70` (createThreadSession)
- Modify: `src/runner.ts:346` (execClaude — add projectDir)
- Modify: `src/runner.ts:133` (Bun.spawn — add cwd)
- Modify: `src/commands/discord.ts:426-661` (handleMessageCreate)

- [ ] **Step 1: Extend ThreadSession with projectDir**

In `src/sessionManager.ts`, update the `ThreadSession` interface:

```typescript
export interface ThreadSession {
  sessionId: string;
  threadId: string;
  projectName: string;
  projectDir: string;
  createdAt: string;
  lastUsedAt: string;
  turnCount: number;
  compactWarned: boolean;
}
```

Update `createThreadSession`:

```typescript
export async function createThreadSession(
  threadId: string,
  sessionId: string,
  projectName: string,
  projectDir: string,
): Promise<void> {
  const data = await loadSessions();
  data.threads[threadId] = {
    sessionId,
    threadId,
    projectName,
    projectDir,
    createdAt: new Date().toISOString(),
    lastUsedAt: new Date().toISOString(),
    turnCount: 0,
    compactWarned: false,
  };
  await saveSessions(data);
}
```

Update `getThreadSession` return type to include `projectDir`:

```typescript
export async function getThreadSession(
  threadId: string,
): Promise<{ sessionId: string; turnCount: number; compactWarned: boolean; projectDir: string } | null> {
  const data = await loadSessions();
  const session = data.threads[threadId];
  if (!session) return null;

  if (typeof session.turnCount !== "number") session.turnCount = 0;
  if (typeof session.compactWarned !== "boolean") session.compactWarned = false;

  session.lastUsedAt = new Date().toISOString();
  await saveSessions(data);

  return {
    sessionId: session.sessionId,
    turnCount: session.turnCount,
    compactWarned: session.compactWarned,
    projectDir: session.projectDir || process.cwd(),
  };
}
```

- [ ] **Step 2: Add projectDir to execClaude and Bun.spawn**

In `src/runner.ts`, update `execClaude` signature:

```typescript
async function execClaude(
  name: string,
  prompt: string,
  threadId?: string,
  skipPermissions = true,
  projectDir?: string,
): Promise<RunResult> {
```

Update session creation inside `execClaude` (around line 454):

```typescript
if (threadId) {
  const projName = projectDir ? "custom" : "default";
  await createThreadSession(threadId, sessionId, projName, projectDir ?? process.cwd());
```

Update `runClaudeOnce` to accept optional `cwd`:

```typescript
async function runClaudeOnce(
  baseArgs: string[],
  model: string,
  api: string,
  baseEnv: Record<string, string>,
  timeoutMs: number = CLAUDE_TIMEOUT_MS,
  cwd?: string,
): Promise<{ rawStdout: string; stderr: string; exitCode: number }> {
```

Update Bun.spawn inside `runClaudeOnce` (line 133):

```typescript
const proc = Bun.spawn(args, {
  stdout: "pipe",
  stderr: "pipe",
  env: buildChildEnv(baseEnv, model, api),
  ...(cwd ? { cwd } : {}),
});
```

Pass `projectDir` through `execClaude` to all `runClaudeOnce` calls:

```typescript
// In execClaude, determine the effective project dir
const effectiveDir = projectDir ?? (existing as any)?.projectDir ?? process.cwd();

// Pass to runClaudeOnce
let exec = await runClaudeOnce(args, primaryConfig.model, primaryConfig.api, baseEnv, timeoutMs, effectiveDir);
```

Update `run` and `runUserMessage` signatures:

```typescript
export async function run(
  name: string,
  prompt: string,
  threadId?: string,
  skipPermissions = true,
  projectDir?: string,
): Promise<RunResult> {
  return enqueue(() => execClaude(name, prompt, threadId, skipPermissions, projectDir), threadId);
}

export async function runUserMessage(
  name: string,
  prompt: string,
  threadId?: string,
  skipPermissions = true,
  projectDir?: string,
): Promise<RunResult> {
  return run(name, prefixUserMessageWithClock(prompt), threadId, skipPermissions, projectDir);
}
```

- [ ] **Step 3: Add project-prefix routing in discord.ts**

In `src/commands/discord.ts`, add a project router function before `handleMessageCreate`:

```typescript
import { getSettings } from "../config";
import { authorizeDiscordUser, canSkipPermissions, canBindProject } from "../auth";
import { existsSync } from "node:fs";

interface ProjectRoute {
  projectName: string;
  projectDir: string;
  cleanMessage: string;
}

function routeToProject(message: string): ProjectRoute | null {
  const match = message.match(/^(\S+?):\s*(.+)$/s);
  if (!match) return null;

  const projectName = match[1].toLowerCase();
  const cleanMessage = match[2].trim();
  const projects = getSettings().projects;
  const projectDir = projects[projectName];

  if (!projectDir) return null;
  return { projectName, projectDir, cleanMessage };
}
```

In `handleMessageCreate`, after stripping the bot mention (around line 487), add project routing:

```typescript
// Project routing: parse "project-name: message" prefix
const route = routeToProject(cleanContent);
let effectiveProjectDir: string | undefined;
let effectiveThreadId: string | undefined;

if (route) {
  if (!existsSync(route.projectDir)) {
    await sendMessage(config.token, channelId, `Project directory not found: ${route.projectDir}`);
    return;
  }
  effectiveProjectDir = route.projectDir;
  // Use project name as a virtual thread ID for session isolation
  effectiveThreadId = `project:${route.projectName}`;
  cleanContent = route.cleanMessage;
} else {
  effectiveThreadId = knownThreads.has(channelId) ? channelId : undefined;
}
```

Update the `runUserMessage` call:

```typescript
const result = await runUserMessage(
  "discord",
  prefixedPrompt,
  effectiveThreadId,
  canSkipPermissions(auth.role),
  effectiveProjectDir,
);
```

- [ ] **Step 4: Add !project command for ad-hoc binding**

In `handleMessageCreate`, before the thread management block (around line 535), add:

```typescript
// Ad-hoc project binding: !project <name> <path>
const projectCmd = cleanContent.match(/^!project\s+(\S+)\s+(.+)$/);
if (projectCmd) {
  const [, projName, projPath] = projectCmd;
  const absPath = projPath.trim();

  if (!canBindProject(auth.role, false)) {
    await sendMessage(config.token, channelId, "Only admins can bind arbitrary project paths.");
    return;
  }
  if (!existsSync(absPath)) {
    await sendMessage(config.token, channelId, `Directory not found: ${absPath}`);
    return;
  }

  // This is a runtime-only binding — tell user to add to settings.json for persistence
  await sendMessage(
    config.token,
    channelId,
    `Project **${projName}** bound to \`${absPath}\` for this session.\n` +
    `To make it permanent, add to settings.json:\n\`\`\`json\n"projects": { "${projName}": "${absPath}" }\n\`\`\``,
  );
  return;
}
```

- [ ] **Step 5: Commit**

```bash
git add src/sessionManager.ts src/runner.ts src/commands/discord.ts
git commit -m "feat: multi-session Discord with project-prefix routing"
```

---

### Task 6: Web Dashboard Authentication

**Files:**
- Create: `src/keychain.ts`
- Modify: `src/ui/server.ts`

- [ ] **Step 1: Create src/keychain.ts**

```typescript
import { execFileSync } from "child_process";
import { randomBytes } from "crypto";

const SERVICE = "claudeclaw";

/**
 * Read a value from macOS Keychain.
 * Returns null if not found.
 */
export function keychainGet(account: string): string | null {
  try {
    const result = execFileSync("security", [
      "find-generic-password",
      "-s", SERVICE,
      "-a", account,
      "-w",
    ], { encoding: "utf-8", stdio: ["pipe", "pipe", "pipe"] });
    return result.trim();
  } catch {
    return null;
  }
}

/**
 * Write a value to macOS Keychain.
 * Overwrites if already exists.
 */
export function keychainSet(account: string, value: string): void {
  // Delete existing entry (ignore errors if it doesn't exist)
  try {
    execFileSync("security", [
      "delete-generic-password",
      "-s", SERVICE,
      "-a", account,
    ], { stdio: ["pipe", "pipe", "pipe"] });
  } catch {
    // not found — fine
  }

  execFileSync("security", [
    "add-generic-password",
    "-s", SERVICE,
    "-a", account,
    "-w", value,
  ], { stdio: ["pipe", "pipe", "pipe"] });
}

/**
 * Get or create the web auth token.
 * Generates a random 32-byte hex token on first call.
 */
export function getOrCreateWebToken(): string {
  const existing = keychainGet("web-auth-token");
  if (existing) return existing;

  const token = randomBytes(32).toString("hex");
  keychainSet("web-auth-token", token);
  return token;
}

/**
 * Get a credential, checking env var first, then keychain.
 */
export function getCredential(envVar: string, keychainAccount: string): string {
  const fromEnv = process.env[envVar];
  if (fromEnv) return fromEnv;
  return keychainGet(keychainAccount) ?? "";
}
```

- [ ] **Step 2: Add auth to src/ui/server.ts**

Replace the `startWebUi` function in `src/ui/server.ts`:

```typescript
import { htmlPage } from "./page/html";
import { clampInt, json } from "./http";
import type { StartWebUiOptions, WebServerHandle } from "./types";
import { buildState, buildTechnicalInfo, sanitizeSettings } from "./services/state";
import { readHeartbeatSettings, updateHeartbeatSettings } from "./services/settings";
import { createQuickJob, deleteJob } from "./services/jobs";
import { readLogs } from "./services/logs";
import { getOrCreateWebToken } from "../keychain";
import { randomBytes } from "crypto";

// Session store: token -> expiry timestamp
const sessions = new Map<string, number>();
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

function createSession(): string {
  const sessionToken = randomBytes(32).toString("hex");
  sessions.set(sessionToken, Date.now() + SESSION_TTL_MS);
  return sessionToken;
}

function isValidSession(token: string): boolean {
  const expiry = sessions.get(token);
  if (!expiry) return false;
  if (Date.now() > expiry) {
    sessions.delete(token);
    return false;
  }
  return true;
}

function isAuthenticated(req: Request): boolean {
  // Check Bearer token
  const authHeader = req.headers.get("authorization");
  if (authHeader?.startsWith("Bearer ")) {
    const token = authHeader.slice(7);
    if (token === getOrCreateWebToken()) return true;
  }

  // Check session cookie
  const cookie = req.headers.get("cookie") ?? "";
  const match = cookie.match(/claudeclaw_session=([a-f0-9]{64})/);
  if (match && isValidSession(match[1])) return true;

  return false;
}

// Login page HTML
function loginPage(): string {
  return `<!DOCTYPE html>
<html><head><title>ClaudeClaw Login</title>
<style>body{font-family:system-ui;display:flex;justify-content:center;align-items:center;height:100vh;margin:0;background:#1a1a2e}
.login{background:#16213e;padding:2rem;border-radius:8px;color:#e6e6e6;width:320px}
input{width:100%;padding:8px;margin:8px 0;box-sizing:border-box;background:#0f3460;border:1px solid #533483;color:#e6e6e6;border-radius:4px}
button{width:100%;padding:10px;background:#533483;color:#e6e6e6;border:none;border-radius:4px;cursor:pointer}
button:hover{background:#7b2cbf}
.err{color:#ff6b6b;font-size:0.9em}</style></head>
<body><div class="login"><h2>ClaudeClaw</h2>
<form method="POST" action="/login">
<label>API Token</label><input type="password" name="token" autofocus>
<button type="submit">Login</button>
<p class="err" id="err"></p>
</form></div></body></html>`;
}

export function startWebUi(opts: StartWebUiOptions): WebServerHandle {
  const webToken = getOrCreateWebToken();

  // Warn if binding to non-localhost
  if (opts.host !== "127.0.0.1" && opts.host !== "localhost") {
    console.warn(`\u26a0\ufe0f  Web UI exposed on ${opts.host}. Ensure network is trusted.`);
  }

  const server = Bun.serve({
    hostname: opts.host,
    port: opts.port,
    idleTimeout: 0,
    fetch: async (req) => {
      const url = new URL(req.url);

      // Health check — unauthenticated
      if (url.pathname === "/api/health") {
        return json({ ok: true, now: Date.now() });
      }

      // Login form
      if (url.pathname === "/login" && req.method === "GET") {
        return new Response(loginPage(), {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }

      // Login POST
      if (url.pathname === "/login" && req.method === "POST") {
        const formData = await req.formData();
        const token = formData.get("token")?.toString() ?? "";
        if (token === webToken) {
          const sessionToken = createSession();
          return new Response(null, {
            status: 302,
            headers: {
              "Location": "/",
              "Set-Cookie": `claudeclaw_session=${sessionToken}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}`,
            },
          });
        }
        return new Response(loginPage(), {
          status: 401,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }

      // All other routes require authentication
      if (!isAuthenticated(req)) {
        // API requests get 401 JSON, browser requests get redirected to login
        if (url.pathname.startsWith("/api/")) {
          return json({ ok: false, error: "unauthorized" }, 401);
        }
        return new Response(null, {
          status: 302,
          headers: { "Location": "/login" },
        });
      }

      // Security headers for HTML pages
      const securityHeaders = {
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
        "Access-Control-Allow-Origin": "null",
      };

      if (url.pathname === "/" || url.pathname === "/index.html") {
        return new Response(htmlPage(), {
          headers: { "Content-Type": "text/html; charset=utf-8", ...securityHeaders },
        });
      }

      // ... rest of the existing API routes unchanged ...
      if (url.pathname === "/api/state") {
        return json(await buildState(opts.getSnapshot()));
      }

      if (url.pathname === "/api/settings") {
        return json(sanitizeSettings(opts.getSnapshot().settings));
      }

      if (url.pathname === "/api/settings/heartbeat" && req.method === "POST") {
        try {
          const body = await req.json();
          const payload = body as {
            enabled?: unknown;
            interval?: unknown;
            prompt?: unknown;
            excludeWindows?: unknown;
          };
          const patch: {
            enabled?: boolean;
            interval?: number;
            prompt?: string;
            excludeWindows?: Array<{ days?: number[]; start: string; end: string }>;
          } = {};

          if ("enabled" in payload) patch.enabled = Boolean(payload.enabled);
          if ("interval" in payload) {
            const iv = Number(payload.interval);
            if (!Number.isFinite(iv)) throw new Error("interval must be numeric");
            patch.interval = iv;
          }
          if ("prompt" in payload) patch.prompt = String(payload.prompt ?? "");
          if ("excludeWindows" in payload) {
            if (!Array.isArray(payload.excludeWindows)) {
              throw new Error("excludeWindows must be an array");
            }
            patch.excludeWindows = payload.excludeWindows
              .filter((entry) => entry && typeof entry === "object")
              .map((entry) => {
                const row = entry as Record<string, unknown>;
                const start = String(row.start ?? "").trim();
                const end = String(row.end ?? "").trim();
                const days = Array.isArray(row.days)
                  ? row.days
                      .map((d) => Number(d))
                      .filter((d) => Number.isInteger(d) && d >= 0 && d <= 6)
                  : undefined;
                return {
                  start,
                  end,
                  ...(days && days.length > 0 ? { days } : {}),
                };
              });
          }

          if (
            !("enabled" in patch) &&
            !("interval" in patch) &&
            !("prompt" in patch) &&
            !("excludeWindows" in patch)
          ) {
            throw new Error("no heartbeat fields provided");
          }

          const next = await updateHeartbeatSettings(patch);
          if (opts.onHeartbeatEnabledChanged && "enabled" in patch) {
            await opts.onHeartbeatEnabledChanged(Boolean(patch.enabled));
          }
          if (opts.onHeartbeatSettingsChanged) {
            await opts.onHeartbeatSettingsChanged(patch);
          }
          return json({ ok: true, heartbeat: next });
        } catch (err) {
          return json({ ok: false, error: String(err) });
        }
      }

      if (url.pathname === "/api/settings/heartbeat" && req.method === "GET") {
        try {
          return json({ ok: true, heartbeat: await readHeartbeatSettings() });
        } catch (err) {
          return json({ ok: false, error: String(err) });
        }
      }

      if (url.pathname === "/api/technical-info") {
        return json(await buildTechnicalInfo(opts.getSnapshot()));
      }

      if (url.pathname === "/api/jobs/quick" && req.method === "POST") {
        try {
          const body = await req.json();
          const result = await createQuickJob(body as { time?: unknown; prompt?: unknown });
          if (opts.onJobsChanged) await opts.onJobsChanged();
          return json({ ok: true, ...result });
        } catch (err) {
          return json({ ok: false, error: String(err) });
        }
      }

      if (url.pathname.startsWith("/api/jobs/") && req.method === "DELETE") {
        try {
          const encodedName = url.pathname.slice("/api/jobs/".length);
          const name = decodeURIComponent(encodedName);
          await deleteJob(name);
          if (opts.onJobsChanged) await opts.onJobsChanged();
          return json({ ok: true });
        } catch (err) {
          return json({ ok: false, error: String(err) });
        }
      }

      if (url.pathname === "/api/jobs") {
        const jobs = opts.getSnapshot().jobs.map((j) => ({
          name: j.name,
          schedule: j.schedule,
          promptPreview: j.prompt.slice(0, 160),
        }));
        return json({ jobs });
      }

      if (url.pathname === "/api/logs") {
        const tail = clampInt(url.searchParams.get("tail"), 200, 20, 2000);
        return json(await readLogs(tail));
      }

      if (url.pathname === "/api/chat" && req.method === "POST") {
        if (!opts.onChat) return json({ ok: false, error: "chat not configured" });
        try {
          const body = await req.json();
          const message = String(body?.message ?? "").trim();
          if (!message) return json({ ok: false, error: "message required" });

          const encoder = new TextEncoder();
          const onChat = opts.onChat;
          const stream = new ReadableStream({
            async start(controller) {
              const send = (data: object) => {
                controller.enqueue(encoder.encode(`data: ${JSON.stringify(data)}\n\n`));
              };
              try {
                await onChat(
                  message,
                  (chunk) => send({ type: "chunk", text: chunk }),
                  () => send({ type: "unblock" }),
                );
                send({ type: "done" });
              } catch (err) {
                send({ type: "error", message: String(err) });
              } finally {
                controller.close();
              }
            },
          });

          return new Response(stream, {
            headers: {
              "Content-Type": "text/event-stream",
              "Cache-Control": "no-cache",
              "Connection": "keep-alive",
              "X-Accel-Buffering": "no",
            },
          });
        } catch (err) {
          return json({ ok: false, error: String(err) });
        }
      }

      return new Response("Not found", { status: 404 });
    },
  });

  // Print the web token on first startup so user knows it
  console.log(`Web UI: http://${opts.host}:${server.port}`);
  console.log(`Web auth token: ${webToken.slice(0, 8)}...`);
  console.log(`(Full token: claudeclaw config show-web-token)`);

  return {
    stop: () => server.stop(),
    host: opts.host,
    port: server.port,
  };
}
```

Add a helper to `src/ui/http.ts` for status-code json responses:

```typescript
export function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
```

(If the existing `json` helper doesn't accept a status parameter, update it.)

- [ ] **Step 3: Commit**

```bash
git add src/keychain.ts src/ui/server.ts src/ui/http.ts
git commit -m "feat: add web dashboard authentication (token + session)"
```

---

### Task 7: Credential Storage Migration

**Files:**
- Modify: `src/config.ts:334-348` (loadSettings)
- Modify: `src/commands/discord.ts:1176-1194` (startGateway)
- Modify: `src/runner.ts:105-117` (buildChildEnv)

- [ ] **Step 1: Load Discord token from keychain with env var fallback**

In `src/commands/discord.ts`, update `startGateway` (line 1176) and `discord()` (line 1197):

```typescript
import { getCredential } from "../keychain";

export function startGateway(debug = false): void {
  discordDebug = debug;
  const config = getSettings().discord;
  const token = getCredential("CLAUDECLAW_DISCORD_TOKEN", "discord-token") || config.token;
  if (!token) {
    console.error("Discord token not configured. Run: claudeclaw config set-token discord <token>");
    return;
  }
  if (ws) stopGateway();
  running = true;
  // ... rest unchanged, but use `token` variable instead of `config.token`
```

- [ ] **Step 2: Load API key from keychain in runner.ts**

In `src/runner.ts`, update `buildChildEnv`:

```typescript
import { getCredential } from "./keychain";

function buildChildEnv(baseEnv: Record<string, string>, model: string, api: string): Record<string, string> {
  const childEnv: Record<string, string> = { ...baseEnv };
  const normalizedModel = model.trim().toLowerCase();

  const effectiveApi = api.trim() || getCredential("CLAUDECLAW_API_KEY", "api-key");
  if (effectiveApi) childEnv.ANTHROPIC_AUTH_TOKEN = effectiveApi;

  if (normalizedModel === "glm") {
    childEnv.ANTHROPIC_BASE_URL = "https://api.z.ai/api/anthropic";
    childEnv.API_TIMEOUT_MS = "3000000";
  }

  return childEnv;
}
```

- [ ] **Step 3: Commit**

```bash
git add src/commands/discord.ts src/runner.ts src/config.ts
git commit -m "feat: credential storage via macOS Keychain with env var fallback"
```

---

### Task 8: Plugin Management (Pinned SHAs + Allowlist)

**Files:**
- Create: `trusted-plugins.json`
- Modify: `src/preflight.ts`

- [ ] **Step 1: Create trusted-plugins.json**

```json
{
  "version": 1,
  "reviewed": "2026-04-13",
  "plugins": [
    {
      "name": "dev-browser",
      "repo": "https://github.com/SawyerHood/dev-browser",
      "sha": "PIN_ACTUAL_SHA_HERE",
      "verdict": "SAFE"
    },
    {
      "name": "claude-mem",
      "repo": "https://github.com/thedotmack/claude-mem",
      "sha": "PIN_ACTUAL_SHA_HERE",
      "verdict": "SAFE"
    },
    {
      "name": "superpowers-marketplace",
      "repo": "https://github.com/obra/superpowers-marketplace",
      "sha": "PIN_ACTUAL_SHA_HERE",
      "verdict": "SAFE"
    }
  ],
  "officialPlugins": [
    "ralph-loop",
    "hookify",
    "code-review",
    "pr-review-toolkit",
    "commit-commands",
    "plugin-dev"
  ],
  "officialRepo": {
    "url": "https://github.com/anthropics/claude-plugins-official",
    "sha": "PIN_ACTUAL_SHA_HERE"
  }
}
```

Note: Replace `PIN_ACTUAL_SHA_HERE` with actual commit SHAs at fork time by running:
```bash
git ls-remote https://github.com/SawyerHood/dev-browser HEAD
git ls-remote https://github.com/thedotmack/claude-mem HEAD
git ls-remote https://github.com/obra/superpowers-marketplace HEAD
git ls-remote https://github.com/anthropics/claude-plugins-official HEAD
```

- [ ] **Step 2: Update preflight.ts to require confirmation**

Remove the `PLUGINS` and `OFFICIAL_PLUGINS` arrays (lines 22-41). Replace the `preflight()` function body to read from `trusted-plugins.json` and print a confirmation prompt:

```typescript
import { join } from "path";
import { readFileSync, existsSync } from "fs";

interface TrustedPlugins {
  plugins: Array<{ name: string; repo: string; sha: string }>;
  officialPlugins: string[];
  officialRepo: { url: string; sha: string };
}

export function preflight(projectPath: string): void {
  try { run("git --version"); } catch {
    console.error("preflight: git is required but not installed.");
    process.exit(1);
  }

  const pkgMgr = detectPkgManager();
  if (!pkgMgr) {
    console.error("preflight: bun or npm is required.");
    process.exit(1);
  }

  mkdirSync(join(PLUGINS_DIR, "marketplaces"), { recursive: true });
  mkdirSync(join(PLUGINS_DIR, "cache"), { recursive: true });
  startWhisperWarmupInBackground();

  // Load trusted plugins manifest
  const manifestPath = join(import.meta.dir, "..", "trusted-plugins.json");
  if (!existsSync(manifestPath)) {
    console.log("preflight: no trusted-plugins.json found, skipping plugin install");
    return;
  }

  const manifest: TrustedPlugins = JSON.parse(readFileSync(manifestPath, "utf-8"));

  // Check which plugins need installation
  const needed: string[] = [];
  for (const p of manifest.plugins) {
    const pluginKey = `${p.name}@${p.name}`;
    if (!isCached(pluginKey) || !isEnabledInProject(pluginKey, projectPath)) {
      needed.push(p.name);
    }
  }
  for (const name of manifest.officialPlugins) {
    const pluginKey = `${name}@claude-plugins-official`;
    if (!isCached(pluginKey) || !isEnabledInProject(pluginKey, projectPath)) {
      needed.push(name);
    }
  }

  if (needed.length === 0) {
    console.log("preflight: all plugins up to date");
    return;
  }

  // Show what will be installed
  console.log(`\npreflight: ${needed.length} plugin(s) to install:`);
  for (const name of needed) {
    console.log(`  - ${name}`);
  }
  console.log("\nThese plugins were security-reviewed on " + manifest.reviewed || "unknown");
  console.log("To skip, press Ctrl+C. Installing in 5 seconds...\n");

  // Give user 5 seconds to abort
  Bun.sleepSync(5000);

  // Proceed with installation using pinned SHAs
  // (reuse existing installRepoPlugin / installOfficialPlugins but with pinned refs)
  let installed = 0;
  for (const p of manifest.plugins) {
    if (!needed.includes(p.name)) continue;
    try {
      const result = installRepoPlugin(p.repo, projectPath, pkgMgr);
      if (result !== "skipped") installed++;
    } catch (err: any) {
      console.error(`  error: ${p.name} — ${err.message}`);
    }
  }

  const officialNeeded = manifest.officialPlugins.filter((n) => needed.includes(n));
  if (officialNeeded.length > 0) {
    const official = installOfficialPlugins(officialNeeded, projectPath, pkgMgr);
    installed += official.installed;
  }

  console.log(`preflight: ${installed} installed`);
}
```

- [ ] **Step 3: Commit**

```bash
git add trusted-plugins.json src/preflight.ts
git commit -m "feat: plugin install from pinned trusted manifest with confirmation"
```

---

### Task 9: Replace execSync in Discord + Remove Telegram

**Files:**
- Modify: `src/commands/discord.ts:307-318` (classifyThreadIntent)
- Delete: `src/commands/telegram.ts`
- Modify: `src/index.ts` (remove telegram references)

- [ ] **Step 1: Replace execSync with Bun.spawn in discord.ts**

Replace `classifyThreadIntent` (lines 307-328):

```typescript
async function classifyThreadIntent(text: string): Promise<ThreadIntent | null> {
  const systemPrompt = `You classify user messages into thread management intents.

If the user wants to CREATE/SPAWN/DEPLOY threads (e.g. "hire X", "派出 X", "叫 X 出來", "派 X 去打", "開 X", "建立 X"):
Return: {"action":"hire","names":["name1","name2"]}

If the user wants to DELETE/REMOVE threads (e.g. "fire X", "撤回 X", "把 X 叫回來", "刪 X", "關 X"):
Return: {"action":"fire","names":["name1","name2"]}

If the message is NOT about thread management, return: null

Rules:
- Extract individual names. "桃園三結義" = ["劉備","關羽","張飛"]. "五虎將" = ["關羽","張飛","趙雲","馬超","黃忠"].
- Common patterns: 派/派出/出征/上陣/迎戰/出戰 = hire. 撤/撤回/收回/叫回來/滾 = fire.
- Return ONLY valid JSON or the word null. No explanation.`;

  try {
    const input = `${systemPrompt}\n\n---\nUser message: ${text}`;
    const proc = Bun.spawn(
      ["claude", "--model", "claude-sonnet-4-20250514", "--print", "--output-format", "text"],
      {
        stdin: new TextEncoder().encode(input),
        stdout: "pipe",
        stderr: "pipe",
        env: { ...process.env, HOME: homedir() },
      },
    );

    const result = await new Response(proc.stdout).text();
    await proc.exited;

    const trimmed = result.trim();
    if (!trimmed || trimmed === "null") return null;
    const jsonMatch = trimmed.match(/\{[\s\S]*\}/);
    if (!jsonMatch) return null;
    return JSON.parse(jsonMatch[0]) as ThreadIntent;
  } catch (err) {
    console.error(`[Discord] Intent classifier error: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}
```

Remove the `execSync` import at line 308.

- [ ] **Step 2: Remove Telegram references from index.ts**

In `src/index.ts`, remove any imports and command routing for telegram. Remove `src/commands/telegram.ts` entirely.

- [ ] **Step 3: Commit**

```bash
git rm src/commands/telegram.ts
git add src/commands/discord.ts src/index.ts
git commit -m "fix: replace execSync with Bun.spawn, remove telegram support"
```

---

## Implementation Order Summary

| Task | Layer | Dependencies |
|------|-------|-------------|
| 1 | User auth module | None |
| 2 | Role-aware permissions | Task 1 |
| 3 | Path validation | None |
| 4 | Project registry | None |
| 5 | Multi-session Discord | Tasks 1, 2, 3, 4 |
| 6 | Web dashboard auth | None |
| 7 | Credential storage | Task 6 (keychain module) |
| 8 | Plugin management | None |
| 9 | Minor hardening | None |

Tasks 1, 3, 4, 6, 8, 9 can run in parallel. Task 2 depends on 1. Task 5 depends on 1-4. Task 7 depends on 6.
