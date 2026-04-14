import { randomBytes } from "crypto";
import { htmlPage } from "./page/html";
import { clampInt, json } from "./http";
import type { StartWebUiOptions, WebServerHandle } from "./types";
import { buildState, buildTechnicalInfo, sanitizeSettings } from "./services/state";
import { readHeartbeatSettings, updateHeartbeatSettings } from "./services/settings";
import { createQuickJob, deleteJob } from "./services/jobs";
import { readLogs } from "./services/logs";
import { getOrCreateWebToken } from "../keychain";

/* ------------------------------------------------------------------ */
/*  Session store: session-token -> expiry (epoch ms)                  */
/* ------------------------------------------------------------------ */
const SESSION_MAX_AGE = 86_400; // 24 h in seconds
const sessions = new Map<string, number>();

function createSession(): string {
  const token = randomBytes(32).toString("hex"); // 64-char hex
  sessions.set(token, Date.now() + SESSION_MAX_AGE * 1000);
  return token;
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

/* ------------------------------------------------------------------ */
/*  Auth helpers                                                        */
/* ------------------------------------------------------------------ */
function isAuthenticated(req: Request): boolean {
  // 1. Bearer token in Authorization header (API clients)
  const authHeader = req.headers.get("Authorization") ?? "";
  if (authHeader.startsWith("Bearer ")) {
    const bearer = authHeader.slice("Bearer ".length).trim();
    if (bearer === getOrCreateWebToken()) return true;
  }

  // 2. Session cookie (browser)
  const cookie = req.headers.get("Cookie") ?? "";
  const match = cookie.match(/(?:^|;\s*)claudeclaw_session=([a-f0-9]{64})/);
  if (match && isValidSession(match[1])) return true;

  return false;
}

function wantsJson(req: Request): boolean {
  const accept = req.headers.get("Accept") ?? "";
  return accept.includes("application/json");
}

/* ------------------------------------------------------------------ */
/*  Security headers for HTML responses                                */
/* ------------------------------------------------------------------ */
const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
};

function htmlResponse(body: string, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

/* ------------------------------------------------------------------ */
/*  Login page HTML                                                     */
/* ------------------------------------------------------------------ */
function loginPage(error?: string): string {
  const errorBlock = error
    ? `<p style="color:#e74c3c;margin-bottom:1em">${escapeHtml(error)}</p>`
    : "";
  return `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ClaudeClaw — Login</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:system-ui,sans-serif;background:#0f0f0f;color:#e0e0e0;display:flex;align-items:center;justify-content:center;min-height:100vh}
  .card{background:#1a1a1a;border:1px solid #333;border-radius:12px;padding:2.5rem;width:100%;max-width:400px}
  h1{font-size:1.4rem;margin-bottom:1.5rem;text-align:center}
  label{display:block;font-size:.85rem;margin-bottom:.4rem;color:#aaa}
  input[type="password"]{width:100%;padding:.65rem .8rem;border:1px solid #444;border-radius:6px;background:#111;color:#e0e0e0;font-size:.95rem;margin-bottom:1.2rem}
  input:focus{outline:none;border-color:#6c63ff}
  button{width:100%;padding:.7rem;border:none;border-radius:6px;background:#6c63ff;color:#fff;font-size:1rem;cursor:pointer}
  button:hover{background:#5a52e0}
  .hint{margin-top:1.2rem;font-size:.78rem;color:#666;text-align:center}
</style>
</head><body>
<div class="card">
  <h1>ClaudeClaw Dashboard</h1>
  ${errorBlock}
  <form method="POST" action="/login">
    <label for="token">API Token</label>
    <input type="password" id="token" name="token" placeholder="Paste your web token" autocomplete="off" required>
    <button type="submit">Sign in</button>
  </form>
  <p class="hint">The token is printed on the console when ClaudeClaw starts.</p>
</div>
</body></html>`;
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/* ------------------------------------------------------------------ */
/*  Server                                                              */
/* ------------------------------------------------------------------ */
export function startWebUi(opts: StartWebUiOptions): WebServerHandle {
  const webToken = getOrCreateWebToken();

  // Warn if bound to a non-loopback address
  if (opts.host !== "127.0.0.1" && opts.host !== "localhost" && opts.host !== "::1") {
    console.warn(
      `⚠  Web dashboard bound to ${opts.host} — this exposes the dashboard beyond localhost. ` +
        "Consider binding to 127.0.0.1 for security."
    );
  }

  const server = Bun.serve({
    hostname: opts.host,
    port: opts.port,
    idleTimeout: 0,
    fetch: async (req) => {
      const url = new URL(req.url);

      /* ---------- Unauthenticated routes ---------- */

      // Health check — always public
      if (url.pathname === "/api/health") {
        return json({ ok: true, now: Date.now() });
      }

      // Login page
      if (url.pathname === "/login" && req.method === "GET") {
        return htmlResponse(loginPage());
      }

      // Login form submission
      if (url.pathname === "/login" && req.method === "POST") {
        try {
          const formData = await req.formData();
          const submitted = String(formData.get("token") ?? "").trim();
          if (submitted === webToken) {
            const session = createSession();
            return new Response(null, {
              status: 302,
              headers: {
                Location: "/",
                "Set-Cookie": `claudeclaw_session=${session}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MAX_AGE}`,
              },
            });
          }
          return htmlResponse(loginPage("Invalid token. Please try again."), 401);
        } catch {
          return htmlResponse(loginPage("Bad request."), 400);
        }
      }

      /* ---------- Auth gate ---------- */

      if (!isAuthenticated(req)) {
        if (wantsJson(req) || url.pathname.startsWith("/api/")) {
          return json({ ok: false, error: "unauthorized" }, 401);
        }
        return new Response(null, {
          status: 302,
          headers: { Location: "/login" },
        });
      }

      /* ---------- Authenticated routes (unchanged logic) ---------- */

      if (url.pathname === "/" || url.pathname === "/index.html") {
        return htmlResponse(htmlPage());
      }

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
                  () => send({ type: "unblock" })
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

  // Print the web token on startup so the user can authenticate
  console.log(`🔑 Web dashboard token: ${webToken}`);

  return {
    stop: () => server.stop(),
    host: opts.host,
    port: server.port,
  };
}
