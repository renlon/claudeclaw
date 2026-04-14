import { execFileSync } from "child_process";
import { randomBytes } from "crypto";

const SERVICE = "claudeclaw";

export function keychainGet(account: string): string | null {
  try {
    const result = execFileSync("security", [
      "find-generic-password", "-s", SERVICE, "-a", account, "-w",
    ], { encoding: "utf-8", stdio: ["pipe", "pipe", "pipe"] });
    return result.trim();
  } catch {
    return null;
  }
}

export function keychainSet(account: string, value: string): void {
  try {
    execFileSync("security", [
      "delete-generic-password", "-s", SERVICE, "-a", account,
    ], { stdio: ["pipe", "pipe", "pipe"] });
  } catch {
    /* key may not exist yet — ignore */
  }
  execFileSync("security", [
    "add-generic-password", "-s", SERVICE, "-a", account, "-w", value,
  ], { stdio: ["pipe", "pipe", "pipe"] });
}

export function getOrCreateWebToken(): string {
  const existing = keychainGet("web-auth-token");
  if (existing) return existing;
  const token = randomBytes(32).toString("hex");
  keychainSet("web-auth-token", token);
  return token;
}

export function getCredential(envVar: string, keychainAccount: string): string {
  const fromEnv = process.env[envVar];
  if (fromEnv) return fromEnv;
  return keychainGet(keychainAccount) ?? "";
}
