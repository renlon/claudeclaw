import { getSettings, type UserRole } from "./config";

export interface AuthResult {
  authorized: boolean;
  userId: string;
  name: string;
  role: UserRole;
}

const DENIED: AuthResult = Object.freeze({ authorized: false, userId: "", name: "", role: "viewer" as const });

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
