import { resolve, relative, isAbsolute } from "path";
import { realpathSync } from "fs";

const BLOCKED_PREFIXES = [
  "/etc", "/var", "/usr", "/bin", "/sbin",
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
  const absTarget = isAbsolute(targetPath)
    ? resolve(targetPath)
    : resolve(projectDir, targetPath);

  let realTarget: string;
  try {
    realTarget = realpathSync(absTarget);
  } catch {
    realTarget = absTarget;
  }

  const realProject = realpathSync(projectDir);

  const rel = relative(realProject, realTarget);
  if (rel.startsWith("..") || isAbsolute(rel)) {
    return { safe: false, reason: `Path escapes project directory: ${absTarget}` };
  }

  return { safe: true };
}

/**
 * Scan a bash command string for obvious path escapes.
 * Heuristic — not a full shell parser — but catches common patterns.
 */
export function validateBashCommand(
  command: string,
  projectDir: string,
  homedir: string,
): { safe: true } | { safe: false; reason: string } {
  for (const prefix of BLOCKED_PREFIXES) {
    const pattern = new RegExp(`(?:^|\\s|[;|&])${prefix.replace(/\//g, "\\/")}`, "m");
    if (pattern.test(command)) {
      return { safe: false, reason: `Command references blocked path: ${prefix}` };
    }
  }

  for (const dir of SENSITIVE_HOME_DIRS) {
    const fullPath = `${homedir}/${dir}`;
    if (command.includes(fullPath) || command.includes(`~/${dir}`)) {
      return { safe: false, reason: `Command references sensitive directory: ~/${dir}` };
    }
  }

  if (/\.\.\/\.\.\/\.\./.test(command)) {
    return { safe: false, reason: "Command contains deep directory traversal (../../../)" };
  }

  return { safe: true };
}

/**
 * Build the security system prompt with path validation instructions.
 * Supplements runtime validation — defense in depth.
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
