import { readFileSync } from "node:fs";

/**
 * Reads the package version from the package.json that ships next to this module.
 * Both `src/version.ts` and the compiled `dist/version.js` sit one directory below the
 * package root, so the same relative URL resolves correctly in development and when installed.
 */
function readPackageVersion(): string {
  try {
    const raw = readFileSync(new URL("../package.json", import.meta.url), "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const version = (parsed as Record<string, unknown>)["version"];
      if (typeof version === "string" && version.trim() !== "") return version.trim();
    }
  } catch {
    // Fall through to the sentinel below; never crash library consumers on import.
  }
  return "0.0.0-unknown";
}

export const TOOL_VERSION: string = readPackageVersion();
