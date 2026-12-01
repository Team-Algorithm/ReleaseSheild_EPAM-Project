import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  statSync,
} from "node:fs";
import path from "node:path";

/** Default maximum source file size (2 MiB) allowed for AST parsing. */
export const DEFAULT_MAX_AST_FILE_BYTES = 2 * 1024 * 1024;

export type SupportedJsExtension = ".js" | ".mjs" | ".cjs" | ".jsx";

export interface JsLanguageInfo {
  extension: SupportedJsExtension;
  language: "javascript";
  isJsx: boolean;
  preferredSourceType: "module" | "script" | "auto";
}

const SUPPORTED_EXTENSIONS: Record<SupportedJsExtension, JsLanguageInfo> = {
  ".js": {
    extension: ".js",
    language: "javascript",
    isJsx: false,
    preferredSourceType: "auto",
  },
  ".mjs": {
    extension: ".mjs",
    language: "javascript",
    isJsx: false,
    preferredSourceType: "module",
  },
  ".cjs": {
    extension: ".cjs",
    language: "javascript",
    isJsx: false,
    preferredSourceType: "script",
  },
  ".jsx": {
    extension: ".jsx",
    language: "javascript",
    isJsx: true,
    preferredSourceType: "module",
  },
};

export type SourceLoadFailureReason =
  | "invalid-repo-root"
  | "invalid-file-path"
  | "path-traversal"
  | "symlink-escape"
  | "unsupported-extension"
  | "missing-file"
  | "not-a-file"
  | "file-too-large"
  | "read-error";

export interface SourceLoadOptions {
  /** Maximum permitted file size in bytes (defaults to 2 MiB). */
  maxFileBytes?: number;
}

export interface LoadedJavaScriptSource {
  ok: true;
  /** Normalized repository-relative POSIX path. */
  filePath: string;
  /** Canonical resolved filesystem path inside `repoRoot`. */
  realPath: string;
  extension: SupportedJsExtension;
  language: "javascript";
  isJsx: boolean;
  preferredSourceType: "module" | "script" | "auto";
  content: string;
  /** SHA-256 hex digest of `content` used for AST cache invalidation. */
  contentHash: string;
  byteLength: number;
}

export interface SourceLoadFailure {
  ok: false;
  filePath: string;
  reason: SourceLoadFailureReason;
  /** Safe error message that never includes file contents or secrets. */
  error: string;
}

export type SourceLoadResult = LoadedJavaScriptSource | SourceLoadFailure;

export function getSupportedJsLanguageInfo(
  filePath: string
): JsLanguageInfo | null {
  const ext = path.extname(filePath).toLowerCase() as SupportedJsExtension;
  return Object.prototype.hasOwnProperty.call(SUPPORTED_EXTENSIONS, ext)
    ? SUPPORTED_EXTENSIONS[ext]
    : null;
}

export function isSupportedJsFile(filePath: string): boolean {
  return getSupportedJsLanguageInfo(filePath) !== null;
}

function isInsideRealRoot(realRoot: string, candidatePath: string): boolean {
  const rel = path.relative(realRoot, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function normalizeRelativeFilePath(rawPath: string): {
  ok: true;
  relPosix: string;
} | {
  ok: false;
  reason: "invalid-file-path" | "path-traversal";
  error: string;
} {
  if (typeof rawPath !== "string") {
    return {
      ok: false,
      reason: "invalid-file-path",
      error: "File path must be a string.",
    };
  }

  const trimmed = rawPath.trim();
  if (!trimmed || trimmed.toLowerCase() === "unknown" || trimmed.includes("\0")) {
    return {
      ok: false,
      reason: "invalid-file-path",
      error: "File path is missing or invalid.",
    };
  }

  const posix = trimmed.replace(/\\/g, "/").replace(/\/+/g, "/");
  if (
    posix.startsWith("/") ||
    posix.startsWith("//") ||
    /^[a-z]:/i.test(posix)
  ) {
    return {
      ok: false,
      reason: "path-traversal",
      error: "Absolute or drive-qualified file paths are not allowed.",
    };
  }

  const stack: string[] = [];
  for (const seg of posix.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (stack.length === 0) {
        return {
          ok: false,
          reason: "path-traversal",
          error: "Path traversal outside repository root is not allowed.",
        };
      }
      stack.pop();
      continue;
    }
    stack.push(seg);
  }

  if (stack.length === 0) {
    return {
      ok: false,
      reason: "invalid-file-path",
      error: "File path resolved to empty relative path.",
    };
  }

  return { ok: true, relPosix: stack.join("/") };
}

function checkSymlinkChainInsideRoot(
  realRepoRoot: string,
  startLinkPath: string,
  maxHops = 10
): boolean {
  let current = startLinkPath;
  for (let hop = 0; hop < maxHops; hop++) {
    const stat = lstatSync(current);
    if (!stat.isSymbolicLink()) {
      const resolved = existsSync(current) ? realpathSync(current) : current;
      return isInsideRealRoot(realRepoRoot, resolved);
    }

    const rawTarget = readlinkSync(current);
    const parentDir = path.dirname(current);
    const realParent = existsSync(parentDir)
      ? realpathSync(parentDir)
      : parentDir;
    const nextPath = path.resolve(realParent, rawTarget);
    if (!isInsideRealRoot(realRepoRoot, nextPath)) {
      return false;
    }

    if (!existsSync(nextPath)) {
      try {
        lstatSync(nextPath);
        current = nextPath;
        continue;
      } catch {
        return true;
      }
    }

    return isInsideRealRoot(realRepoRoot, realpathSync(nextPath));
  }
  return false;
}

function resolveContainedRealPath(
  repoRoot: string,
  realRepoRoot: string,
  relPosix: string
):
  | { ok: true; realPath: string }
  | { ok: false; reason: "symlink-escape" | "missing-file" | "read-error"; error: string } {
  try {
    let current = repoRoot;
    for (const seg of relPosix.split("/")) {
      current = path.join(current, seg);
      if (!existsSync(current)) {
        try {
          const lstat = lstatSync(current);
          if (lstat.isSymbolicLink() && !checkSymlinkChainInsideRoot(realRepoRoot, current)) {
            return {
              ok: false,
              reason: "symlink-escape",
              error: "Symlink resolves outside repository root.",
            };
          }
        } catch {
          // Segment simply does not exist
        }
        return {
          ok: false,
          reason: "missing-file",
          error: "Source file does not exist inside repository.",
        };
      }

      const realSegment = realpathSync(current);
      if (!isInsideRealRoot(realRepoRoot, realSegment)) {
        return {
          ok: false,
          reason: "symlink-escape",
          error: "Symlink resolves outside repository root.",
        };
      }
    }

    const finalRealPath = realpathSync(current);
    if (!isInsideRealRoot(realRepoRoot, finalRealPath)) {
      return {
        ok: false,
        reason: "symlink-escape",
        error: "Resolved file path escapes repository root.",
      };
    }

    return { ok: true, realPath: finalRealPath };
  } catch {
    return {
      ok: false,
      reason: "read-error",
      error: "Failed to verify source file path containment.",
    };
  }
}

/**
 * Safely loads a JavaScript/JSX source file from inside `repoRoot` without executing it.
 * Independently enforces repository-root containment, symlink safety, extension allowlisting,
 * and a maximum file-size limit.
 */
export function loadJavaScriptSource(
  repoRoot: string,
  relativeFilePath: string,
  options: SourceLoadOptions = {}
): SourceLoadResult {
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_AST_FILE_BYTES;
  const displayPath =
    typeof relativeFilePath === "string" ? relativeFilePath : "unknown";

  if (typeof repoRoot !== "string" || !repoRoot.trim()) {
    return {
      ok: false,
      filePath: displayPath,
      reason: "invalid-repo-root",
      error: "Repository root path is missing.",
    };
  }

  let realRepoRoot: string;
  try {
    if (!existsSync(repoRoot) || !statSync(repoRoot).isDirectory()) {
      return {
        ok: false,
        filePath: displayPath,
        reason: "invalid-repo-root",
        error: "Repository root does not exist or is not a directory.",
      };
    }
    realRepoRoot = realpathSync(repoRoot);
  } catch {
    return {
      ok: false,
      filePath: displayPath,
      reason: "invalid-repo-root",
      error: "Unable to resolve repository root.",
    };
  }

  const normalized = normalizeRelativeFilePath(relativeFilePath);
  if (!normalized.ok) {
    return {
      ok: false,
      filePath: displayPath,
      reason: normalized.reason,
      error: normalized.error,
    };
  }

  const langInfo = getSupportedJsLanguageInfo(normalized.relPosix);
  if (!langInfo) {
    return {
      ok: false,
      filePath: normalized.relPosix,
      reason: "unsupported-extension",
      error: `Unsupported source file extension for AST analysis: ${path.extname(normalized.relPosix) || "(none)"}`,
    };
  }

  const contained = resolveContainedRealPath(
    repoRoot,
    realRepoRoot,
    normalized.relPosix
  );
  if (!contained.ok) {
    return {
      ok: false,
      filePath: normalized.relPosix,
      reason: contained.reason,
      error: contained.error,
    };
  }

  try {
    const fileStat = statSync(contained.realPath);
    if (!fileStat.isFile()) {
      return {
        ok: false,
        filePath: normalized.relPosix,
        reason: "not-a-file",
        error: "Target path is not a regular file.",
      };
    }

    if (fileStat.size > maxFileBytes) {
      return {
        ok: false,
        filePath: normalized.relPosix,
        reason: "file-too-large",
        error: `Source file exceeds maximum AST size limit (${maxFileBytes} bytes).`,
      };
    }

    const buffer = readFileSync(contained.realPath);
    if (buffer.byteLength > maxFileBytes) {
      return {
        ok: false,
        filePath: normalized.relPosix,
        reason: "file-too-large",
        error: `Source file exceeds maximum AST size limit (${maxFileBytes} bytes).`,
      };
    }

    const content = buffer.toString("utf8");
    const contentHash = createHash("sha256").update(buffer).digest("hex");

    return {
      ok: true,
      filePath: normalized.relPosix,
      realPath: contained.realPath,
      extension: langInfo.extension,
      language: langInfo.language,
      isJsx: langInfo.isJsx,
      preferredSourceType: langInfo.preferredSourceType,
      content,
      contentHash,
      byteLength: buffer.byteLength,
    };
  } catch {
    return {
      ok: false,
      filePath: normalized.relPosix,
      reason: "read-error",
      error: "Failed to read source file.",
    };
  }
}
