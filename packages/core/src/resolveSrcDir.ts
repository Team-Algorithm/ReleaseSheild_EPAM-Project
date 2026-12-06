import * as path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Resolves a module's directory inside `packages/core/src/...` even when
 * executing from compiled `packages/core/dist/...` output.
 */
export function resolveCoreSrcDir(moduleUrl: string): string {
  const dir = fileURLToPath(new URL(".", moduleUrl));
  const distMarker = `${path.sep}dist${path.sep}`;
  const srcMarker = `${path.sep}src${path.sep}`;
  const distTail = `${path.sep}dist`;
  const srcTail = `${path.sep}src`;

  if (dir.includes(distMarker)) {
    return dir.replace(distMarker, srcMarker);
  }
  if (dir.endsWith(distTail)) {
    return `${dir.slice(0, -distTail.length)}${srcTail}`;
  }
  return dir;
}
