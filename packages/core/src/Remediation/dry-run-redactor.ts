import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  DEFAULT_DEDUP_JSON_PATH,
  redactDeduplicatedIssues,
} from "./redactor.js";

async function resolveDefaultRepoRoot(dedupJsonPath: string): Promise<string> {
  const cwd = process.cwd();
  try {
    const raw = await readFile(path.resolve(dedupJsonPath), "utf8");
    const parsed: unknown = JSON.parse(raw);
    const first = Array.isArray(parsed)
      ? (parsed[0] as { repoId?: string } | undefined)
      : undefined;
    const repoId = first?.repoId?.trim();
    if (repoId) {
      const siblingPath = path.resolve(cwd, "..", repoId);
      if (existsSync(siblingPath)) {
        return siblingPath;
      }
      const desktopPath = path.resolve(
        process.env.USERPROFILE ?? process.env.HOME ?? cwd,
        "Desktop",
        repoId
      );
      if (existsSync(desktopPath)) {
        return desktopPath;
      }
    }
  } catch {
    // Fall back safely to current working directory
  }
  return cwd;
}

async function main(): Promise<void> {
  const customJsonArg = process.argv[2];
  const dedupJsonPath = customJsonArg || DEFAULT_DEDUP_JSON_PATH;
  const resolvedJsonPath = path.resolve(dedupJsonPath);

  if (!existsSync(resolvedJsonPath)) {
    if (customJsonArg) {
      throw new Error(`Deduplicated findings file not found: "${resolvedJsonPath}"`);
    }
    console.log(
      `No "${dedupJsonPath}" found yet (note: "npm test" cleans up packages/core/results/). Run a scan first or pass explicit paths: npm run test:redactor -- <dedupJsonPath> <repoRoot>`
    );
    return;
  }

  const repoRoot = process.argv[3] || (await resolveDefaultRepoRoot(dedupJsonPath));

  console.log(
    `Running read-only redactor dry-run on "${dedupJsonPath}" against repoRoot "${repoRoot}"...`
  );
  await redactDeduplicatedIssues(dedupJsonPath, repoRoot);
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`Redactor dry-run failed: ${msg}`);
  process.exitCode = 1;
});
