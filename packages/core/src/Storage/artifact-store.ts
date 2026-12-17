import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { ArtifactReference } from "../types.js";
import {
  HIGH_ENTROPY_THRESHOLD,
  ISSUE_ENTROPY_MIN_LENGTH,
  redactText,
} from "../Remediation/redactor.js";

export function getDefaultArtifactRoot(): string {
  const custom = process.env.RELEASESHIELD_ARTIFACT_DIR?.trim();
  if (custom) {
    return path.resolve(custom);
  }
  return path.join(os.tmpdir(), "releaseshield-private-artifacts");
}

/**
 * Private sanitized artifact store using atomic temp-file writes, collision-resistant IDs,
 * and opaque ArtifactReference identifiers (never exposing public filesystem paths).
 */
export class LocalPrivateArtifactStore {
  private readonly rootDir: string;

  constructor(rootDir: string = getDefaultArtifactRoot()) {
    this.rootDir = path.resolve(rootDir);
  }

  async putSanitizedJson(
    kind: ArtifactReference["kind"],
    payload: unknown
  ): Promise<ArtifactReference> {
    await mkdir(this.rootDir, { recursive: true });

    const serialized = JSON.stringify(payload, null, 2);
    // Defense-in-depth scrub before writing any artifact to disk
    const safeText = redactText(serialized, {
      minEntropyLength: ISSUE_ENTROPY_MIN_LENGTH,
      entropyThreshold: HIGH_ENTROPY_THRESHOLD,
      highEntropyPlaceholder: "[REDACTED_HIGH_ENTROPY_SECRET]",
    }).redactedText;

    const artifactId = `${kind}_${randomUUID()}`;
    const targetPath = path.join(this.rootDir, `${artifactId}.json`);
    const tempPath = path.join(this.rootDir, `.${artifactId}.${process.pid}.tmp`);

    const sha256 = createHash("sha256").update(safeText, "utf8").digest("hex");
    const byteLength = Buffer.byteLength(safeText, "utf8");

    await writeFile(tempPath, `${safeText}\n`, { encoding: "utf8", flag: "wx" });
    await rename(tempPath, targetPath);

    return {
      artifactId,
      kind,
      createdAt: new Date().toISOString(),
      sha256,
      byteLength,
    };
  }

  async getArtifactPayload(artifactId: string): Promise<unknown> {
    if (!/^[a-z_]+_[0-9a-f-]{36}$/i.test(artifactId)) {
      throw new Error(`Invalid opaque artifact reference: "${artifactId}".`);
    }
    const targetPath = path.join(this.rootDir, `${artifactId}.json`);
    const raw = await readFile(targetPath, "utf8");
    return JSON.parse(raw);
  }
}
