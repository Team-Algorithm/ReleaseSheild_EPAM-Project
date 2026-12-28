import { createHash } from "node:crypto";

export interface CrossScanFingerprintInput {
  cstHash: string | null;
  codeFingerprint: string;
  fingerprint: string;
  filePath: string;
  normalizedRuleId: string;
  branchName: string;
}

/**
 * Computes a deterministic cross-scan fingerprint from:
 * AST/CST hash (or code/tool fingerprint fallback for non-AST files)
 * + normalized file_path + normalized_rule_id + branch_name.
 */
export function computeCrossScanFingerprint(
  input: CrossScanFingerprintInput
): string {
  const structuralAnchor =
    input.cstHash || input.codeFingerprint || input.fingerprint || "";
  const normalizedFile = input.filePath.replace(/\\/g, "/").replace(/^\.\//, "");
  const payload = JSON.stringify([
    structuralAnchor,
    normalizedFile,
    input.normalizedRuleId,
    input.branchName,
  ]);

  return createHash("sha256").update(payload, "utf8").digest("hex");
}
