import type { NormalizedFinding } from "../../Normalization/normalize.js";
import {
  analyzeJavaScriptSource,
  buildEnclosingContextDescriptor,
  buildStructuralOccurrenceContext,
  normalizeAstNode,
} from "../ast/index.js";
import {
  hashCodePayload,
  hashIssuePayload,
  normalizeIdentifierForFingerprint,
  normalizePathForFingerprint,
  normalizeRuleIdForFingerprint,
} from "../canonicalize.js";
import type {
  CodeFingerprintSource,
  FingerprintDiagnostics,
  FingerprintOptions,
  FingerprintStatus,
} from "../types.js";

export interface SemgrepFingerprintResult {
  codeFingerprint: string | null;
  issueFingerprint: string;
  codeFingerprintStatus: FingerprintStatus;
  codeFingerprintSource: CodeFingerprintSource;
  issueFingerprintStatus: Exclude<FingerprintStatus, "unavailable">;
  diagnostics: FingerprintDiagnostics;
}

function buildMetadataFallbackResult(
  canonicalRuleId: string,
  filePath: string,
  titleSlug: string,
  fallbackReason: string,
  extras: Partial<FingerprintDiagnostics> = {}
): SemgrepFingerprintResult {
  const issueFingerprint = hashIssuePayload({
    scanner: "semgrep",
    ruleId: canonicalRuleId,
    filePath,
    title: titleSlug,
  });

  return {
    codeFingerprint: null,
    issueFingerprint,
    codeFingerprintStatus: "unavailable",
    codeFingerprintSource: "unavailable",
    issueFingerprintStatus: "fallback",
    diagnostics: {
      ...extras,
      fallbackReason,
    },
  };
}

/**
 * Semgrep fingerprinting strategy:
 * - When a supported JavaScript/JSX source file inside `repoRoot` is available and a non-Program AST node
 *   is selected from the SARIF location, generates a structural SHA-256 `codeFingerprint` (`rs-code-v2`)
 *   and integrates it into `issueFingerprint` (`rs-issue-v2`).
 * - When `repoRoot` is absent, the file is missing/unsupported, or parsing/selection fails,
 *   falls back deterministically to metadata-based `issueFingerprint` with explicit fallback diagnostics
 *   and `codeFingerprint: null` (never labeling metadata fallback as an AST fingerprint).
 */
export function fingerprintSemgrepFinding(
  finding: NormalizedFinding,
  options: FingerprintOptions = {}
): SemgrepFingerprintResult {
  const canonicalRuleId = normalizeRuleIdForFingerprint(finding.ruleId);
  const hasKnownRule = canonicalRuleId !== "UNKNOWN-RULE";
  const filePath = normalizePathForFingerprint(finding.filePath);
  const titleSlug = normalizeIdentifierForFingerprint(
    finding.normalizedTitle || finding.title
  );

  if (!options.repoRoot || !options.repoRoot.trim()) {
    return buildMetadataFallbackResult(
      canonicalRuleId,
      filePath,
      titleSlug,
      "missing-repo-root"
    );
  }

  if (!filePath || filePath === "unknown") {
    return buildMetadataFallbackResult(
      canonicalRuleId,
      filePath,
      titleSlug,
      "missing-file-path"
    );
  }

  const analysis = analyzeJavaScriptSource({
    repoRoot: options.repoRoot,
    filePath,
    locations: finding.locations,
    primaryLocation: {
      filePath,
      startLine: finding.startLine,
      endLine: finding.endLine,
      startColumn: finding.startColumn,
      endColumn: finding.endColumn,
    },
    cache: options.astCache,
  });

  if (!analysis.ok) {
    return buildMetadataFallbackResult(
      canonicalRuleId,
      filePath,
      titleSlug,
      analysis.diagnostics.failureReason ?? "ast-analysis-failed",
      {
        ...(analysis.diagnostics.language
          ? { language: analysis.diagnostics.language }
          : {}),
        astCacheHit: analysis.diagnostics.cacheHit,
      }
    );
  }

  const selection = analysis.selection;
  if (!selection || !selection.ok) {
    return buildMetadataFallbackResult(
      canonicalRuleId,
      filePath,
      titleSlug,
      selection?.reason ?? "missing-location",
      {
        language: analysis.source.language,
        astCacheHit: analysis.diagnostics.cacheHit,
      }
    );
  }

  // Never hash the entire Program as a codeFingerprint so unrelated code never pollutes identity.
  if (selection.selectionKind === "program-fallback") {
    return buildMetadataFallbackResult(
      canonicalRuleId,
      filePath,
      titleSlug,
      "program-fallback-avoided",
      {
        language: analysis.source.language,
        astCacheHit: analysis.diagnostics.cacheHit,
      }
    );
  }

  const normalizedAst = normalizeAstNode(selection.node);
  const contextDescriptor = buildEnclosingContextDescriptor(
    selection.enclosingContext
  );

  // Code identity stays purely structural (no occurrence ordinal or source offsets).
  const codeFingerprint = hashCodePayload({
    kind: "js-ast",
    language: analysis.source.language,
    context: contextDescriptor,
    ast: normalizedAst,
  });

  // Issue identity adds deterministic structural occurrence context (anchor + scoped AST ordinal)
  // so distinct vulnerable locations in the same function never collapse silently.
  const structuralOccurrenceContext = buildStructuralOccurrenceContext(
    analysis.parse.ast,
    selection,
    normalizedAst
  );

  const issueFingerprint = hashIssuePayload({
    scanner: "semgrep",
    ruleId: canonicalRuleId,
    filePath,
    codeFingerprint,
    structuralOccurrenceContext,
    fallbackTitle: !hasKnownRule ? titleSlug : null,
  });

  return {
    codeFingerprint,
    issueFingerprint,
    codeFingerprintStatus: "generated",
    codeFingerprintSource: "ast",
    issueFingerprintStatus: "generated",
    diagnostics: {
      language: analysis.source.language,
      astNodeType: selection.nodeType,
      ...(selection.enclosingContextType
        ? { astContextType: selection.enclosingContextType }
        : {}),
      astCacheHit: analysis.diagnostics.cacheHit,
    },
  };
}
