import type {
  NormalizedFinding,
  PackageMetadata,
} from "../../Normalization/normalize.js";
import {
  extractPackageName,
  hashCodePayload,
  hashIssuePayload,
  normalizeIdentifierForFingerprint,
  normalizePathForFingerprint,
  normalizeRuleIdForFingerprint,
} from "../canonicalize.js";
import type {
  CodeFingerprintSource,
  FingerprintDiagnostics,
  FingerprintStatus,
} from "../types.js";

export interface TrivyFingerprintResult {
  codeFingerprint: string | null;
  issueFingerprint: string;
  codeFingerprintStatus: FingerprintStatus;
  codeFingerprintSource: CodeFingerprintSource;
  issueFingerprintStatus: Exclude<FingerprintStatus, "unavailable">;
  diagnostics: FingerprintDiagnostics;
}

interface ResolvedTrivyPackage {
  hasPackageIdentity: boolean;
  usedMessageFallback: boolean;
  purl: string | null;
  ecosystem: string | null;
  packageName: string | null;
  installedVersion: string | null;
}

interface ParsedPurl {
  raw: string;
  ecosystem: string;
  name: string;
  version: string | null;
}

const PURL_TYPE_RE = /^[a-zA-Z][a-zA-Z0-9.+-]*$/;

function tryDecodePurlComponent(segment: string): string | null {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

/**
 * Strictly validates and parses a Package URL (`pkg:<type>/[<namespace>/]<name>[@<version>][?<qualifiers>][#<subpath>]`).
 * Rejects malformed strings such as `"pkg:/"`, `"pkg:npm/"`, `"pkg:/lodash"`, `"pkg:"`, or invalid percent-encodings.
 */
function parseValidPurl(value: string | null | undefined): ParsedPurl | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed) || !/^pkg:/i.test(trimmed)) {
    return null;
  }

  let body = trimmed.slice(4);
  if (!body || body.startsWith("/")) {
    return null;
  }

  const hashIdx = body.indexOf("#");
  if (hashIdx >= 0) {
    body = body.slice(0, hashIdx);
  }

  const queryIdx = body.indexOf("?");
  if (queryIdx >= 0) {
    body = body.slice(0, queryIdx);
  }

  const firstSlash = body.indexOf("/");
  if (firstSlash <= 0 || firstSlash === body.length - 1) {
    return null;
  }

  const typeRaw = body.slice(0, firstSlash);
  if (!PURL_TYPE_RE.test(typeRaw)) {
    return null;
  }
  const ecosystem = typeRaw.toLowerCase();

  let pathAndVersion = body.slice(firstSlash + 1);
  if (!pathAndVersion) {
    return null;
  }

  const lastSlashInPath = pathAndVersion.lastIndexOf("/");
  const lastAt = pathAndVersion.lastIndexOf("@");

  let version: string | null = null;
  if (lastAt > lastSlashInPath) {
    const rawVer = pathAndVersion.slice(lastAt + 1);
    const decodedVer = rawVer ? tryDecodePurlComponent(rawVer) : null;
    if (!decodedVer || !decodedVer.trim()) {
      return null;
    }
    version = normalizeIdentifierForFingerprint(decodedVer);
    pathAndVersion = pathAndVersion.slice(0, lastAt);
  }

  if (!pathAndVersion) {
    return null;
  }

  const rawSegments = pathAndVersion.split("/");
  const decodedSegments: string[] = [];
  for (const seg of rawSegments) {
    if (!seg) {
      return null; // Reject empty path segments such as `pkg:npm//lodash` or `pkg:npm/lodash/`
    }
    const decoded = tryDecodePurlComponent(seg);
    if (!decoded || !decoded.trim()) {
      return null;
    }
    decodedSegments.push(normalizeIdentifierForFingerprint(decoded));
  }

  if (decodedSegments.length === 0) {
    return null;
  }

  const name = decodedSegments.join("/");
  return {
    raw: normalizeIdentifierForFingerprint(trimmed),
    ecosystem,
    name,
    version,
  };
}

function resolvePackageIdentity(
  finding: NormalizedFinding
): ResolvedTrivyPackage {
  const pkg: PackageMetadata | null | undefined = finding.packageMetadata;

  if (pkg && (pkg.name || pkg.purl || pkg.ecosystem || pkg.installedVersion)) {
    const parsedPurl = parseValidPurl(pkg.purl);
    const explicitName = pkg.name
      ? normalizeIdentifierForFingerprint(pkg.name)
      : null;
    const explicitEcosystem = pkg.ecosystem
      ? normalizeIdentifierForFingerprint(pkg.ecosystem)
      : null;
    const explicitVersion = pkg.installedVersion
      ? normalizeIdentifierForFingerprint(pkg.installedVersion)
      : null;

    // Explicit valid structured metadata takes precedence; backfill missing fields from valid PURL.
    const packageName = explicitName || parsedPurl?.name || null;
    const ecosystem = explicitEcosystem || parsedPurl?.ecosystem || null;
    const installedVersion = explicitVersion || parsedPurl?.version || null;
    const purl = parsedPurl?.raw ?? null;

    if (packageName || purl) {
      return {
        hasPackageIdentity: true,
        usedMessageFallback: false,
        purl,
        ecosystem,
        packageName,
        installedVersion,
      };
    }
  }

  // Last-resort compatibility fallback for pre-Phase-3 NormalizedFinding fixtures without packageMetadata
  const msgName = extractPackageName(finding.evidence?.message);
  if (msgName) {
    const versionMatch = finding.evidence?.message?.match(
      /^Installed Version:\s*([^\r\n]+)/im
    );
    const installedVersion = versionMatch?.[1]
      ? normalizeIdentifierForFingerprint(versionMatch[1])
      : null;

    return {
      hasPackageIdentity: true,
      usedMessageFallback: true,
      purl: null,
      ecosystem: null,
      packageName: msgName,
      installedVersion,
    };
  }

  return {
    hasPackageIdentity: false,
    usedMessageFallback: false,
    purl: null,
    ecosystem: null,
    packageName: null,
    installedVersion: null,
  };
}

function extractOptionalIacResourceHints(
  props: Record<string, unknown> | undefined
): { resourceType: string | null; resourceName: string | null } {
  if (!props) return { resourceType: null, resourceName: null };
  const readStr = (keys: readonly string[]): string | null => {
    for (const k of keys) {
      const val = props[k];
      if (typeof val === "string" && val.trim()) {
        return normalizeIdentifierForFingerprint(val);
      }
    }
    return null;
  };
  return {
    resourceType: readStr(["ResourceType", "resourceType", "Type", "type"]),
    resourceName: readStr(["Resource", "resource", "ResourceName", "resourceName"]),
  };
}

/**
 * Dedicated Trivy fingerprinting strategy using structured package and vulnerability metadata.
 * - Separates package identity (`codeFingerprint`) from vulnerability identity (`issueFingerprint`).
 * - Never invokes AST parsing on dependency manifests.
 * - Excludes severity, line/column coordinates, timestamps, scan IDs, and machine paths.
 * - Uses an explicit fallback path for IaC/misconfiguration or incomplete-metadata findings.
 */
export function fingerprintTrivyFinding(
  finding: NormalizedFinding
): TrivyFingerprintResult {
  const filePath = normalizePathForFingerprint(finding.filePath);
  const hasKnownPath = Boolean(filePath && filePath !== "unknown");
  const canonicalRuleId = normalizeRuleIdForFingerprint(finding.ruleId);
  const hasKnownRule = canonicalRuleId !== "UNKNOWN-RULE";
  const titleSlug = normalizeIdentifierForFingerprint(
    finding.normalizedTitle || finding.title
  );

  const pkg = resolvePackageIdentity(finding);

  let codeFingerprint: string | null = null;
  let codeFingerprintStatus: FingerprintStatus = "unavailable";
  let codeFingerprintSource: CodeFingerprintSource = "unavailable";
  let fallbackReason: string | undefined;

  if (pkg.hasPackageIdentity) {
    codeFingerprint = hashCodePayload({
      kind: "package",
      filePath,
      purl: pkg.purl,
      ecosystem: pkg.ecosystem,
      packageName: pkg.packageName,
      installedVersion: pkg.installedVersion,
    });
    if (pkg.usedMessageFallback) {
      codeFingerprintStatus = "fallback";
      codeFingerprintSource = "fallback-metadata";
      fallbackReason = "message-package-fallback";
    } else {
      codeFingerprintStatus = "generated";
      codeFingerprintSource = "package-metadata";
    }
  } else if (hasKnownPath) {
    // Non-package finding (e.g. Trivy IaC / Dockerfile / config misconfiguration)
    // or package finding missing structured metadata: never force `kind: "package"`.
    const iacHints = extractOptionalIacResourceHints(finding.sarifProperties);
    const hasStructuredIacHints = Boolean(
      iacHints.resourceType || iacHints.resourceName
    );
    codeFingerprint = hashCodePayload({
      kind: hasStructuredIacHints ? "iac-resource" : "fallback-metadata",
      filePath,
      ...(iacHints.resourceType ? { resourceType: iacHints.resourceType } : {}),
      ...(iacHints.resourceName ? { resourceName: iacHints.resourceName } : {}),
      title: titleSlug,
    });
    codeFingerprintStatus = "fallback";
    codeFingerprintSource = hasStructuredIacHints
      ? "iac-metadata"
      : "fallback-metadata";
    fallbackReason = hasStructuredIacHints
      ? "iac-resource-fallback"
      : "missing-package-metadata";
  } else {
    codeFingerprint = null;
    codeFingerprintStatus = "unavailable";
    codeFingerprintSource = "unavailable";
    fallbackReason = "missing-package-and-file-metadata";
  }

  if (!hasKnownRule && !fallbackReason) {
    fallbackReason = "missing-vulnerability-id";
  } else if (!hasKnownRule && fallbackReason) {
    fallbackReason = `${fallbackReason};missing-vulnerability-id`;
  }

  const issueFingerprint = hashIssuePayload({
    scanner: "trivy",
    ruleId: canonicalRuleId,
    filePath,
    codeFingerprint,
    fallbackTitle: !hasKnownRule || !codeFingerprint ? titleSlug : null,
  });

  const issueFingerprintStatus: Exclude<FingerprintStatus, "unavailable"> =
    pkg.hasPackageIdentity && hasKnownRule && !pkg.usedMessageFallback
      ? "generated"
      : "fallback";

  const diagnostics: FingerprintDiagnostics = {
    ...(fallbackReason ? { fallbackReason } : {}),
  };

  return {
    codeFingerprint,
    issueFingerprint,
    codeFingerprintStatus,
    codeFingerprintSource,
    issueFingerprintStatus,
    diagnostics,
  };
}
