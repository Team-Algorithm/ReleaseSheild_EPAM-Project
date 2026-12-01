import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import * as fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import type { SupabaseClient } from "@supabase/supabase-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildDatabaseReadyOutput,
  deduplicateWithStats,
  defaultPersistenceAdapter,
  fingerprintFinding,
  fingerprintFindingWithOptions,
  normalizeSarif,
  runScan,
  sanitizeEvidenceForDb,
  sanitizeGitleaksEvidence,
  SupabasePersistenceAdapter,
  writeDeduplicatedFindings,
  writeNormalizedFindings,
  type DatabaseReadyOutput,
  type NormalizedFinding,
  type ToolRunner,
  type ToolRunOptions,
  type ToolRunOutput,
} from "../../packages/core/src/index.js";
import * as toolsModule from "../../packages/core/src/Scanner/tools.js";

const tempDirs: string[] = [];

function createTempDir(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "rs-sec-phase10-"));
  tempDirs.push(dir);
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(dir, relPath);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("Phase 10 — Pipeline-Wide Evidence Security Hardening", () => {
  it("1-4. strips Semgrep secrets/passwords/private keys across snippet, message, nested properties, and generic.secrets.* rules", async () => {
    const synthToken = "ghp_SYNTHETICSEMGREPTOKEN1234567890";
    const synthPassword = "SyntheticProdPassword!99";
    const synthPrivKey = "-----BEGIN RSA PRIVATE KEY-----\nSYNTHETICKEYDATA\n-----END RSA PRIVATE KEY-----";
    const genericJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.syntheticpayload.syntheticsig";

    const sarif = {
      version: "2.1.0",
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
      runs: [
        {
          tool: {
            driver: {
              name: "Semgrep OSS",
              rules: [
                {
                  id: "javascript.lang.security.hardcoded-token",
                  shortDescription: { text: "Hardcoded API token detected" },
                },
                {
                  id: "generic.secrets.security.detected-jwt-token",
                  shortDescription: { text: "Detected hardcoded secret" },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "javascript.lang.security.hardcoded-token",
              level: "error",
              message: { text: `Avoid DB_PASSWORD=${synthPassword} in source` },
              properties: {
                tags: ["security"],
                nestedUnsafe: { privateKey: synthPrivKey, rawSecret: synthToken },
                cwe: ["CWE-798"],
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/config.js" },
                    region: {
                      startLine: 1,
                      startColumn: 1,
                      endColumn: 20,
                      snippet: { text: `const apiKey = "${synthToken}";` },
                    },
                  },
                },
              ],
            },
            {
              ruleId: "generic.secrets.security.detected-jwt-token",
              level: "error",
              message: { text: `Found JWT secret ${genericJwt}` },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: ".env" },
                    region: {
                      startLine: 2,
                      snippet: { text: `JWT=${genericJwt}` },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const outDir = createTempDir({
      "src/config.js": "const x = 1;\n",
    });

    const normalized = normalizeSarif(sarif, {
      repoRoot: outDir,
      repoId: "sec-repo",
    });
    expect(normalized[0].evidence.snippet).toBeUndefined();
    expect(normalized[1].evidence.snippet).toBeUndefined();

    const normPath = path.join(outDir, "normalized-findings.json");
    await writeNormalizedFindings(normPath, normalized);

    const fingerprinted = normalized.map((f) =>
      fingerprintFindingWithOptions(f, { repoRoot: outDir, scanRef: "sec-run-1" })
    );
    const dedup = deduplicateWithStats(fingerprinted);
    const dedupPath = path.join(outDir, "deduplicated-findings.json");
    await writeDeduplicatedFindings(dedupPath, dedup);

    const dbReady = buildDatabaseReadyOutput(dedup, { repoId: "sec-repo" });
    const dbJson = JSON.stringify(dbReady);
    const allSerialized = [
      readFileSync(normPath, "utf8"),
      readFileSync(dedupPath, "utf8"),
      dbJson,
    ].join("\n");

    expect(allSerialized).not.toContain(synthToken);
    expect(allSerialized).not.toContain(synthPassword);
    expect(allSerialized).not.toContain("SYNTHETICKEYDATA");
    expect(allSerialized).not.toContain(genericJwt);
    expect(allSerialized).not.toContain("nestedUnsafe");
    expect(dbReady.issues[0].evidence?.message).toBe("Hardcoded API token detected");
    expect(dbReady.issues[1].evidence?.message).toBe("Detected hardcoded secret");
  });

  it("5-7. strips Trivy credentials in messages, nested tokens, snippets, and unexpected nested objects", () => {
    const synthTrivySecret = "AKIA1234567890ABCDEF";
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Trivy",
              rules: [{ id: "aws-access-key-id", name: "AWS Key" }],
            },
          },
          results: [
            {
              ruleId: "aws-access-key-id",
              level: "error",
              message: { text: `Found AWS credential api_key=${synthTrivySecret}` },
              properties: {
                tags: ["secret", "critical"],
                unexpectedObj: { nestedToken: synthTrivySecret, nested: { a: 1 } },
                "security-severity": "9.0",
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "deploy/env.yaml" },
                    region: {
                      startLine: 4,
                      snippet: { text: `AWS_ACCESS_KEY_ID=${synthTrivySecret}` },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const normalized = normalizeSarif(sarif, { repoId: "trivy-sec-repo" });
    const fp = fingerprintFinding(normalized[0]);
    const dedup = deduplicateWithStats([fp]);
    const dbReady = buildDatabaseReadyOutput(dedup, { repoId: "trivy-sec-repo" });
    const serialized = JSON.stringify({ normalized, fp, dedup, dbReady });

    expect(serialized).not.toContain(synthTrivySecret);
    expect(serialized).not.toContain("unexpectedObj");
    expect(fp.evidence?.snippet).toBeUndefined();
    expect(dbReady.issues[0].evidence?.properties).toEqual({
      tags: ["secret", "critical"],
      "security-severity": "9.0",
    });
  });

  it("8-13. enforces strict Gitleaks allowlist in sanitizeGitleaksEvidence & sanitizeEvidenceForDb without mutating input", () => {
    const dbPasswordMsg = { message: "DB_PASSWORD=hunter2ProdValue!" };
    const directDbSafe = sanitizeEvidenceForDb("gitleaks", dbPasswordMsg);
    expect(directDbSafe).not.toBeNull();
    expect(directDbSafe!.message).not.toContain("hunter2ProdValue!");
    expect(directDbSafe!.message).toBe(
      "Potential secret detected by Gitleaks (details redacted)"
    );

    const stripePrefix = ["sk", "live"].join("_");
    const propTagSecret = `${stripePrefix}_SYNTHETICPROPTAG1234`;

    const maliciousEvidence = {
      message: "Free-form secret leakage ghp_IGNOREDBYALLOWLIST",
      snippet: "ghp_RAWGITLEAKSSECRET1234567890",
      unknownTopLevelField: "must-be-dropped",
      driverName: "Gitleaks",
      tags: ["secret", "bad=tag", "ghp_SYNTHETICTOKENINARRAY11"],
      fingerprints: {
        commitSha: "abcdef1234567890abcdef1234567890abcdef12",
        date: "2026-04-01T12:00:00Z",
        authorEmail: "leaker@example.com",
        arbitraryHash: "1234",
      },
      properties: {
        tags: ["secret", propTagSecret, "invalid tag"],
        severity: "critical",
        precision: { nested: "object-rejected" },
        unexpectedProp: { deepSecret: "do-not-keep" },
      },
    } as unknown as NormalizedFinding["evidence"];

    const snapshot = structuredClone(maliciousEvidence);

    const gitleaksFinding: NormalizedFinding = {
      repoId: "repo-g",
      scanner: "gitleaks",
      ruleId: "github-pat",
      title: "GitHub PAT",
      normalizedTitle: "github-pat",
      severity: "critical",
      filePath: ".env",
      startLine: 3,
      endLine: 3,
      startColumn: 1,
      endColumn: 10,
      codeFingerprint: null,
      evidence: maliciousEvidence,
    };

    const viaStrategy = sanitizeGitleaksEvidence(gitleaksFinding);
    const viaDb = sanitizeEvidenceForDb("gitleaks", maliciousEvidence, {
      ruleId: "github-pat",
      filePath: ".env",
    });

    // Immutability check
    expect(maliciousEvidence).toEqual(snapshot);

    for (const sanitized of [viaStrategy, viaDb]) {
      expect(sanitized).not.toBeNull();
      const s = JSON.stringify(sanitized);
      expect(s).not.toContain("ghp_IGNOREDBYALLOWLIST");
      expect(s).not.toContain("ghp_RAWGITLEAKSSECRET1234567890");
      expect(s).not.toContain("ghp_SYNTHETICTOKENINARRAY11");
      expect(s).not.toContain(propTagSecret);
      expect(s).not.toContain("unknownTopLevelField");
      expect(s).not.toContain("leaker@example.com");
      expect(s).not.toContain("object-rejected");
      expect(s).not.toContain("unexpectedProp");
      expect(sanitized!.snippet).toBeUndefined();
      expect(sanitized!.message).toBe(
        "github-pat detected a potential secret in .env"
      );
      expect(sanitized!.fingerprints).toEqual({
        commitSha: "abcdef1234567890abcdef1234567890abcdef12",
        date: "2026-04-01T12:00:00Z",
      });
      expect(sanitized!.properties).toEqual({
        tags: ["secret"],
        severity: "critical",
      });
      expect(sanitized!.tags).toEqual(["secret"]);
    }
  });

  it("handles circular references and excessive nesting safely in recursive sanitization", () => {
    const circular: Record<string, unknown> = { ok: "value" };
    circular.self = circular;

    const deeplyNested: Record<string, unknown> = { a: 1 };
    let cursor = deeplyNested;
    for (let i = 0; i < 8; i++) {
      const next: Record<string, unknown> = { level: i };
      cursor.child = next;
      cursor = next;
    }

    const res = sanitizeEvidenceForDb("semgrep", {
      message: "Safe static prose",
      properties: {
        tags: ["security"],
        cwe: circular,
        impact: deeplyNested,
      },
    });

    expect(res).not.toBeNull();
    expect(res!.message).toBe("Safe static prose");
    expect(res!.properties?.cwe).toEqual({ ok: "value" });
  });

  it("14-19. guarantees zero secrets across all runScan() disk artifacts & Supabase payloads while preserving fingerprints, counts, and locations", async () => {
    const stripePrefix = ["sk", "live"].join("_");
    const semgrepSecret = "ghp_SYNTHETICPIPELINEKEY99887766";
    const gitleaksSecret = `${stripePrefix}_SYNTHETICSTRIPESECRET1234`;
    const repoDir = createTempDir({
      "src/auth.js": "function auth(k) {\n  return eval(k);\n}\n",
      "package-lock.json": '{"name":"app","dependencies":{"lodash":{"version":"4.17.20"}}}',
      ".env": `KEY=${gitleaksSecret}\n`,
    });
    const outDir = createTempDir({});
    const sarifOut = path.join(outDir, "result.sarif");

    const semgrepSarif = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Semgrep OSS",
              rules: [
                {
                  id: "javascript.lang.security.audit.eval",
                  shortDescription: { text: "Avoid dynamic eval" },
                },
                {
                  id: "generic.secrets.security.api-key",
                  shortDescription: { text: "Generic API key rule" },
                },
              ],
            },
          },
          results: [
            {
              ruleId: "javascript.lang.security.audit.eval",
              level: "error",
              message: { text: "Unsafe eval call" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/auth.js" },
                    region: {
                      startLine: 2,
                      endLine: 2,
                      startColumn: 10,
                      endColumn: 17,
                      snippet: { text: "eval(k)" },
                    },
                  },
                },
              ],
            },
            {
              ruleId: "generic.secrets.security.api-key",
              level: "error",
              message: { text: `Detected token=${semgrepSecret}` },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/auth.js" },
                    region: {
                      startLine: 1,
                      snippet: { text: `const k = "${semgrepSecret}";` },
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const gitleaksSarif = {
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "Gitleaks",
              rules: [{ id: "stripe-key", name: "Stripe Key" }],
            },
          },
          results: [
            {
              ruleId: "stripe-key",
              level: "error",
              message: { text: `Secret ${gitleaksSecret}` },
              partialFingerprints: {
                commitSha: "deadbeef1234567",
                date: "2026-05-01T00:00:00Z",
              },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: ".env" },
                    region: { startLine: 1, snippet: { text: gitleaksSecret } },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    vi.spyOn(toolsModule, "getToolRunner").mockImplementation((toolName) => ({
      name: toolName,
      isAvailable: async () => true,
      buildArgs: () => [],
      run: async (opts: ToolRunOptions): Promise<ToolRunOutput> => {
        await fs.mkdir(path.dirname(opts.outputPath), { recursive: true });
        await fs.writeFile(
          opts.outputPath,
          JSON.stringify(toolName === "semgrep" ? semgrepSarif : gitleaksSarif),
          "utf8"
        );
        return {
          tool: toolName,
          status: "done",
          durationSec: 0.1,
          counts: { high: 1, medium: 0, low: 0 },
        };
      },
    } as unknown as ToolRunner));

    const insertedOccs: Record<string, unknown>[][] = [];
    const mockSupabase = {
      schema: () => ({
        from: (table: string) => {
          if (table === "scans") {
            return {
              insert: () => ({
                select: () => ({
                  single: async () => ({ data: { id: "scan-db-1" }, error: null }),
                }),
              }),
              update: () => ({ eq: async () => ({ error: null }) }),
            };
          }
          if (table === "issues") {
            let counter = 0;
            return {
              select: () => ({
                eq: () => ({
                  eq: () => ({
                    maybeSingle: async () => ({ data: null, error: null }),
                  }),
                }),
              }),
              insert: () => ({
                select: () => ({
                  single: async () => ({
                    data: { id: `issue-db-${++counter}` },
                    error: null,
                  }),
                }),
              }),
            };
          }
          return {
            insert: async (rows: Record<string, unknown>[]) => {
              insertedOccs.push(rows);
              return { error: null };
            },
          };
        },
      }),
    } as unknown as SupabaseClient;

    vi.spyOn(
      await import("../../packages/core/src/Database/authentication.js"),
      "authenticateAndResolveContext"
    ).mockResolvedValue({
      allowed: true,
      organizationId: "org-sec",
      repositoryId: "repo-sec",
      userId: "user-sec",
    });

    const realAdapter = new SupabasePersistenceAdapter(() => ({
      client: mockSupabase,
      isDummy: false,
    }));
    vi.spyOn(
      defaultPersistenceAdapter,
      "persistFromDeduplicatedFile"
    ).mockImplementation((arg) => realAdapter.persistFromDeduplicatedFile(arg));

    const summary = await runScan(["semgrep", "gitleaks"], undefined, {
      targetPath: repoDir,
      outputPath: sarifOut,
      scanRef: "sec-audit-run",
      organizationName: "org-sec",
      userName: "user-sec",
      sarifFiles: {
        semgrep: path.join(outDir, "semgrep.sarif"),
        gitleaks: path.join(outDir, "gitleaks.sarif"),
        trivy: path.join(outDir, "trivy.sarif"),
      },
    });

    expect(summary.deduplication).toEqual({
      totalInput: 3,
      uniqueIssues: 3,
      duplicatesRemoved: 0,
    });
    expect(summary.persistence?.persisted).toBe(true);
    expect(summary.persistence?.issuesUpserted).toBe(3);
    expect(summary.persistence?.occurrencesInserted).toBe(3);

    const normText = readFileSync(path.join(outDir, "normalized-findings.json"), "utf8");
    const fpText = readFileSync(path.join(outDir, "fingerprinted-findings.json"), "utf8");
    const dedupText = readFileSync(path.join(outDir, "deduplicated-findings.json"), "utf8");
    const dbReadyText = readFileSync(
      path.join(outDir, "database-ready-findings.json"),
      "utf8"
    );
    const dbPayloadsText = JSON.stringify(insertedOccs);

    for (const blob of [normText, fpText, dedupText, dbReadyText, dbPayloadsText]) {
      expect(blob).not.toContain(semgrepSecret);
      expect(blob).not.toContain(gitleaksSecret);
    }

    const dbReady = JSON.parse(dbReadyText) as DatabaseReadyOutput;
    const evalIssue = dbReady.issues.find(
      (i) => i.ruleId === "javascript.lang.security.audit.eval"
    )!;
    // Semgrep AST codeFingerprint, issueFingerprint, counts, and locations remain intact
    expect(evalIssue.codeFingerprint).toBeTruthy();
    expect(evalIssue.issueFingerprint).toBeTruthy();
    expect(dbReady.occurrences).toHaveLength(3);
    expect(dbReady.occurrences.every((o) => Array.isArray(o.locations) && o.locations.length === 1)).toBe(true);
    // Safe Gitleaks commitSha & date survive into persistence & database-ready output
    const gitleaksOcc = dbReady.occurrences.find((o) => o.scanner === "gitleaks")!;
    expect(gitleaksOcc.evidence?.fingerprints).toEqual({
      commitSha: "deadbeef1234567",
      date: "2026-05-01T00:00:00Z",
    });
  });

  it("blocks ordinary-prose Semgrep secrets, URL userinfo credentials, Trivy credential properties, and standalone Bearer tokens while keeping safe URLs and summaries", () => {
    // 1. Semgrep ordinary prose containing an unprefixed secret
    const semgrepProseSafe = sanitizeEvidenceForDb(
      "semgrep",
      {
        message:
          "The service authenticates using CorrectHorseBatteryStaple in production",
        helpUri: "https://semgrep.dev/r/custom.audit.check",
      },
      {
        ruleId: "custom.audit.check",
        filePath: "src/service.ts",
        ruleMetadata: {
          id: "custom.audit.check",
          shortDescription: "Audit custom authentication rule",
        },
      }
    );
    expect(semgrepProseSafe).not.toBeNull();
    expect(semgrepProseSafe!.message).toBe("Audit custom authentication rule");
    expect(semgrepProseSafe!.message).not.toContain("CorrectHorseBatteryStaple");
    expect(semgrepProseSafe!.helpUri).toBe("https://semgrep.dev/r/custom.audit.check");

    // 2-5. Trivy DataSource with URL userinfo credentials, PkgName credential, and safe URLs without userinfo
    const trivyUrlCredSafe = sanitizeEvidenceForDb(
      "trivy",
      {
        message: "Vulnerable dependency found",
        helpUri: "https://registry.npmjs.org/@scope/pkg",
        properties: {
          DataSource: "https://user:pass@host",
          PkgName: "Bearer REAL_TOKEN_VALUE",
          Severity: "HIGH",
          VulnerabilityID: "CVE-2024-1111",
        },
      },
      {
        ruleId: "CVE-2024-1111",
        filePath: "package-lock.json",
        packageMetadata: {
          ecosystem: "npm",
          name: "lodash",
          installedVersion: "4.17.20",
          fixedVersion: "4.17.21",
          purl: "pkg:npm/lodash@4.17.20",
        },
      }
    );
    expect(trivyUrlCredSafe).not.toBeNull();
    expect(trivyUrlCredSafe!.message).toBe(
      "CVE-2024-1111: vulnerable package lodash@4.17.20 in package-lock.json"
    );
    expect(trivyUrlCredSafe!.helpUri).toBe("https://registry.npmjs.org/@scope/pkg");
    expect(trivyUrlCredSafe!.properties).toEqual({
      Severity: "HIGH",
      VulnerabilityID: "CVE-2024-1111",
    });

    // Also verify http://username:password@internal-host/path in DataSource is rejected,
    // while safe https DataSource without userinfo survives
    const trivyInternalUrl = sanitizeEvidenceForDb("trivy", {
      message: "Safe vulnerability note",
      properties: {
        DataSource: "http://username:password@internal-host/path",
        PkgName: "ghp_SYNTHETICPKGNAMEKEY123456",
      },
    });
    expect(trivyInternalUrl!.properties).toBeUndefined();

    const trivySafeDataSource = sanitizeEvidenceForDb("trivy", {
      message: "Safe vulnerability note",
      properties: {
        DataSource: "https://github.com/advisories/GHSA-1234-5678-90ab",
        PkgName: "lodash",
      },
    });
    expect(trivySafeDataSource!.properties).toEqual({
      DataSource: "https://github.com/advisories/GHSA-1234-5678-90ab",
      PkgName: "lodash",
    });

    // 4 & 6. Standalone Bearer tokens (uppercase & lowercase) + safe generated summaries
    const bearerUpper = sanitizeEvidenceForDb("semgrep", {
      message: "Bearer REAL_TOKEN_VALUE",
      properties: { category: "Bearer REAL_TOKEN_VALUE" },
    });
    expect(bearerUpper!.message).toBe(
      "Semgrep security finding (message redacted for safety)"
    );
    expect(bearerUpper!.properties).toBeUndefined();

    const bearerLower = sanitizeEvidenceForDb("trivy", {
      message: "bearer eyJhbGciOiJIUzI1NiJ9",
    });
    expect(bearerLower!.message).toBe(
      "Trivy security finding (message redacted for safety)"
    );

    const gitleaksSummary = sanitizeEvidenceForDb(
      "gitleaks",
      { message: "github-pat detected a potential secret in .env" },
      { ruleId: "github-pat", filePath: ".env" }
    );
    expect(gitleaksSummary!.message).toBe(
      "github-pat detected a potential secret in .env"
    );
  });
});
