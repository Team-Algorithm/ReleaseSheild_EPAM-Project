import type { ToolName, ScanSummary } from "@releaseshield/core";
import { runScan } from "@releaseshield/core";

export interface CliScanArgs {
  repo?: string;
  organizationName?: string;
  userName?: string;
  tools: ToolName[];
  json: boolean;
  failTool?: ToolName;
}

export function parseCliArgs(argv: string[]): {
  isScanCommand: boolean;
  isHelp: boolean;
  args: CliScanArgs;
} {
  const args = argv.slice(2);
  let isScanCommand = false;
  let isHelp = false;
  let repo: string | undefined;
  let organizationName: string | undefined;
  let userName: string | undefined;
  let tools: ToolName[] = ["trivy", "semgrep", "gitleaks"];
  let json = false;
  let failTool: ToolName | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "scan") {
      isScanCommand = true;
    } else if (arg === "--help" || arg === "-h" || arg === "help") {
      isHelp = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg.startsWith("--tools=")) {
      const val = arg.slice(8);
      tools = parseToolsArg(val);
    } else if (arg === "--tools") {
      const toolTokens: string[] = [];
      while (i + 1 < args.length && !args[i + 1].startsWith("-")) {
        toolTokens.push(args[++i]);
      }
      if (toolTokens.length > 0) {
        tools = parseToolsArg(toolTokens.join(","));
      }
    } else if (arg.startsWith("--fail=")) {
      const val = arg.slice(7);
      failTool = validateTool(val);
    } else if (arg === "--fail") {
      if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
        failTool = validateTool(args[++i]);
      }
    } else if (!arg.startsWith("-") && isScanCommand) {
      if (!repo) {
        repo = arg;
      } else if (!organizationName) {
        organizationName = arg;
      } else if (!userName) {
        userName = arg;
      }
    }
  }

  return {
    isScanCommand,
    isHelp,
    args: { repo, organizationName, userName, tools, json, failTool },
  };
}

function parseToolsArg(val: string): ToolName[] {
  if (val === "all") {
    return ["trivy", "semgrep", "gitleaks"];
  }
  const split = val.split(",").map((s) => s.trim().toLowerCase());
  const valid: ToolName[] = [];
  for (const t of split) {
    if (t === "trivy" || t === "semgrep" || t === "gitleaks") {
      valid.push(t);
    }
  }
  return valid.length > 0 ? valid : ["trivy", "semgrep", "gitleaks"];
}

function validateTool(val: string): ToolName | undefined {
  const t = val.trim().toLowerCase();
  if (t === "trivy" || t === "semgrep" || t === "gitleaks") {
    return t;
  }
  return undefined;
}

export async function runNonInteractiveScan(
  options: CliScanArgs,
): Promise<number> {
  const summary: ScanSummary = await runScan(options.tools, undefined, {
    failTool: options.failTool,
    targetPath: options.repo,
    organizationName: options.organizationName,
    userName: options.userName,
  });

  if (options.json) {
    // Output valid JSON with no colors to stdout
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  } else {
    process.stdout.write(`Scan completed for ${options.repo ?? "."}\n`);
    for (const t of summary.tools) {
      process.stdout.write(
        `  ${t.tool}: ${t.status} (${t.durationSec.toFixed(1)}s)\n`,
      );
    }
    const totalFindings =
      summary.totalCounts.high +
      summary.totalCounts.medium +
      summary.totalCounts.low;
    process.stdout.write(
      `Findings: ${totalFindings} total (High: ${summary.totalCounts.high}, Medium: ${summary.totalCounts.medium}, Low: ${summary.totalCounts.low})\n`,
    );
    if (summary.deduplication) {
      process.stdout.write(
        `Deduplicated: ${summary.deduplication.uniqueIssues} unique issues (${summary.deduplication.duplicatesRemoved} duplicates removed from ${summary.deduplication.totalInput} raw findings)\n`,
      );
    }
    process.stdout.write(`Total time: ${summary.totalDurationSec}s\n`);
    if (summary.savedPath) {
      process.stdout.write(`Saved: ${summary.savedPath}\n`);
    } else {
      process.stdout.write("No report saved\n");
    }
    if (summary.persistence) {
      if (summary.persistence.persisted) {
        process.stdout.write(
          `Database: Persisted to Supabase (Scan: ${summary.persistence.scanId ?? 'OK'}, ${summary.persistence.issuesUpserted} issues, ${summary.persistence.occurrencesInserted} occurrences)\n`
        );
      } else if (summary.persistence.skipped) {
        process.stdout.write(
          `Database: Skipped (${summary.persistence.error ?? 'credentials not configured'})\n`
        );
      } else {
        process.stdout.write(
          `Database: Persistence failed (${summary.persistence.error ?? 'unknown error'})\n`
        );
      }
    }
  }

  const anyFailed = summary.tools.some((t) => t.status === "failed");
  return anyFailed ? 1 : 0;
}
