import React from 'react';
import { Box, Text } from 'ink';
import type { CommandRegistry } from './registry.js';
import type { ToolName, ScanSummary, Finding, LLMProviderMode } from '@releaseshield/core';
import { filterFindings } from '@releaseshield/core';
import { HelpScreen } from '../screens/HelpScreen.js';
import { ScanScreen } from '../screens/ScanScreen.js';
import { ResultsScreen } from '../screens/ResultsScreen.js';
import { FindingsScreen } from '../screens/FindingsScreen.js';
import { FixScreen } from '../screens/FixScreen.js';

declare const process: {
  exit?: (code?: number) => void;
  cwd?: () => string;
};

export interface CommandHandlerContext {
  registry: CommandRegistry;
  setOutput: (node: React.ReactNode | null) => void;
  exitApp: () => void;
  setPromptDisabled: (disabled: boolean) => void;
  onScanComplete: (summary: ScanSummary, targetPath?: string) => void;
  getLastSummary: () => ScanSummary | null;
  getLastFindings?: () => Finding[];
  getLastTargetPath?: () => string | undefined;
}

export function registerDefaultCommands(
  registry: CommandRegistry,
  ctx: CommandHandlerContext
): void {
  // /help
  registry.register({
    name: 'help',
    description: 'Show help and available commands',
    usage: '/help',
    handler: () => {
      ctx.setOutput(<HelpScreen commands={registry.getAll()} />);
    }
  });

  // /clear
  registry.register({
    name: 'clear',
    description: 'Clear the terminal output area',
    usage: '/clear',
    handler: () => {
      ctx.setOutput(null);
    }
  });

  // /quit
  registry.register({
    name: 'quit',
    description: 'Exit ReleaseShield',
    usage: '/quit',
    handler: () => {
      ctx.setOutput(
        <Box flexDirection="column">
          <Text dimColor>Exiting ReleaseShield. Goodbye!</Text>
        </Box>
      );
      setTimeout(() => {
        ctx.exitApp();
        process.exit?.(0);
      }, 50);
    }
  });

  // /tools
  registry.register({
    name: 'tools',
    description: 'Show status of configured scanning tools',
    usage: '/tools',
    handler: () => {
      ctx.setOutput(
        <Box flexDirection="column">
          <Text bold color="cyan">
            Configured Scanning Tools
          </Text>
          <Box flexDirection="column" marginTop={1}>
            <Box flexDirection="row">
              <Text bold color="white">
                {'trivy'.padEnd(14)}
              </Text>
              <Text color="green">{'ready'.padEnd(10)}</Text>
              <Text dimColor>Vulnerabilities & misconfigurations</Text>
            </Box>
            <Box flexDirection="row">
              <Text bold color="white">
                {'semgrep'.padEnd(14)}
              </Text>
              <Text color="green">{'ready'.padEnd(10)}</Text>
              <Text dimColor>Static analysis & SAST rules</Text>
            </Box>
            <Box flexDirection="row">
              <Text bold color="white">
                {'gitleaks'.padEnd(14)}
              </Text>
              <Text color="green">{'ready'.padEnd(10)}</Text>
              <Text dimColor>Hardcoded secrets & credential detection</Text>
            </Box>
          </Box>
        </Box>
      );
    }
  });

  // /export
  registry.register({
    name: 'export',
    description: 'Export scan results to SARIF format',
    usage: '/export',
    handler: () => {
      ctx.setOutput(
        <Box flexDirection="column">
          <Text color="yellow">Export is available in a later phase.</Text>
        </Box>
      );
    }
  });

  // /scan — full interactive flow
  registry.register({
    name: 'scan',
    description: 'Run a security scan with selected tools',
    usage: '/scan [path] [organization] [user] [--tools trivy,gitleaks] [--fail <tool>]',
    handler: (cmd) => {
      // Positional arguments: target path, organization name, user name
      const targetPath = cmd.args.length > 0 ? cmd.args[0] : undefined;
      const organizationName = cmd.args.length > 1 ? cmd.args[1] : undefined;
      const userName = cmd.args.length > 2 ? cmd.args[2] : undefined;

      // Parse --tools flag
      let preselectedTools: ToolName[] | undefined;
      const toolsFlag = cmd.flags['tools'];
      if (toolsFlag) {
        const toolsList = Array.isArray(toolsFlag) ? toolsFlag : [toolsFlag];
        const validTools: ToolName[] = [];
        for (const t of toolsList) {
          if (t === 'trivy' || t === 'semgrep' || t === 'gitleaks') {
            validTools.push(t);
          }
        }
        if (validTools.length > 0) {
          preselectedTools = validTools;
        }
      }

      // Parse --fail flag
      let failTool: ToolName | undefined;
      const failFlag = cmd.flags['fail'];
      if (typeof failFlag === 'string') {
        if (
          failFlag === 'trivy' ||
          failFlag === 'semgrep' ||
          failFlag === 'gitleaks'
        ) {
          failTool = failFlag;
        }
      }

      ctx.setOutput(
        <ScanScreen
          targetPath={targetPath}
          organizationName={organizationName}
          userName={userName}
          preselectedTools={preselectedTools}
          failTool={failTool}
          onComplete={(summary) => {
            ctx.onScanComplete(summary, targetPath);
          }}
          onCancel={() => {
            ctx.setPromptDisabled(false);
            ctx.setOutput(
              <Box flexDirection="column">
                <Text dimColor>Scan cancelled.</Text>
              </Box>
            );
          }}
          onPromptDisable={ctx.setPromptDisabled}
        />
      );
    }
  });

  // /results — re-shows last scan or prompts to run /scan
  registry.register({
    name: 'results',
    description: 'Show results from the latest security scan',
    usage: '/results',
    handler: () => {
      const lastSummary = ctx.getLastSummary();
      if (!lastSummary) {
        ctx.setOutput(
          <Box flexDirection="column">
            <Text dimColor>No scans yet. Run /scan to start.</Text>
          </Box>
        );
      } else {
        ctx.setOutput(<ResultsScreen summary={lastSummary} />);
      }
    }
  });

  // /findings — list security findings with optional filters & pagination
  registry.register({
    name: 'findings',
    description: 'List security findings with optional filters',
    usage: '/findings [--severity high|medium|low] [--tool trivy|semgrep|gitleaks]',
    handler: (cmd) => {
      const allFindings = ctx.getLastFindings ? ctx.getLastFindings() : [];
      let filtered = [...allFindings];

      // Filter by severity if passed
      const sevFlag = cmd.flags['severity'] ?? cmd.flags['sev'];
      const toolFlag = cmd.flags['tool'] ?? cmd.flags['tools'];

      filtered = filterFindings(filtered, {
        severity: typeof sevFlag === 'string' ? sevFlag : undefined,
        tool: typeof toolFlag === 'string' ? toolFlag : undefined
      });

      ctx.setOutput(
        <FindingsScreen
          findings={filtered}
          onPromptDisable={ctx.setPromptDisabled}
        />
      );
    }
  });

  // /fix — Closed-loop Stage 1 -> Stage 4 AI remediation workflow
  registry.register({
    name: 'fix',
    description: 'Generate, verify, and optionally apply an AI patch for an issue',
    usage:
      '/fix <issueId> [--mode cloud|local|mock] [--fallback-local] [--repo <path>] [--local-sandbox] [--skip-verify] [--apply]',
    handler: (cmd) => {
      const issueId = cmd.args.length > 0 ? cmd.args[0]?.trim() : '';
      if (!issueId) {
        ctx.setOutput(
          <Box flexDirection="column">
            <Text color="yellow">
              Usage: /fix &lt;issueId&gt; [--mode cloud|local|mock] [--fallback-local] [--repo &lt;path&gt;] [--local-sandbox] [--skip-verify] [--apply]
            </Text>
          </Box>
        );
        return;
      }

      const modeFlag = cmd.flags['mode'];
      const modeNormalized =
        typeof modeFlag === 'string' ? modeFlag.toLowerCase() : 'cloud';
      const mode: LLMProviderMode =
        modeNormalized === 'local'
          ? 'local'
          : modeNormalized === 'mock'
            ? 'mock'
            : 'cloud';

      const fallbackToLocal = Boolean(cmd.flags['fallback-local']);
      const localSandbox = Boolean(cmd.flags['local-sandbox']);
      const skipVerify = Boolean(cmd.flags['skip-verify']);
      const applyRequested = Boolean(cmd.flags['apply']);

      const repoFlag = cmd.flags['repo'];
      const repoRoot =
        typeof repoFlag === 'string' && repoFlag.trim().length > 0
          ? repoFlag.trim()
          : ctx.getLastTargetPath?.() || process.cwd?.() || '.';

      ctx.setOutput(
        <FixScreen
          issueId={issueId}
          repoRoot={repoRoot}
          mode={mode}
          fallbackToLocal={fallbackToLocal}
          localSandbox={localSandbox}
          skipVerify={skipVerify}
          applyRequested={applyRequested}
          onPromptDisable={ctx.setPromptDisabled}
        />
      );
    }
  });
}
