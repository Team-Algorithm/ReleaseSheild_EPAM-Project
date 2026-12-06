import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import * as ts from "typescript";
import type {
  NormalizedDeduplicatedOutput,
  NormalizedIssue,
  NormalizedOccurrence,
} from "../normalization/types.js";
import type { CstAnnotatedOccurrence } from "./types.js";

export interface CstResult {
  cst_node_type: string | null;
  cst_hash: string | null;
}

export interface CstAnnotatedIssue
  extends Omit<NormalizedIssue, "occurrences"> {
  occurrences: CstAnnotatedOccurrence[];
}

const JS_TS_EXTENSIONS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".json",
]);

function getScriptKind(ext: string): ts.ScriptKind {
  switch (ext) {
    case ".ts":
      return ts.ScriptKind.TS;
    case ".tsx":
      return ts.ScriptKind.TSX;
    case ".jsx":
      return ts.ScriptKind.JSX;
    case ".json":
      return ts.ScriptKind.JSON;
    default:
      return ts.ScriptKind.JS;
  }
}

function lineColToOffset(
  lineStarts: readonly number[],
  line: number,
  col: number,
  textLength: number
): number {
  if (line <= 0) return 0;
  const lineIndex = Math.min(line - 1, lineStarts.length - 1);
  const base = lineStarts[lineIndex] ?? 0;
  const offset = base + Math.max(0, col - 1);
  return Math.min(offset, textLength);
}

function serializeTsCstNode(node: ts.Node, sourceFile: ts.SourceFile): string {
  const kindName = ts.SyntaxKind[node.kind] ?? String(node.kind);
  const children: string[] = [];
  node.forEachChild((child) => {
    children.push(serializeTsCstNode(child, sourceFile));
  });

  if (children.length === 0) {
    const tokenText = node.getText(sourceFile).trim();
    return `(${kindName}:${tokenText})`;
  }
  return `(${kindName} ${children.join(" ")})`;
}

function findSmallestEnclosingNode(
  root: ts.Node,
  startOffset: number,
  endOffset: number
): ts.Node {
  let best = root;

  function visit(node: ts.Node): void {
    const nodeStart = node.getStart();
    const nodeEnd = node.getEnd();
    if (nodeStart <= startOffset && nodeEnd >= endOffset) {
      best = node;
      node.forEachChild(visit);
    }
  }

  root.forEachChild(visit);
  return best;
}

function generateTsCst(
  sourceText: string,
  filePath: string,
  occ: NormalizedOccurrence
): CstResult {
  const ext = path.extname(filePath).toLowerCase();
  const sourceFile = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(ext)
  );

  // If the file has syntax errors and cannot be reliably parsed, return null
  const parseDiagnostics = (
    sourceFile as ts.SourceFile & { parseDiagnostics?: unknown[] }
  ).parseDiagnostics;
  if (parseDiagnostics && parseDiagnostics.length > 0) {
    return { cst_node_type: null, cst_hash: null };
  }

  const lineStarts = sourceFile.getLineStarts();
  const startOffset = lineColToOffset(
    lineStarts,
    occ.start_line,
    occ.start_col,
    sourceText.length
  );
  const endOffset = Math.max(
    startOffset,
    lineColToOffset(
      lineStarts,
      occ.end_line,
      occ.end_col,
      sourceText.length
    )
  );

  const enclosingNode = findSmallestEnclosingNode(
    sourceFile,
    startOffset,
    endOffset
  );
  const cstTree = serializeTsCstNode(enclosingNode, sourceFile);
  const nodeType =
    ts.SyntaxKind[enclosingNode.kind] ?? String(enclosingNode.kind);
  const hash = createHash("sha256").update(cstTree, "utf-8").digest("hex");

  return {
    cst_node_type: nodeType,
    cst_hash: hash,
  };
}

/**
 * Generates a Concrete Syntax Tree (CST) hash for an occurrence by parsing
 * the target source file. Returns `{ cst_node_type: null, cst_hash: null }`
 * when the file is missing, unknown, or cannot be cleanly parsed so Stage 4
 * never merges on a null CST.
 */
export async function generateCstForOccurrence(
  occ: NormalizedOccurrence,
  targetPath?: string,
  fileCache: Map<string, string | null> = new Map()
): Promise<CstResult> {
  if (!occ.file_path || occ.file_path === "unknown" || occ.start_line <= 0) {
    return { cst_node_type: null, cst_hash: null };
  }

  const ext = path.extname(occ.file_path).toLowerCase();
  if (!JS_TS_EXTENSIONS.has(ext)) {
    return { cst_node_type: null, cst_hash: null };
  }

  const resolvedPath = targetPath
    ? path.resolve(targetPath, occ.file_path)
    : path.resolve(occ.file_path);

  let content = fileCache.get(resolvedPath);
  if (content === undefined) {
    try {
      content = await fs.readFile(resolvedPath, "utf-8");
    } catch {
      content = null;
    }
    fileCache.set(resolvedPath, content);
  }

  if (content === null) {
    return { cst_node_type: null, cst_hash: null };
  }

  return generateTsCst(content, resolvedPath, occ);
}

/**
 * Annotates every occurrence of every normalized issue with `cst_node_type`
 * and `cst_hash`.
 */
export async function attachCstToIssues(
  normalizedOutput: NormalizedDeduplicatedOutput,
  targetPath?: string
): Promise<CstAnnotatedIssue[]> {
  const fileCache = new Map<string, string | null>();
  const annotatedIssues: CstAnnotatedIssue[] = [];

  for (const issue of normalizedOutput.issues) {
    const annotatedOccurrences: CstAnnotatedOccurrence[] = [];
    for (const occ of issue.occurrences) {
      const cst = await generateCstForOccurrence(occ, targetPath, fileCache);
      annotatedOccurrences.push({
        ...occ,
        cst_node_type: cst.cst_node_type,
        cst_hash: cst.cst_hash,
      });
    }

    annotatedIssues.push({
      ...issue,
      occurrences: annotatedOccurrences,
    });
  }

  return annotatedIssues;
}
