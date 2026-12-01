import type { NormalizedLocation } from "../../Normalization/normalize.js";
import {
  computeSourceLineLengths,
  getAstLineLengths,
  type JsAstNode,
} from "./js-parser.js";

export interface AstLocationInput {
  filePath?: string;
  startLine: number | null;
  endLine?: number | null;
  startColumn?: number | null;
  endColumn?: number | null;
}

export interface SelectedAstRegion {
  startLine: number;
  endLine: number;
  startColumn: number;
  endColumn: number;
}

export type NodeSelectionKind =
  | "exact-containing"
  | "overlap-fallback"
  | "program-fallback";

export type NodeSelectionFailureReason =
  | "missing-location"
  | "invalid-location"
  | "empty-program"
  | "location-out-of-bounds";

export interface AstNodeSelectionSuccess {
  ok: true;
  node: JsAstNode;
  nodeType: string;
  selectionKind: NodeSelectionKind;
  enclosingContext: JsAstNode | null;
  enclosingContextType: string | null;
  /** Enclosing AST ancestor chain from `Program` down to the immediate parent of `node`. */
  ancestors: readonly JsAstNode[];
  region: SelectedAstRegion;
}

export interface AstNodeSelectionFailure {
  ok: false;
  node: null;
  reason: NodeSelectionFailureReason;
  error: string;
}

export type AstNodeSelectionResult =
  | AstNodeSelectionSuccess
  | AstNodeSelectionFailure;

export interface MultiLocationSelectionResult {
  filePath: string;
  matchingLocationsCount: number;
  selections: AstNodeSelectionResult[];
  primarySelection: AstNodeSelectionResult | null;
}

const STATEMENT_PREFERRED_TYPES = new Set([
  "ExpressionStatement",
  "ReturnStatement",
  "ThrowStatement",
  "VariableDeclaration",
  "IfStatement",
  "ForStatement",
  "ForInStatement",
  "ForOfStatement",
  "WhileStatement",
  "DoWhileStatement",
  "TryStatement",
  "SwitchStatement",
  "FunctionDeclaration",
  "MethodDefinition",
  "ClassDeclaration",
  "ImportDeclaration",
  "ExportNamedDeclaration",
  "ExportDefaultDeclaration",
  "JSXElement",
]);

const TRIVIAL_OR_CONTAINER_TYPES = new Set([
  "Identifier",
  "Literal",
  "JSXIdentifier",
  "JSXText",
  "PrivateIdentifier",
  "ThisExpression",
  "Super",
  "BlockStatement",
]);

const ENCLOSING_CONTEXT_TYPES = new Set([
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
  "MethodDefinition",
  "ClassDeclaration",
  "ClassExpression",
  "TryStatement",
  "IfStatement",
]);

function isAstNode(value: unknown): value is JsAstNode {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as JsAstNode).type === "string" &&
    typeof (value as JsAstNode).start === "number" &&
    typeof (value as JsAstNode).end === "number"
  );
}

function getChildNodes(node: JsAstNode): JsAstNode[] {
  const children: JsAstNode[] = [];
  for (const [key, val] of Object.entries(node)) {
    if (key === "loc" || key === "range" || key === "type") continue;
    if (isAstNode(val)) {
      children.push(val);
    } else if (Array.isArray(val)) {
      for (const item of val) {
        if (isAstNode(item)) {
          children.push(item);
        }
      }
    }
  }
  return children;
}

interface TargetCoords {
  startLine: number;
  endLine: number;
  startCol0: number;
  endCol0: number;
  hasStartColumn: boolean;
  hasEndColumn: boolean;
}

function validateAndConvertLocation(
  ast: JsAstNode,
  loc: AstLocationInput | null | undefined,
  sourceContent?: string
):
  | { ok: true; coords: TargetCoords }
  | { ok: false; reason: NodeSelectionFailureReason; error: string } {
  if (!loc || loc.startLine === null || loc.startLine === undefined) {
    return {
      ok: false,
      reason: "missing-location",
      error: "Finding does not have a valid startLine coordinate.",
    };
  }

  if (!Number.isInteger(loc.startLine) || loc.startLine <= 0) {
    return {
      ok: false,
      reason: "invalid-location",
      error: "startLine must be a positive integer.",
    };
  }

  const endLine = loc.endLine ?? loc.startLine;
  if (!Number.isInteger(endLine) || endLine < loc.startLine) {
    return {
      ok: false,
      reason: "invalid-location",
      error: "endLine must be a positive integer >= startLine.",
    };
  }

  const startCol1 = loc.startColumn ?? null;
  const endCol1 = loc.endColumn ?? null;

  if (startCol1 !== null && (!Number.isInteger(startCol1) || startCol1 <= 0)) {
    return {
      ok: false,
      reason: "invalid-location",
      error: "startColumn must be a positive integer.",
    };
  }
  if (endCol1 !== null && (!Number.isInteger(endCol1) || endCol1 <= 0)) {
    return {
      ok: false,
      reason: "invalid-location",
      error: "endColumn must be a positive integer.",
    };
  }
  if (
    startCol1 !== null &&
    endCol1 !== null &&
    endLine === loc.startLine &&
    endCol1 < startCol1
  ) {
    return {
      ok: false,
      reason: "invalid-location",
      error: "endColumn cannot precede startColumn on the same line.",
    };
  }

  const body = (ast as { body?: unknown[] }).body;
  if (!Array.isArray(body) || body.length === 0) {
    return {
      ok: false,
      reason: "empty-program",
      error: "Parsed program contains no statements.",
    };
  }

  const lineLengths =
    typeof sourceContent === "string"
      ? computeSourceLineLengths(sourceContent)
      : getAstLineLengths(ast);
  const maxLine = lineLengths ? lineLengths.length : (ast.loc?.end.line ?? 0);

  if (maxLine > 0 && (loc.startLine > maxLine || endLine > maxLine)) {
    return {
      ok: false,
      reason: "location-out-of-bounds",
      error: `Location lines (${loc.startLine}..${endLine}) exceed source line count ${maxLine}.`,
    };
  }

  if (lineLengths) {
    const startLineLen = lineLengths[loc.startLine - 1];
    const endLineLen = lineLengths[endLine - 1];

    if (startCol1 !== null) {
      const maxStartCol = startLineLen > 0 ? startLineLen : 1;
      if (startCol1 > maxStartCol) {
        return {
          ok: false,
          reason: "location-out-of-bounds",
          error: `startColumn ${startCol1} exceeds line ${loc.startLine} length (${startLineLen}).`,
        };
      }
    }

    if (endCol1 !== null) {
      // SARIF 2.1.0 endColumn is 1-based exclusive (so lineLength + 1 is the end-of-line boundary).
      const maxExclusiveEndCol = endLineLen + 1;
      if (endCol1 > maxExclusiveEndCol) {
        return {
          ok: false,
          reason: "location-out-of-bounds",
          error: `endColumn ${endCol1} exceeds line ${endLine} exclusive boundary (${maxExclusiveEndCol}).`,
        };
      }
    }
  } else if (ast.loc?.end) {
    // Fallback when lineLengths unavailable: validate against AST Program end column on final line.
    if (
      loc.startLine === ast.loc.end.line &&
      startCol1 !== null &&
      startCol1 - 1 >= ast.loc.end.column &&
      ast.loc.end.column > 0
    ) {
      return {
        ok: false,
        reason: "location-out-of-bounds",
        error: `startColumn ${startCol1} exceeds final line end column.`,
      };
    }
    if (
      endLine === ast.loc.end.line &&
      endCol1 !== null &&
      endCol1 - 1 > ast.loc.end.column
    ) {
      return {
        ok: false,
        reason: "location-out-of-bounds",
        error: `endColumn ${endCol1} exceeds final line exclusive end column.`,
      };
    }
  }

  return {
    ok: true,
    coords: {
      startLine: loc.startLine,
      endLine,
      startCol0: startCol1 !== null ? startCol1 - 1 : 0,
      endCol0: endCol1 !== null ? endCol1 - 1 : Number.MAX_SAFE_INTEGER,
      hasStartColumn: startCol1 !== null,
      hasEndColumn: endCol1 !== null,
    },
  };
}

function comparePos(lineA: number, colA: number, lineB: number, colB: number): number {
  if (lineA !== lineB) return lineA - lineB;
  return colA - colB;
}

function nodeContainsTarget(node: JsAstNode, target: TargetCoords): boolean {
  if (!node.loc) return false;

  // Line-only location (no startColumn or endColumn): match nodes covering the target lines.
  if (!target.hasStartColumn && !target.hasEndColumn) {
    return (
      node.loc.start.line <= target.startLine &&
      node.loc.end.line >= target.endLine
    );
  }

  // Start-point-only location (startColumn provided, endColumn omitted): check point containment.
  if (target.hasStartColumn && !target.hasEndColumn) {
    const startsBefore =
      comparePos(
        node.loc.start.line,
        node.loc.start.column,
        target.startLine,
        target.startCol0
      ) <= 0;
    const endsAfterStartPoint =
      comparePos(
        node.loc.end.line,
        node.loc.end.column,
        target.startLine,
        target.startCol0
      ) > 0;
    return startsBefore && endsAfterStartPoint && node.loc.end.line >= target.endLine;
  }

  const startsBefore =
    comparePos(
      node.loc.start.line,
      node.loc.start.column,
      target.startLine,
      target.startCol0
    ) <= 0;
  const endsAfter =
    comparePos(
      node.loc.end.line,
      node.loc.end.column,
      target.endLine,
      target.endCol0
    ) >= 0;

  return startsBefore && endsAfter;
}

function nodeOverlapsTarget(node: JsAstNode, target: TargetCoords): boolean {
  if (!node.loc) return false;
  if (!target.hasStartColumn && !target.hasEndColumn) {
    return (
      node.loc.start.line <= target.endLine &&
      node.loc.end.line >= target.startLine
    );
  }

  const endsBeforeTargetStarts =
    comparePos(
      node.loc.end.line,
      node.loc.end.column,
      target.startLine,
      target.startCol0
    ) <= 0;
  const effectiveEndCol0 = target.hasEndColumn
    ? target.endCol0
    : target.startCol0 + 1;
  const startsAfterTargetEnds =
    comparePos(
      node.loc.start.line,
      node.loc.start.column,
      target.endLine,
      effectiveEndCol0
    ) >= 0;
  return !endsBeforeTargetStarts && !startsAfterTargetEnds;
}

interface CandidateEntry {
  node: JsAstNode;
  depth: number;
  ancestors: JsAstNode[];
}

function collectNodeCandidates(
  root: JsAstNode,
  target: TargetCoords
): {
  containing: CandidateEntry[];
  overlapping: CandidateEntry[];
} {
  const containing: CandidateEntry[] = [];
  const overlapping: CandidateEntry[] = [];

  function visit(node: JsAstNode, depth: number, ancestors: JsAstNode[]): void {
    if (node.type !== "Program") {
      if (nodeContainsTarget(node, target)) {
        containing.push({ node, depth, ancestors });
      } else if (nodeOverlapsTarget(node, target)) {
        overlapping.push({ node, depth, ancestors });
      }
    }

    const nextAncestors = [...ancestors, node];
    for (const child of getChildNodes(node)) {
      visit(child, depth + 1, nextAncestors);
    }
  }

  visit(root, 0, []);
  return { containing, overlapping };
}

function findEnclosingContext(ancestors: JsAstNode[]): JsAstNode | null {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    if (ENCLOSING_CONTEXT_TYPES.has(ancestors[i].type)) {
      return ancestors[i];
    }
  }
  return null;
}

function isCalleeMemberOfParentCall(entry: CandidateEntry): boolean {
  if (entry.node.type !== "MemberExpression") return false;
  const parent = entry.ancestors[entry.ancestors.length - 1];
  if (!parent) return false;
  return (
    (parent.type === "CallExpression" || parent.type === "NewExpression") &&
    (parent as { callee?: unknown }).callee === entry.node
  );
}

function pickBestCandidate(
  entries: CandidateEntry[],
  target: TargetCoords
): CandidateEntry | null {
  if (entries.length === 0) return null;

  // For line-only locations (no columns), prefer statement-level nodes on that line
  // rather than collapsing onto an inner sub-expression (e.g. a string literal or MemberExpression).
  if (!target.hasStartColumn && !target.hasEndColumn) {
    const statements = entries.filter((e) =>
      STATEMENT_PREFERRED_TYPES.has(e.node.type)
    );
    if (statements.length > 0) {
      return [...statements].sort((a, b) => {
        const spanA = a.node.end - a.node.start;
        const spanB = b.node.end - b.node.start;
        if (spanA !== spanB) return spanA - spanB;
        return b.depth - a.depth;
      })[0];
    }
  }

  const meaningful = entries.filter(
    (e) =>
      !TRIVIAL_OR_CONTAINER_TYPES.has(e.node.type) &&
      !isCalleeMemberOfParentCall(e)
  );
  const nonTrivial = entries.filter(
    (e) => !TRIVIAL_OR_CONTAINER_TYPES.has(e.node.type)
  );
  const pool =
    meaningful.length > 0
      ? meaningful
      : nonTrivial.length > 0
        ? nonTrivial
        : entries;

  const sorted = [...pool].sort((a, b) => {
    const spanA = a.node.end - a.node.start;
    const spanB = b.node.end - b.node.start;
    if (spanA !== spanB) return spanA - spanB;
    // Prefer deeper node when spans are identical (e.g. CallExpression inside ExpressionStatement)
    return b.depth - a.depth;
  });

  return sorted[0];
}

function toSelectionRegion(node: JsAstNode): SelectedAstRegion {
  return {
    startLine: node.loc?.start.line ?? 1,
    endLine: node.loc?.end.line ?? 1,
    startColumn: (node.loc?.start.column ?? 0) + 1,
    endColumn: (node.loc?.end.column ?? 0) + 1,
  };
}

/**
 * Selects the smallest meaningful AST node intersecting or containing a SARIF finding location.
 * Avoids selecting `Program` unless no non-Program AST node matches the target coordinates.
 */
export function selectAstNodeForLocation(
  ast: JsAstNode,
  location: AstLocationInput | null | undefined,
  sourceContent?: string
): AstNodeSelectionResult {
  const validated = validateAndConvertLocation(ast, location, sourceContent);
  if (!validated.ok) {
    return {
      ok: false,
      node: null,
      reason: validated.reason,
      error: validated.error,
    };
  }

  const { containing, overlapping } = collectNodeCandidates(ast, validated.coords);

  const exactMatch = pickBestCandidate(containing, validated.coords);
  if (exactMatch) {
    const enclosingContext = findEnclosingContext(exactMatch.ancestors);
    return {
      ok: true,
      node: exactMatch.node,
      nodeType: exactMatch.node.type,
      selectionKind: "exact-containing",
      enclosingContext,
      enclosingContextType: enclosingContext?.type ?? null,
      ancestors: exactMatch.ancestors,
      region: toSelectionRegion(exactMatch.node),
    };
  }

  const overlapMatch = pickBestCandidate(overlapping, validated.coords);
  if (overlapMatch) {
    const enclosingContext = findEnclosingContext(overlapMatch.ancestors);
    return {
      ok: true,
      node: overlapMatch.node,
      nodeType: overlapMatch.node.type,
      selectionKind: "overlap-fallback",
      enclosingContext,
      enclosingContextType: enclosingContext?.type ?? null,
      ancestors: overlapMatch.ancestors,
      region: toSelectionRegion(overlapMatch.node),
    };
  }

  return {
    ok: true,
    node: ast,
    nodeType: ast.type,
    selectionKind: "program-fallback",
    enclosingContext: null,
    enclosingContextType: null,
    ancestors: [],
    region: toSelectionRegion(ast),
  };
}

/**
 * Selects AST nodes for all finding locations belonging strictly to `targetFilePath`,
 * preventing unrelated locations from other files from mixing into this file's AST selection.
 */
export function selectAstNodesForLocations(
  ast: JsAstNode,
  targetFilePath: string,
  locations: readonly (NormalizedLocation | AstLocationInput)[],
  sourceContent?: string
): MultiLocationSelectionResult {
  const matching = locations.filter(
    (loc) => !loc.filePath || loc.filePath === targetFilePath
  );
  const selections = matching.map((loc) =>
    selectAstNodeForLocation(ast, loc, sourceContent)
  );
  const primarySelection =
    selections.find((s) => s.ok) ?? selections[0] ?? null;

  return {
    filePath: targetFilePath,
    matchingLocationsCount: matching.length,
    selections,
    primarySelection,
  };
}
