import {
  canonicalSerialize,
  type CanonicalJsonValue,
} from "../canonicalize.js";
import { normalizeAstNode } from "./ast-normalizer.js";
import type { JsAstNode } from "./js-parser.js";
import type { AstNodeSelectionSuccess } from "./node-selector.js";

export interface StructuralOccurrenceContext {
  /** Nearest meaningful enclosing binding/statement structural anchor (never source offsets). */
  anchor: CanonicalJsonValue;
  /** Zero-based deterministic AST-order index among identical `(ast, anchor)` structures in scope. */
  scopedOrdinal: number;
}

const SCOPE_BOUNDARY_TYPES = new Set([
  "Program",
  "FunctionDeclaration",
  "FunctionExpression",
  "ArrowFunctionExpression",
  "MethodDefinition",
  "ClassDeclaration",
  "ClassExpression",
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

function getChildAstNodes(node: JsAstNode): JsAstNode[] {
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

function resolveBranchLabel(
  parent: JsAstNode,
  childOnPath: JsAstNode
): "test" | "consequent" | "alternate" | "unknown" {
  if (parent.test === childOnPath) return "test";
  if (parent.consequent === childOnPath) return "consequent";
  if (parent.alternate === childOnPath) return "alternate";
  return "unknown";
}

function anchorFromNode(
  candidate: JsAstNode,
  childOnPath: JsAstNode | null
): CanonicalJsonValue | null {
  switch (candidate.type) {
    case "VariableDeclarator":
      return {
        type: "VariableDeclarator",
        target: isAstNode(candidate.id)
          ? normalizeAstNode(candidate.id)
          : null,
      };

    case "VariableDeclaration": {
      const decls = Array.isArray(candidate.declarations)
        ? candidate.declarations.filter(isAstNode)
        : [];
      return {
        type: "VariableDeclaration",
        kind: typeof candidate.kind === "string" ? candidate.kind : "var",
        targets: decls.map((d) =>
          isAstNode(d.id) ? normalizeAstNode(d.id) : null
        ),
      };
    }

    case "AssignmentExpression":
      return {
        type: "AssignmentExpression",
        operator:
          typeof candidate.operator === "string" ? candidate.operator : "=",
        target: isAstNode(candidate.left)
          ? normalizeAstNode(candidate.left)
          : null,
      };

    case "Property":
      return {
        type: "Property",
        kind: typeof candidate.kind === "string" ? candidate.kind : "init",
        computed: Boolean(candidate.computed),
        key: isAstNode(candidate.key)
          ? normalizeAstNode(candidate.key)
          : null,
      };

    case "ReturnStatement":
    case "ThrowStatement":
      return {
        type: candidate.type,
        argument: isAstNode(candidate.argument)
          ? normalizeAstNode(candidate.argument)
          : null,
      };

    case "ConditionalExpression":
    case "IfStatement":
      return {
        type: candidate.type,
        branch: childOnPath
          ? resolveBranchLabel(candidate, childOnPath)
          : "self",
        test: isAstNode(candidate.test)
          ? normalizeAstNode(candidate.test)
          : null,
      };

    case "ExpressionStatement":
      return {
        type: "ExpressionStatement",
        expression: isAstNode(candidate.expression)
          ? normalizeAstNode(candidate.expression)
          : null,
      };

    default:
      return null;
  }
}

/**
 * Derives the nearest meaningful enclosing statement or binding anchor for `node`
 * within its enclosing function/class/program scope (never hashes source coordinates).
 */
export function deriveStructuralAnchor(
  node: JsAstNode,
  ancestors: readonly JsAstNode[]
): CanonicalJsonValue {
  let childOnPath: JsAstNode = node;

  for (let i = ancestors.length - 1; i >= 0; i--) {
    const ancestor = ancestors[i];
    if (SCOPE_BOUNDARY_TYPES.has(ancestor.type)) {
      break;
    }

    const derived = anchorFromNode(ancestor, childOnPath);
    if (derived !== null) {
      return derived;
    }
    childOnPath = ancestor;
  }

  const selfAnchor = anchorFromNode(node, null);
  if (selfAnchor !== null) {
    return selfAnchor;
  }

  return { type: node.type };
}

function isSameNodeInstance(a: JsAstNode, b: JsAstNode): boolean {
  return a === b || (a.start === b.start && a.end === b.end && a.type === b.type);
}

function countScopedMatches(
  scopeRoot: JsAstNode,
  selectedNode: JsAstNode,
  selectedAstCanonical: string,
  selectedAnchorCanonical: string
): { ordinal: number; totalMatches: number } {
  let totalMatches = 0;
  let ordinal = 0;
  let foundSelected = false;

  function visit(current: JsAstNode, localAncestors: JsAstNode[]): void {
    // Do not descend into nested functions/classes below the current scope root
    if (current !== scopeRoot && SCOPE_BOUNDARY_TYPES.has(current.type)) {
      return;
    }

    if (current.type === selectedNode.type) {
      const candAstCanonical = canonicalSerialize(normalizeAstNode(current));
      if (candAstCanonical === selectedAstCanonical) {
        const candAnchorCanonical = canonicalSerialize(
          deriveStructuralAnchor(current, localAncestors)
        );
        if (candAnchorCanonical === selectedAnchorCanonical) {
          if (isSameNodeInstance(current, selectedNode)) {
            ordinal = totalMatches;
            foundSelected = true;
          }
          totalMatches++;
        }
      }
    }

    const nextAncestors = [...localAncestors, current];
    for (const child of getChildAstNodes(current)) {
      visit(child, nextAncestors);
    }
  }

  visit(scopeRoot, []);
  return {
    ordinal: foundSelected ? ordinal : 0,
    totalMatches,
  };
}

/**
 * Builds deterministic structural occurrence context for Semgrep `issueFingerprint`:
 * combines the nearest structural binding/statement anchor with a scoped zero-based AST ordinal
 * so separate identical structures inside the same function (e.g. two bare `eval(input)` calls)
 * remain distinct without hashing line or column numbers.
 */
export function buildStructuralOccurrenceContext(
  programAst: JsAstNode,
  selection: AstNodeSelectionSuccess,
  normalizedSelectedAst?: CanonicalJsonValue
): StructuralOccurrenceContext {
  const anchor = deriveStructuralAnchor(selection.node, selection.ancestors);
  const scopeRoot = selection.enclosingContext ?? programAst;

  const selectedAstCanonical = canonicalSerialize(
    normalizedSelectedAst ?? normalizeAstNode(selection.node)
  );
  const selectedAnchorCanonical = canonicalSerialize(anchor);

  const { ordinal, totalMatches } = countScopedMatches(
    scopeRoot,
    selection.node,
    selectedAstCanonical,
    selectedAnchorCanonical
  );

  // Always include scopedOrdinal (`0`, `1`, ...) so adding a new identical sibling *after* an
  // existing finding never alters the existing finding's issueFingerprint.
  return {
    anchor,
    scopedOrdinal: ordinal,
  };
}
