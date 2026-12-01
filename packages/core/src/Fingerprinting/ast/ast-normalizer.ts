import type { CanonicalJsonValue } from "../canonicalize.js";
import type { JsAstNode } from "./js-parser.js";

/**
 * Transient/formatting/position properties excluded from normalized AST nodes.
 * - `start`, `end`, `loc`, `range`: character offsets and line/column coordinates
 * - `raw`: literal formatting variants (`'a'` vs `"a"`, `1_000` vs `1000`)
 * - `comments`, `leadingComments`, `trailingComments`, `innerComments`, `extra`, `tokens`, `parent`: parser/trivia metadata
 */
export const AST_EXCLUDED_FIELDS = new Set([
  "start",
  "end",
  "loc",
  "range",
  "raw",
  "comments",
  "leadingComments",
  "trailingComments",
  "innerComments",
  "extra",
  "tokens",
  "parent",
  "sourceType",
]);

function isAstNodeLike(value: unknown): value is JsAstNode {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as JsAstNode).type === "string"
  );
}

function normalizeLiteralNode(
  node: JsAstNode
): { [key: string]: CanonicalJsonValue } {
  const regexInfo = node.regex as
    | { pattern?: unknown; flags?: unknown }
    | undefined;
  if (regexInfo && typeof regexInfo.pattern === "string") {
    return {
      type: "Literal",
      kind: "regexp",
      pattern: regexInfo.pattern,
      flags: typeof regexInfo.flags === "string" ? regexInfo.flags : "",
    };
  }

  if (typeof node.bigint === "string" || typeof node.value === "bigint") {
    return {
      type: "Literal",
      kind: "bigint",
      value: String(node.bigint ?? node.value),
    };
  }

  const val = node.value;
  if (val === null) {
    return {
      type: "Literal",
      kind: "null",
      value: null,
    };
  }

  if (
    typeof val === "string" ||
    typeof val === "number" ||
    typeof val === "boolean"
  ) {
    return {
      type: "Literal",
      kind: typeof val,
      value: val,
    };
  }

  return {
    type: "Literal",
    kind: "unknown",
    value: null,
  };
}

function normalizeTemplateElement(
  node: JsAstNode
): { [key: string]: CanonicalJsonValue } {
  const val = node.value as { cooked?: unknown; raw?: unknown } | undefined;
  const cooked =
    typeof val?.cooked === "string"
      ? val.cooked
      : typeof val?.raw === "string"
        ? val.raw
        : null;
  return {
    type: "TemplateElement",
    tail: Boolean(node.tail),
    value: cooked,
  };
}

function normalizeAstValue(
  value: unknown,
  seen: WeakSet<object>
): CanonicalJsonValue {
  if (value === null || value === undefined) {
    return null;
  }

  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }

  if (typeof value === "bigint") {
    return value.toString();
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError("Circular AST array reference encountered.");
    }
    seen.add(value);
    const items = value.map((item) => normalizeAstValue(item, seen));
    seen.delete(value);
    return items;
  }

  if (!isAstNodeLike(value)) {
    // Plain non-AST metadata record inside an AST node (if any)
    if (typeof value === "object") {
      if (seen.has(value)) {
        throw new TypeError("Circular object reference encountered.");
      }
      seen.add(value);
      const out: Record<string, CanonicalJsonValue> = {};
      for (const key of Object.keys(value).sort()) {
        if (AST_EXCLUDED_FIELDS.has(key)) continue;
        const propVal = (value as Record<string, unknown>)[key];
        if (propVal === undefined) continue;
        out[key] = normalizeAstValue(propVal, seen);
      }
      seen.delete(value);
      return out;
    }
    return null;
  }

  if (seen.has(value)) {
    throw new TypeError("Circular AST node reference encountered.");
  }

  if (value.type === "Literal") {
    return normalizeLiteralNode(value);
  }

  if (value.type === "TemplateElement") {
    return normalizeTemplateElement(value);
  }

  seen.add(value);
  const normalized: Record<string, CanonicalJsonValue> = {
    type: value.type,
  };

  for (const key of Object.keys(value).sort()) {
    if (key === "type" || AST_EXCLUDED_FIELDS.has(key)) {
      continue;
    }
    const propVal = value[key];
    if (propVal === undefined) {
      continue;
    }
    normalized[key] = normalizeAstValue(propVal, seen);
  }

  seen.delete(value);
  return normalized;
}

/**
 * Deterministically normalizes an Acorn/JSX AST node into a JSON-serializable canonical structure
 * without mutating the original AST.
 *
 * Retained: node types, operators, call arguments, member/property access, control-flow structure,
 * case-preserved identifiers, and meaningful literals.
 * Excluded: source positions (`start`, `end`, `loc`, `range`), `raw` formatting representations,
 * comments, and parser trivia.
 */
export function normalizeAstNode(node: JsAstNode): CanonicalJsonValue {
  if (!isAstNodeLike(node)) {
    throw new TypeError("Expected a valid AST node with a string type.");
  }
  return normalizeAstValue(node, new WeakSet<object>());
}

/**
 * Extracts a compact, deterministic structural summary of an enclosing context node
 * (function/method signature, class header, try/catch presence, or `if` condition)
 * without hashing unrelated sibling statements or the entire Program.
 */
export function buildEnclosingContextDescriptor(
  enclosingContext: JsAstNode | null
): CanonicalJsonValue {
  if (!enclosingContext) {
    return null;
  }

  const seen = new WeakSet<object>();

  switch (enclosingContext.type) {
    case "FunctionDeclaration":
    case "FunctionExpression":
    case "ArrowFunctionExpression":
      return {
        type: enclosingContext.type,
        id: enclosingContext.id
          ? normalizeAstValue(enclosingContext.id, seen)
          : null,
        params: Array.isArray(enclosingContext.params)
          ? normalizeAstValue(enclosingContext.params, seen)
          : [],
        async: Boolean(enclosingContext.async),
        generator: Boolean(enclosingContext.generator),
      };

    case "MethodDefinition": {
      const fnNode = isAstNodeLike(enclosingContext.value)
        ? enclosingContext.value
        : null;
      return {
        type: "MethodDefinition",
        kind:
          typeof enclosingContext.kind === "string"
            ? enclosingContext.kind
            : "method",
        static: Boolean(enclosingContext.static),
        computed: Boolean(enclosingContext.computed),
        key: enclosingContext.key
          ? normalizeAstValue(enclosingContext.key, seen)
          : null,
        params:
          fnNode && Array.isArray(fnNode.params)
            ? normalizeAstValue(fnNode.params, seen)
            : [],
      };
    }

    case "ClassDeclaration":
    case "ClassExpression":
      return {
        type: enclosingContext.type,
        id: enclosingContext.id
          ? normalizeAstValue(enclosingContext.id, seen)
          : null,
        superClass: enclosingContext.superClass
          ? normalizeAstValue(enclosingContext.superClass, seen)
          : null,
      };

    case "TryStatement":
      return {
        type: "TryStatement",
        hasHandler: Boolean(enclosingContext.handler),
        hasFinalizer: Boolean(enclosingContext.finalizer),
      };

    case "IfStatement":
      return {
        type: "IfStatement",
        test: enclosingContext.test
          ? normalizeAstValue(enclosingContext.test, seen)
          : null,
      };

    default:
      return {
        type: enclosingContext.type,
      };
  }
}
