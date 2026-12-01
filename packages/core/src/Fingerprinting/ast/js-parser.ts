import { Parser, type Options as AcornOptions, type Program } from "acorn";
import jsx from "acorn-jsx";

export type JsSourceType = "module" | "script";

export interface JsParseOptions {
  /** Whether to enable JSX syntax parsing (e.g. for `.jsx` files). */
  isJsx?: boolean;
  /** Preferred source mode: `"module"`, `"script"`, or `"auto"` (try module, then script). */
  preferredSourceType?: JsSourceType | "auto";
}

export interface JsAstNode {
  type: string;
  start: number;
  end: number;
  loc?: {
    start: { line: number; column: number };
    end: { line: number; column: number };
  };
  range?: [number, number];
  [key: string]: unknown;
}

export interface JsParseSuccess {
  ok: true;
  ast: Program & JsAstNode;
  sourceType: JsSourceType;
  isJsx: boolean;
  tokenCount: number;
  commentCount: number;
}

export interface JsParseFailure {
  ok: false;
  reason: "syntax-error" | "parser-error";
  /** Safe structural error message without raw source code excerpts. */
  error: string;
  line: number | null;
  column: number | null;
}

export type JsParseResult = JsParseSuccess | JsParseFailure;

const JsxParser = Parser.extend(jsx());
const astLineLengthsMap = new WeakMap<object, readonly number[]>();

/** Computes UTF-16 character length of each source line using ECMAScript line terminators. */
export function computeSourceLineLengths(source: string): number[] {
  return source.split(/\r\n|[\r\n\u2028\u2029]/).map((line) => line.length);
}

/** Returns recorded source line lengths for a parsed AST, if available. */
export function getAstLineLengths(ast: object): readonly number[] | undefined {
  return astLineLengthsMap.get(ast);
}

interface AcornSyntaxError extends SyntaxError {
  loc?: { line: number; column: number };
}

function buildSafeParseError(
  err: unknown,
  fallbackReason: "syntax-error" | "parser-error"
): JsParseFailure {
  if (err && typeof err === "object") {
    const syntaxErr = err as AcornSyntaxError;
    const line =
      typeof syntaxErr.loc?.line === "number" ? syntaxErr.loc.line : null;
    const column =
      typeof syntaxErr.loc?.column === "number" ? syntaxErr.loc.column : null;

    if (syntaxErr instanceof SyntaxError || line !== null) {
      const locationSuffix =
        line !== null
          ? ` at line ${line}${column !== null ? `, column ${column}` : ""}`
          : "";
      return {
        ok: false,
        reason: "syntax-error",
        error: `JavaScript syntax error${locationSuffix}.`,
        line,
        column,
      };
    }
  }

  return {
    ok: false,
    reason: fallbackReason,
    error: "JavaScript parser failed to parse source.",
    line: null,
    column: null,
  };
}

function tryParseWithMode(
  source: string,
  sourceType: JsSourceType,
  isJsx: boolean
): JsParseResult {
  let tokenCount = 0;
  let commentCount = 0;

  const options: AcornOptions = {
    ecmaVersion: "latest",
    sourceType,
    locations: true,
    ranges: true,
    allowHashBang: true,
    allowReturnOutsideFunction: sourceType === "script",
    onToken: () => {
      tokenCount++;
    },
    onComment: () => {
      commentCount++;
    },
  };

  try {
    const parserClass = isJsx ? JsxParser : Parser;
    const ast = parserClass.parse(source, options) as unknown as Program &
      JsAstNode;
    astLineLengthsMap.set(ast, computeSourceLineLengths(source));
    return {
      ok: true,
      ast,
      sourceType,
      isJsx,
      tokenCount,
      commentCount,
    };
  } catch (err) {
    return buildSafeParseError(err, "syntax-error");
  }
}

/**
 * Parses JavaScript or JSX source text into a real Acorn ESTree AST with positions and ranges.
 * Never executes source code and never throws on syntax errors; returns explicit failure diagnostics.
 */
export function parseJavaScriptAst(
  source: string,
  options: JsParseOptions = {}
): JsParseResult {
  if (typeof source !== "string") {
    return {
      ok: false,
      reason: "parser-error",
      error: "Source input must be a string.",
      line: null,
      column: null,
    };
  }

  const isJsx = Boolean(options.isJsx);
  const mode = options.preferredSourceType ?? "auto";

  if (mode === "module") {
    return tryParseWithMode(source, "module", isJsx);
  }

  if (mode === "script") {
    return tryParseWithMode(source, "script", isJsx);
  }

  // Auto mode: attempt ES module parsing first, then fall back to CommonJS/script mode.
  const moduleAttempt = tryParseWithMode(source, "module", isJsx);
  if (moduleAttempt.ok) {
    return moduleAttempt;
  }

  const scriptAttempt = tryParseWithMode(source, "script", isJsx);
  if (scriptAttempt.ok) {
    return scriptAttempt;
  }

  return moduleAttempt;
}
