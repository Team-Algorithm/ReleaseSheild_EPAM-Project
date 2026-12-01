import type { NormalizedLocation } from "../../Normalization/normalize.js";
import { ScanAstCache } from "./ast-cache.js";
import {
  parseJavaScriptAst,
  type JsParseFailure,
  type JsParseResult,
  type JsParseSuccess,
  type JsSourceType,
} from "./js-parser.js";
import {
  selectAstNodeForLocation,
  selectAstNodesForLocations,
  type AstLocationInput,
  type AstNodeSelectionResult,
  type MultiLocationSelectionResult,
} from "./node-selector.js";
import {
  loadJavaScriptSource,
  type LoadedJavaScriptSource,
  type SourceLoadFailure,
  type SourceLoadResult,
} from "./source-loader.js";

export * from "./source-loader.js";
export * from "./js-parser.js";
export * from "./node-selector.js";
export * from "./ast-cache.js";
export * from "./ast-normalizer.js";
export * from "./occurrence-context.js";

export interface AstAnalysisInput {
  repoRoot: string;
  filePath: string;
  locations?: readonly (NormalizedLocation | AstLocationInput)[];
  primaryLocation?: AstLocationInput | null;
  cache?: ScanAstCache;
  maxFileBytes?: number;
}

export interface AstDiagnostics {
  language: "javascript" | null;
  sourceType: JsSourceType | null;
  isJsx: boolean;
  cacheHit: boolean;
  tokenCount: number | null;
  commentCount: number | null;
  selectedNodeType: string | null;
  enclosingContextType: string | null;
  failureReason: string | null;
}

export interface AstAnalysisSuccess {
  ok: true;
  source: LoadedJavaScriptSource;
  parse: JsParseSuccess;
  selection: AstNodeSelectionResult | null;
  multiSelection: MultiLocationSelectionResult | null;
  diagnostics: AstDiagnostics;
}

export interface AstAnalysisFailure {
  ok: false;
  source: SourceLoadResult;
  parse: JsParseFailure | null;
  selection: null;
  multiSelection: null;
  diagnostics: AstDiagnostics;
}

export type AstAnalysisResult = AstAnalysisSuccess | AstAnalysisFailure;

/**
 * Runs the safe JavaScript/JSX AST analysis foundation pipeline for a finding:
 * 1. Contained source file retrieval (`loadJavaScriptSource`)
 * 2. Scan-scoped content-hashed AST caching (`ScanAstCache`) + Acorn/JSX parsing (`parseJavaScriptAst`)
 * 3. Location-aware AST node selection (`selectAstNodeForLocation` / `selectAstNodesForLocations`)
 */
export function analyzeJavaScriptSource(
  input: AstAnalysisInput
): AstAnalysisResult {
  const source = loadJavaScriptSource(input.repoRoot, input.filePath, {
    maxFileBytes: input.maxFileBytes,
  });

  if (!source.ok) {
    const loadFailure = source as SourceLoadFailure;
    return {
      ok: false,
      source: loadFailure,
      parse: null,
      selection: null,
      multiSelection: null,
      diagnostics: {
        language: null,
        sourceType: null,
        isJsx: false,
        cacheHit: false,
        tokenCount: null,
        commentCount: null,
        selectedNodeType: null,
        enclosingContextType: null,
        failureReason: loadFailure.reason,
      },
    };
  }

  const parseFn = (loaded: LoadedJavaScriptSource): JsParseResult =>
    parseJavaScriptAst(loaded.content, {
      isJsx: loaded.isJsx,
      preferredSourceType: loaded.preferredSourceType,
    });

  const { parseResult, cacheHit } = input.cache
    ? input.cache.getOrParse(source, parseFn)
    : { parseResult: parseFn(source), cacheHit: false };

  if (!parseResult.ok) {
    return {
      ok: false,
      source,
      parse: parseResult,
      selection: null,
      multiSelection: null,
      diagnostics: {
        language: source.language,
        sourceType: null,
        isJsx: source.isJsx,
        cacheHit,
        tokenCount: null,
        commentCount: null,
        selectedNodeType: null,
        enclosingContextType: null,
        failureReason: parseResult.reason,
      },
    };
  }

  let multiSelection: MultiLocationSelectionResult | null = null;
  let selection: AstNodeSelectionResult | null = null;

  if (input.locations && input.locations.length > 0) {
    multiSelection = selectAstNodesForLocations(
      parseResult.ast,
      source.filePath,
      input.locations,
      source.content
    );
    selection = multiSelection.primarySelection;
  } else if (input.primaryLocation !== undefined) {
    selection = selectAstNodeForLocation(
      parseResult.ast,
      input.primaryLocation,
      source.content
    );
  }

  return {
    ok: true,
    source,
    parse: parseResult,
    selection,
    multiSelection,
    diagnostics: {
      language: source.language,
      sourceType: parseResult.sourceType,
      isJsx: parseResult.isJsx,
      cacheHit,
      tokenCount: parseResult.tokenCount,
      commentCount: parseResult.commentCount,
      selectedNodeType: selection?.ok ? selection.nodeType : null,
      enclosingContextType: selection?.ok ? selection.enclosingContextType : null,
      failureReason: selection && !selection.ok ? selection.reason : null,
    },
  };
}
