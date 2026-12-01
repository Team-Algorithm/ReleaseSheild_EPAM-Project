import type { JsParseResult } from "./js-parser.js";
import type { LoadedJavaScriptSource } from "./source-loader.js";

export interface AstCacheEntry {
  realPath: string;
  contentHash: string;
  parseResult: JsParseResult;
}

export interface AstCacheStats {
  hits: number;
  misses: number;
  invalidations: number;
  entries: number;
  maxEntries: number;
}

export interface AstCacheLookupResult {
  parseResult: JsParseResult;
  cacheHit: boolean;
}

/**
 * Scan-scoped AST cache keyed by canonical file path (`realPath`) and invalidated
 * automatically whenever the file's SHA-256 `contentHash` changes.
 * Instantiated per scan so stale entries never leak across separate scans.
 */
export class ScanAstCache {
  private readonly store = new Map<string, AstCacheEntry>();
  private readonly maxEntries: number;
  private hits = 0;
  private misses = 0;
  private invalidations = 0;

  constructor(maxEntries = 500) {
    this.maxEntries = maxEntries > 0 ? maxEntries : 500;
  }

  getOrParse(
    source: LoadedJavaScriptSource,
    parseFn: (loaded: LoadedJavaScriptSource) => JsParseResult
  ): AstCacheLookupResult {
    const existing = this.store.get(source.realPath);
    if (existing) {
      if (existing.contentHash === source.contentHash) {
        this.hits++;
        return {
          parseResult: existing.parseResult,
          cacheHit: true,
        };
      }
      this.invalidations++;
      this.store.delete(source.realPath);
    }

    this.misses++;
    const parseResult = parseFn(source);

    if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }

    this.store.set(source.realPath, {
      realPath: source.realPath,
      contentHash: source.contentHash,
      parseResult,
    });

    return {
      parseResult,
      cacheHit: false,
    };
  }

  getStats(): AstCacheStats {
    return {
      hits: this.hits,
      misses: this.misses,
      invalidations: this.invalidations,
      entries: this.store.size,
      maxEntries: this.maxEntries,
    };
  }

  clear(): void {
    this.store.clear();
  }
}
