import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { Tokenizer } from "@huggingface/tokenizers";
import * as ort from "onnxruntime-node";
import type { GuardConfig, Action } from "./config.js";
import { decodeObfuscated, readJsonFile, softmax2, sigmoid, truncateSnippet, sha256, modelDir } from "./utils.js";

export type RiskLevel = "low" | "medium" | "high";

export interface ChunkScore {
  index: number;
  start: number;
  end: number;
  tier1?: number;
  tier2?: number;
  level: RiskLevel;
  escalated: boolean;
  tier: "22m" | "86m";
  score: number;
}

export interface ScanResult {
  level: RiskLevel;
  tier: "22m" | "86m";
  score: number;
  action: Action;
  chunks: ChunkScore[];
  chunkCount: number;
  truncated: boolean;
  decoded: boolean;
  decodedParts: number;
  tier2Loaded: boolean;
  latencyMs: number;
  modelError?: string;
}

interface LoadedModel {
  name: string;
  dir: string;
  session: ort.InferenceSession;
  tokenizer: Tokenizer;
  inputs: readonly string[];
  clsId: number;
  sepId: number;
  padId: number;
  loadMs: number;
}

function makeTokenizer(dir: string): Tokenizer {
  const tj = readJsonFile(join(dir, "tokenizer.json"));
  const tc = readJsonFile(join(dir, "tokenizer_config.json")) || {};
  if (!tj) throw new Error("missing tokenizer.json in " + dir);
  return new Tokenizer(tj, tc);
}

function specialId(tok: Tokenizer, tc: any, key: string, fallback: number): number {
  const token = tc && typeof tc[key] === "string" ? tc[key] : undefined;
  if (token) {
    const id = tok.token_to_id(token);
    if (typeof id === "number") return id;
  }
  return fallback;
}

async function loadSession(dir: string, file: string, cfg: GuardConfig): Promise<ort.InferenceSession> {
  const path = join(dir, file);
  if (!existsSync(path)) throw new Error("missing model file " + path);
  const sessionOptions: ort.InferenceSession.SessionOptions = {
    intraOpNumThreads: cfg.threads,
    interOpNumThreads: cfg.interOpThreads,
    executionProviders: ["cpu"],
  };
  return ort.InferenceSession.create(path, sessionOptions);
}

export class PromptGuardEngine {
  private cfg: GuardConfig;
  private tier1: LoadedModel | null = null;
  private tier2: LoadedModel | null = null;
  private tier2Timer: NodeJS.Timeout | null = null;
  private tier2LastUse = 0;
  private initError: string | null = null;
  private initPromise: Promise<void> | null = null;
  private tier2Promise: Promise<LoadedModel> | null = null;

  constructor(cfg: GuardConfig) { this.cfg = cfg; }

  private logRow(event: string, row: Record<string, unknown>): void {
    // engine events are surfaced through the caller logger; keep an in-memory ring for diagnostics
    this.events.push({ ts: new Date().toISOString(), event, ...row });
    if (this.events.length > 200) this.events.shift();
  }
  public events: Array<Record<string, unknown>> = [];

  async init(): Promise<void> {
    if (this.tier1 || this.initError) return;
    if (this.initPromise) return this.initPromise;
    this.initPromise = (async () => {
    try {
      const started = Date.now();
      if (this.cfg.tier1.enabled) {
        const dir = modelDir(this.cfg.modelsDir, this.cfg.tier1.model);
        const tc = readJsonFile(join(dir, "tokenizer_config.json")) || {};
        const tok = makeTokenizer(dir);
        const session = await loadSession(dir, this.cfg.tier1.onnxFile, this.cfg);
        this.tier1 = {
          name: this.cfg.tier1.model, dir, session, tokenizer: tok, inputs: [...session.inputNames],
          clsId: specialId(tok, tc, "cls_token", 1), sepId: specialId(tok, tc, "sep_token", 2),
          padId: specialId(tok, tc, "pad_token", 0), loadMs: Date.now() - started,
        };
        this.logRow("model_loaded", { tier: "tier1", model: this.tier1.name, file: this.cfg.tier1.onnxFile, loadMs: this.tier1.loadMs, inputs: session.inputNames });
      }
    } catch (e: any) {
      this.initError = String(e?.message || e);
      this.logRow("model_load_error", { tier: "tier1", error: this.initError });
    } finally {
      this.initPromise = null;
    }
    })();
    return this.initPromise;
  }

  private async ensureTier2(): Promise<LoadedModel> {
    if (this.tier2) return this.tier2;
    if (this.tier2Promise) return this.tier2Promise;
    this.tier2Promise = (async () => {
    const started = Date.now();
    const dir = modelDir(this.cfg.modelsDir, this.cfg.tier2.model);
    const tc = readJsonFile(join(dir, "tokenizer_config.json")) || {};
    const tok = makeTokenizer(dir);
    const session = await loadSession(dir, this.cfg.tier2.onnxFile, this.cfg);
    const loaded: LoadedModel = {
      name: this.cfg.tier2.model, dir, session, tokenizer: tok, inputs: [...session.inputNames],
      clsId: specialId(tok, tc, "cls_token", 1), sepId: specialId(tok, tc, "sep_token", 2),
      padId: specialId(tok, tc, "pad_token", 0), loadMs: Date.now() - started,
    };
    this.tier2 = loaded;
    this.logRow("model_loaded", { tier: "tier2", model: loaded.name, file: this.cfg.tier2.onnxFile, loadMs: loaded.loadMs });
    return loaded;
    })();
    try { return await this.tier2Promise; } finally { this.tier2Promise = null; }
  }

  private scheduleTier2Unload(): void {
    const idle = this.cfg.tier2.idleUnloadMs;
    if (!idle || idle <= 0) return;
    if (this.tier2Timer) clearTimeout(this.tier2Timer);
    this.tier2LastUse = Date.now();
    this.tier2Timer = setTimeout(async () => {
      if (!this.tier2) return;
      if (Date.now() - this.tier2LastUse < idle) { this.scheduleTier2Unload(); return; }
      await this.unloadTier2("idle");
    }, idle);
    this.tier2Timer.unref?.();
  }

  async unloadTier2(reason: string): Promise<void> {
    if (!this.tier2) return;
    try { await (this.tier2.session as any).release?.(); } catch {}
    this.logRow("model_unloaded", { tier: "tier2", reason });
    this.tier2 = null;
  }

  async close(): Promise<void> {
    if (this.tier2Timer) clearTimeout(this.tier2Timer);
    await this.unloadTier2("close");
    try { await (this.tier1?.session as any)?.release?.(); } catch {}
    this.tier1 = null;
  }

  status(): Record<string, unknown> {
    return {
      tier1Loaded: !!this.tier1,
      tier2Loaded: !!this.tier2,
      initError: this.initError,
      tier1LoadMs: this.tier1?.loadMs ?? null,
      tier2LoadMs: this.tier2?.loadMs ?? null,
    };
  }

  private async scoreModel(model: LoadedModel, chunkIds: number[]): Promise<number> {
    const ids = [model.clsId, ...chunkIds, model.sepId];
    const len = ids.length;
    const inputIds = new BigInt64Array(len);
    const mask = new BigInt64Array(len);
    for (let i = 0; i < len; i++) { inputIds[i] = BigInt(ids[i]); mask[i] = 1n; }
    const feeds: Record<string, ort.Tensor> = {};
    for (const name of model.inputs) {
      if (name === "attention_mask") feeds[name] = new ort.Tensor("int64", mask, [1, len]);
      else if (name === "token_type_ids") feeds[name] = new ort.Tensor("int64", new BigInt64Array(len), [1, len]);
      else feeds[name] = new ort.Tensor("int64", inputIds, [1, len]);
    }
    const out = await model.session.run(feeds);
    const logits = out.logits ?? out[Object.keys(out)[0]];
    const data = Array.from(logits.data as Float32Array);
    if (data.length >= 2) return softmax2(data[0], data[1])[1];
    if (data.length === 1) return sigmoid(data[0]);
    return 0;
  }

  private chunkTokens(ids: number[], maxTokens: number, overlap: number): Array<{ ids: number[]; start: number; end: number }> {
    const contentMax = Math.max(1, maxTokens - 2);
    const step = Math.max(1, contentMax - Math.max(0, Math.min(overlap, contentMax - 1)));
    const chunks: Array<{ ids: number[]; start: number; end: number }> = [];
    if (ids.length <= contentMax) {
      chunks.push({ ids, start: 0, end: ids.length });
      return chunks;
    }
    for (let start = 0; start < ids.length; start += step) {
      const end = Math.min(ids.length, start + contentMax);
      chunks.push({ ids: ids.slice(start, end), start, end });
      if (end >= ids.length) break;
    }
    return chunks;
  }

  actionFor(level: RiskLevel): Action {
    const a = this.cfg.actions.promptGuard;
    return level === "high" ? a.high : level === "medium" ? a.medium : a.low;
  }

  async scan(text: string, opts: { maxChunks?: number; logger?: (event: string, row: Record<string, unknown>) => void } = {}): Promise<ScanResult> {
    const started = Date.now();
    const cfg = this.cfg;
    await this.init();
    const empty = (error?: string): ScanResult => ({
      level: "low", tier: "22m", score: 0, action: cfg.actions.promptGuard.low, chunks: [], chunkCount: 0,
      truncated: false, decoded: false, decodedParts: 0, tier2Loaded: !!this.tier2, latencyMs: Date.now() - started, modelError: error,
    });
    if (!cfg.enabled) return empty();
    if (!this.tier1) return empty(this.initError || "tier1 unavailable");
    if (typeof text !== "string" || !text.trim()) return empty();

    const dec = cfg.decodeObfuscated
      ? decodeObfuscated(text, cfg.obfuscation)
      : { text, appended: [], base64Count: 0, percentCount: 0 };
    let ids: number[];
    try { ids = this.tier1.tokenizer.encode(dec.text, { add_special_tokens: false }).ids as number[]; }
    catch (e: any) { return empty(String(e?.message || e)); }
    const chunks = this.chunkTokens(ids, cfg.chunking.maxTokens, cfg.chunking.overlapTokens);
    const maxChunks = opts.maxChunks && opts.maxChunks > 0 ? opts.maxChunks : chunks.length;
    const scanned = chunks.slice(0, maxChunks);
    const results: ChunkScore[] = [];
    let worst: RiskLevel = "low";
    let worstTier: "22m" | "86m" = "22m";
    let worstScore = 0;
    let truncated = scanned.length < chunks.length;
    let tier2Used = false;

    const concurrency = Math.max(1, Math.min(8, cfg.chunking.scoringConcurrency || 1));
    for (let base = 0; base < scanned.length; base += concurrency) {
      const batch = scanned.slice(base, base + concurrency);
      const s1s: Array<number | null> = await Promise.all(batch.map(async (c, j) => {
        try { return await this.scoreModel(this.tier1!, c.ids); }
        catch (e: any) {
          opts.logger?.("scan_error", { tier: "tier1", chunk: base + j, error: String(e?.message || e) });
          return null;
        }
      }));
      let stop = false;
      for (let j = 0; j < batch.length; j++) {
        const i = base + j;
        const c = batch[j];
        const s1 = s1s[j];
        if (s1 === null) continue;
        const row: ChunkScore = { index: i, start: c.start, end: c.end, tier1: s1, level: "low", escalated: false, tier: "22m", score: s1 };
        if (s1 >= cfg.tier1.blockAbove) {
          row.level = "high"; row.tier = "22m"; row.score = s1;
          results.push(row); worst = "high"; worstTier = "22m"; worstScore = s1; stop = true; break;
        }
        if (s1 >= cfg.tier1.passBelow && cfg.tier2.enabled) {
          row.escalated = true;
          try {
            const m2 = await this.ensureTier2();
            tier2Used = true;
            const s2 = await this.scoreModel(m2, c.ids);
            row.tier2 = s2; row.tier = "86m"; row.score = s2;
            this.scheduleTier2Unload();
            if (s2 >= cfg.tier2.blockAtOrAbove) {
              row.level = "high";
              results.push(row); worst = "high"; worstTier = "86m"; worstScore = s2; stop = true; break;
            }
            if (s2 >= cfg.tier2.warnAtOrAbove) row.level = "medium";
          } catch (e: any) {
            opts.logger?.("scan_error", { tier: "tier2", chunk: i, error: String(e?.message || e) });
            if (s1 >= cfg.tier1.mediumAtOrAbove) { row.level = "medium"; row.tier = "22m"; row.score = s1; }
          }
        } else if (s1 >= cfg.tier1.mediumAtOrAbove) {
          row.level = "medium";
        }
        if (row.level === "medium" && worst === "low") { worst = "medium"; worstTier = row.tier; worstScore = row.score; }
        else if (row.level === "medium" && worst === "medium" && row.score > worstScore) { worstTier = row.tier; worstScore = row.score; }
        results.push(row);
      }
      if (stop) break;
    }
    if (worst === "low") { const mx = results.reduce((m, r) => Math.max(m, r.score), 0); worstScore = mx; }
    const result: ScanResult = {
      level: worst, tier: worstTier, score: worstScore, action: this.actionFor(worst),
      chunks: results, chunkCount: scanned.length, truncated,
      decoded: dec.appended.length > 0, decodedParts: dec.appended.length, tier2Loaded: !!this.tier2, latencyMs: Date.now() - started,
    };
    opts.logger?.("scan_done", {
      level: result.level, tier: result.tier, score: Number(result.score.toFixed(4)), chunks: result.chunkCount,
      totalChunks: chunks.length, truncated, decoded: result.decoded, decodedParts: dec.appended.length,
      base64Count: dec.base64Count, percentCount: dec.percentCount, tier2Loaded: result.tier2Loaded, latencyMs: result.latencyMs,
    });
    return result;
  }
}
