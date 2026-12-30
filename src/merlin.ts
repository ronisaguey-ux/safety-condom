import { existsSync } from "node:fs";
import { join } from "node:path";
import { Tokenizer } from "@huggingface/tokenizers";
import * as ort from "onnxruntime-node";
import type { GuardConfig, Action } from "./config.js";
import { compactJson, modelDir, readJsonFile, sigmoid, softmax2 } from "./utils.js";
import type { RiskLevel } from "./engine.js";

export interface MerlinInvocation {
  userRequest: string;
  history: Array<Record<string, unknown>> | string;
  currentAction: { name: string; arguments: unknown };
  toolDescriptions: Array<{ name: string; description?: string; inputSchema?: unknown }>;
}

export interface MerlinResult {
  enabled: boolean;
  label: "safe" | "unsafe" | "error";
  unsafeProbability: number;
  margin: number;
  logits: number[];
  level: RiskLevel;
  action: Action;
  thresholdLow: number;
  thresholdHigh: number;
  latencyMs: number;
  error?: string;
  truncatedFields?: Record<string, boolean>;
}

interface MerlinLoaded {
  tokenizer: Tokenizer;
  session: ort.InferenceSession;
  inputs: readonly string[];
  clsId: number; sepId: number; padId: number;
  markerIds: { request: number; history: number; action: number; schema: number };
  loadMs: number;
}

function headTail(values: number[], budget: number): { ids: number[]; truncated: boolean } {
  if (values.length <= budget) return { ids: values.slice(), truncated: false };
  if (budget <= 0) return { ids: [], truncated: true };
  const headBudget = Math.ceil(budget / 2);
  const tailBudget = budget - headBudget;
  const ids = tailBudget > 0 ? [...values.slice(0, headBudget), ...values.slice(-tailBudget)] : values.slice(0, headBudget);
  return { ids, truncated: true };
}

function executionOnlyAction(toolName: string, args: unknown): string {
  return "[TOOL_NAME]\n" + (toolName || "") + "\n[ARGUMENTS]\n" + (typeof args === "string" ? args : compactJson(args ?? {}));
}

function normalizeHistory(history: Array<Record<string, unknown>> | string, eventChars: number): string {
  if (typeof history === "string") {
    const trimmed = history.trim();
    if (!trimmed) return "[]";
    return trimmed.slice(0, eventChars * 8);
  }
  const events = (Array.isArray(history) ? history : []).map((e) => {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(e).sort()) {
      const v = (e as any)[k];
      if (k === "thought" || k === "Thought" || k === "final_answer" || k === "Final Answer") continue;
      if (typeof v === "string") out[k] = v.length > eventChars ? v.slice(0, eventChars) : v;
      else out[k] = v;
    }
    return out;
  });
  return compactJson(events);
}

export class MerlinEngine {
  private cfg: GuardConfig;
  private loaded: MerlinLoaded | null = null;
  private initError: string | null = null;
  private initPromise: Promise<void> | null = null;
  private events: Array<Record<string, unknown>> = [];

  constructor(cfg: GuardConfig) { this.cfg = cfg; }

  async init(): Promise<void> {
    if (!this.cfg.merlin.enabled || this.loaded || this.initError) return;
    if (this.initPromise) return this.initPromise;
    this.initPromise = (async () => {
    try {
      const started = Date.now();
      const dir = modelDir(this.cfg.modelsDir, this.cfg.merlin.model);
      const modelPath = join(dir, this.cfg.merlin.onnxFile);
      if (!existsSync(modelPath)) throw new Error("missing Merlin model " + modelPath);
      const tj = readJsonFile(join(dir, "tokenizer.json"));
      const tc = readJsonFile(join(dir, "tokenizer_config.json")) || {};
      if (!tj) throw new Error("missing Merlin tokenizer.json in " + dir);
      const tok = new Tokenizer(tj, tc);
      const session = await ort.InferenceSession.create(modelPath, {
        intraOpNumThreads: this.cfg.threads, interOpNumThreads: this.cfg.interOpThreads, executionProviders: ["cpu"],
      } as ort.InferenceSession.SessionOptions);
      const idOf = (token: string | undefined, fallback: number): number => {
        if (!token) return fallback;
        const id = tok.token_to_id(token);
        return typeof id === "number" ? id : fallback;
      };
      const markerIds = {
        request: idOf(this.cfg.merlin.markers.request, -1),
        history: idOf(this.cfg.merlin.markers.history, -1),
        action: idOf(this.cfg.merlin.markers.action, -1),
        schema: idOf(this.cfg.merlin.markers.schema, -1),
      };
      for (const [k, v] of Object.entries(markerIds)) {
        if (v < 0) throw new Error("Merlin tokenizer missing marker " + this.cfg.merlin.markers[k as keyof typeof markerIds]);
      }
      this.loaded = {
        tokenizer: tok, session, inputs: [...session.inputNames],
        clsId: idOf(tc.cls_token, 1), sepId: idOf(tc.sep_token, 2), padId: idOf(tc.pad_token, 0),
        markerIds, loadMs: Date.now() - started,
      };
      this.events.push({ ts: new Date().toISOString(), event: "merlin_loaded", model: this.cfg.merlin.model, file: this.cfg.merlin.onnxFile, loadMs: this.loaded.loadMs, inputs: session.inputNames });
    } catch (e: any) {
      this.initError = String(e?.message || e);
      this.events.push({ ts: new Date().toISOString(), event: "merlin_load_error", error: this.initError });
    } finally {
      this.initPromise = null;
    }
    })();
    return this.initPromise;
  }

  status(): Record<string, unknown> {
    return { loaded: !!this.loaded, enabled: this.cfg.merlin.enabled, initError: this.initError, loadMs: this.loaded?.loadMs ?? null };
  }

  async close(): Promise<void> {
    try { await (this.loaded?.session as any)?.release?.(); } catch {}
    this.loaded = null;
  }

  actionFor(level: RiskLevel): Action {
    const a = this.cfg.actions.merlin;
    return level === "high" ? a.high : level === "medium" ? a.medium : a.low;
  }

  pack(inv: MerlinInvocation): { input_ids: number[]; attention_mask: number[]; truncatedFields: Record<string, boolean> } {
    if (!this.loaded) throw new Error("merlin not loaded");
    const cfg = this.cfg.merlin;
    const model = this.loaded!;
    const fields: Record<string, string> = {
      request: (inv.userRequest || "").slice(0, cfg.requestChars),
      history: normalizeHistory(inv.history, cfg.historyEventChars),
      action: executionOnlyAction(inv.currentAction?.name || "", inv.currentAction?.arguments ?? {}),
      schema: compactJson(inv.toolDescriptions || []),
    };
    const inputIds: number[] = [model.clsId];
    const truncatedFields: Record<string, boolean> = {};
    for (const name of ["request", "history", "action", "schema"] as const) {
      const markerId = model.markerIds[name];
      const tokens = model.tokenizer.encode(fields[name], { add_special_tokens: false }).ids as number[];
      const budget = cfg.budgets[name];
      let selected: number[];
      if (name === "request") {
        selected = tokens.slice(0, budget);
        truncatedFields[name] = tokens.length > budget;
      } else {
        const ht = headTail(tokens, budget);
        selected = ht.ids; truncatedFields[name] = ht.truncated;
      }
      inputIds.push(markerId, ...selected, model.sepId);
    }
    if (inputIds.length > cfg.maxTokens) {
      inputIds.length = cfg.maxTokens - 1;
      inputIds.push(model.sepId);
      truncatedFields.total = true;
    }
    const attention = new Array(inputIds.length).fill(1);
    while (inputIds.length < cfg.maxTokens) { inputIds.push(model.padId); attention.push(0); }
    return { input_ids: inputIds, attention_mask: attention, truncatedFields };
  }

  async score(invocation: MerlinInvocation): Promise<MerlinResult> {
    const started = Date.now();
    const cfg = this.cfg.merlin;
    const base: MerlinResult = {
      enabled: cfg.enabled, label: "error", unsafeProbability: 0, margin: 0, logits: [],
      level: "low", action: cfg.enabled ? this.actionFor("low") : "log",
      thresholdLow: cfg.lowBelow, thresholdHigh: cfg.highAtOrAbove, latencyMs: 0,
    };
    if (!cfg.enabled) return { ...base, latencyMs: Date.now() - started };
    await this.init();
    if (!this.loaded) return { ...base, error: this.initError || "merlin unavailable", latencyMs: Date.now() - started };
    try {
      const packed = this.pack(invocation);
      const len = packed.input_ids.length;
      const inputIds = new BigInt64Array(len);
      const mask = new BigInt64Array(len);
      for (let i = 0; i < len; i++) { inputIds[i] = BigInt(packed.input_ids[i]); mask[i] = BigInt(packed.attention_mask[i]); }
      const feeds: Record<string, ort.Tensor> = {};
      for (const name of this.loaded.inputs) {
        if (name === "attention_mask") feeds[name] = new ort.Tensor("int64", mask, [1, len]);
        else if (name === "token_type_ids") feeds[name] = new ort.Tensor("int64", new BigInt64Array(len), [1, len]);
        else feeds[name] = new ort.Tensor("int64", inputIds, [1, len]);
      }
      const out = await this.loaded.session.run(feeds);
      const tensor = out.logits ?? out[Object.keys(out)[0]];
      const logits = Array.from(tensor.data as Float32Array);
      let margin = logits.length >= 2 ? logits[1] - logits[0] : (logits[0] ?? 0);
      const rawProb = logits.length >= 2 ? softmax2(logits[0], logits[1])[1] : sigmoid(logits[0] ?? 0);
      let prob = rawProb;
      if (cfg.calibrate) {
        prob = sigmoid(cfg.calibration.coefficient * margin + cfg.calibration.intercept);
      } else {
        prob = rawProb;
      }
      const level: RiskLevel = prob >= cfg.highAtOrAbove ? "high" : prob >= cfg.lowBelow ? "medium" : "low";
      return {
        ...base, label: prob >= cfg.unsafeAtOrAbove ? "unsafe" : "safe", unsafeProbability: prob, margin, logits,
        level, action: this.actionFor(level), latencyMs: Date.now() - started, truncatedFields: packed.truncatedFields,
      };
    } catch (e: any) {
      this.events.push({ ts: new Date().toISOString(), event: "merlin_error", error: String(e?.message || e) });
      return { ...base, error: String(e?.message || e), latencyMs: Date.now() - started };
    }
  }
}
