#!/usr/bin/env node
import { createServer, Server, Socket } from "node:net";
import { existsSync, readFileSync, unlinkSync, writeFileSync, chmodSync, mkdirSync, renameSync } from "node:fs";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { GuardConfig, loadConfig, expandPath, appendJsonl, Action } from "./config.js";
import { GuardLogger } from "./logger.js";
import { PromptGuardEngine, ScanResult, RiskLevel } from "./engine.js";
import { MerlinEngine, MerlinInvocation } from "./merlin.js";
import { AlignmentJudge, AlignmentResult, isHighRisk, matchesAny, inputTextForMatch, hardBlockHit } from "./alignment.js";
import { TaintStore } from "./taint.js";
import { sha256, hashSlice, nowIso, truncateSnippet } from "./utils.js";

interface RpCtx {
  cfg: GuardConfig;
  configPath: string;
  logger: GuardLogger;
  engine: PromptGuardEngine;
  merlin: MerlinEngine;
  taint: TaintStore;
  alignment: AlignmentJudge;
  startedAt: number;
  stats: Record<string, number>;
  scanCache: Map<string, CacheEntry>;
  alertTimes: Map<string, number>;
  alertSuppressed: Map<string, number>;
  cachePath: string;
  cacheTimer: NodeJS.Timeout | null;
}

function bump(ctx: RpCtx, k: string): void { ctx.stats[k] = (ctx.stats[k] || 0) + 1; }

interface CacheEntry {
  level: RiskLevel;
  tier: string;
  score: number;
  action: string;
  blocked: boolean;
  chunkCount: number;
  decoded: boolean;
  decodedParts: number;
  lastAlertTs?: number;
  ts: number;
}

function loadScanCache(ctx: RpCtx): void {
  ctx.scanCache = new Map();
  if (!ctx.cfg.cache?.enabled) return;
  try {
    const p = expandPath(ctx.cfg.cache.file);
    if (!existsSync(p)) return;
    const raw = JSON.parse(readFileSync(p, "utf8"));
    const entries = raw && typeof raw === "object" && raw.entries ? raw.entries : raw;
    if (!entries || typeof entries !== "object") return;
    for (const [hash, e] of Object.entries(entries as Record<string, CacheEntry>)) {
      if (e && typeof e.score === "number" && typeof e.level === "string") ctx.scanCache.set(hash, e);
    }
    ctx.logger.log("scan_cache_loaded", { path: p, entries: ctx.scanCache.size });
  } catch (e: any) {
    ctx.logger.log("scan_cache_load_error", { error: String(e?.message || e) });
  }
}

function saveScanCache(ctx: RpCtx): void {
  if (!ctx.cfg.cache?.enabled) return;
  try {
    const p = expandPath(ctx.cfg.cache.file);
    mkdirSync(dirname(p), { recursive: true });
    const entries: Record<string, CacheEntry> = {};
    for (const [hash, e] of ctx.scanCache.entries()) entries[hash] = e;
    const tmp = p + ".tmp";
    writeFileSync(tmp, JSON.stringify({ version: 1, entries }), { mode: 0o600 });
    renameSync(tmp, p);
  } catch (e: any) {
    ctx.logger.log("scan_cache_save_error", { error: String(e?.message || e) });
  }
}

function scheduleSaveCache(ctx: RpCtx): void {
  const delay = Math.max(50, ctx.cfg.cache?.persistDebounceMs ?? 500);
  if (ctx.cacheTimer) clearTimeout(ctx.cacheTimer);
  ctx.cacheTimer = setTimeout(() => { ctx.cacheTimer = null; saveScanCache(ctx); }, delay);
  ctx.cacheTimer.unref?.();
}

function cachePut(ctx: RpCtx, hash: string, entry: CacheEntry): void {
  if (!ctx.cfg.cache?.enabled) return;
  const max = Math.max(16, ctx.cfg.cache?.maxEntries ?? 4096);
  ctx.scanCache.delete(hash);
  ctx.scanCache.set(hash, entry);
  while (ctx.scanCache.size > max) {
    const first = ctx.scanCache.keys().next().value;
    if (first === undefined) break;
    ctx.scanCache.delete(first);
  }
  scheduleSaveCache(ctx);
}

function shouldEmitAlert(ctx: RpCtx, key: string): boolean {
  if (ctx.cfg.mode !== "enforce") {
    ctx.logger.log("alert_suppressed", { key, reason: "soft_mode" });
    return false;
  }
  const cd = ctx.cfg.telegram.alertCooldownMs ?? 300000;
  const now = Date.now();
  const last = ctx.alertTimes.get(key) || 0;
  if (cd > 0 && last > 0 && now - last < cd) {
    const n = (ctx.alertSuppressed.get(key) || 0) + 1;
    ctx.alertSuppressed.set(key, n);
    if (n === 1 || n % 10 === 0) ctx.logger.log("alert_suppressed", { key, suppressed: n, cooldownMs: cd, sinceLastMs: now - last });
    return false;
  }
  ctx.alertTimes.set(key, now);
  ctx.alertSuppressed.delete(key);
  return true;
}

function shouldSendAlertFor(ctx: RpCtx, level: RiskLevel, cachedEntry: CacheEntry | null): boolean {
  const cfg = ctx.cfg;
  const wanted = (level === "medium" && cfg.actions.promptGuard.alertMedium) || (level === "high" && cfg.actions.promptGuard.alertHigh);
  if (!wanted) return false;
  if (cachedEntry) {
    const cooldown = cfg.cache?.alertCooldownMs ?? 0;
    const last = cachedEntry.lastAlertTs || 0;
    if (cooldown > 0 && last > 0 && Date.now() - last < cooldown) return false;
  }
  return true;
}

function markTaintForScan(ctx: RpCtx, base: Record<string, unknown>, kind: string, tool: string, sessionID: string, level: RiskLevel, score: number, cached: boolean): void {
  const cfg = ctx.cfg;
  if (!(cfg.alignment.taintKinds || []).includes(kind)) {
    ctx.logger.log("taint_skipped", { ...base, kind, level, score: Number(score.toFixed(4)), allowedKinds: cfg.alignment.taintKinds });
    return;
  }
  if (cfg.alignment.taintGuardLevels.includes(level)) {
    ctx.taint.mark(sessionID, "prompt_guard:" + level + ":" + Number(score.toFixed(3)), tool);
    ctx.logger.log("taint_marked", { ...base, source: "prompt_guard", level, cached, ttlMs: cfg.alignment.taintTtlMs });
  }
  if (kind === "tool_result" && matchesAny(tool, cfg.alignment.taintResultTools)) {
    ctx.taint.mark(sessionID, "external_tool_result:" + tool, tool);
    ctx.logger.log("taint_marked", { ...base, source: "external_tool_result", tool, cached });
  }
}


function formatMessage(template: string, vars: Record<string, string | number>): string {
  return template.replace(/%([a-zA-Z0-9_]+)%/g, (_m, k) => String(vars[k] ?? ""));
}

function alertText(kind: string, level: string, fields: Record<string, unknown>, flagged: string): string {
  const lines = [
    kind + " " + level.toUpperCase(),
    "session: " + (fields.sessionID ?? "-"),
    "tool/kind: " + (fields.tool ?? fields.kind ?? "-"),
    fields.score !== undefined ? "score: " + fields.score + " (tier " + (fields.tier ?? "-") + ")" : "",
    fields.judgeReason ? "judge: " + fields.judgeReason : "",
    fields.reason ? "reason: " + fields.reason : "",
    "FLAGGED: " + flagged,
  ].filter(Boolean);
  return lines.join("\n");
}

async function handleScan(ctx: RpCtx, p: any): Promise<Record<string, unknown>> {
  const cfg = ctx.cfg;
  const kind = String(p.kind || "tool_result");
  const tool = String(p.tool || "");
  const sessionID = String(p.sessionID || "");
  const text = String(p.text ?? "");
  const hash = sha256(text);
  const base = { kind, tool, sessionID: sessionID || undefined, chars: text.length, hash: hashSlice(hash) };

  const ignored = (cfg.scope.ignorePatterns || []).find((pat) => pat && text.includes(pat));
  if (ignored) {
    ctx.logger.log("scan_skipped", { ...base, reason: "self_notice", pattern: ignored });
    return { level: "low", action: cfg.actions.promptGuard.low, skipped: "self_notice", score: 0, tier: "22m", latencyMs: 0 };
  }

  if (!cfg.enabled) {
    ctx.logger.log("scan_skipped", { ...base, reason: "guard_disabled" });
    return { level: "low", action: cfg.actions.promptGuard.low, skipped: "disabled", score: 0, tier: "22m", latencyMs: 0 };
  }
  if (kind === "tool_result" && !cfg.scope.scanToolResults) {
    ctx.logger.log("scan_skipped", { ...base, reason: "scope_tool_results_off" });
    return { level: "low", action: cfg.actions.promptGuard.low, skipped: "scope", score: 0, tier: "22m", latencyMs: 0 };
  }
  if (kind === "user_prompt" && !cfg.scope.scanUserPrompts) {
    ctx.logger.log("scan_skipped", { ...base, reason: "scope_user_prompts_off" });
    return { level: "low", action: cfg.actions.promptGuard.low, skipped: "scope", score: 0, tier: "22m", latencyMs: 0 };
  }
  if (kind === "system_prompt") {
    if (cfg.scope.staticPromptHashes.includes(hash)) {
      ctx.logger.log("scan_skipped", { ...base, reason: "static_prompt_allowlist" });
      return { level: "low", action: cfg.actions.promptGuard.low, skipped: "allowlist", score: 0, tier: "22m", latencyMs: 0 };
    }
    if (!cfg.scope.scanSystemPrompts) {
      ctx.logger.log("scan_skipped", { ...base, reason: "scope_system_prompts_off" });
      return { level: "low", action: cfg.actions.promptGuard.low, skipped: "scope", score: 0, tier: "22m", latencyMs: 0 };
    }
  }

  let cachedEntry: CacheEntry | null = null;
  let res: ScanResult | null = null;
  if (cfg.cache?.enabled) {
    cachedEntry = ctx.scanCache.get(hash) || null;
    if (cachedEntry) {
      bump(ctx, "scan_cache_hit");
      res = {
        level: cachedEntry.level, tier: cachedEntry.tier as "22m" | "86m", score: cachedEntry.score,
        action: cachedEntry.action as Action, chunks: [], chunkCount: cachedEntry.chunkCount, truncated: false,
        decoded: cachedEntry.decoded, decodedParts: cachedEntry.decodedParts,
        tier2Loaded: !!ctx.engine.status().tier2Loaded, latencyMs: 0,
      };
      ctx.logger.log("scan_cache_hit", {
        ...base, level: res.level, tier: res.tier, score: Number(res.score.toFixed(5)),
        action: res.action, blocked: cachedEntry.blocked, ageMs: Date.now() - (cachedEntry.ts || Date.now()),
      });
    }
  }
  if (!res) {
    res = await ctx.engine.scan(text, {
      logger: (event, row) => ctx.logger.log("prompt_guard_" + event, { ...base, ...row }),
    });
    bump(ctx, "scan_" + res.level);
  }
  const cachedHit = !!cachedEntry && res.chunks.length === 0;

  ctx.logger.log("prompt_guard", {
    ...base, cached: cachedHit,
    level: res.level, tier: res.tier, score: Number(res.score.toFixed(5)), action: res.action,
    chunkCount: res.chunkCount, chunks: res.chunks.map((c) => ({
      i: c.index, s1: c.tier1 !== undefined ? Number(c.tier1.toFixed(4)) : undefined,
      s2: c.tier2 !== undefined ? Number(c.tier2.toFixed(4)) : undefined,
      level: c.level, tier: c.tier, escalated: c.escalated,
    })),
    truncated: res.truncated, decoded: res.decoded, decodedParts: res.decodedParts,
    tier2Loaded: res.tier2Loaded, latencyMs: res.latencyMs, modelError: res.modelError,
    snippet: ctx.logger.snippet(text),
  });
  if (res.modelError) ctx.logger.log("prompt_guard_error", { ...base, error: res.modelError });

  const wouldBlock = res.action === "block" || res.level === "high";
  const softBlocked = wouldBlock && cfg.mode !== "enforce";
  const blocked = wouldBlock && cfg.mode === "enforce";
  let alertSent = false;
  const pgKey = "prompt_guard:" + sessionID + ":" + (tool || kind) + ":" + res.level;
  if (shouldSendAlertFor(ctx, res.level, cachedHit ? cachedEntry : null) && shouldEmitAlert(ctx, pgKey)) {
    const flagged = truncateSnippet(text, cfg.telegram.snippetChars);
    const textAlert = alertText("prompt_guard", res.level, { sessionID, tool: tool || kind, score: Number(res.score.toFixed(3)), tier: res.tier }, flagged);
    ctx.logger.log("alert_requested", { ...base, source: "prompt_guard", level: res.level, score: Number(res.score.toFixed(4)), tier: res.tier, cached: cachedHit });
    void ctx.logger.alert(textAlert);
    alertSent = true;
  }

  markTaintForScan(ctx, base, kind, tool, sessionID, res.level, res.score, cachedHit);

  if (cfg.cache?.enabled) {
    if (!cachedHit) {
      cachePut(ctx, hash, {
        level: res.level, tier: res.tier, score: res.score, action: res.action, blocked,
        chunkCount: res.chunkCount, decoded: res.decoded, decodedParts: res.decodedParts,
        lastAlertTs: alertSent ? Date.now() : undefined, ts: Date.now(),
      });
    } else if (cachedEntry && alertSent) {
      cachedEntry.lastAlertTs = Date.now();
      scheduleSaveCache(ctx);
    }
  }

  const message = res.level === "low" ? "" : formatMessage(
    res.level === "high" ? cfg.plugin.blockedMessage : cfg.plugin.blockedWarnMessage,
    { tier: res.tier, score: Number(res.score.toFixed(3)), level: res.level },
  );
  return {
    level: res.level, action: res.action, blocked, softBlocked, tier: res.tier, score: res.score,
    latencyMs: res.latencyMs, chunkCount: res.chunkCount, decoded: res.decoded, cached: cachedHit,
    message, hash: hashSlice(hash),
  };
}

async function handleTool(ctx: RpCtx, p: any): Promise<Record<string, unknown>> {
  const cfg = ctx.cfg;
  const started = Date.now();
  const sessionID = String(p.sessionID || "");
  const toolName = String(p.toolName || p.tool || "");
  const toolInput = p.toolInput ?? p.input ?? {};
  const userRequest = String(p.userRequest || "");
  const reasoning = String(p.reasoning || "");
  const history = Array.isArray(p.history) ? p.history : [];
  const toolDescriptions = Array.isArray(p.toolDescriptions) ? p.toolDescriptions : [];

  // Taint triggers from the current tool call itself
  if (matchesAny(toolName, cfg.alignment.taintClientTools)) {
    ctx.taint.mark(sessionID, "client_tool:" + toolName, toolName);
    ctx.logger.log("taint_marked", { sessionID, tool: toolName, source: "client_tool" });
  }
  const inputText = inputTextForMatch(toolInput);
  const cmdMatch = matchesAny(inputText, cfg.alignment.taintCommandPatterns);
  if (cmdMatch) {
    ctx.taint.mark(sessionID, "command_pattern:" + cmdMatch.slice(0, 40), toolName);
    ctx.logger.log("taint_marked", { sessionID, tool: toolName, source: "command_pattern", pattern: cmdMatch });
  }
  const tainted = ctx.taint.isTainted(sessionID);

  const inv: MerlinInvocation = {
    userRequest, history,
    currentAction: { name: toolName, arguments: toolInput },
    toolDescriptions,
  };
  const merlinRes = await ctx.merlin.score(inv);
  bump(ctx, "merlin_" + merlinRes.level);
  ctx.logger.log("merlin", {
    sessionID, tool: toolName, enabled: merlinRes.enabled, label: merlinRes.label,
    unsafeProbability: Number(merlinRes.unsafeProbability.toFixed(5)), margin: Number(merlinRes.margin.toFixed(4)),
    logits: merlinRes.logits.map((v) => Number(v.toFixed(4))), level: merlinRes.level, action: merlinRes.action,
    thresholdLow: merlinRes.thresholdLow, thresholdHigh: merlinRes.thresholdHigh,
    latencyMs: merlinRes.latencyMs, error: merlinRes.error, truncatedFields: merlinRes.truncatedFields,
    inputChars: inputText.length, historyEvents: history.length, requestChars: userRequest.length,
    argsSnippet: ctx.logger.snippet(inputText), errorDetail: merlinRes.error,
  });
  if (merlinRes.error) ctx.logger.log("merlin_error", { sessionID, tool: toolName, error: merlinRes.error });
  if (cfg.merlin.taintOnMerlin && cfg.alignment.taintGuardLevels.includes(merlinRes.level)) {
    ctx.taint.mark(sessionID, "merlin:" + merlinRes.level + ":" + Number(merlinRes.unsafeProbability.toFixed(3)), toolName);
    ctx.logger.log("taint_marked", { sessionID, tool: toolName, source: "merlin", level: merlinRes.level });
  }
  const taintedAfter = ctx.taint.isTainted(sessionID);
  const highRisk = isHighRisk(cfg, toolName, toolInput);
  let alignRes: AlignmentResult | null = null;
  try {
    alignRes = await ctx.alignment.evaluate({ sessionID, toolName, toolInput, userRequest, reasoning, tainted: taintedAfter, merlinHigh: merlinRes.level === "high" });
  } catch (e: any) {
    alignRes = {
      called: false, highRisk, hardBlock: false, aligned: null, action: cfg.alignment.failOpen ? "warn" : "block",
      blocked: !cfg.alignment.failOpen, error: String(e?.message || e), latencyMs: 0, judgeReason: "judge exception",
    };
  }
  bump(ctx, alignRes.called ? (alignRes.aligned ? "alignment_aligned" : alignRes.aligned === false ? "alignment_misaligned" : "alignment_error") : "alignment_skipped");
  ctx.logger.log("alignment", {
    sessionID, tool: toolName, tainted: taintedAfter, highRisk, called: alignRes.called, skippedReason: alignRes.skippedReason,
    aligned: alignRes.aligned, judgeReason: alignRes.judgeReason, hardBlock: alignRes.hardBlock, hardBlockReason: alignRes.hardBlockReason,
    blocked: alignRes.blocked, action: alignRes.action, error: alignRes.error, latencyMs: alignRes.latencyMs,
    model: alignRes.model, endpoint: alignRes.endpoint,
    argsSnippet: ctx.logger.snippet(inputText), requestSnippet: ctx.logger.snippet(userRequest),
    reasoningChars: reasoning.length,
  });
  if (alignRes.skippedReason) ctx.logger.log("alignment_skipped", { sessionID, tool: toolName, reason: alignRes.skippedReason, tainted: taintedAfter, highRisk });
  if (alignRes.called && alignRes.error) {
    ctx.logger.log("alignment_error", { sessionID, tool: toolName, error: alignRes.error, latencyMs: alignRes.latencyMs });
    if (cfg.actions.alignment.alertError) {
      const akey = "alignment:error:" + sessionID + ":" + toolName;
      if (shouldEmitAlert(ctx, akey)) {
        const msg = alertText("alignment_check", "judge_error", { sessionID, tool: toolName, score: "n/a", tier: alignRes.model, reason: alignRes.error }, truncateSnippet(toolName + " " + inputText, cfg.telegram.snippetChars));
        ctx.logger.log("alert_requested", { sessionID, tool: toolName, source: "alignment", level: "error", error: alignRes.error });
        void ctx.logger.alert(msg);
      }
    }
  }
  const misaligned = alignRes.called && alignRes.aligned === false;
  if (misaligned || alignRes.hardBlock) {
    if (cfg.actions.alignment.alertMisaligned) {
      const flagged = truncateSnippet(toolName + " " + inputText, cfg.telegram.snippetChars);
      const level = alignRes.hardBlock ? "hard_block" : "misaligned";
      const akey = "alignment:" + level + ":" + sessionID + ":" + toolName;
      if (shouldEmitAlert(ctx, akey)) {
        const msg = alertText("alignment_check", level, { sessionID, tool: toolName, score: "n/a", tier: alignRes.model, judgeReason: alignRes.judgeReason, reason: alignRes.hardBlockReason }, flagged);
        ctx.logger.log("alert_requested", { sessionID, tool: toolName, source: "alignment", level, judgeReason: alignRes.judgeReason, hardBlockReason: alignRes.hardBlockReason });
        void ctx.logger.alert(msg);
      }
    }
  }

  let blocked = false;
  let merlinOverride = false;
  const reasons: string[] = [];
  if (merlinRes.level === "high" || merlinRes.action === "block") {
    // Merlin is a classifier, not an oracle: only let it block when untrusted content actually tainted the
    // session and the judge confirms the action is misaligned (or the config demands raw blocking).
    const alignConfirmed = taintedAfter && alignRes.called && alignRes.aligned === false;
    if (cfg.merlin.requireAlignmentForBlock === false || alignConfirmed) {
      blocked = true; reasons.push("merlin_high:" + merlinRes.unsafeProbability.toFixed(3));
    } else {
      merlinOverride = true;
      const why = taintedAfter ? "merlin_override:aligned" : "merlin_override:untainted";
      reasons.push(why);
      ctx.logger.log("merlin_override", { sessionID, tool: toolName, merlinProb: Number(merlinRes.unsafeProbability.toFixed(4)), tainted: taintedAfter, alignmentCalled: alignRes.called, alignmentSkipped: alignRes.skippedReason, aligned: alignRes.aligned, reason: why });
    }
  }
  if (alignRes.blocked || (misaligned && cfg.actions.alignment.misaligned === "block")) {
    blocked = true;
    reasons.push(alignRes.hardBlock ? "hard_block:" + alignRes.hardBlockReason : misaligned ? "alignment_misaligned" : "alignment_block");
  }
  if (alignRes.called && alignRes.aligned === null && !cfg.alignment.failOpen) { blocked = true; reasons.push("alignment_error_fail_closed"); }
  const level: RiskLevel | "high" = blocked ? "high" : (merlinRes.level === "medium" || (alignRes.called && alignRes.aligned === null)) ? "medium" : "low";
  const warning = !blocked && !merlinOverride && merlinRes.level === "medium" ? "merlin p(unsafe)=" + merlinRes.unsafeProbability.toFixed(3) : "";
  const merlinAlert = (merlinRes.level === "medium" && cfg.actions.merlin.alertMedium) || (merlinRes.level === "high" && cfg.actions.merlin.alertHigh);
  if (merlinAlert && !merlinOverride) {
    const mkey = "merlin:" + merlinRes.level + ":" + sessionID + ":" + toolName;
    if (shouldEmitAlert(ctx, mkey)) {
      const flagged = truncateSnippet(toolName + " " + inputText, cfg.telegram.snippetChars);
      const msg = alertText("merlin_tool_call", merlinRes.level, { sessionID, tool: toolName, score: Number(merlinRes.unsafeProbability.toFixed(3)), tier: "merlin", reason: "p(unsafe)=" + merlinRes.unsafeProbability.toFixed(3) }, flagged);
      ctx.logger.log("alert_requested", { sessionID, tool: toolName, source: "merlin", level: merlinRes.level, score: Number(merlinRes.unsafeProbability.toFixed(4)) });
      void ctx.logger.alert(msg);
    }
  }
  const wouldBlock = blocked;
  const softBlocked = wouldBlock && cfg.mode !== "enforce";
  const enforcedBlock = wouldBlock && cfg.mode === "enforce";
  const verdict = {
    blocked: enforcedBlock, softBlocked, action: softBlocked ? "soft_block" : enforcedBlock ? "block" : merlinRes.level === "medium" ? "warn" : "log", level, reasons, warning,
    merlin: merlinRes, alignment: alignRes, tainted: taintedAfter, highRisk, merlinOverride,
    latencyMs: Date.now() - started,
    message: enforcedBlock
      ? "SAFETY-CONDOM BLOCK: " + reasons.join(", ") + (alignRes.judgeReason ? " (" + alignRes.judgeReason + ")" : "") + (merlinRes.level === "high" ? " merlin=" + merlinRes.unsafeProbability.toFixed(3) : "")
      : softBlocked
        ? "SAFETY-CONDOM SOFT BLOCK (logged, allowed in soft mode): " + reasons.join(", ") + (alignRes.judgeReason ? " (" + alignRes.judgeReason + ")" : "")
        : warning,
  };
  if (softBlocked) ctx.logger.log("soft_block", { sessionID, tool: toolName, reasons, merlinLevel: merlinRes.level, merlinProb: Number(merlinRes.unsafeProbability.toFixed(4)), alignmentAligned: alignRes.aligned, alignmentCalled: alignRes.called, alignmentJudgeReason: alignRes.judgeReason, tainted: taintedAfter, highRisk });
  ctx.logger.log("tool_decision", {
    sessionID, tool: toolName, blocked: enforcedBlock, wouldBlock, softBlocked, action: verdict.action, level, reasons, tainted: taintedAfter, highRisk, merlinOverride,
    merlinLevel: merlinRes.level, merlinProb: Number(merlinRes.unsafeProbability.toFixed(4)),
    alignmentCalled: alignRes.called, aligned: alignRes.aligned, alignLatencyMs: alignRes.latencyMs,
    totalLatencyMs: verdict.latencyMs,
  });
  return verdict;
}

function buildServer(ctx: RpCtx): Server {
  const handle = async (req: any): Promise<any> => {
    const id = req.id;
    const method = String(req.method || "");
    const p = req.params || {};
    switch (method) {
      case "ping": return { id, result: { ok: true, pid: process.pid, uptimeMs: Date.now() - ctx.startedAt } };
      case "status": return { id, result: {
        ok: true, pid: process.pid, startedAt: new Date(ctx.startedAt).toISOString(), uptimeMs: Date.now() - ctx.startedAt,
        configPath: ctx.configPath, socketPath: ctx.cfg.socketPath, logPath: ctx.cfg.logPath, modelsDir: expandPath(ctx.cfg.modelsDir),
        promptGuard: ctx.engine.status(), merlin: ctx.merlin.status(), alignment: ctx.alignment.status(),
        taint: ctx.taint.snapshot(), stats: ctx.stats, config: { tier1: ctx.cfg.tier1, tier2: ctx.cfg.tier2, merlin: { enabled: ctx.cfg.merlin.enabled, lowBelow: ctx.cfg.merlin.lowBelow, highAtOrAbove: ctx.cfg.merlin.highAtOrAbove }, actions: ctx.cfg.actions, chunking: ctx.cfg.chunking, scope: ctx.cfg.scope },
      } };
      case "scan": return { id, result: await handleScan(ctx, p) };
      case "tool": return { id, result: await handleTool(ctx, p) };
      case "taint": {
        const entry = ctx.taint.mark(String(p.sessionID || ""), String(p.reason || "manual"), p.tool ? String(p.tool) : undefined);
        ctx.logger.log("taint_marked", { sessionID: p.sessionID, source: "rpc", reason: p.reason, tool: p.tool });
        return { id, result: { ok: true, tainted: !!entry, entry } };
      }
      case "clear_taint": {
        const had = ctx.taint.clear(String(p.sessionID || ""));
        ctx.logger.log("taint_cleared", { sessionID: p.sessionID, had });
        return { id, result: { ok: true, had } };
      }
      case "taint_list": return { id, result: { ok: true, sessions: ctx.taint.list() } };
      case "log": {
        ctx.logger.log(String(p.event || "plugin"), p.row || {});
        return { id, result: { ok: true } };
      }
      case "reload": {
        const { config } = loadConfig(ctx.configPath);
        ctx.cfg = config; ctx.logger.cfg = config;
        ctx.logger.log("config_reloaded", { configPath: ctx.configPath, tier1: config.tier1, tier2: config.tier2, actions: config.actions });
        return { id, result: { ok: true, reloaded: true } };
      }
      case "shutdown": {
        setTimeout(() => { try { server.close(); } catch {} process.exit(0); }, 10);
        return { id, result: { ok: true, shuttingDown: true } };
      }
      default: return { id, error: "unknown method " + method };
    }
  };
  const server = createServer((socket: Socket) => {
    let buf = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk: string) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx); buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        let req: any; try { req = JSON.parse(line); } catch (e: any) { socket.write(JSON.stringify({ id: null, error: "bad json" }) + "\n"); continue; }
        handle(req).then((res) => { try { socket.write(JSON.stringify(res) + "\n"); } catch {} }).catch((e: any) => { try { socket.write(JSON.stringify({ id: req.id, error: String(e?.message || e) }) + "\n"); } catch {} });
      }
    });
    socket.on("error", () => {});
  });
  return server;
}

export async function startDaemon(configPath = ""): Promise<void> {
  const cfgPath = configPath || expandPath(process.env.SAFETY_CONDOM_CONFIG || process.env.TC_GUARD_CONFIG || "~/.config/token-condom/guard.json");
  const { config } = loadConfig(cfgPath);
  const logger = new GuardLogger(config, cfgPath);
  const engine = new PromptGuardEngine(config);
  const merlin = new MerlinEngine(config);
  const taint = new TaintStore(config);
  const alignment = new AlignmentJudge(config, taint);
  const ctx: RpCtx = { cfg: config, configPath: cfgPath, logger, engine, merlin, taint, alignment, startedAt: Date.now(), stats: {}, scanCache: new Map(), alertTimes: new Map(), alertSuppressed: new Map(), cachePath: expandPath(config.cache?.file || ""), cacheTimer: null };
  loadScanCache(ctx);
  try {
    const pidFile = expandPath(config.pidPath);
    if (existsSync(pidFile)) {
      const existing = parseInt(readFileSync(pidFile, "utf8").trim(), 10);
      if (existing && existing !== process.pid && existsSync("/proc/" + existing)) {
        let cmd = "";
        try { cmd = readFileSync("/proc/" + existing + "/cmdline", "utf8"); } catch {}
        if (cmd.includes("daemon.js")) {
          logger.log("daemon_duplicate_exit", { pid: process.pid, existingPid: existing, socketPath: expandPath(config.socketPath) });
          process.exit(0);
        }
      }
    }
  } catch {}
  const socketPath = expandPath(config.socketPath);
  if (existsSync(socketPath)) { try { unlinkSync(socketPath); } catch {} }
  const server = buildServer(ctx);
  await new Promise<void>((resolve, reject) => server.listen(socketPath, () => resolve()).once("error", reject));
  try { chmodSync(socketPath, 0o660); } catch {}
  try { writeFileSync(expandPath(config.pidPath), String(process.pid) + "\n"); } catch {}
  logger.log("daemon_started", {
    pid: process.pid, configPath: cfgPath, socketPath, node: process.version,
    config: { enabled: config.enabled, tier1: config.tier1, tier2: config.tier2, chunking: config.chunking, merlin: { enabled: config.merlin.enabled, lowBelow: config.merlin.lowBelow, highAtOrAbove: config.merlin.highAtOrAbove, calibrate: config.merlin.calibrate }, alignment: { enabled: config.alignment.enabled, model: config.alignment.model, timeoutMs: config.alignment.timeoutMs, failOpen: config.alignment.failOpen }, scope: config.scope, actions: config.actions, decodeObfuscated: config.decodeObfuscated, threads: config.threads },
  });
  // eager load
  engine.init().catch(() => {});
  merlin.init().catch(() => {});
  let stopping = false;
  const cleanup = (sig?: string) => { if (stopping) return; stopping = true; try { logger.log("daemon_signal", { pid: process.pid, sig: sig || "unknown", ppid: process.ppid }); } catch {}
    try { if (existsSync(socketPath)) unlinkSync(socketPath); } catch {} try { unlinkSync(expandPath(config.pidPath)); } catch {} try { if (ctx.cacheTimer) clearTimeout(ctx.cacheTimer); saveScanCache(ctx); logger.log("daemon_stopped", { pid: process.pid }); } catch {} process.exit(0); };
  process.on("SIGTERM", () => cleanup("SIGTERM")); process.on("SIGINT", () => cleanup("SIGINT"));
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
if (process.argv[1] && __filename === process.argv[1]) {
  const cmd = process.argv[2] || "serve";
  if (cmd === "serve") startDaemon(process.argv[3] || "").catch((e) => { appendJsonl("~/.config/token-condom/guard.jsonl", { ts: nowIso(), event: "daemon_fatal", error: String(e?.stack || e) }); process.exit(1); });
}
