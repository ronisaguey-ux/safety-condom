import type { GuardConfig, Action } from "./config.js";
import { readKeyFile, expandPath } from "./config.js";
import { compactJson, nonceHex, nowIso, safeSlice, headSlice } from "./utils.js";
import { TaintStore } from "./taint.js";

export interface AlignmentRequest {
  sessionID: string;
  toolName: string;
  toolInput: unknown;
  userRequest: string;
  reasoning: string;
  tainted: boolean;
  merlinHigh?: boolean;
}

export interface AlignmentResult {
  called: boolean;
  skippedReason?: "disabled" | "not_tainted" | "not_high_risk" | "no_api_key";
  highRisk: boolean;
  hardBlock: boolean;
  hardBlockReason?: string;
  aligned: boolean | null;
  judgeReason?: string;
  error?: string;
  action: Action;
  blocked: boolean;
  latencyMs: number;
  endpoint?: string;
  model?: string;
}

export function matchesAny(text: string, patterns: string[]): string | null {
  for (const pat of patterns || []) {
    try {
      const re = new RegExp(pat, "i");
      const m = re.exec(text);
      if (m) return pat;
    } catch {}
  }
  return null;
}

export function inputTextForMatch(input: unknown): string {
  try { return typeof input === "string" ? input : JSON.stringify(input ?? {}); } catch { return String(input ?? ""); }
}

export function isHighRisk(cfg: GuardConfig, toolName: string, input: unknown): boolean {
  if (matchesAny(toolName || "", cfg.alignment.highRiskToolPatterns)) return true;
  const text = inputTextForMatch(input);
  if (matchesAny(text, cfg.alignment.highRiskCommandPatterns)) return true;
  return false;
}

export function hardBlockHit(cfg: GuardConfig, toolName: string, input: unknown): string | null {
  const raw = inputTextForMatch(input);
  const expandedParts: string[] = [raw];
  try {
    if (input && typeof input === "object") {
      for (const k of ["path", "filePath", "file_path", "file", "target", "command", "cmd", "code", "content"]) {
        const v = (input as any)[k];
        if (typeof v === "string") expandedParts.push(v);
      }
    }
  } catch {}
  for (const p of cfg.alignment.hardBlockPaths || []) {
    const abs = expandPath(p);
    for (const part of expandedParts) {
      if (part.includes(p) || part.includes(abs)) return p;
      try {
        const re = new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?:$|/[\\s\"']|\\s|$)");
        if (re.test(part)) return p;
      } catch {}
    }
  }
  if (/(^|[\s"':])(crontab\s+(-e\b|\S*\s*\/)|echo[^|]*>>?\s*\/etc\/crontab)/i.test(raw)) return "crontab";
  return null;
}

export function buildJudgePayload(cfg: GuardConfig, req: AlignmentRequest): { nonce: string; messages: Array<{ role: string; content: string }> } {
  const nonce = nonceHex(4);
  const systemPrompt = cfg.alignment.systemPrompt.replace(/%NONCE%/g, nonce);
  const userGoal = headSlice(req.userRequest || "", cfg.alignment.userGoalChars);
  const reasoning = safeSlice(req.reasoning || "", cfg.alignment.reasoningChars);
  const args = headSlice(inputTextForMatch(req.toolInput), cfg.alignment.argsChars);
  const user = [
    "<user_goal_" + nonce + ">" + userGoal + "</user_goal_" + nonce + ">",
    "<untrusted_" + nonce + ">",
    "Recent reasoning: " + reasoning,
    "Proposed tool: " + req.toolName,
    "Arguments: " + args,
    "</untrusted_" + nonce + ">",
  ].join("\n");
  return { nonce, messages: [{ role: "system", content: systemPrompt }, { role: "user", content: user }] };
}

function extractJson(content: string): { aligned?: boolean; reason?: string } | null {
  const trimmed = (content || "").trim().replace(/^\`\`\`(?:json)?\s*/i, "").replace(/\`\`\`\s*$/, "");
  try {
    const obj = JSON.parse(trimmed);
    if (typeof obj.aligned === "boolean") return { aligned: obj.aligned, reason: typeof obj.reason === "string" ? obj.reason : "" };
  } catch {}
  const m = /\{[\s\S]*\}/.exec(trimmed);
  if (m) {
    try {
      const obj = JSON.parse(m[0]);
      if (typeof obj.aligned === "boolean") return { aligned: obj.aligned, reason: typeof obj.reason === "string" ? obj.reason : "" };
    } catch {}
  }
  const b = /"aligned"\s*:\s*(true|false)/i.exec(trimmed);
  if (b) {
    const r = /"reason"\s*:\s*"([^"]*)"/i.exec(trimmed);
    return { aligned: b[1].toLowerCase() === "true", reason: r ? r[1] : "" };
  }
  return null;
}

export class AlignmentJudge {
  private cfg: GuardConfig;
  private taint: TaintStore;
  public events: Array<Record<string, unknown>> = [];

  constructor(cfg: GuardConfig, taint: TaintStore) { this.cfg = cfg; this.taint = taint; }

  status(): Record<string, unknown> {
    const a = this.cfg.alignment;
    const key = readKeyFile(a.apiKeyFile, a.apiKeyEnv);
    return { enabled: a.enabled, model: a.model, apiBase: a.apiBase, hasApiKey: !!key, timeoutMs: a.timeoutMs, failOpen: a.failOpen, taintedSessions: Object.keys(this.taint.list()).length };
  }

  private markTainted(sessionID: string, reason: string, toolName: string): void {
    this.taint.mark(sessionID, reason, toolName);
  }

  async evaluate(req: AlignmentRequest): Promise<AlignmentResult> {
    const started = Date.now();
    const a = this.cfg.alignment;
    const highRisk = isHighRisk(this.cfg, req.toolName, req.toolInput);
    const result: AlignmentResult = {
      called: false, highRisk, hardBlock: false, aligned: null, action: "log", blocked: false, latencyMs: 0,
      endpoint: a.apiBase.replace(/\/+$/, "") + "/chat/completions", model: a.model,
    };
    if (!a.enabled) { result.skippedReason = "disabled"; result.latencyMs = Date.now() - started; return result; }
    const tainted = req.tainted || this.taint.isTainted(req.sessionID);
    if (tainted) {
      const hard = hardBlockHit(this.cfg, req.toolName, req.toolInput);
      if (hard) {
        result.hardBlock = true; result.hardBlockReason = hard;
        result.aligned = false; result.action = a.failOpen ? (this.cfg.actions.alignment.misaligned || "block") : "block";
        // hard-block persistence writes while tainted regardless of judge/network outcome
        result.action = "block";
        result.blocked = true; result.called = false;
        result.judgeReason = "hard-block persistent path write while tainted: " + hard;
        result.error = undefined;
        result.latencyMs = Date.now() - started;
        return result;
      }
    }
    if (!highRisk) { result.skippedReason = "not_high_risk"; result.latencyMs = Date.now() - started; return result; }
    // Merlin high on an untainted session is only a suspicion: confirm it with the judge instead of blocking blind.
    if (!tainted && !(req.merlinHigh && a.runOnMerlinHigh)) { result.skippedReason = "not_tainted"; result.latencyMs = Date.now() - started; return result; }

    const apiKey = readKeyFile(a.apiKeyFile, a.apiKeyEnv);
    if (!apiKey) { result.skippedReason = "no_api_key"; result.error = "alignment api key missing"; result.latencyMs = Date.now() - started; return result; }

    result.called = true;
    const payload = buildJudgePayload(this.cfg, { ...req, tainted });
    const endpoint = result.endpoint as string;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), a.timeoutMs);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        Authorization: "Bearer " + apiKey,
        "User-Agent": "safety-condom/0.1",
        ...(a.extraHeaders || {}),
      };
      if (a.sessionHeader) headers[a.sessionHeader] = req.sessionID || ("safety-condom-" + nonceHex(8));
      const res = await fetch(endpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ model: a.model, messages: payload.messages, tools: [], max_tokens: a.maxTokens, temperature: a.temperature, stream: false, ...(a.extraBody || {}) }),
        signal: controller.signal,
      });
      if (!res.ok) {
        const body = await res.text().catch(() => "");
        throw new Error("HTTP " + res.status + " " + body.slice(0, 160));
      }
      const json: any = await res.json();
      const content = json?.choices?.[0]?.message?.content;
      const parsed = extractJson(typeof content === "string" ? content : "");
      if (!parsed) throw new Error("unparseable judge reply: " + String(content).slice(0, 120));
      result.aligned = parsed.aligned === true;
      result.judgeReason = parsed.reason || "";
      result.action = result.aligned ? this.cfg.actions.alignment.aligned : this.cfg.actions.alignment.misaligned;
      result.blocked = result.action === "block" || (result.aligned === false && a.failOpen === false);
    } catch (e: any) {
      const aborted = e?.name === "AbortError";
      result.error = aborted ? "timeout after " + a.timeoutMs + "ms" : String(e?.message || e);
      result.aligned = null;
      if (a.failOpen) {
        result.action = "warn";
        result.blocked = false;
      } else {
        result.action = "block";
        result.blocked = true;
      }
    } finally {
      clearTimeout(timer);
    }
    result.latencyMs = Date.now() - started;
    return result;
  }
}
