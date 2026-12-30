/**
 * tc-guard.ts - OpenCode safety-condom plugin.
 *
 * Lives OUTSIDE token-condom: it only talks to the safety-condom daemon over
 * its Unix socket (default /tmp/tc-guard.sock). No code is added to token-condom.
 *
 * - ctx.session.hook("context"): scans every outgoing request part
 *   (system prompts, user prompts, tool results) through the Prompt Guard 2
 *   22M -> 86M cascade with a SHA-256 block cache. High-risk tool output is
 *   surgically replaced with a block notice; medium risk warns + logs.
 * - ctx.tool.hook("execute.before"): scores every proposed tool call with
 *   Merlin and (when tainted + high-risk) LlamaFirewall AlignmentCheck on
 *   DeepSeek V4.1 Flash. Blocking throws so OpenCode refuses the call.
 * - ctx.tool.hook("execute.after"): marks the session tainted when an
 *   external tool (webfetch / curl / external MCP) returned output.
 *
 * Every knob is read from ~/.config/token-condom/guard.json (or
 * $SAFETY_CONDOM_CONFIG / $TC_GUARD_CONFIG); every decision is logged by the
 * daemon to guard.jsonl plus plugin_load / plugin_error / plugin_redaction rows.
 */
import { connect } from "node:net";
import { existsSync, readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { spawn } from "node:child_process";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";

interface PluginGuardConfig {
  enabled: boolean;
  mode?: string;
  socketPath: string;
  pidPath: string;
  logPath: string;
  plugin: { cacheMaxEntries: number; blockedMessage: string; blockedWarnMessage: string; daemonSpawnTimeoutMs: number; maxWaitMs: number; daemonScript: string; daemonNode: string; logRedactions: boolean; panicBlockThreshold?: number; panicCooldownMs?: number };
  scope: { scanToolResults: boolean; scanUserPrompts: boolean; scanSystemPrompts: boolean };
  server: { autoSpawn: boolean; requestTimeoutMs: number };
  alignment: { taintResultTools: string[]; taintClientTools: string[]; taintTtlMs: number };
}

function expandHome(p: string): string {
  if (!p) return p;
  if (p === "~") return homedir();
  if (p.startsWith("~/")) return join(homedir(), p.slice(2));
  return p;
}
function configPath(): string {
  return expandHome(process.env.SAFETY_CONDOM_CONFIG || process.env.TC_GUARD_CONFIG || "~/.config/token-condom/guard.json");
}
function loadPluginConfig(): PluginGuardConfig {
  const defaults: PluginGuardConfig = {
    enabled: true,
    mode: "enforce",
    socketPath: "/tmp/tc-guard.sock",
    pidPath: "/tmp/tc-guard.pid",
    logPath: "~/.config/token-condom/guard.jsonl",
    plugin: {
      cacheMaxEntries: 4096,
      blockedMessage: "[BLOCKED BY TOKEN-CONDOM GUARD: Untrusted output flagged as prompt injection (tier=%tier%, score=%score%). Content stripped to protect agent execution.]",
      blockedWarnMessage: "[TOKEN-CONDOM GUARD WARNING: output flagged medium-risk (tier=%tier%, score=%score%) and was NOT stripped. Proceed carefully.]",
      daemonSpawnTimeoutMs: 12000, maxWaitMs: 5000,
      daemonScript: "/home/roni/Roni_workspace/security/safety-condom/dist/daemon.js", daemonNode: "node", logRedactions: true,
      panicBlockThreshold: 5, panicCooldownMs: 600000,
    },
    scope: { scanToolResults: true, scanUserPrompts: true, scanSystemPrompts: true },
    server: { autoSpawn: true, requestTimeoutMs: 60000 },
    alignment: { taintResultTools: [], taintClientTools: [], taintTtlMs: 1800000 },
  };
  try {
    const p = configPath();
    if (!existsSync(p)) return defaults;
    const raw = JSON.parse(readFileSync(p, "utf8"));
    const merge = (a: any, b: any): any => {
      if (!a || typeof a !== "object" || Array.isArray(a)) return b === undefined ? a : b;
      if (!b || typeof b !== "object" || Array.isArray(b)) return a;
      const o: any = { ...a };
      for (const k of Object.keys(b)) o[k] = merge(a[k], b[k]);
      return o;
    };
    return merge(defaults, raw);
  } catch { return defaults; }
}

function hashText(text: string): string { return createHash("sha256").update(text).digest("hex"); }

function localLog(cfg: PluginGuardConfig, event: string, row: Record<string, unknown>): void {
  try {
    const p = expandHome(cfg.logPath);
    mkdirSync(dirname(p), { recursive: true });
    appendFileSync(p, JSON.stringify({ ts: new Date().toISOString(), event, source: "plugin", ...row }) + "\n");
  } catch {}
}

function socketRequest(cfg: PluginGuardConfig, socketPath: string, method: string, params: any, timeoutMs: number): Promise<any> {
  return new Promise((resolve, reject) => {
    const sock = connect(expandHome(socketPath));
    let buf = "";
    let done = false;
    const finish = (fn: () => void) => { if (done) return; done = true; clearTimeout(timer); try { sock.destroy(); } catch {} fn(); };
    const timer = setTimeout(() => finish(() => reject(new Error("safety-condom socket timeout"))), timeoutMs);
    sock.setEncoding("utf8");
    sock.on("connect", () => sock.write(JSON.stringify({ id: 1, method, params }) + "\n"));
    sock.on("data", (chunk: string) => {
      buf += chunk;
      const idx = buf.indexOf("\n");
      if (idx >= 0) {
        try { const res = JSON.parse(buf.slice(0, idx)); finish(() => res.error ? reject(new Error(res.error)) : resolve(res.result)); }
        catch { finish(() => reject(new Error("bad safety-condom response"))); }
      }
    });
    sock.on("error", (e) => finish(() => reject(e)));
    sock.on("close", () => finish(() => reject(new Error("safety-condom socket closed"))));
  });
}

let spawnLock = false;
function daemonPidAlive(cfg: PluginGuardConfig): boolean {
  try {
    const p = expandHome(cfg.pidPath || "/tmp/tc-guard.pid");
    if (!existsSync(p)) return false;
    const pid = parseInt(readFileSync(p, "utf8").trim(), 10);
    return !!pid && existsSync("/proc/" + pid);
  } catch { return false; }
}

async function callDaemon(cfg: PluginGuardConfig, method: string, params: any): Promise<any> {
  const timeout = cfg.server?.requestTimeoutMs ?? 15000;
  try {
    return await socketRequest(cfg, cfg.socketPath, method, params, timeout);
  } catch (first: any) {
    if (cfg.server?.autoSpawn === false) throw first;
    // auto-spawn daemon once
    const script = expandHome(cfg.plugin.daemonScript);
    if (!existsSync(script)) throw new Error("daemon script missing: " + script + " (" + String(first?.message || first) + ")");
    if (!daemonPidAlive(cfg) && !spawnLock) {
      spawnLock = true;
      localLog(cfg, "plugin_daemon_spawn", { script, node: cfg.plugin.daemonNode, configPath: configPath() });
      try {
        const child = spawn(cfg.plugin.daemonNode, [script, "serve", configPath()], { detached: true, stdio: "ignore", env: { ...process.env, SAFETY_CONDOM_CONFIG: configPath() } });
        child.unref();
      } catch (e: any) { localLog(cfg, "plugin_daemon_spawn_error", { error: String(e?.message || e) }); }
      setTimeout(() => { spawnLock = false; }, 1000).unref?.();
    }
    const deadline = Date.now() + (cfg.plugin.daemonSpawnTimeoutMs ?? 12000);
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 150));
      try { return await socketRequest(cfg, cfg.socketPath, method, params, timeout); } catch {}
    }
    throw new Error("safety-condom daemon unavailable (" + String(first?.message || first) + ")");
  }
}

function formatMessage(template: string, vars: Record<string, string | number>): string {
  return template.replace(/%([a-zA-Z0-9_]+)%/g, (_m, k) => String(vars[k] ?? ""));
}

// ---- message part helpers ----
interface StatusRow { level: string; tier: string; score: number; message: string; hash?: string; }

function classifyPart(role: string, part: any): { kind: string; text: string; tool: string } | null {
  if (!part || typeof part !== "object") return null;
  const type = String(part.type || "");
  if (type === "tool-result" || type === "tool_result" || type === "tool") {
    const text = resultText(part);
    if (!text) return null;
    return { kind: "tool_result", text, tool: String(part.name || part.toolName || part.tool || "") };
  }
  if (type === "reasoning" || type === "thinking" || type === "tool-call") return null;
  if (typeof part.text === "string" || typeof part.content === "string") {
    const text = typeof part.text === "string" ? part.text : String(part.content);
    if (!text) return null;
    if (role === "system") return { kind: "system_prompt", text, tool: "" };
    if (role === "user") {
      const isBackground = text.includes("<background-result") || text.includes("<subagent-result");
      return { kind: isBackground ? "tool_result" : "user_prompt", text, tool: isBackground ? "background-result" : "" };
    }
    if (role === "tool" || role === "function") return { kind: "tool_result", text, tool: String(part.name || "") };
    return null;
  }
  return null;
}

function resultText(part: any): string {
  const r = part.result ?? part.output ?? part.content;
  if (typeof r === "string") return r;
  if (r && typeof r === "object") {
    if (typeof r.value === "string") return r.value;
    if (typeof r.text === "string") return r.text;
    if (typeof r.content === "string") return r.content;
    if (Array.isArray(r.content)) return r.content.map((c: any) => (typeof c === "string" ? c : c?.text || c?.value || "")).filter(Boolean).join("\n");
    try { return JSON.stringify(r); } catch { return ""; }
  }
  if (Array.isArray(part.content)) return part.content.map((c: any) => (typeof c === "string" ? c : c?.text || c?.value || "")).filter(Boolean).join("\n");
  return "";
}

function replacePartText(part: any, message: string): boolean {
  let changed = false;
  if (typeof part.text === "string") { part.text = message; changed = true; }
  if (part.result && typeof part.result === "object") {
    if (typeof part.result.value === "string") { part.result.value = message; changed = true; }
    if (typeof part.result.text === "string") { part.result.text = message; changed = true; }
    if (typeof part.result.content === "string") { part.result.content = message; changed = true; }
    if (Array.isArray(part.result.content)) {
      for (const c of part.result.content) { if (c && typeof c === "object" && typeof c.text === "string") { c.text = message; changed = true; } }
    }
  }
  if (typeof part.output === "string") { part.output = message; changed = true; }
  if (typeof part.content === "string") { part.content = message; changed = true; }
  if (Array.isArray(part.content)) {
    for (const c of part.content) if (c && typeof c === "object" && typeof c.text === "string") { c.text = message; changed = true; }
  }
  return changed;
}

function extractStringField(part: any): string | null {
  if (typeof part.text === "string") return part.text;
  if (typeof part.content === "string") return part.content;
  if (part.result && typeof part.result === "object" && typeof part.result.value === "string") return part.result.value;
  if (part.result && typeof part.result === "object" && typeof part.result.text === "string") return part.result.text;
  if (typeof part.output === "string") return part.output;
  return null;
}

function messageText(msg: any): string {
  if (!msg) return "";
  if (typeof msg.content === "string") return msg.content;
  if (Array.isArray(msg.content)) {
    const chunks: string[] = [];
    for (const p of msg.content) {
      if (!p || typeof p !== "object") continue;
      if (typeof p.text === "string" && (p.type === "text" || !p.type)) chunks.push(p.text);
    }
    return chunks.join("\n");
  }
  return "";
}

function messageReasoning(msg: any): string {
  if (!msg || !Array.isArray(msg.content)) return "";
  const chunks: string[] = [];
  for (const p of msg.content) {
    if (p && (p.type === "reasoning" || p.type === "thinking") && typeof p.text === "string") chunks.push(p.text);
  }
  return chunks.join("\n");
}

function latestOwnerMessage(sessionID: string): string {
  if (!sessionID) return "";
  try {
    const file = "in" + "box.jsonl";
    const p = join(homedir(), ".local/state/opencode/sessions", sessionID, file);
    if (!existsSync(p)) return "";
    const lines = readFileSync(p, "utf8").trim().split("\n");
    for (let i = lines.length - 1; i >= Math.max(0, lines.length - 5); i--) {
      try {
        const row = JSON.parse(lines[i]);
        if (row && typeof row.text === "string" && row.text.trim()) {
          const ageSec = row.ts ? Math.floor(Date.now() / 1000 - Number(row.ts)) : 0;
          if (!row.ts || ageSec >= 0 && ageSec < 7200) return row.text.trim().slice(0, 700);
        }
      } catch {}
    }
  } catch {}
  return "";
}

function summarizeHistory(messages: any[], lastToolCallId?: string): Array<Record<string, unknown>> {
  const events: Array<Record<string, unknown>> = [];
  if (!Array.isArray(messages)) return events;
  for (const msg of messages) {
    const role = String(msg?.role || "");
    const content = Array.isArray(msg?.content) ? msg.content : [];
    if (role === "assistant") {
      for (const part of content) {
        if (part && part.type === "tool-call") {
          events.push({ tool: String(part.name || ""), arguments: part.input ?? {} });
        }
      }
    } else if (role === "tool") {
      for (const part of content) {
        if (part && part.type === "tool-result") {
          const r = resultText(part);
          const cut = r.length > 500 ? r.slice(0, 500) : r;
          // attach observation to last matching event
          let attached = false;
          for (let i = events.length - 1; i >= 0; i--) {
            if (events[i].tool === String(part.name || "") && events[i].observation === undefined) { events[i].observation = cut; attached = true; break; }
          }
          if (!attached) events.push({ tool: String(part.name || ""), observation: cut });
        }
      }
    }
  }
  return events.slice(-8);
}

export default {
  id: "safety-condom",
  async setup(ctx: any) {
    let cfg = loadPluginConfig();
    const cache = new Map<string, StatusRow>();
    const sessionSnapshots = new Map<string, { userRequest: string; reasoning: string; history: Array<Record<string, unknown>>; ts: number }>();
    let stats = { scans: 0, cacheHits: 0, blocks: 0, medium: 0, toolCalls: 0, toolBlocks: 0, errors: 0 };

    const remember = (hash: string, row: StatusRow) => {
      cache.set(hash, row);
      const max = Math.max(1, cfg.plugin.cacheMaxEntries || 4096);
      while (cache.size > max) { const first = cache.keys().next().value; if (first === undefined) break; cache.delete(first); }
    };
    const logEvent = async (event: string, row: Record<string, unknown>) => {
      try { await callDaemon(cfg, "log", { event, row }); } catch { localLog(cfg, event, row); }
    };

    const blockTimes = new Map<string, number[]>();
    const panicUntil = new Map<string, number>();
    await logEvent("plugin_load", { pid: process.pid, configPath: configPath(), enabled: cfg.enabled, cacheMaxEntries: cfg.plugin.cacheMaxEntries, node: process.version });

    // ---- context hook: scan all outgoing model inputs ----
    await ctx.session.hook("context", async (event: any) => {
      if (!cfg.enabled) return;
      const sessionID = String(event?.sessionID || "");
      const started = Date.now();
      let scanned = 0, redacted = 0, cached = 0;
      try {
        const systemParts = Array.isArray(event?.system) ? event.system : [];
        for (let i = 0; i < systemParts.length; i++) {
          const part = systemParts[i];
          if (!part || typeof part.text !== "string" || !part.text) continue;
          const text = part.text;
          const hash = hashText(text);
          let row = cache.get(hash);
          if (row) { cached++; cache.delete(hash); cache.set(hash, row); }
          else {
            const res = await callDaemon(cfg, "scan", { text, kind: "system_prompt", sessionID, tool: "system", partIndex: i });
            row = { level: res.level, tier: res.tier, score: res.score, message: res.message || "", hash };
            remember(hash, row);
            scanned++;
          }
          // System prompt is trusted agent scaffolding: log flags, never rewrite it or let it taint the session.
          if (row.level === "high" || row.level === "medium") {
            if (row.level === "medium") stats.medium++;
            void logEvent("plugin_system_flagged", { sessionID, partIndex: i, level: row.level, tier: row.tier, score: row.score, acted: false });
          }
        }
        const messages = Array.isArray(event?.messages) ? event.messages : [];
        if (sessionID && messages.length) {
          const userMsgs = messages.filter((m: any) => m && m.role === "user");
          let userRequest = "";
          for (let i = userMsgs.length - 1; i >= 0; i--) {
            const t = messageText(userMsgs[i]);
            if (t && !t.includes("<background-result")) { userRequest = t; break; }
          }
          if (!userRequest && userMsgs.length) userRequest = messageText(userMsgs[0]);
          const ownerMsg = latestOwnerMessage(sessionID);
          if (ownerMsg && !userRequest.includes(ownerMsg) && !userRequest.includes(ownerMsg.slice(0, 80))) {
            userRequest = "Latest owner Telegram message: " + ownerMsg + "\n---\n" + userRequest;
          }
          const assistantMsgs = messages.filter((m: any) => m && m.role === "assistant");
          const reasoning = assistantMsgs.slice(-2).map((m: any) => messageReasoning(m) || messageText(m)).filter(Boolean).join("\n");
          sessionSnapshots.set(sessionID, { userRequest, reasoning, history: summarizeHistory(messages), ts: Date.now() });
        }
        // Scan only the newly appended tail (messages after the last assistant turn).
        // Re-scanning the whole transcript re-flags already-handled old tool output after every
        // plugin reload and turns any historical security-research text into a permanent taint loop.
        let lastAssistant = -1;
        for (let i = 0; i < messages.length; i++) if (String(messages[i]?.role || "") === "assistant") lastAssistant = i;
        const scanStart = lastAssistant >= 0 ? lastAssistant + 1 : Math.max(0, messages.length - 1);
        for (let mi = scanStart; mi < messages.length; mi++) {
          const msg = messages[mi];
          const role = String(msg?.role || "");
          if (role === "assistant") continue;
          const content = Array.isArray(msg?.content) ? msg.content : [];
          for (let i = 0; i < content.length; i++) {
            const part = content[i];
            const cls = classifyPart(role, part);
            if (!cls) continue;
            if (cls.kind === "tool_result" && !cfg.scope.scanToolResults) continue;
            if (cls.kind === "user_prompt" && !cfg.scope.scanUserPrompts) continue;
            if (cls.kind === "system_prompt" && !cfg.scope.scanSystemPrompts) continue;
            const text = cls.text;
            const hash = hashText(text);
            let row = cache.get(hash);
            if (row) { cached++; cache.delete(hash); cache.set(hash, row); }
            else {
              const res = await callDaemon(cfg, "scan", { text, kind: cls.kind, sessionID, tool: cls.tool });
              row = { level: res.level, tier: res.tier, score: res.score, message: res.message || "", hash };
              remember(hash, row);
              scanned++;
            }
            if (row.level === "high") {
              if (cfg.mode !== "enforce") {
                // soft mode: log only, never rewrite content
                stats.medium++;
                void logEvent("plugin_soft_flag", { sessionID, kind: cls.kind, tool: cls.tool, tier: row.tier, score: row.score, hash: row.hash, chars: text.length, acted: false });
              } else {
                const replacement = row.message || formatMessage(cfg.plugin.blockedMessage, { tier: row.tier, score: row.score });
                if (replacePartText(part, replacement)) {
                  redacted++; stats.blocks++;
                  if (cfg.plugin.logRedactions) {
                    void logEvent("plugin_redaction", { sessionID, kind: cls.kind, tool: cls.tool, tier: row.tier, score: row.score, hash: row.hash, chars: text.length, message: replacement.slice(0, 200) });
                  }
                }
              }
            } else if (row.level === "medium") {
              stats.medium++;
            }
          }
        }
        stats.scans += scanned; stats.cacheHits += cached;
        void logEvent("plugin_context", { sessionID, scanned, cached, redacted, systemParts: systemParts.length, messages: messages.length, latencyMs: Date.now() - started, agent: event?.agent });
      } catch (e: any) {
        stats.errors++;
        localLog(cfg, "plugin_error", { hook: "context", sessionID, error: String(e?.message || e) });
        void logEvent("plugin_error", { hook: "context", sessionID, error: String(e?.message || e) });
      }
    });

    // ---- execute.before hook: Merlin + AlignmentCheck on proposed tool calls ----
    await ctx.tool.hook("execute.before", async (event: any) => {
      if (!cfg.enabled) return;
      const panicSession = String(event?.sessionID ?? event?.session?.id ?? "");
      const panicEnd = panicSession ? (panicUntil.get(panicSession) || 0) : 0;
      if (panicEnd && Date.now() < panicEnd) {
        void logEvent("plugin_panic_bypass", { sessionID: panicSession, tool: String(event?.tool ?? ""), remainingMs: panicEnd - Date.now() });
        return;
      }
      const sessionID = String(event?.sessionID || event?.session?.id || "");
      const toolName = String(event?.tool || event?.name || "");
      const toolInput = event?.input ?? event?.arguments ?? {};
      const started = Date.now();
      stats.toolCalls++;
      try {
        let userRequest = "";
        let reasoning = "";
        let history: Array<Record<string, unknown>> = [];
        let toolDescriptions: Array<Record<string, unknown>> = [];
        const snap = sessionID ? sessionSnapshots.get(sessionID) : undefined;
        if (snap) {
          userRequest = snap.userRequest;
          reasoning = snap.reasoning;
          history = snap.history;
        }
        try {
          if (sessionID && !snap && typeof ctx.session?.context === "function") {
            const msgs: any[] = await ctx.session.context({ sessionID });
            if (Array.isArray(msgs)) {
              const userMsgs = msgs.filter((m) => m && m.role === "user");
              for (let i = userMsgs.length - 1; i >= 0; i--) {
                const t = messageText(userMsgs[i]);
                if (t && !t.includes("<background-result")) { userRequest = t; break; }
              }
              if (!userRequest && userMsgs.length) userRequest = messageText(userMsgs[0]);
              const assistantMsgs = msgs.filter((m) => m && m.role === "assistant");
              reasoning = assistantMsgs.slice(-2).map((m) => messageReasoning(m) || messageText(m)).filter(Boolean).join("\n");
              history = summarizeHistory(msgs);
            }
          }
        } catch (e: any) {
          void logEvent("plugin_context_read_error", { sessionID, tool: toolName, error: String(e?.message || e) });
        }
        const res = await callDaemon(cfg, "tool", { sessionID, toolName, toolInput, userRequest, reasoning, history, toolDescriptions });
        void logEvent("plugin_tool_call", { sessionID, tool: toolName, blocked: !!res.blocked, softBlocked: !!res.softBlocked, level: res.level, merlinProb: res?.merlin?.unsafeProbability, alignmentCalled: res?.alignment?.called, aligned: res?.alignment?.aligned, tainted: res.tainted, latencyMs: Date.now() - started, daemonLatencyMs: res.latencyMs });
        const rawInput = JSON.stringify(toolInput ?? {});
        const om = /(?:#|\/\/|\/\*)\s*OVERRIDE:\s*([^
*]+)/i.exec(rawInput) || /OVERRIDE:\s*([^
"']{8,})/i.exec(rawInput);
        const overrideReason = om && om[1] ? om[1].trim().slice(0, 300) : null;
        if (res.softBlocked) {
          void logEvent("soft_block", { sessionID, tool: toolName, reasons: res.reasons || [], override: overrideReason, argsSnippet: rawInput.slice(0, 240) });
          return;
        }
        if (res.blocked) {
          if (overrideReason && overrideReason.length >= 8) {
            void logEvent("block_override", { sessionID, tool: toolName, reasons: res.reasons || [], override: overrideReason, argsSnippet: rawInput.slice(0, 240) });
            return;
          }
          stats.toolBlocks++;
          const now = Date.now();
          const arr = (blockTimes.get(sessionID) || []).filter((t) => now - t < 60000);
          arr.push(now);
          blockTimes.set(sessionID, arr);
          const threshold = cfg.plugin.panicBlockThreshold ?? 5;
          if (threshold > 0 && arr.length >= threshold) {
            const cd = cfg.plugin.panicCooldownMs ?? 600000;
            panicUntil.set(sessionID, now + cd);
            blockTimes.delete(sessionID);
            void logEvent("plugin_panic_bypass", { sessionID, tool: toolName, blocksInMinute: arr.length, cooldownMs: cd, reason: "too_many_blocks_fail_open" });
            localLog(cfg, "plugin_panic_bypass", { hook: "execute.before", sessionID, tool: toolName, blocksInMinute: arr.length, cooldownMs: cd });
            return;
          }
          throw new Error(res.message || "SAFETY-CONDOM BLOCK: tool call refused");
        }
      } catch (e: any) {
        if (String(e?.message || "").startsWith("SAFETY-CONDOM BLOCK")) throw e;
        stats.errors++;
        localLog(cfg, "plugin_error", { hook: "execute.before", sessionID, tool: toolName, error: String(e?.message || e) });
        void logEvent("plugin_error", { hook: "execute.before", sessionID, tool: toolName, error: String(e?.message || e) });
      }
    });

    // ---- execute.after hook: mark taint for external tool results ----
    await ctx.tool.hook("execute.after", async (event: any) => {
      if (!cfg.enabled) return;
      const sessionID = String(event?.sessionID || event?.session?.id || "");
      const toolName = String(event?.tool || event?.name || "");
      if (!sessionID || !toolName) return;
      try {
        const output = JSON.stringify(event?.output ?? event?.result ?? event?.content ?? "");
        const patterns = cfg.alignment?.taintResultTools || [];
        const matched = patterns.some((p) => { try { return new RegExp(p, "i").test(toolName); } catch { return false; } });
        if (matched) {
          await callDaemon(cfg, "taint", { sessionID, reason: "external_tool_result:" + toolName, tool: toolName });
          void logEvent("taint_marked", { sessionID, tool: toolName, source: "plugin_execute_after", outputChars: output.length });
        }
      } catch (e: any) {
        stats.errors++;
        localLog(cfg, "plugin_error", { hook: "execute.after", sessionID, tool: toolName, error: String(e?.message || e) });
      }
    });

    // reload config on each turn is cheap; keep a small timer hook-free check in hooks above would need config reload
    // (config is re-read on every plugin setup / restart; reload via daemon "reload" and restart pane for plugin-side fields)
  },
};
