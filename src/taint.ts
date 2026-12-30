import { existsSync, readFileSync, writeFileSync, renameSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import type { GuardConfig } from "./config.js";
import { expandPath } from "./config.js";

export interface TaintEntry { ts: number; reasons: string[]; tools: string[]; }

export class TaintStore {
  private cfg: GuardConfig;
  private path: string;
  private map: Record<string, TaintEntry> = {};

  constructor(cfg: GuardConfig) {
    this.cfg = cfg;
    this.path = join(expandPath(cfg.stateDir), "taint.json");
    this.load();
  }

  private load(): void {
    try {
      if (existsSync(this.path)) {
        const obj = JSON.parse(readFileSync(this.path, "utf8"));
        if (obj && typeof obj === "object") this.map = obj;
      }
    } catch { this.map = {}; }
    this.prune();
  }

  private save(): void {
    try {
      mkdirSync(expandPath(this.cfg.stateDir), { recursive: true });
      const tmp = this.path + ".tmp";
      writeFileSync(tmp, JSON.stringify(this.map, null, 1));
      renameSync(tmp, this.path);
    } catch {}
  }

  private prune(): void {
    const now = Date.now();
    const ttl = this.cfg.alignment.taintTtlMs;
    let changed = false;
    for (const [sid, entry] of Object.entries(this.map)) {
      if (!entry || typeof entry.ts !== "number" || (ttl > 0 && now - entry.ts > ttl)) { delete this.map[sid]; changed = true; }
    }
    const keys = Object.keys(this.map);
    const max = this.cfg.alignment.maxTaintSessions;
    if (max > 0 && keys.length > max) {
      keys.sort((a, b) => this.map[a].ts - this.map[b].ts);
      for (const k of keys.slice(0, keys.length - max)) delete this.map[k];
      changed = true;
    }
    if (changed) this.save();
  }

  isTainted(sessionID: string): boolean {
    this.prune();
    return !!sessionID && !!this.map[sessionID];
  }

  get(sessionID: string): TaintEntry | null {
    this.prune();
    return this.map[sessionID] || null;
  }

  mark(sessionID: string, reason: string, tool?: string): TaintEntry | null {
    if (!sessionID) return null;
    const now = Date.now();
    const cur = this.map[sessionID] || { ts: now, reasons: [], tools: [] };
    cur.ts = now;
    if (reason && !cur.reasons.includes(reason)) cur.reasons.push(reason);
    if (tool && !cur.tools.includes(tool)) cur.tools.push(tool);
    if (cur.reasons.length > 20) cur.reasons = cur.reasons.slice(-20);
    if (cur.tools.length > 20) cur.tools = cur.tools.slice(-20);
    this.map[sessionID] = cur;
    this.save();
    return cur;
  }

  clear(sessionID: string): boolean {
    const had = !!this.map[sessionID];
    delete this.map[sessionID];
    this.save();
    return had;
  }

  list(): Record<string, TaintEntry> {
    this.prune();
    return { ...this.map };
  }

  snapshot(): Record<string, unknown> {
    return { path: this.path, sessions: Object.keys(this.map).length };
  }
}
