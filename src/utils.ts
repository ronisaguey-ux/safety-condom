import { createHash, randomBytes } from "node:crypto";
import { readFileSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { expandPath } from "./config.js";

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

export function hashSlice(h: string): string { return h.slice(0, 16); }

export function nonceHex(bytes = 4): string { return randomBytes(bytes).toString("hex"); }

export function nowIso(): string { return new Date().toISOString(); }

export function truncateSnippet(text: string, max: number): string {
  if (!text) return "";
  if (text.length <= max) return text;
  return text.slice(0, max) + "…";
}

export function compactJson(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === undefined || value === null) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return JSON.stringify(value.map((v) => (isObj(v) ? sortObj(v) : v)));
  return JSON.stringify(sortObj(value as Record<string, unknown>));
}

function isObj(v: unknown): v is Record<string, unknown> { return !!v && typeof v === "object" && !Array.isArray(v); }

function sortObj(obj: Record<string, unknown>): unknown {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(obj).sort()) {
    const v = (obj as Record<string, unknown>)[k];
    if (v === undefined) continue;
    out[k] = isObj(v) ? sortObj(v) : Array.isArray(v) ? v.map((x) => (isObj(x) ? sortObj(x) : x)) : v;
  }
  return out;
}

export function safeSlice(text: string, max: number): string {
  if (typeof text !== "string") return "";
  return text.length <= max ? text : text.slice(-max);
}

export function headSlice(text: string, max: number): string {
  if (typeof text !== "string") return "";
  return text.length <= max ? text : text.slice(0, max);
}

export function sigmoid(x: number): number {
  if (x >= 0) return 1 / (1 + Math.exp(-x));
  const e = Math.exp(x);
  return e / (1 + e);
}

export function softmax2(a: number, b: number): [number, number] {
  const m = Math.max(a, b);
  const ea = Math.exp(a - m), eb = Math.exp(b - m);
  return [ea / (ea + eb), eb / (ea + eb)];
}

export function readJsonFile(p: string): any {
  const abs = expandPath(p);
  if (!existsSync(abs)) return null;
  try { return JSON.parse(readFileSync(abs, "utf8")); } catch { return null; }
}

export function fileExists(p: string): boolean {
  try { return existsSync(expandPath(p)) && statSync(expandPath(p)).isFile(); } catch { return false; }
}

export function modelDir(modelsDir: string, name: string): string { return join(expandPath(modelsDir), name); }

// ---- obfuscation decoding ----
export interface DecodeResult { text: string; appended: string[]; base64Count: number; percentCount: number; }

export function decodeObfuscated(input: string, opts: { base64MinLen: number; percentMinRun: number; maxDecodedChars: number }): DecodeResult {
  const appended: string[] = [];
  let base64Count = 0, percentCount = 0;
  let budget = opts.maxDecodedChars;
  try {
    const b64Re = new RegExp("[A-Za-z0-9+/]{" + Math.max(8, opts.base64MinLen) + ",}={0,2}", "g");
    for (const m of input.matchAll(b64Re)) {
      if (budget <= 0) break;
      const raw = m[0];
      if (raw.length % 4 === 1) continue;
      try {
        const buf = Buffer.from(raw, raw.endsWith("=") || raw.endsWith("==") ? "base64" : "base64");
        if (buf.length < 8) continue;
        const txt = buf.toString("utf8");
        const printable = txt.replace(/[\x09\x0a\x0d\x20-\x7e]/g, "");
        if (printable.length > txt.length * 0.25) continue;
        const sliced = txt.slice(0, budget);
        appended.push(sliced); budget -= sliced.length; base64Count++;
      } catch {}
    }
    const pctRe = new RegExp("(?:%[0-9A-Fa-f]{2}){" + Math.max(2, opts.percentMinRun) + ",}", "g");
    for (const m of input.matchAll(pctRe)) {
      if (budget <= 0) break;
      try {
        const txt = decodeURIComponent(m[0]);
        if (!txt || txt === m[0]) continue;
        const sliced = txt.slice(0, budget);
        appended.push(sliced); budget -= sliced.length; percentCount++;
      } catch {}
    }
  } catch {}
  if (!appended.length) return { text: input, appended, base64Count, percentCount };
  const text = input + appended.map((a, i) => "\n[DECODED_PAYLOAD" + (i + 1) + "]: " + a).join("");
  return { text, appended, base64Count, percentCount };
}

// ---- recursive text extraction for OpenCode context messages ----
export function isTextPart(part: any): boolean {
  if (!part || typeof part !== "object") return false;
  const t = String(part.type || "");
  return t === "text" || t === "tool-result" || t === "tool" || t === "tool_result" || t === "reasoning" || t === "input_text" || t === "output_text";
}

export function textOfPart(part: any): string {
  if (!part) return "";
  if (typeof part === "string") return part;
  if (typeof part.text === "string") return part.text;
  if (typeof part.content === "string") return part.content;
  if (typeof part.output === "string") return part.output;
  if (typeof part.result === "string") return part.result;
  if (Array.isArray(part.content)) return part.content.map((p: any) => (typeof p === "string" ? p : p && typeof p.text === "string" ? p.text : p && typeof p.content === "string" ? p.content : "")).filter(Boolean).join("\n");
  if (part.output && typeof part.output === "object") return compactJson(part.output);
  if (part.result && typeof part.result === "object") return compactJson(part.result);
  return "";
}
