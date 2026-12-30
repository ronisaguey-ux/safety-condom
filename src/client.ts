import { connect } from "node:net";
import { existsSync, openSync, writeFileSync } from "node:fs";
import { spawn } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { GuardConfig, loadConfig, expandPath } from "./config.js";

function hereDir(): string { return dirname(fileURLToPath(import.meta.url)); }

export interface GuardClientOptions { configPath?: string; autoSpawn?: boolean; }

export function socketRequest(socketPath: string, method: string, params: any, timeoutMs: number): Promise<any> {
  return new Promise((resolvePromise, reject) => {
    const sock = connect(expandPath(socketPath));
    let buf = "";
    let done = false;
    const finish = (fn: () => void) => { if (done) return; done = true; clearTimeout(timer); try { sock.destroy(); } catch {} fn(); };
    const timer = setTimeout(() => finish(() => reject(new Error("guard socket timeout after " + timeoutMs + "ms"))), timeoutMs);
    sock.setEncoding("utf8");
    sock.on("connect", () => { sock.write(JSON.stringify({ id: 1, method, params }) + "\n"); });
    sock.on("data", (chunk: string) => {
      buf += chunk;
      const idx = buf.indexOf("\n");
      if (idx >= 0) {
        const line = buf.slice(0, idx);
        try { const res = JSON.parse(line); finish(() => res.error ? reject(new Error(res.error)) : resolvePromise(res.result)); }
        catch (e) { finish(() => reject(new Error("bad guard response"))); }
      }
    });
    sock.on("error", (err) => finish(() => reject(err)));
    sock.on("close", () => finish(() => reject(new Error("guard socket closed"))));
  });
}

export async function ensureDaemon(cfg: GuardConfig, opts: { spawnWaitMs?: number; configPath?: string } = {}): Promise<void> {
  const sock = expandPath(cfg.socketPath);
  try { await socketRequest(sock, "ping", {}, 1000); return; } catch {}
  if (cfg.server.autoSpawn === false) throw new Error("safety-condom daemon not running at " + sock);
  const daemonPath = join(hereDir(), "daemon.js");
  if (!existsSync(daemonPath)) throw new Error("daemon not built: " + daemonPath);
  const logFile = expandPath(cfg.logPath) + ".daemon.log";
  let out: number | string = "ignore";
  try { out = openSync(logFile, "a"); } catch { out = "ignore"; }
  const cfgEnv = expandPath(opts.configPath || process.env.SAFETY_CONDOM_CONFIG || process.env.TC_GUARD_CONFIG || "~/.config/token-condom/guard.json");
  let needSpawn = true;
  try {
    const { readFileSync } = await import("node:fs");
    const pid = parseInt(readFileSync(expandPath(cfg.pidPath), "utf8").trim(), 10);
    if (pid && existsSync("/proc/" + pid)) needSpawn = false;
  } catch {}
  if (needSpawn) {
    const child = spawn(process.execPath, [daemonPath, "serve", cfgEnv], { detached: true, stdio: ["ignore", out, out] as any, env: { ...process.env, SAFETY_CONDOM_CONFIG: cfgEnv } }) as any;
    child.unref();
  }
  const waitMs = opts.spawnWaitMs ?? (cfg.plugin?.daemonSpawnTimeoutMs ?? 12000);
  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 100));
    try { await socketRequest(sock, "ping", {}, 500); return; } catch {}
  }
  throw new Error("safety-condom daemon failed to start within " + waitMs + "ms (see " + logFile + ")");
}

export async function guardCall(method: string, params: any, opts: GuardClientOptions = {}): Promise<any> {
  const cfgPath = opts.configPath || (process.env.SAFETY_CONDOM_CONFIG || process.env.TC_GUARD_CONFIG || "~/.config/token-condom/guard.json");
  const { config } = loadConfig(cfgPath);
  const auto = opts.autoSpawn ?? true;
  const sock = expandPath(config.socketPath);
  try {
    return await socketRequest(sock, method, params, config.server.requestTimeoutMs);
  } catch (e: any) {
    if (!auto) throw e;
    await ensureDaemon(config, { configPath: cfgPath });
    return socketRequest(sock, method, params, config.server.requestTimeoutMs);
  }
}

export async function guardLog(event: string, row: Record<string, unknown>, opts: GuardClientOptions = {}): Promise<void> {
  try { await guardCall("log", { event, row }, opts); } catch {}
}

export async function guardScan(params: { text: string; kind: string; tool?: string; sessionID?: string }, opts: GuardClientOptions = {}): Promise<any> {
  return guardCall("scan", params, opts);
}

export async function guardTool(params: any, opts: GuardClientOptions = {}): Promise<any> {
  return guardCall("tool", params, opts);
}
