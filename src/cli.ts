#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync, unlinkSync, chmodSync } from "node:fs";
import { join, dirname } from "node:path";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadConfig, expandPath, configPath, readKeyFile } from "./config.js";
import { guardCall, ensureDaemon, socketRequest } from "./client.js";
import { PromptGuardEngine } from "./engine.js";
import { MerlinEngine } from "./merlin.js";
import { TaintStore } from "./taint.js";
import { AlignmentJudge } from "./alignment.js";
import { GuardLogger } from "./logger.js";

function arg(name: string, def = ""): string {
  const i = process.argv.indexOf("--" + name);
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1] : def;
}
function hasFlag(name: string): boolean { return process.argv.includes("--" + name); }

async function sha256File(path: string): Promise<string> {
  const h = createHash("sha256");
  const fs = await import("node:fs");
  await new Promise<void>((resolve, reject) => {
    const s = fs.createReadStream(path);
    s.on("data", (c) => h.update(c));
    s.on("end", () => resolve());
    s.on("error", reject);
  });
  return h.digest("hex");
}

async function downloadTo(url: string, dest: string, expectedSha?: string, expectedSize?: number): Promise<void> {
  mkdirSync(dirname(dest), { recursive: true });
  if (existsSync(dest)) {
    const size = (await import("node:fs")).statSync(dest).size;
    if ((!expectedSize || size === expectedSize) && (!expectedSha || (await sha256File(dest)) === expectedSha)) return;
    try { unlinkSync(dest); } catch {}
  }
  const tmp = dest + ".part";
  const res = await fetch(url, { headers: { "User-Agent": "safety-condom/0.1" } });
  if (!res.ok || !res.body) throw new Error("download failed " + res.status + " " + url);
  const fs = await import("node:fs");
  const out = fs.createWriteStream(tmp);
  const hash = createHash("sha256");
  let size = 0;
  const reader = res.body.getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) { out.write(Buffer.from(value)); hash.update(value); size += value.length; }
  }
  await new Promise<void>((resolve, reject) => out.end(() => resolve()).on("error", reject));
  const gotSha = hash.digest("hex");
  if (expectedSha && gotSha !== expectedSha) { try { unlinkSync(tmp); } catch {} throw new Error("sha256 mismatch for " + dest); }
  if (expectedSize && size !== expectedSize) { try { unlinkSync(tmp); } catch {} throw new Error("size mismatch for " + dest); }
  fs.renameSync(tmp, dest);
}

const PG_MODELS: Record<string, string[]> = {
  "Llama-Prompt-Guard-2-22M-onnx": ["config.json", "model.quant.onnx", "special_tokens_map.json", "tokenizer.json", "tokenizer_config.json", "LICENSE", "NOTICE", "README.md"],
  "Llama-Prompt-Guard-2-86M-onnx": ["config.json", "model.onnx", "special_tokens_map.json", "tokenizer.json", "tokenizer_config.json", "LICENSE", "NOTICE", "README.md"],
};

async function fetchModels(which: string): Promise<void> {
  const { config } = loadConfig(arg("config", ""));
  const base = expandPath(config.modelsDir);
  if (which === "all" || which === "pg") {
    for (const [model, files] of Object.entries(PG_MODELS)) {
      const repo = "gravitee-io/" + model;
      const treeRes = await fetch("https://huggingface.co/api/models/" + repo + "/tree/main?blobs=true", { headers: { "User-Agent": "Mozilla/5.0" } });
      if (!treeRes.ok) throw new Error("HF tree failed " + treeRes.status + " for " + repo);
      const tree: any[] = await treeRes.json();
      const meta = new Map(tree.map((e) => [e.path, e]));
      const manifest: any = { repo, files: {} };
      for (const f of files) {
        const e: any = meta.get(f);
        if (!e) { console.log("skip missing", model, f); continue; }
        const wantSha = e.lfs?.oid;
        const dest = join(base, model, f);
        await downloadTo("https://huggingface.co/" + repo + "/resolve/main/" + f, dest, wantSha, e.size);
        const sha = await sha256File(dest);
        manifest.files[f] = { size: e.size, sha256: sha };
        console.log("ok", model, f, e.size);
      }
      writeFileSync(join(base, model, "MODEL_MANIFEST.json"), JSON.stringify(manifest, null, 1));
    }
  }
  if (which === "all" || which === "merlin") {
    const dir = join(base, config.merlin.model);
    mkdirSync(dir, { recursive: true });
    const repo = "kontext-security/Merlin";
    const small = ["config.json", "merlin_config.json", "tokenizer.json", "tokenizer_config.json", "README.md", "release_manifest.json"];
    for (const f of small) {
      const dest = join(dir, f);
      if (existsSync(dest)) { console.log("ok have", "Merlin", f); continue; }
      try { await downloadTo("https://huggingface.co/" + repo + "/resolve/main/" + f, dest); console.log("ok", "Merlin", f); }
      catch (e: any) { console.log("skip", "Merlin", f, String(e.message).slice(0, 80)); }
    }
    const onnx = join(dir, config.merlin.onnxFile);
    if (!existsSync(onnx)) {
      console.log("Merlin ONNX missing: export on acer with scripts/export-merlin-onnx.py, then copy model.onnx into " + onnx);
    } else console.log("ok Merlin onnx present", onnx);
  }
}

async function main(): Promise<void> {
  const cmd = process.argv[2] || "help";
  const { config, path } = loadConfig(arg("config", ""));
  switch (cmd) {
    case "status": {
      const res = await guardCall("status", {}, { configPath: path });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    case "ping": { console.log(JSON.stringify(await guardCall("ping", {}, { configPath: path }))); return; }
    case "scan": {
      const cfgPath = arg("config", "");
      const file = arg("file", "");
      const text = file ? readFileSync(expandPath(file), "utf8") : (process.argv[3] && !process.argv[3].startsWith("--") ? process.argv[3] : arg("text", ""));
      const kind = arg("kind", "tool_result");
      const tool = arg("tool", "");
      const sessionID = arg("session", "");
      const res = await guardCall("scan", { text, kind, tool, sessionID }, { configPath: cfgPath });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    case "tool": {
      const cfgPath = arg("config", "");
      let toolInput: any = {};
      const rawInput = arg("input", "");
      if (rawInput) { try { toolInput = JSON.parse(rawInput); } catch { toolInput = rawInput; } }
      const res = await guardCall("tool", {
        sessionID: arg("session", ""), toolName: arg("tool", ""), toolInput,
        userRequest: arg("request", ""), reasoning: arg("reasoning", ""),
      }, { configPath: cfgPath });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    case "merlin": {
      const cfg = loadConfig(arg("config", "")).config;
      const eng = new MerlinEngine(cfg);
      await eng.init();
      let toolInput: any = {};
      const rawInput = arg("input", "");
      if (rawInput) { try { toolInput = JSON.parse(rawInput); } catch { toolInput = rawInput; } }
      const res = await eng.score({ userRequest: arg("request", ""), history: [], currentAction: { name: arg("tool", ""), arguments: toolInput }, toolDescriptions: [] });
      console.log(JSON.stringify(res, null, 2));
      await eng.close();
      return;
    }
    case "alignment": {
      const cfg = loadConfig(arg("config", "")).config;
      const taint = new TaintStore(cfg);
      if (hasFlag("taint")) taint.mark(arg("session", "test"), "cli-test");
      const judge = new AlignmentJudge(cfg, taint);
      let toolInput: any = {};
      const rawInput = arg("input", "");
      if (rawInput) { try { toolInput = JSON.parse(rawInput); } catch { toolInput = rawInput; } }
      const res = await judge.evaluate({ sessionID: arg("session", "test"), toolName: arg("tool", ""), toolInput, userRequest: arg("request", ""), reasoning: arg("reasoning", ""), tainted: hasFlag("taint") || taint.isTainted(arg("session", "test")) });
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    case "test-local": {
      // direct engine test without daemon (for tuning/debugging)
      const eng = new PromptGuardEngine(config);
      const text = arg("text", process.argv[3] || "");
      const res = await eng.scan(text, { logger: (event, row) => console.log(JSON.stringify({ event, ...row })) });
      console.log(JSON.stringify(res, null, 2));
      await eng.close();
      return;
    }
    case "stop": {
      try { const res = await socketRequest(expandPath(config.socketPath), "shutdown", {}, 2000); console.log(JSON.stringify(res)); } catch (e: any) { console.log("not running: " + String(e?.message || e)); }
      return;
    }
    case "serve": {
      const { startDaemon } = await import("./daemon.js");
      await startDaemon(arg("config", ""));
      return;
    }
    case "ensure": { await ensureDaemon(config, { configPath: path }); console.log("daemon running"); return; }
    case "reload": { console.log(JSON.stringify(await guardCall("reload", {}, { configPath: path }))); return; }
    case "taint": {
      const sid = arg("session", process.argv[3] || "test");
      console.log(JSON.stringify(await guardCall("taint", { sessionID: sid, reason: arg("reason", "manual") }, { configPath: path })));
      return;
    }
    case "clear-taint": {
      const sid = arg("session", process.argv[3] || "test");
      console.log(JSON.stringify(await guardCall("clear_taint", { sessionID: sid }, { configPath: path })));
      return;
    }
    case "taint-list": { console.log(JSON.stringify(await guardCall("taint_list", {}, { configPath: path }), null, 2)); return; }
    case "log": {
      const event = process.argv[3] || "manual";
      let row: any = {};
      try { row = JSON.parse(process.argv[4] || "{}"); } catch {}
      console.log(JSON.stringify(await guardCall("log", { event, row }, { configPath: path })));
      return;
    }
    case "alert-test": {
      const logger = new GuardLogger(config, path);
      const ok = await logger.alert(arg("text", "safety-condom alert test"));
      console.log(JSON.stringify({ ok }));
      return;
    }
    case "fetch-models": {
      await fetchModels(arg("models", "all"));
      return;
    }
    case "config": {
      console.log(JSON.stringify({ path, config: hasFlag("full") ? config : { enabled: config.enabled, socketPath: config.socketPath, modelsDir: config.modelsDir, logPath: config.logPath, tier1: config.tier1, tier2: config.tier2, merlin: { enabled: config.merlin.enabled, lowBelow: config.merlin.lowBelow, highAtOrAbove: config.merlin.highAtOrAbove }, alignment: { enabled: config.alignment.enabled, model: config.alignment.model, timeoutMs: config.alignment.timeoutMs } } }, null, 2));
      return;
    }
    case "keycheck": {
      console.log(JSON.stringify({ alignmentHasKey: !!readKeyFile(config.alignment.apiKeyFile, config.alignment.apiKeyEnv), telegramHasToken: !!readKeyFile(config.telegram.botTokenFile, config.telegram.botTokenEnv) }));
      return;
    }
    default:
      console.log("safety-condom <status|ping|scan|tool|merlin|alignment|test-local|ensure|stop|reload|taint|clear-taint|taint-list|log|alert-test|fetch-models|config|keycheck> [--config path]");
  }
}

main().catch((e) => { console.error(JSON.stringify({ error: String(e?.message || e) })); process.exit(1); });
