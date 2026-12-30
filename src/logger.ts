import type { GuardConfig } from "./config.js";
import { appendJsonl, loadConfig, expandPath } from "./config.js";
import { nowIso, truncateSnippet } from "./utils.js";
import { readKeyFile } from "./config.js";

export class GuardLogger {
  public cfg: GuardConfig;
  private configPath: string;

  constructor(cfg: GuardConfig, configPath = "") { this.cfg = cfg; this.configPath = configPath; }

  log(event: string, row: Record<string, unknown> = {}): Record<string, unknown> {
    const entry = { ts: nowIso(), event, ...row };
    appendJsonl(this.cfg.logPath, entry);
    return entry;
  }

  snippet(text: string): string {
    return truncateSnippet(String(text ?? ""), this.cfg.logSnippetChars);
  }

  async alert(text: string): Promise<boolean> {
    const t = this.cfg.telegram;
    if (!t.enabled) { this.log("alert_skipped", { reason: "telegram_disabled" }); return false; }
    const token = readKeyFile(t.botTokenFile, t.botTokenEnv);
    let chatId = t.chatId || "";
    if (!chatId) chatId = readKeyFile(t.chatIdFile, "");
    if (!token || !chatId) { this.log("alert_skipped", { reason: "missing_telegram_config", hasToken: !!token, hasChatId: !!chatId }); return false; }
    const prefix = t.prefix ? t.prefix + " " : "";
    const body = { chat_id: chatId, text: (prefix + text).slice(0, 4000), disable_web_page_preview: true };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), t.timeoutMs);
    const started = Date.now();
    try {
      const res = await fetch("https://api.telegram.org/bot" + token + "/sendMessage", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const ok = res.ok;
      let detail = "";
      if (!ok) detail = (await res.text().catch(() => "")).slice(0, 200);
      this.log("alert_sent", { ok, status: res.status, latencyMs: Date.now() - started, detail: detail || undefined, textChars: text.length });
      return ok;
    } catch (e: any) {
      this.log("alert_error", { error: String(e?.message || e), latencyMs: Date.now() - started });
      return false;
    } finally {
      clearTimeout(timer);
    }
  }
}
