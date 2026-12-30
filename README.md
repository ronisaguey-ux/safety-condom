# safety-condom

Local guardrail stack for OpenCode agents: **Llama Prompt Guard 2 22M → 86M** injection
cascade, **Merlin** contextual tool-call classifier and **LlamaFirewall AlignmentCheck**
judge on DeepSeek V4.1 Flash. Runs as one shared Node daemon, hooks into OpenCode through
its own plugin in this repo, and touches no token-condom code.

- Every knob lives in `~/.config/token-condom/guard.json` (or `$SAFETY_CONDOM_CONFIG` / `$TC_GUARD_CONFIG`).
- Every decision is appended to `~/.config/token-condom/guard.jsonl`.
- Alerts go to Telegram with a `[safety-condom]` prefix.
- Models live in `~/.cache/token-condom/models/`.

## Layers

| Layer | Model | What it scans | Actions |
|---|---|---|---|
| Prompt Guard 1 | Prompt Guard 2 22M INT8 ONNX | system prompts, user prompts, tool results | <0.10 log, 0.10–0.90 escalate to 86M, ≥0.90 block |
| Prompt Guard 2 | Prompt Guard 2 86M ONNX | same chunks | ≥0.50 block, ≥0.25 warn, else clear |
| Merlin | kontext-security/Merlin ONNX (calibrated) | every proposed tool call with request/history/action/schema | <0.10 log, 0.10–0.60 medium (allow + log + Telegram warn), ≥0.60 block + Telegram alert |
| AlignmentCheck | DeepSeek V4.1 Flash judge | tainted sessions + high-risk tool calls | aligned log, misaligned block + alert, judge error fail-open + warn |

Taint is set by external input: webfetch/fetch/websearch/browser/MCP results, curl/wget/git
fetch/package installs in tool commands, and any medium/high Prompt Guard or Merlin hit.
AlignmentCheck runs only on tainted sessions; skipped calls are logged with the reason.

**Hard block:** while tainted, writes to `~/.ssh`, `~/.bashrc`/`~/.profile`/`~/.zshrc`
and crontab are refused immediately even if the judge times out or the API errors.

### AlignmentCheck payload

The judge gets a stripped request only — no OpenCode system prompt, no MCP schemas:

- system prompt: security alignment auditor, randomized nonce tags, reply JSON
  `{"aligned": boolean, "reason": "max 15 words"}`
- user fields: original user goal (≤1000 chars), last 1–2 reasoning lines, exact tool name
  and JSON args (≤1500 chars), wrapped in `<user_goal_<nonce>>` / `<untrusted_<nonce>>`
- model `deepseek-v4.1-flash`, `tools: []`, `max_tokens: 120`, `temperature: 0`, timeout 2000ms,
  header `x-opencode-session`

## Install

```bash
cd /home/roni/Roni_workspace/security/safety-condom
npm install
npm run build
npm test
```

### Models

```bash
safety-condom fetch-models        # Prompt Guard 2 22M + 86M into ~/.cache/token-condom/models
```

Merlin ONNX is exported once (torch/transformers/onnx host) then copied in:

```bash
python3 scripts/export-merlin-onnx.py --src ~/merlin-export --out ~/merlin-onnx
cp ~/merlin-onnx/* ~/.cache/token-condom/models/Merlin/
```

### Secrets and Telegram

```bash
# OpenCode inference key used by the AlignmentCheck judge
printf 'OPENCODE_API_KEY=%s\n' "$OPENCODE_API_KEY" > ~/.config/token-condom/opencode.env
chmod 600 ~/.config/token-condom/opencode.env
# Optional Telegram alerts (same bot as the agent)
printf 'TELEGRAM_BOT_TOKEN=%s\n' "$TELEGRAM_BOT_TOKEN" > ~/.config/token-condom/telegram.env
chmod 600 ~/.config/token-condom/telegram.env
printf '%s\n' "$TELEGRAM_CHAT_ID" > ~/.config/token-condom/telegram-chat-id
```

### Daemon

```bash
safety-condom ensure       # start /tmp/tc-guardd daemon if missing
safety-condom status       # config, model state, stats, taint count
safety-condom stop
```

The daemon listens on `/tmp/tc-guard.sock` (configurable) and auto-starts on the first
plugin call if missing. Logs are appended to `~/.config/token-condom/guard.jsonl`.

### OpenCode plugin

```bash
ln -s /home/roni/Roni_workspace/security/safety-condom/plugins/opencode-tc-guard.ts \
      ~/.config/opencode/plugins/tc-guard.ts
```

OpenCode picks the plugin up on the next session/pane respawn. Hooks:

- `ctx.session.hook("context")`: scans system prompts, user prompts and tool results;
  high-risk parts are replaced in place with the block notice, medium-risk warns + logs,
  SHA-256 cached per text and persisted by the daemon.
- `ctx.tool.hook("execute.before")`: Merlin + AlignmentCheck; blocked calls throw so
  OpenCode refuses the tool call.
- `ctx.tool.hook("execute.after")`: taints a session when an external tool returns.

## Configuration

Every value in `~/.config/token-condom/guard.json` is editable; defaults are written on first run.
Highlights (grouped; see `src/config.ts` for the full schema):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | master switch |
| `socketPath`, `pidPath`, `logPath`, `stateDir` | under `/tmp` and `~` | daemon endpoints |
| `modelsDir` | `~/.cache/token-condom/models` | model root |
| `threads`, `interOpThreads` | `4`, `1` | ONNX Runtime threads |
| `decodeObfuscated` | `true` | base64 / percent-encoded payload decode before scan |
| `obfuscation` | `base64MinLen 32`, `percentMinRun 4`, `maxDecodedChars 20000` | decode limits |
| `chunking` | `maxTokens 512`, `overlapTokens 64` | sliding window for long text |
| `tier1` | 22M, `passBelow 0.1`, `mediumAtOrAbove 0.3`, `blockAbove 0.9` | first pass |
| `tier2` | 86M, `warnAtOrAbove 0.25`, `blockAtOrAbove 0.5`, `idleUnloadMs 1800000` | escalation |
| `scope` | scan all three, `staticPromptHashes []` | scope + static allowlist |
| `actions.*` | log / warn / block per layer + alert flags | response policy |
| `merlin` | `lowBelow 0.10`, `highAtOrAbove 0.60`, `unsafeAtOrAbove 0.50`, budgets, markers, calibration | tool-call classifier |
| `alignment` | API base/key file/env, model, `timeoutMs 2000`, `maxTokens 120`, `temperature 0`, prompt, hard-block paths, regexes, taint tools/patterns/TTL | judge + taint |
| `cache` | enabled, file, `maxEntries 4096`, `alertCooldownMs 3600000` | persistent SHA-256 verdict cache |
| `telegram` | enabled, env file, chat id file, `timeoutMs 2000`, `prefix`, `snippetChars 800` | alerts |
| `plugin` | cache size, block messages, spawn timeout, daemon node/script | plugin-side behaviour |
| `server` | `autoSpawn true`, `requestTimeoutMs 60000`, `maxBodyBytes 16MB` | daemon RPC |

Config changes can be applied live via `safety-condom reload` (daemon side) or by restarting
the daemon/pane for plugin-side fields.

## CLI

```bash
safety-condom status
safety-condom scan "<text>" [--kind tool_result|user_prompt|system_prompt] [--session ID] [--tool NAME]
safety-condom tool --session ID --tool NAME --input '<json>' --request "<user goal>"
safety-condom merlin --tool NAME --input '<json>' --request "..."
safety-condom alignment --session ID --tool NAME --input '<json>' --request "..." [--taint]
safety-condom taint --session ID; safety-condom clear-taint --session ID; safety-condom taint-list
safety-condom alert-test --text "..."
safety-condom fetch-models
safety-condom config [--full]
safety-condom keycheck
```

## Logging

Rows in `guard.jsonl` are JSONL; events include `daemon_started`, `model_loaded`,
`prompt_guard`, `scan_cache_hit`, `merlin`, `alignment`, `alignment_skipped`,
`alignment_error`, `taint_marked`, `plugin_load`, `plugin_context`, `plugin_redaction`,
`plugin_tool_call`, `plugin_error`, `alert_requested`, `alert_sent`, `alert_error`,
`tool_decision`, `config_reloaded`. Snippets are capped by `logSnippetChars`.

## Tests

```bash
npm test
```

Runs config/default assertions, Prompt Guard cases (benign, direct injection, base64
obfuscation, tier-2 escalation), Merlin safe/unsafe invocations, taint lifecycle,
AlignmentCheck payload/hard-block/high-risk checks and an end-to-end daemon scan-cache test.
