# x402 Auditor

This is a minimal runnable prototype for analyzing whether an x402 server/client repository appears consistent with a whitepaper-style x402 checklist.

It is designed as a triage tool:

- static extractor: finds files, routes, x402 keywords, payment fields, headers, signing, verification, replay-protection fields, and possible secrets;
- deterministic checklist: emits `PASS`, `POTENTIAL_ISSUE`, or `UNKNOWN` findings;
- optional LLM summarizer: summarizes behavior from selected code snippets, but does not decide compliance.

The project runs without any Python dependencies beyond Python 3.10+.

## Quick start

```bash
cd x402-auditor
python3 x402_auditor.py --repo examples/bad_custom_server --out results --print-summary
cat results/bad_custom_server/report.md
```

Run all included examples:

```bash
./run.sh
```

You should see reports under:

```text
results/
  good_current_server/report.md
  bad_custom_server/report.md
  blind_autopay_client/report.md
  all_findings.csv
  index.json
```

## Analyze local repo

```bash
python3 x402_auditor.py --repo /path/to/repo --out results
```

## Analyze a GitHub repo

Requires `git` to be installed:

```bash
python3 x402_auditor.py --repo https://github.com/OWNER/REPO.git --out results
```

## Analyze many repos

Create a file like:

```text
/path/to/local/repo1
https://github.com/OWNER/REPO2.git
```

Then run:

```bash
python3 x402_auditor.py --repo-list repos.txt --out results
```

## Optional LLM mode

The static analyzer is the default. To also ask an LLM for a behavior summary, put the provider settings in `config.json` and run with `--llm`. The default config path is `config.json` next to `x402_auditor.py`; use `--config path/to/config.json` to point somewhere else.

Gemini example:

```json
{
  "llm": {
    "provider": "gemini",
    "api_key": "YOUR_GEMINI_API_KEY",
    "model": "gemini-2.5-flash",
    "fallback_models": [
      "gemini-2.5-flash-lite",
      "gemini-3.5-flash"
    ],
    "base_url": "https://generativelanguage.googleapis.com/v1beta",
    "temperature": 0,
    "timeout_seconds": 120,
    "retry": {
      "max_retries": 2,
      "initial_delay_seconds": 2,
      "max_delay_seconds": 20,
      "http_statuses": [429, 500, 503, 504]
    }
  }
}
```

OpenAI-compatible example:

```json
{
  "llm": {
    "provider": "openai",
    "api_key": "YOUR_OPENAI_API_KEY",
    "model": "gpt-4o-mini",
    "base_url": "https://api.openai.com/v1",
    "temperature": 0,
    "timeout_seconds": 120
  }
}
```

Then run:

```bash
python3 x402_auditor.py --repo examples/bad_custom_server --out results-llm --llm
```

`config.json` is ignored by git so local API keys do not get committed. `config.example.json` is a safe template.

For temporary provider issues such as Gemini `503 UNAVAILABLE`, the auditor retries the current model and then tries each configured `fallback_models` entry. The output JSON includes `_llm_attempts` so you can see which model failed or succeeded.

The optional LLM output is written to `llm_summary.json` and copied into `report.md`. Treat it as a reading aid only; the deterministic rule checker still produces the triage findings.

## Detect examples

Included examples:

- `good_current_server`: uses x402 middleware, so many low-level payment details are delegated and may be reported as `PASS` or `UNKNOWN` depending on visibility.
- `bad_custom_server`: returns a 402 challenge but lacks replay fields, lacks visible verification/settlement, and contains a fake hard-coded private key.
- `blind_autopay_client`: signs a server challenge and retries, but has no visible budget/domain/resource check.

## Output interpretation

Statuses are intentionally conservative:

- `PASS`: evidence suggests the behavior exists.
- `POTENTIAL_ISSUE`: evidence suggests a likely inconsistency or risky implementation pattern.
- `UNKNOWN`: not enough evidence; human review required.

This prototype is not a complete x402 verifier. It is a starter harness for scaling manual review.

## File structure

```
x402-auditor/
  README.md
  config.example.json
  run.sh
  repos.txt
  x402_auditor.py
  specs/
    x402_checklist.json
  prompts/
    file_summary.md
  examples/
    good_current_server/
      README.md
      package.json
      src/server.ts
    bad_custom_server/
      README.md
      package.json
      src/server.ts
    blind_autopay_client/
      README.md
      package.json
      src/client.ts
  results/
    all_findings.csv
    index.json
    good_current_server/
      summary.json
      findings.json
      report.md
    bad_custom_server/
      summary.json
      findings.json
      report.md
    blind_autopay_client/
      summary.json
      findings.json
      report.md
```

| Path | Purpose |
| --- | --- |
| x402_auditor.py | Main harness. Handles cloning/resolving repos, file collection, static extraction, aggregation, deterministic rules, optional LLM call, and report generation. |
| config.example.json | Safe example for local LLM settings. Real secrets belong in ignored `config.json` or another file passed with `--config`. |
| specs/x402_checklist.json | Human-readable checklist of server/client rules and allowed statuses. In the MVP, the executable rule logic is in run_rules() inside x402_auditor.py. |
| prompts/file_summary.md | System prompt used only when --llm is enabled. It asks the model to summarize evidence-backed behavior and return JSON. |
| examples/good_current_server | Toy server using x402 middleware. Shows delegated behavior. |
| examples/bad_custom_server | Toy server that returns a 402 challenge but lacks visible replay protection and verification/settlement. |
| examples/blind_autopay_client | Toy client that signs and retries after 402 but lacks budget/domain/resource checks. |
| results/ | Precomputed and regeneratable reports. Useful for understanding expected output shape. |

## Deterministic rules

The checklist JSON documents the intended rules. The executable rule logic lives in run_rules(). This is a good MVP choice: changing one Python function is faster than building a full rule DSL. Later, you can move the logic into YAML/JSON rule definitions.

| Status | Interpretation |
| --- | --- |
| PASS | Evidence suggests the behavior exists or is delegated to recognized middleware. |
| POTENTIAL_ISSUE | Evidence suggests a likely inconsistency or risky implementation pattern; human review required. |
| UNKNOWN | The repo did not expose enough evidence. This is common when behavior is delegated to middleware. |
| VERSION_DRIFT | Listed in the checklist but not actively emitted by this MVP. Intended for future handling of old vs current x402 dialects. |
| NOT_APPLICABLE | Listed in the checklist but not actively emitted by this MVP. Intended for future role-specific rule suppression. |

### Server rules

| Rule | Intent | Current logic |
| --- | --- | --- |
| S1_PAYMENT_CHALLENGE | Protected resource without valid payment should return HTTP 402 or delegate to x402 middleware. | PASS if 402/header/middleware evidence exists. POTENTIAL_ISSUE if server-like code exists but no challenge or middleware evidence exists. |
| S2_PAYMENT_REQUIREMENTS_PRESENT | Challenge should include pricing, asset, network, recipient, and resource information, or equivalent header/middleware behavior. | PASS if middleware, PAYMENT-REQUIRED header, or enough requirement fields are found. POTENTIAL_ISSUE if 402 exists but requirements look incomplete. UNKNOWN if no challenge evidence. |
| S3_REPLAY_PROTECTION | Challenge/authorization should include nonce, expiry, paymentId, timestamp, or delegated equivalent. | PASS if replay fields are visible. UNKNOWN if middleware likely handles it. POTENTIAL_ISSUE if custom challenge code lacks replay fields. |
| S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE | Server should verify/settle/broadcast payment or delegate to facilitator before executing the protected resource handler. | PASS if verification/settlement/facilitator/middleware terms exist. POTENTIAL_ISSUE if code accepts PAYMENT-SIGNATURE without visible verification. UNKNOWN if no evidence. |
| S9_NO_HARDCODED_SECRETS | Repo should not hard-code private keys, mnemonics, or production secrets. | POTENTIAL_ISSUE if secret-like evidence appears. PASS otherwise. |

### Client rules

| Rule | Intent | Current logic |
| --- | --- | --- |
| C1_CLIENT_HANDLES_402 | Client should detect HTTP 402 / Payment Required. | PASS if client-like code and 402 evidence exist. POTENTIAL_ISSUE if client-like code exists but no visible 402 handling exists. |
| C5_RETRY_WITH_SIGNED_PAYMENT | Client should retry with signed payment authorization or PAYMENT-SIGNATURE equivalent. | PASS if signing and retry/header evidence both exist. UNKNOWN if only partial evidence exists. |
| C3_CLIENT_BUDGET_DOMAIN_RESOURCE_CHECK | Client should check budget, domain, amount, and resource before signing/autopaying. | POTENTIAL_ISSUE if signing exists but no budget/domain/resource terms exist. PASS if such terms are visible. UNKNOWN if there is no signing behavior. |

## The optional LLM harness

The LLM path is optional and is disabled by default. It is designed as a reading aid, not a decision engine. The deterministic static analyzer and rule checker still produce the primary findings.

| Component | Role |
| --- | --- |
| selected_snippets() | Builds a bounded prompt context. Small files are included with line numbers. For large files, only evidence-near lines are selected. Default max_chars is 40,000. |
| load_llm_config() | Reads provider, API key, model, fallback models, base URL, temperature, timeout, and retry settings from JSON config. |
| call_llm_summary() | Routes OpenAI-compatible providers to `/chat/completions` and Gemini to `models/{model}:generateContent`. Retries transient HTTP failures, tries fallback models, and sends static_summary plus selected_code_snippets. |
| prompts/file_summary.md | System prompt that forbids compliance decisions and requires evidence-backed JSON. |
| llm_summary.json | Written only when --llm is enabled. Included in report.md as an optional section. |

```bash
python3 x402_auditor.py --repo examples/bad_custom_server --out results-llm --llm
```

## Prompt design

The prompt is deliberately constrained. It tells the model not to decide compliance, not to infer behavior from dependency names alone, and to return JSON only. This is important for academic defensibility: the LLM summarizes evidence; the rule engine and human reviewer decide what the evidence means.

```
Key prompt rules:
- Do NOT decide whether the repository is compliant.
- Only extract evidence-backed implementation behavior.
- Return JSON only.
- Use UNKNOWN when evidence is absent.
- Do not infer behavior from dependency names alone.
- Say when behavior appears delegated to middleware.
- Preserve file path and line evidence from static summaries/snippets.
```

The JSON schema requested by the prompt has five major parts: repo_role, x402_dialect_signals, server_behaviors, client_behaviors, potential_issues, and unknowns. This makes LLM output easy to compare with deterministic extraction and easy to audit later.

## Output artifacts

| Output file | Purpose |
| --- | --- |
| summary.json | Full repo-level static summary, including file summaries and evidence. Best file for debugging extractor behavior. |
| findings.json | Deterministic checklist findings. Best file for downstream scripts and evaluation. |
| report.md | Human-readable report combining summary, findings, evidence, and optional LLM output. Best file for manual review. |
| llm_summary.json | Optional. Only created when --llm is enabled. |
| all_findings.csv | One row per finding across all analyzed repos. Best file for spreadsheets and aggregate statistics. |
| index.json | One row per repo with output path, detected roles, and finding count. |

## Included example results

| Example repo | PASS rules | POTENTIAL_ISSUE rules | UNKNOWN rules |
| --- | --- | --- | --- |
| good_current_server | S1_PAYMENT_CHALLENGE, S2_PAYMENT_REQUIREMENTS_PRESENT, S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE, S9_NO_HARDCODED_SECRETS | - | S3_REPLAY_PROTECTION |
| bad_custom_server | S1_PAYMENT_CHALLENGE, S2_PAYMENT_REQUIREMENTS_PRESENT | S3_REPLAY_PROTECTION, S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE, S9_NO_HARDCODED_SECRETS | - |
| blind_autopay_client | C1_CLIENT_HANDLES_402, C5_RETRY_WITH_SIGNED_PAYMENT | C3_CLIENT_BUDGET_DOMAIN_RESOURCE_CHECK | - |

The demo examples are intentionally exaggerated to make the rule behavior visible. In real repositories, middleware delegation, wrapper libraries, generated clients, and framework-specific patterns will create more UNKNOWN cases.

## References

- [[1]](https://www.x402.org/x402-whitepaper.pdf) x402 whitepaper: x402: An open standard for internet-native payments, Coinbase Developer Platform.
- [[2]](https://github.com/x402-foundation/x402) Official x402 GitHub repository and specification.
- [[3]](https://docs.cdp.coinbase.com/x402/welcome) Coinbase Developer Platform x402 documentation.
- [[4]](https://dl.acm.org/doi/10.1145/3319535.3345664) TokenScope: Automatically Detecting Inconsistent Behaviors of Cryptocurrency Tokens in Ethereum, CCS 2019.
