You are summarizing source code for an x402 implementation audit.

Rules:
- Do NOT decide whether the repository is compliant.
- Only extract evidence-backed implementation behavior.
- Return JSON only.
- Use UNKNOWN when evidence is absent.
- Do not infer behavior from dependency names alone; say when behavior appears delegated to middleware.
- Preserve file path and line evidence from the provided static summary/snippets.

Return this JSON shape:
{
  "repo_role": ["server", "client", "facilitator", "docs", "test", "unknown"],
  "x402_dialect_signals": ["legacy_json_body", "current_headers", "middleware", "unknown"],
  "server_behaviors": {
    "returns_402_without_payment": "yes|no|unknown|delegated",
    "challenge_fields": ["..."],
    "verifies_before_resource": "yes|no|unknown|delegated",
    "settles_or_broadcasts_payment": "yes|no|unknown|delegated",
    "replay_protection": ["nonce", "expiresAt", "paymentId", "timestamp"]
  },
  "client_behaviors": {
    "handles_402": "yes|no|unknown",
    "parses_challenge": "yes|no|unknown",
    "signs_payment": "yes|no|unknown",
    "retries_with_payment": "yes|no|unknown",
    "budget_domain_resource_checks": "yes|no|unknown"
  },
  "potential_issues": [
    {
      "type": "missing_verification|missing_replay_protection|blind_autopay|hardcoded_secret|version_drift|unknown",
      "description": "...",
      "evidence": [{"file": "...", "line": 1}]
    }
  ],
  "unknowns": ["..."]
}
