#!/usr/bin/env python3
"""
x402 Auditor

A minimal, runnable prototype for auditing x402 server/client repositories.
It is intentionally conservative: it emits evidence-backed summaries and
POTENTIAL_ISSUE/UNKNOWN findings for human review, not final compliance verdicts.

Runs with Python 3.10+ and only the standard library.
Optional LLM mode can use an OpenAI-compatible endpoint or Gemini, configured
with config.json.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict, replace
from pathlib import Path
from typing import Any, Iterable

TEXT_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".py", ".go", ".rs", ".java", ".kt", ".rb", ".php",
    ".json", ".md", ".txt", ".yml", ".yaml", ".toml", ".env",
}

ALWAYS_INCLUDE_NAMES = {
    "package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml",
    "README.md", "readme.md", ".env.example", "docker-compose.yml",
}

IGNORE_DIRS = {
    ".git", "node_modules", "dist", "build", ".next", ".nuxt", "coverage",
    "vendor", "target", "__pycache__", ".venv", "venv", ".idea", ".vscode",
}

X402_TERMS = [
    "x402", "402", "Payment Required", "PAYMENT-REQUIRED", "PAYMENT-SIGNATURE",
    "PAYMENT-RESPONSE", "paymentMiddleware", "x402PaymentRequired", "facilitator",
    "verifyPayment", "settle", "settlement", "broadcast", "EIP-712", "signTypedData",
    "maxAmountRequired", "assetType", "assetAddress", "paymentAddress", "payTo",
    "asset", "network", "expiresAt", "nonce", "paymentId", "USDC", "base-mainnet",
]

CHALLENGE_FIELDS = [
    "maxAmountRequired", "resource", "description", "payTo", "asset", "network",
    "assetType", "assetAddress", "paymentAddress", "expiresAt", "nonce", "paymentId",
]

REPLAY_FIELDS = ["expiresAt", "nonce", "paymentId", "timestamp"]
CURRENT_HEADERS = ["PAYMENT-REQUIRED", "PAYMENT-SIGNATURE", "PAYMENT-RESPONSE"]
VERIFY_TERMS = [
    "verifyPayment", "verify", "validated", "validatePayment", "settle", "settlement",
    "broadcast", "facilitator", "x402PaymentRequired", "paymentMiddleware",
]
SIGN_TERMS = ["signTypedData", "signMessage", "wallet.sign", "PAYMENT-SIGNATURE", "x402Client"]
BUDGET_TERMS = [
    "maxBudget", "budget", "spendingLimit", "maxSpend", "allowedDomain", "allowedDomains",
    "hostname", "origin", "domain", "trustedHost", "allowedResource", "allowlist",
]
CLIENT_CHECK_TERMS = set(BUDGET_TERMS)
SECRET_NAME_RE = re.compile(r"(?i)(private[_-]?key|mnemonic|secret[_-]?key|wallet[_-]?key)\s*[:=]")
HEX_KEY_RE = re.compile(r"0x[a-fA-F0-9]{64}")
ROUTE_RE = re.compile(r"\b(?:app|router|server)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*['\"]([^'\"]+)['\"]", re.I)
STATUS_402_RE = re.compile(r"(?:status\s*\(\s*402\s*\)|HTTP_402|Payment Required|statusCode\s*=\s*402|status\s*:\s*402)", re.I)
HEADER_ACCESS_RE = re.compile(r"(?:headers?\s*\[\s*['\"]([^'\"]+)['\"]|\.headers?\.get\(\s*['\"]([^'\"]+)['\"]|\.header\(\s*['\"]([^'\"]+)['\"])", re.I)
DEFAULT_LLM_CONFIG_PATH = Path(__file__).with_name("config.json")
DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_LLM_RETRY_HTTP_STATUSES = [429, 500, 503, 504]


@dataclass
class Evidence:
    claim: str
    file: str
    line: int
    text: str


@dataclass
class FileSummary:
    path: str
    sha256: str
    line_count: int
    matched_terms: list[str]
    roles: list[str]
    routes: list[dict[str, Any]]
    challenge_fields: list[str]
    current_headers: list[str]
    status_402: bool
    verification_terms: list[str]
    signing_terms: list[str]
    budget_terms: list[str]
    hardcoded_secret_evidence: list[dict[str, Any]]
    evidence: list[dict[str, Any]]


@dataclass
class LLMConfig:
    provider: str
    api_key: str
    model: str
    fallback_models: list[str]
    base_url: str
    temperature: float
    timeout_seconds: int
    max_retries: int
    retry_initial_delay_seconds: float
    retry_max_delay_seconds: float
    retry_http_statuses: list[int]
    config_path: str


def read_text(path: Path, max_bytes: int = 250_000) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def rel_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root)).replace(os.sep, "/")
    except ValueError:
        return str(path)


def line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def line_at(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def strip_comments_for_scanning(text: str, path: Path) -> str:
    """Remove comments for keyword scanning while preserving line numbers."""
    ext = path.suffix.lower()
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt"}:
        def keep_newlines(match: re.Match[str]) -> str:
            return "\n" * match.group(0).count("\n")
        text = re.sub(r"/\*.*?\*/", keep_newlines, text, flags=re.S)
        text = re.sub(r"//.*", "", text)
    elif ext in {".py", ".rb", ".sh"}:
        text = re.sub(r"#.*", "", text)
    return text


def evidence_for_term(text: str, path: str, term: str, claim: str) -> Evidence | None:
    idx = text.lower().find(term.lower())
    if idx < 0:
        return None
    line_no = line_number_for_offset(text, idx)
    return Evidence(claim=claim, file=path, line=line_no, text=line_at(text, line_no)[:240])


def collect_candidate_files(repo: Path) -> list[Path]:
    files: list[Path] = []
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        parts = set(path.parts)
        if parts & IGNORE_DIRS:
            continue
        name = path.name
        ext = path.suffix
        if name not in ALWAYS_INCLUDE_NAMES and ext not in TEXT_EXTENSIONS:
            continue
        text = read_text(path)
        if text is None:
            continue
        if name in ALWAYS_INCLUDE_NAMES or any(term.lower() in text.lower() for term in X402_TERMS):
            files.append(path)
    return sorted(files)


def extract_package_dependencies(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    deps: list[str] = []
    for key in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]:
        if isinstance(data.get(key), dict):
            deps.extend(data[key].keys())
    return sorted(set(deps))


def find_terms(text: str, terms: Iterable[str]) -> list[str]:
    lower = text.lower()
    return sorted({term for term in terms if term.lower() in lower})


def summarize_file(path: Path, repo: Path) -> FileSummary:
    text = read_text(path) or ""
    rpath = rel_path(path, repo)
    scan_text = strip_comments_for_scanning(text, path)
    matched = find_terms(scan_text, X402_TERMS)
    challenge_fields = find_terms(scan_text, CHALLENGE_FIELDS)
    headers = find_terms(scan_text, CURRENT_HEADERS)
    verify_terms = find_terms(scan_text, VERIFY_TERMS)
    signing_terms = find_terms(scan_text, SIGN_TERMS)
    budget_terms = find_terms(scan_text, BUDGET_TERMS)
    status_402 = bool(STATUS_402_RE.search(scan_text))

    routes = []
    for m in ROUTE_RE.finditer(text):
        routes.append({
            "method": m.group(1).upper(),
            "path": m.group(2),
            "line": line_number_for_offset(text, m.start()),
        })

    roles: set[str] = set()
    lower = scan_text.lower()
    if routes or "express" in lower or "fastapi" in lower or "flask" in lower or status_402 or "x402paymentrequired" in lower or "paymentmiddleware" in lower:
        if matched or status_402:
            roles.add("server")
    if "fetch(" in lower or "axios" in lower or "x402client" in lower or "signtypeddata" in lower or "wallet.sign" in lower:
        if matched:
            roles.add("client")
    if "facilitator" in lower or "/verify" in lower or "/settle" in lower:
        roles.add("facilitator")
    if "test(" in lower or "describe(" in lower or ".spec." in rpath or ".test." in rpath:
        roles.add("test")
    if path.suffix.lower() == ".md" or "readme" in path.name.lower():
        roles.add("docs")

    evidence: list[Evidence] = []
    for term in ["x402PaymentRequired", "paymentMiddleware", "PAYMENT-REQUIRED", "PAYMENT-SIGNATURE", "PAYMENT-RESPONSE", "maxAmountRequired", "expiresAt", "nonce", "paymentId", "verifyPayment", "settle", "broadcast", "signTypedData"]:
        ev = evidence_for_term(scan_text, rpath, term, f"Found x402 signal `{term}`")
        if ev:
            # Use the original source line for display, but only if the term was found in comment-stripped text.
            ev.text = line_at(text, ev.line)[:240]
            evidence.append(ev)
    if status_402:
        m = STATUS_402_RE.search(text)
        if m:
            line_no = line_number_for_offset(text, m.start())
            evidence.append(Evidence("Found HTTP 402 / Payment Required handling", rpath, line_no, line_at(text, line_no)[:240]))
    for route in routes[:5]:
        evidence.append(Evidence(f"Found HTTP route {route['method']} {route['path']}", rpath, route["line"], line_at(text, route["line"])[:240]))

    hardcoded_secret_evidence: list[dict[str, Any]] = []
    for i, line in enumerate(text.splitlines(), start=1):
        if SECRET_NAME_RE.search(line) and ("process.env" not in line and "os.environ" not in line):
            hardcoded_secret_evidence.append({"file": rpath, "line": i, "text": line.strip()[:240]})
        elif HEX_KEY_RE.search(line) and any(word in line.lower() for word in ["private", "secret", "key"]):
            hardcoded_secret_evidence.append({"file": rpath, "line": i, "text": line.strip()[:240]})

    # Dependency evidence from package.json.
    if path.name == "package.json":
        for dep in extract_package_dependencies(text):
            if "x402" in dep.lower():
                evidence.append(Evidence(f"Found x402 dependency `{dep}`", rpath, 1, dep))
                roles.add("dependency_manifest")

    return FileSummary(
        path=rpath,
        sha256=sha256_text(text),
        line_count=len(text.splitlines()),
        matched_terms=matched,
        roles=sorted(roles),
        routes=routes,
        challenge_fields=challenge_fields,
        current_headers=headers,
        status_402=status_402,
        verification_terms=verify_terms,
        signing_terms=signing_terms,
        budget_terms=budget_terms,
        hardcoded_secret_evidence=hardcoded_secret_evidence,
        evidence=[asdict(e) for e in evidence[:30]],
    )


def detect_commit(repo: Path) -> str:
    if (repo / ".git").exists():
        try:
            out = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL)
            return out.strip()
        except Exception:
            pass
    return "local-no-git-" + hashlib.sha256(str(repo.resolve()).encode()).hexdigest()[:12]


def clone_or_resolve_repo(src: str, workdir: Path) -> Path:
    src_path = Path(src).expanduser()
    if src_path.exists():
        return src_path.resolve()

    if src.startswith("http://") or src.startswith("https://") or src.startswith("git@"):
        workdir.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", src.rstrip("/").split("github.com/")[-1].replace(".git", ""))
        dest = workdir / slug
        if dest.exists():
            return dest.resolve()
        print(f"[clone] {src} -> {dest}", file=sys.stderr)
        subprocess.check_call(["git", "clone", "--depth", "1", src, str(dest)])
        return dest.resolve()

    raise FileNotFoundError(f"Repo path or URL not found: {src}")


def yes_no_unknown(value: bool | None) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def aggregate_summary(repo: Path, file_summaries: list[FileSummary]) -> dict[str, Any]:
    roles = sorted({role for fs in file_summaries for role in fs.roles if role not in {"docs", "test", "dependency_manifest"}})
    behavior_summaries = [fs for fs in file_summaries if "docs" not in fs.roles and "test" not in fs.roles]
    all_terms = sorted({term for fs in behavior_summaries for term in fs.matched_terms})
    challenge_fields = sorted({field for fs in behavior_summaries for field in fs.challenge_fields})
    headers = sorted({h for fs in behavior_summaries for h in fs.current_headers})
    verify_terms = sorted({t for fs in behavior_summaries for t in fs.verification_terms})
    signing_terms = sorted({t for fs in behavior_summaries for t in fs.signing_terms})
    budget_terms = sorted({t for fs in behavior_summaries for t in fs.budget_terms})
    routes = [route | {"file": fs.path} for fs in behavior_summaries for route in fs.routes]
    evidence = [ev for fs in file_summaries for ev in fs.evidence]
    secrets = [ev for fs in behavior_summaries for ev in fs.hardcoded_secret_evidence]

    has_middleware = any(t.lower() in {"x402paymentrequired", "paymentmiddleware"} for t in all_terms + verify_terms)
    status_402 = any(fs.status_402 for fs in file_summaries)
    has_server = "server" in roles or status_402 or has_middleware
    has_client = "client" in roles
    has_challenge_detail = bool(challenge_fields or headers or has_middleware)
    has_replay = bool(set(challenge_fields) & set(REPLAY_FIELDS))
    has_verification = bool(verify_terms)
    has_signature_header = any(h.lower() == "payment-signature" for h in headers) or "PAYMENT-SIGNATURE" in all_terms

    # Heuristic: a custom server that accepts PAYMENT-SIGNATURE but has no verify/settle/facilitator signal.
    accepts_payment_without_verify = False
    if has_server and has_signature_header and not has_verification:
        accepts_payment_without_verify = True

    # If the repo uses canonical middleware, treat 402 challenge/verifier as delegated evidence.
    returns_402 = status_402 or has_middleware or bool(headers and has_server)

    client_handles_402 = has_client and (status_402 or "402" in all_terms or any("402" in ev.get("text", "") for ev in evidence))
    client_parses_challenge = has_client and bool(challenge_fields or "PAYMENT-REQUIRED" in headers or "PAYMENT-REQUIRED" in all_terms)
    client_signs = has_client and bool(set(signing_terms) & {"signTypedData", "signMessage", "wallet.sign", "x402Client"})
    client_retries = has_client and has_signature_header and any("fetch" in str(ev.get("text", "")).lower() or "fetch" in str(ev.get("claim", "")).lower() for ev in evidence + [{"text": "fetch" if has_client else ""}])
    client_has_budget_or_domain_check = has_client and bool(set(budget_terms) & CLIENT_CHECK_TERMS)

    return {
        "schema_version": "demo-0.1",
        "repo_path": str(repo),
        "repo_name": repo.name,
        "commit": detect_commit(repo),
        "files_analyzed": len(file_summaries),
        "roles": roles or ["unknown"],
        "x402_signals": all_terms,
        "routes": routes,
        "server_behaviors": {
            "appears_to_be_server": yes_no_unknown(has_server),
            "returns_402_without_payment_or_delegates_to_middleware": yes_no_unknown(returns_402 if has_server else None),
            "challenge_fields": challenge_fields,
            "current_headers": headers,
            "uses_x402_middleware_or_facilitator": yes_no_unknown(has_middleware),
            "verification_or_settlement_terms": verify_terms,
            "has_replay_protection_fields": yes_no_unknown(has_replay if has_server else None),
            "accepts_payment_signature_without_visible_verification": yes_no_unknown(accepts_payment_without_verify if has_server else None),
        },
        "client_behaviors": {
            "appears_to_be_client": yes_no_unknown(has_client),
            "handles_402": yes_no_unknown(client_handles_402 if has_client else None),
            "parses_payment_challenge": yes_no_unknown(client_parses_challenge if has_client else None),
            "signs_payment_authorization": yes_no_unknown(client_signs if has_client else None),
            "retries_with_payment_signature": yes_no_unknown(client_retries if has_client else None),
            "has_budget_or_domain_check_terms": yes_no_unknown(client_has_budget_or_domain_check if has_client else None),
            "signing_terms": signing_terms,
            "budget_or_domain_terms": budget_terms,
        },
        "potential_secret_evidence": secrets,
        "file_summaries": [asdict(fs) for fs in file_summaries],
        "evidence": evidence[:120],
    }


def finding(rule_id: str, status: str, confidence: str, reason: str, evidence: list[dict[str, Any]] | None = None, human_review_question: str = "") -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "status": status,
        "confidence": confidence,
        "reason": reason,
        "evidence": evidence or [],
        "human_review_question": human_review_question,
    }


def evidence_matching(summary: dict[str, Any], needles: Iterable[str], limit: int = 5) -> list[dict[str, Any]]:
    lower_needles = [n.lower() for n in needles]
    out = []
    for ev in summary.get("evidence", []):
        blob = " ".join(str(ev.get(k, "")) for k in ["claim", "text", "file"]).lower()
        if any(n in blob for n in lower_needles):
            out.append(ev)
            if len(out) >= limit:
                break
    return out


def run_rules(summary: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    roles = set(summary.get("roles", []))
    server = summary.get("server_behaviors", {})
    client = summary.get("client_behaviors", {})
    is_server = server.get("appears_to_be_server") == "yes" or "server" in roles
    is_client = client.get("appears_to_be_client") == "yes" or "client" in roles
    uses_middleware = server.get("uses_x402_middleware_or_facilitator") == "yes"

    if is_server:
        if server.get("returns_402_without_payment_or_delegates_to_middleware") == "yes":
            findings.append(finding(
                "S1_PAYMENT_CHALLENGE",
                "PASS",
                "high" if not uses_middleware else "medium",
                "Server appears to return HTTP 402 for missing payment or delegates the behavior to x402 middleware.",
                evidence_matching(summary, ["402", "x402PaymentRequired", "paymentMiddleware", "PAYMENT-REQUIRED"]),
                "If this is delegated middleware, confirm the imported package version and configuration.",
            ))
        else:
            findings.append(finding(
                "S1_PAYMENT_CHALLENGE", "POTENTIAL_ISSUE", "medium",
                "Server-like code was found, but no HTTP 402 challenge or x402 middleware evidence was found.",
                evidence_matching(summary, ["route"]),
                "Check whether payment gating happens in a different package or reverse proxy.",
            ))

        fields = set(server.get("challenge_fields", []))
        headers = set(server.get("current_headers", []))
        if uses_middleware or "PAYMENT-REQUIRED" in headers or len(fields & {"maxAmountRequired", "resource", "payTo", "asset", "network", "assetAddress", "paymentAddress"}) >= 4:
            findings.append(finding(
                "S2_PAYMENT_REQUIREMENTS_PRESENT", "PASS", "medium",
                "Payment requirement fields or x402 header/middleware evidence were found.",
                evidence_matching(summary, ["maxAmountRequired", "PAYMENT-REQUIRED", "paymentMiddleware", "x402PaymentRequired"]),
            ))
        elif server.get("returns_402_without_payment_or_delegates_to_middleware") == "yes":
            findings.append(finding(
                "S2_PAYMENT_REQUIREMENTS_PRESENT", "POTENTIAL_ISSUE", "medium",
                "HTTP 402 behavior appears present, but the challenge seems to lack enough payment requirement fields.",
                evidence_matching(summary, ["402"]),
                "Inspect the actual response body/headers at runtime.",
            ))
        else:
            findings.append(finding("S2_PAYMENT_REQUIREMENTS_PRESENT", "UNKNOWN", "low", "No payment challenge evidence found."))

        if server.get("has_replay_protection_fields") == "yes":
            findings.append(finding(
                "S3_REPLAY_PROTECTION", "PASS", "medium",
                "Replay-protection fields such as nonce, paymentId, expiresAt, or timestamp were found.",
                evidence_matching(summary, ["nonce", "paymentId", "expiresAt", "timestamp"]),
            ))
        elif uses_middleware:
            findings.append(finding(
                "S3_REPLAY_PROTECTION", "UNKNOWN", "low",
                "Replay protection is not visible in this repo, but payment logic appears delegated to x402 middleware.",
                evidence_matching(summary, ["x402PaymentRequired", "paymentMiddleware"]),
                "Review the middleware implementation/version for nonce, expiry, or payment-id handling.",
            ))
        else:
            findings.append(finding(
                "S3_REPLAY_PROTECTION", "POTENTIAL_ISSUE", "medium",
                "No nonce, paymentId, expiresAt, or timestamp evidence was found in custom payment challenge code.",
                evidence_matching(summary, ["maxAmountRequired", "402"]),
                "Check whether replay protection is implemented outside the selected files.",
            ))

        verify_terms = server.get("verification_or_settlement_terms", [])
        if uses_middleware or verify_terms:
            findings.append(finding(
                "S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE", "PASS", "medium",
                "Verification/settlement/facilitator terms or x402 middleware evidence were found.",
                evidence_matching(summary, ["verify", "settle", "broadcast", "facilitator", "x402PaymentRequired"]),
                "Confirm control flow: protected resource should execute only after verification succeeds.",
            ))
        elif server.get("accepts_payment_signature_without_visible_verification") == "yes":
            findings.append(finding(
                "S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE", "POTENTIAL_ISSUE", "high",
                "The code appears to accept a payment-signature header but has no visible verification or settlement step.",
                evidence_matching(summary, ["PAYMENT-SIGNATURE", "payment-signature"]),
                "Manually check whether any imported middleware or upstream proxy verifies the signature.",
            ))
        else:
            findings.append(finding(
                "S4_VERIFY_OR_SETTLE_BEFORE_RESOURCE", "UNKNOWN", "low",
                "No visible verification/settlement evidence was found.",
                evidence_matching(summary, ["route", "premium", "resource"]),
            ))

        secrets = summary.get("potential_secret_evidence", [])
        if secrets:
            findings.append(finding(
                "S9_NO_HARDCODED_SECRETS", "POTENTIAL_ISSUE", "high",
                "Potential hard-coded private key, mnemonic, or secret variable was found.",
                secrets[:5],
                "Confirm whether this is a dummy test value or a real secret.",
            ))
        else:
            findings.append(finding("S9_NO_HARDCODED_SECRETS", "PASS", "medium", "No obvious hard-coded private key or mnemonic pattern was found."))

    if is_client:
        if client.get("handles_402") == "yes":
            findings.append(finding(
                "C1_CLIENT_HANDLES_402", "PASS", "medium",
                "Client appears to detect HTTP 402 / Payment Required.",
                evidence_matching(summary, ["402", "Payment Required"]),
            ))
        else:
            findings.append(finding(
                "C1_CLIENT_HANDLES_402", "POTENTIAL_ISSUE", "medium",
                "Client-like code was found, but no visible HTTP 402 handling was found.",
                evidence_matching(summary, ["fetch", "axios", "x402Client"]),
            ))

        if client.get("signs_payment_authorization") == "yes" and client.get("retries_with_payment_signature") == "yes":
            findings.append(finding(
                "C5_RETRY_WITH_SIGNED_PAYMENT", "PASS", "medium",
                "Client appears to sign a payment authorization and retry with a payment signature/header.",
                evidence_matching(summary, ["signTypedData", "PAYMENT-SIGNATURE"]),
            ))
        elif client.get("signs_payment_authorization") == "yes":
            findings.append(finding(
                "C5_RETRY_WITH_SIGNED_PAYMENT", "UNKNOWN", "low",
                "Client signs something payment-related, but retry behavior is unclear.",
                evidence_matching(summary, ["signTypedData", "signMessage"]),
            ))
        else:
            findings.append(finding(
                "C5_RETRY_WITH_SIGNED_PAYMENT", "UNKNOWN", "low",
                "No visible signing and retry behavior was found.",
            ))

        if client.get("signs_payment_authorization") == "yes" and client.get("has_budget_or_domain_check_terms") != "yes":
            findings.append(finding(
                "C3_CLIENT_BUDGET_DOMAIN_RESOURCE_CHECK", "POTENTIAL_ISSUE", "medium",
                "Client signs payment-related data, but no budget/domain/resource check terms were found.",
                evidence_matching(summary, ["signTypedData", "PAYMENT-SIGNATURE"]),
                "Check whether budget, max amount, domain, and resource checks exist in a wrapper or configuration file.",
            ))
        elif client.get("has_budget_or_domain_check_terms") == "yes":
            findings.append(finding(
                "C3_CLIENT_BUDGET_DOMAIN_RESOURCE_CHECK", "PASS", "medium",
                "Client contains budget/domain/resource check terms near x402 payment handling.",
                evidence_matching(summary, ["budget", "hostname", "maxAmountRequired", "resource"]),
            ))
        else:
            findings.append(finding("C3_CLIENT_BUDGET_DOMAIN_RESOURCE_CHECK", "UNKNOWN", "low", "No signing behavior was found, so this rule is inconclusive."))

    if not is_server and not is_client:
        findings.append(finding(
            "R0_RELEVANCE", "UNKNOWN", "low",
            "The repository did not look like an x402 server or client from static keyword evidence.",
            evidence_matching(summary, ["x402", "402"]),
        ))

    return findings


def selected_snippets(repo: Path, file_summaries: list[FileSummary], max_chars: int = 40_000) -> str:
    chunks = []
    total = 0
    for fs in file_summaries:
        path = repo / fs.path
        text = read_text(path)
        if not text:
            continue
        # Keep line-numbered full file for small files, otherwise lines near evidence.
        lines = text.splitlines()
        if len(lines) <= 220:
            selected = list(range(1, len(lines) + 1))
        else:
            wanted: set[int] = set()
            for ev in fs.evidence:
                line = int(ev.get("line", 1))
                for i in range(max(1, line - 8), min(len(lines), line + 8) + 1):
                    wanted.add(i)
            selected = sorted(wanted)
        body = "\n".join(f"{i:04d}: {lines[i-1]}" for i in selected)
        chunk = f"\n--- FILE: {fs.path} ---\n{body}\n"
        if total + len(chunk) > max_chars:
            break
        chunks.append(chunk)
        total += len(chunk)
    return "".join(chunks)


def config_string_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"LLM config llm.{field_name} must be a list of strings")
    out = []
    for item in raw:
        value = str(item).strip()
        if value:
            out.append(value)
    return out


def config_int_list(raw: Any, field_name: str, default: list[int]) -> list[int]:
    if raw is None:
        return default
    if not isinstance(raw, list):
        raise ValueError(f"LLM config llm.{field_name} must be a list of integers")
    out = []
    for item in raw:
        try:
            out.append(int(item))
        except (TypeError, ValueError) as e:
            raise ValueError(f"LLM config llm.{field_name} must be a list of integers") from e
    return sorted(set(out))


def load_llm_config(config_path: Path) -> LLMConfig:
    config_path = config_path.expanduser()
    if not config_path.exists():
        raise FileNotFoundError(f"LLM config file not found: {config_path}")

    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in LLM config: {e}") from e

    if not isinstance(data, dict):
        raise ValueError("LLM config must be a JSON object")
    raw = data.get("llm", data)
    if not isinstance(raw, dict):
        raise ValueError("LLM config must contain an object at top level or under 'llm'")

    provider = str(raw.get("provider", "openai")).strip().lower()
    if provider in {"openai", "openai-compatible", "openai_compatible"}:
        provider = "openai"
        default_model = "gpt-4o-mini"
        default_base_url = DEFAULT_OPENAI_BASE_URL
    elif provider in {"gemini", "google", "google-gemini", "google_gemini"}:
        provider = "gemini"
        default_model = "gemini-2.5-flash"
        default_base_url = DEFAULT_GEMINI_BASE_URL
    else:
        raise ValueError(f"Unsupported LLM provider '{provider}'. Use 'openai' or 'gemini'.")

    api_key = str(raw.get("api_key", "")).strip()
    if not api_key or api_key.lower().startswith(("your_", "replace")):
        raise ValueError("LLM config is missing llm.api_key")

    model = str(raw.get("model") or default_model).strip()
    if not model:
        raise ValueError("LLM config is missing llm.model")
    fallback_models = config_string_list(raw.get("fallback_models"), "fallback_models")
    base_url = str(raw.get("base_url") or default_base_url).strip().rstrip("/")
    if not base_url:
        raise ValueError("LLM config is missing llm.base_url")

    try:
        temperature = float(raw.get("temperature", 0))
    except (TypeError, ValueError) as e:
        raise ValueError("LLM config llm.temperature must be a number") from e

    timeout_value = raw.get("timeout_seconds", raw.get("timeout", 120))
    try:
        timeout_seconds = int(timeout_value)
    except (TypeError, ValueError) as e:
        raise ValueError("LLM config llm.timeout_seconds must be an integer") from e
    if timeout_seconds <= 0:
        raise ValueError("LLM config llm.timeout_seconds must be greater than zero")

    retry = raw.get("retry", {})
    if retry is None:
        retry = {}
    if not isinstance(retry, dict):
        raise ValueError("LLM config llm.retry must be an object")
    try:
        max_retries = int(retry.get("max_retries", raw.get("max_retries", 2)))
    except (TypeError, ValueError) as e:
        raise ValueError("LLM config llm.retry.max_retries must be an integer") from e
    if max_retries < 0:
        raise ValueError("LLM config llm.retry.max_retries must be zero or greater")
    try:
        retry_initial_delay_seconds = float(retry.get("initial_delay_seconds", raw.get("retry_initial_delay_seconds", 2)))
        retry_max_delay_seconds = float(retry.get("max_delay_seconds", raw.get("retry_max_delay_seconds", 20)))
    except (TypeError, ValueError) as e:
        raise ValueError("LLM config retry delays must be numbers") from e
    if retry_initial_delay_seconds < 0 or retry_max_delay_seconds < 0:
        raise ValueError("LLM config retry delays must be zero or greater")
    retry_http_statuses = config_int_list(
        retry.get("http_statuses", raw.get("retry_http_statuses")),
        "retry.http_statuses",
        DEFAULT_LLM_RETRY_HTTP_STATUSES,
    )

    return LLMConfig(
        provider=provider,
        api_key=api_key,
        model=model,
        fallback_models=fallback_models,
        base_url=base_url,
        temperature=temperature,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        retry_initial_delay_seconds=retry_initial_delay_seconds,
        retry_max_delay_seconds=retry_max_delay_seconds,
        retry_http_statuses=retry_http_statuses,
        config_path=str(config_path),
    )


def read_llm_system_prompt() -> str:
    system_prompt = Path(__file__).with_name("prompts").joinpath("file_summary.md")
    if system_prompt.exists():
        return system_prompt.read_text(encoding="utf-8")
    return "You summarize x402 source code behavior. Return JSON only. Do not decide compliance."


def parse_llm_content(content: str) -> dict[str, Any]:
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        parsed = {"raw_text": content}
    return parsed if isinstance(parsed, dict) else {"value": parsed}


def attach_llm_metadata(parsed: dict[str, Any], config: LLMConfig) -> dict[str, Any]:
    parsed["_llm_provider"] = config.provider
    parsed["_llm_base_url"] = config.base_url
    parsed["_llm_model"] = config.model
    parsed["_llm_fallback_models"] = config.fallback_models
    parsed["_llm_config_path"] = config.config_path
    return parsed


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout_seconds: int) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers | {"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
        raw = resp.read().decode("utf-8")
    return json.loads(raw)


def call_openai_compatible_summary(config: LLMConfig, system: str, user_content: str) -> dict[str, Any]:
    payload = {
        "model": config.model,
        "temperature": config.temperature,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_content},
        ],
    }
    data = post_json(
        config.base_url + "/chat/completions",
        payload,
        {"Authorization": f"Bearer {config.api_key}"},
        config.timeout_seconds,
    )
    content = data["choices"][0]["message"]["content"]
    return parse_llm_content(content)


def gemini_generate_content_url(config: LLMConfig) -> str:
    model_name = config.model if config.model.startswith(("models/", "tunedModels/")) else f"models/{config.model}"
    return f"{config.base_url}/{model_name}:generateContent"


def call_gemini_summary(config: LLMConfig, system: str, user_content: str) -> dict[str, Any]:
    payload = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": [{"role": "user", "parts": [{"text": user_content}]}],
        "generationConfig": {
            "temperature": config.temperature,
            "responseMimeType": "application/json",
        },
    }
    data = post_json(
        gemini_generate_content_url(config),
        payload,
        {"x-goog-api-key": config.api_key},
        config.timeout_seconds,
    )
    candidates = data.get("candidates", [])
    if not candidates:
        prompt_feedback = data.get("promptFeedback") or data.get("prompt_feedback") or {}
        raise ValueError(f"Gemini response contained no candidates: {json.dumps(prompt_feedback)[:500]}")
    parts = candidates[0].get("content", {}).get("parts", [])
    content = "".join(part.get("text", "") for part in parts if isinstance(part, dict))
    if not content:
        raise ValueError(f"Gemini response contained no text parts: {json.dumps(candidates[0])[:500]}")
    return parse_llm_content(content)


def llm_model_candidates(config: LLMConfig) -> list[str]:
    out = []
    seen = set()
    for model in [config.model, *config.fallback_models]:
        if model not in seen:
            out.append(model)
            seen.add(model)
    return out


def retry_delay_seconds(config: LLMConfig, failure_index: int) -> float:
    if config.retry_initial_delay_seconds <= 0:
        return 0
    delay = config.retry_initial_delay_seconds * (2 ** failure_index)
    if config.retry_max_delay_seconds:
        delay = min(delay, config.retry_max_delay_seconds)
    jitter = random.uniform(0, min(1.0, delay * 0.1))
    return delay + jitter


def call_provider_summary(config: LLMConfig, system: str, user_content: str) -> dict[str, Any]:
    if config.provider == "gemini":
        return call_gemini_summary(config, system, user_content)
    return call_openai_compatible_summary(config, system, user_content)


def call_llm_summary(summary: dict[str, Any], snippets: str, config_path: Path = DEFAULT_LLM_CONFIG_PATH) -> dict[str, Any]:
    config: LLMConfig | None = None
    try:
        config = load_llm_config(config_path)
        system = read_llm_system_prompt()
        user_content = json.dumps({"static_summary": summary, "selected_code_snippets": snippets})
        attempts: list[dict[str, Any]] = []
        last_error: dict[str, Any] = {"error": "No LLM models were attempted", "_llm_attempts": attempts}
        for model in llm_model_candidates(config):
            model_config = replace(config, model=model)
            for attempt_index in range(config.max_retries + 1):
                try:
                    parsed = call_provider_summary(model_config, system, user_content)
                    attempts.append({"model": model, "attempt": attempt_index + 1, "status": "ok"})
                    parsed["_llm_attempts"] = attempts
                    return attach_llm_metadata(parsed, model_config)
                except urllib.error.HTTPError as e:
                    body = e.read().decode("utf-8", errors="ignore")[:2000]
                    retriable = e.code in config.retry_http_statuses
                    attempt: dict[str, Any] = {
                        "model": model,
                        "attempt": attempt_index + 1,
                        "status": e.code,
                        "retriable": retriable,
                        "error": body[:500],
                    }
                    attempts.append(attempt)
                    last_error = {"error": f"HTTP {e.code}: {body}", "_llm_attempts": attempts}
                    if retriable and attempt_index < config.max_retries:
                        delay = retry_delay_seconds(config, attempt_index)
                        attempt["retry_delay_seconds"] = round(delay, 3)
                        time.sleep(delay)
                        continue
                    if retriable:
                        break
                    return attach_llm_metadata(last_error, model_config)
                except Exception as e:
                    attempts.append({
                        "model": model,
                        "attempt": attempt_index + 1,
                        "status": "error",
                        "retriable": False,
                        "error": str(e) or repr(e),
                    })
                    last_error = {"error": str(e) or repr(e), "_llm_attempts": attempts}
                    return attach_llm_metadata(last_error, model_config)
        return attach_llm_metadata(last_error, config)
    except Exception as e:
        error = {"error": str(e) or repr(e)}
    if config:
        return attach_llm_metadata(error, config)
    error["_llm_config_path"] = str(config_path)
    return error


def render_markdown(summary: dict[str, Any], findings: list[dict[str, Any]], llm_summary: dict[str, Any] | None = None) -> str:
    status_counts: dict[str, int] = {}
    for f in findings:
        status_counts[f["status"]] = status_counts.get(f["status"], 0) + 1
    lines = []
    lines.append(f"# x402 audit demo report: {summary.get('repo_name')}")
    lines.append("")
    lines.append(f"Repo path: `{summary.get('repo_path')}`")
    lines.append(f"Commit: `{summary.get('commit')}`")
    lines.append(f"Files analyzed: **{summary.get('files_analyzed')}**")
    lines.append(f"Detected roles: **{', '.join(summary.get('roles', []))}**")
    lines.append(f"Finding status counts: `{json.dumps(status_counts, sort_keys=True)}`")
    lines.append("")
    lines.append("## Deterministic checklist findings")
    lines.append("")
    lines.append("| Rule | Status | Confidence | Reason | Human review question |")
    lines.append("|---|---:|---:|---|---|")
    for f in findings:
        lines.append(f"| `{f['rule_id']}` | **{f['status']}** | {f['confidence']} | {f['reason']} | {f.get('human_review_question','')} |")
    lines.append("")
    lines.append("## Server behavior summary")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(summary.get("server_behaviors", {}), indent=2))
    lines.append("```")
    lines.append("")
    lines.append("## Client behavior summary")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(summary.get("client_behaviors", {}), indent=2))
    lines.append("```")
    lines.append("")
    if llm_summary is not None:
        lines.append("## Optional LLM behavior summary")
        lines.append("")
        lines.append("This section is produced by the optional LLM summarizer. Treat it as a reading aid, not a compliance decision.")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(llm_summary, indent=2))
        lines.append("```")
        lines.append("")
    lines.append("## Evidence")
    lines.append("")
    for ev in summary.get("evidence", [])[:40]:
        lines.append(f"- `{ev.get('file')}:{ev.get('line')}` - {ev.get('claim')}: `{ev.get('text')}`")
    if summary.get("potential_secret_evidence"):
        lines.append("")
        lines.append("## Potential secret evidence")
        lines.append("")
        for ev in summary.get("potential_secret_evidence", [])[:20]:
            lines.append(f"- `{ev.get('file')}:{ev.get('line')}` - `{ev.get('text')}`")
    lines.append("")
    return "\n".join(lines)


def write_csv_row(csv_path: Path, repo_name: str, findings: list[dict[str, Any]]) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    exists = csv_path.exists()
    with csv_path.open("a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["repo", "rule_id", "status", "confidence", "reason"])
        if not exists:
            writer.writeheader()
        for item in findings:
            writer.writerow({
                "repo": repo_name,
                "rule_id": item["rule_id"],
                "status": item["status"],
                "confidence": item["confidence"],
                "reason": item["reason"],
            })


def analyze_one(
    src: str,
    out_root: Path,
    workdir: Path,
    use_llm: bool = False,
    llm_config_path: Path = DEFAULT_LLM_CONFIG_PATH,
) -> dict[str, Any]:
    repo = clone_or_resolve_repo(src, workdir)
    file_paths = collect_candidate_files(repo)
    file_summaries = [summarize_file(p, repo) for p in file_paths]
    summary = aggregate_summary(repo, file_summaries)
    findings = run_rules(summary)

    repo_out = out_root / re.sub(r"[^A-Za-z0-9_.-]+", "_", summary["repo_name"])
    repo_out.mkdir(parents=True, exist_ok=True)
    (repo_out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (repo_out / "findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")

    llm_summary = None
    if use_llm:
        llm_summary = call_llm_summary(summary, selected_snippets(repo, file_summaries), llm_config_path)
        (repo_out / "llm_summary.json").write_text(json.dumps(llm_summary, indent=2), encoding="utf-8")

    (repo_out / "report.md").write_text(render_markdown(summary, findings, llm_summary), encoding="utf-8")
    write_csv_row(out_root / "all_findings.csv", summary["repo_name"], findings)

    return {"repo": str(repo), "out": str(repo_out), "summary": summary, "findings": findings}


def read_repo_list(path: Path) -> list[str]:
    repos = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        repos.append(line)
    return repos


def make_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Minimal x402 repo auditor demo")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--repo", help="Local repo path or GitHub URL")
    g.add_argument("--repo-list", help="Text file with one local repo path or GitHub URL per line")
    p.add_argument("--out", default="results", help="Output directory")
    p.add_argument("--workdir", default=".x402-auditor-workdir", help="Directory for cloned repos")
    p.add_argument("--llm", action="store_true", help="Also run optional LLM summarizer")
    p.add_argument("--config", default=str(DEFAULT_LLM_CONFIG_PATH), help="LLM config JSON path used with --llm")
    p.add_argument("--print-summary", action="store_true", help="Print compact JSON summary to stdout")
    return p


def main(argv: list[str] | None = None) -> int:
    args = make_argparser().parse_args(argv)
    out_root = Path(args.out).resolve()
    workdir = Path(args.workdir).resolve()
    llm_config_path = Path(args.config).expanduser()
    out_root.mkdir(parents=True, exist_ok=True)

    repos = [args.repo] if args.repo else read_repo_list(Path(args.repo_list))
    results = []
    for src in repos:
        print(f"[analyze] {src}", file=sys.stderr)
        results.append(analyze_one(src, out_root, workdir, use_llm=args.llm, llm_config_path=llm_config_path))

    index = [{"repo": r["repo"], "out": r["out"], "roles": r["summary"].get("roles"), "finding_count": len(r["findings"])} for r in results]
    (out_root / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    if args.print_summary:
        print(json.dumps(index, indent=2))
    print(f"[done] reports written under {out_root}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
