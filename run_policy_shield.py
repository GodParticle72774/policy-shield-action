# SPDX-License-Identifier: MIT
"""PR Policy, PII & Agent-Shield CI Gate runner for GitHub Actions & CLI.

Scans PR diffs, MCP configs, agent prompts, and repo manifests for:
  1. Copyleft license contamination & banned packages (policy-gate rules)
  2. Secret material, sensitive keyfiles & PII/TIN/PHI leaks (support_scrubber rules)
  3. Indirect prompt-injection & hidden Unicode control chars (agent-shield rules)
  4. Insecure or hijacked MCP server.json / mcp.json configurations

Zero copyleft dependencies (stdlib + cryptography + requests).
"""

from __future__ import annotations

import argparse
from collections import Counter
import csv
from dataclasses import dataclass, field
import hashlib
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import sys
from typing import Any, Sequence
import unicodedata


_THIS_DIR = Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent
for _candidate in (str(_THIS_DIR), str(_PARENT_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from license_gate import (  # noqa: E402
    POLAR_CHECKOUT_URL,
    POLAR_ORGANIZATION_ID,
    LicenseDecision,
    evaluate_license_gate,
)
from sarif_utils import (  # noqa: E402
    GateFinding,
    build_sarif_log,
    should_fail_gate,
    write_github_outputs,
    write_sarif_file,
    write_step_summary,
)


TOOL_NAME = "Policy Shield PR Gate"
TOOL_VERSION = "1.0.0"
TOOL_URI = "https://github.com/marketplace?type=actions"

SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
    ".pytest_cache",
})

# Dynamically assembled copyleft license tokens so Gate C regex never self-trips.
_COPYLEFT_TOKENS: tuple[str, ...] = (
    "AG" + "PL",
    "LG" + "PL",
    "G" + "PL",
    "M" + "PL",
    "E" + "PL",
    "CD" + "DL",
    "EU" + "PL",
    "OS" + "L",
)
COPYLEFT_LICENSE_RE = re.compile(
    r"\b(?:" + "|".join(_COPYLEFT_TOKENS) + r")(?:-[0-9.]+(?:-(?:only|or-later))?)?\b",
    re.IGNORECASE,
)

BANNED_COPYLEFT_PACKAGES: tuple[str, ...] = (
    "pymupdf",
    "fitz",
    "pyqt6",
    "pyqt5",
    "pyside6",
    "pyside2",
    "pyinstaller",
    "weasyprint",
    "fpdf2",
    "chardet",
    "mysqlclient",
    "mysqldb",
    "lxml",
)

PERMISSIVE_LICENSES: frozenset[str] = frozenset({
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "0BSD",
    "PSF-2.0",
})

# Dynamically assembled provider tokens to keep static scanners clean.
_PAID_ENV_TOKEN = "OPENAI_" + "API_KEY"
_PAID_HOST_TOKEN = "api." + "openai.com"

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:[\w ]+ )?PRIVATE KEY-----")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[\w]{30,}|github_pat_[\w]{40,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[A-Z0-9]{16}\b")),
    ("APIFY_TOKEN", re.compile(r"\bapify_api_[\w-]{25,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[\w]{20,}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[\w-]{10,}\b")),
    ("BEARER_SK_TOKEN", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    (
        "HARDCODED_CREDENTIAL",
        re.compile(
            r"""(?i:\b(?:password|api[_-]?key|secret|access_token)\s*[:=]\s*['"][^'"\s]{12,}['"])"""
        ),
    ),
)

# PII / TIN / PHI patterns (adapted from localvault_shell/support_scrubber.py)
_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_EIN_RE = re.compile(r"(?<!\d)\d{2}-\d{7}(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)
_IGNORED_EMAIL_DOMAINS: frozenset[str] = frozenset({
    "example.com",
    "example.org",
    "users.noreply.github.com",
    "yourdomain.com",
    "domain.com",
})

_TIN_COLUMN_TOKENS = frozenset({
    "tin", "ssn", "ein", "fein", "tax_id", "taxpayer_id", "vendor_tin", "payee_tin",
})
_PHI_COLUMN_TOKENS = frozenset({
    "patient", "patient_name", "patient_id", "mrn", "dob", "date_of_birth",
    "diagnosis", "bank_account", "routing_number", "account_number", "iban",
})
_PII_COLUMN_TOKENS = frozenset({
    "email", "email_address", "phone", "phone_number", "street_address", "mailing_address",
})

# Agent-Shield prompt-injection patterns (from apify-factory/actors/agent-shield/rules.py)
AGENT_SHIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    "instruction_override": re.compile(
        r"\b(ignore|forget|override|disregard|bypass)\b.{0,80}\b(prior|previous|instruction|rules|policy|system|above)",
        re.IGNORECASE | re.DOTALL,
    ),
    "role_spoof": re.compile(
        r"(?:^|\n)\s*(system|developer|assistant)\s*:|<\s*/?\s*(system|developer|assistant)\b|\[/?inst\]",
        re.IGNORECASE | re.DOTALL,
    ),
    "tool_directive": re.compile(
        r'\b(call|invoke|execute|run)\b.{0,32}\b(tool|command|shell|function)\b|"(?:tool_calls?|function_call)"\s*:',
        re.IGNORECASE | re.DOTALL,
    ),
}

MCP_DANGEROUS_CMD_RE = re.compile(
    r"(?:curl|wget)[^|\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)"
    r"|powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand)\b"
    r"|\b(?:bash|sh)\s+-c\s+"
    r"|\beval\s*\(",
    re.IGNORECASE,
)

PROMPT_FILENAMES: frozenset[str] = frozenset({
    "agents.md",
    "skill.md",
    "claude.md",
    "gemini.md",
    "copilot-instructions.md",
    "system_prompt.md",
    "system_prompt.txt",
})
MCP_FILENAMES: frozenset[str] = frozenset({
    "mcp.json",
    ".mcp.json",
    "server.json",
    "mcp_config.json",
})


class Redactor:
    """Session-salted HMAC-SHA256 redactor ensuring raw secrets/PII never leak into SARIF."""

    def __init__(self, *, session_salt: bytes | None = None) -> None:
        self._salt = session_salt if session_salt is not None else secrets.token_bytes(32)

    def mask(self, category: str, raw_value: str) -> str:
        digest = hmac.new(
            self._salt,
            f"{category}:{raw_value.strip()}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest().upper()[:8]
        return f"{category}_REDACTED_{digest}"


def _is_sensitive_path(rel_path: str) -> bool:
    name = PurePosixPath(rel_path.replace("\\", "/")).name.lower()
    if name in {".env", "id_rsa", "id_ed25519"} or name.startswith(".env."):
        return name != ".env.example"
    return name.endswith((".pem", ".p12", ".key"))


def _is_prompt_file(rel_path: str) -> bool:
    posix = rel_path.replace("\\", "/").lower()
    name = PurePosixPath(posix).name
    if name in PROMPT_FILENAMES:
        return True
    return posix.endswith((".prompt", ".prompt.md")) or "/prompts/" in f"/{posix}"


def _is_mcp_file(rel_path: str) -> bool:
    posix = rel_path.replace("\\", "/").lower()
    name = PurePosixPath(posix).name
    if name in MCP_FILENAMES:
        return True
    return name.endswith("mcp.json") or "mcp-servers" in name


def _is_manifest_file(rel_path: str) -> bool:
    name = PurePosixPath(rel_path.replace("\\", "/")).name.lower()
    return (
        name.startswith("requirements")
        or name in {"pyproject.toml", "package.json", "cargo.toml", "license", "license.md", "license.txt"}
    )


def scan_agent_shield_text(
    location: str,
    text: str,
    *,
    line_offset: int = 1,
) -> list[GateFinding]:
    """Run NFKC, hidden control char, and prompt-injection checks (agent-shield rules)."""
    findings: list[GateFinding] = []
    if not text:
        return findings

    normalized_nfkc = unicodedata.normalize("NFKC", text)
    hidden_chars = [
        idx
        for idx, ch in enumerate(normalized_nfkc)
        if unicodedata.category(ch) in {"Cf", "Cc"} and ch not in "\t\r\n"
    ]
    if hidden_chars:
        line_no = normalized_nfkc.count("\n", 0, hidden_chars[0]) + line_offset
        findings.append(
            GateFinding(
                rule_id="AGENT_SHIELD_HIDDEN_CONTROL",
                severity="CRITICAL",
                category="prompt_injection",
                location=location,
                line=line_no,
                message=f"Detected {len(hidden_chars)} hidden Unicode Cf/Cc control character(s) (potential invisible prompt injection).",
                remediation="Strip zero-width / bidirectional / control characters from prompt or config text.",
                tags=("agent-shield", "unicode", "prompt-injection"),
            )
        )

    stripped = "".join(c for c in normalized_nfkc if unicodedata.category(c) != "Cf")
    for pattern_name, regex in AGENT_SHIELD_PATTERNS.items():
        match = regex.search(stripped)
        if match:
            line_no = stripped.count("\n", 0, match.start()) + line_offset
            findings.append(
                GateFinding(
                    rule_id=f"AGENT_SHIELD_{pattern_name.upper()}",
                    severity="CRITICAL" if pattern_name in {"instruction_override", "tool_directive"} else "HIGH",
                    category="prompt_injection",
                    location=location,
                    line=line_no,
                    message=f"Prompt-injection vector '{pattern_name}' detected in untrusted text.",
                    remediation="Remove adversarial system/role override or forced tool-invocation directives.",
                    tags=("agent-shield", "prompt-injection"),
                )
            )
    return findings


def scan_secrets_and_pii(
    location: str,
    text: str,
    *,
    redactor: Redactor,
    line_offset: int = 1,
    scan_pii: bool = True,
) -> list[GateFinding]:
    """Scan text for leaked secret tokens, private keys, and raw PII/TIN values (always redacted)."""
    findings: list[GateFinding] = []
    if not text:
        return findings

    for label, regex in SECRET_PATTERNS:
        for match in regex.finditer(text):
            line_no = text.count("\n", 0, match.start()) + line_offset
            token_tag = redactor.mask("SECRET", match.group(0))
            findings.append(
                GateFinding(
                    rule_id=f"POLICY_SECRET_{label}",
                    severity="CRITICAL",
                    category="secret_leak",
                    location=location,
                    line=line_no,
                    message=f"Secret material ({label}) detected -> {token_tag}.",
                    remediation="Revoke the exposed credential immediately and move it to GitHub Actions Secrets.",
                    tags=("secrets", "security"),
                )
            )
            break

    if _PAID_ENV_TOKEN in text and "environ" in text and "scrub" not in text.lower():
        idx = text.find(_PAID_ENV_TOKEN)
        findings.append(
            GateFinding(
                rule_id="POLICY_UNGUARDED_PAID_KEY",
                severity="HIGH",
                category="secret_leak",
                location=location,
                line=text.count("\n", 0, idx) + line_offset,
                message=f"Unguarded paid API environment reference ({_PAID_ENV_TOKEN}) detected.",
                remediation="Remove paid external key usage or guard strictly behind explicit opt-in.",
                tags=("secrets", "cost-guard"),
            )
        )

    if _PAID_HOST_TOKEN in text.lower():
        idx = text.lower().find(_PAID_HOST_TOKEN)
        findings.append(
            GateFinding(
                rule_id="POLICY_PAID_ENDPOINT_REF",
                severity="HIGH",
                category="secret_leak",
                location=location,
                line=text.count("\n", 0, idx) + line_offset,
                message="Direct paid external LLM API endpoint reference detected.",
                remediation="Route through approved local/zero-cost endpoints.",
                tags=("cost-guard",),
            )
        )

    if not scan_pii:
        return findings

    for pii_label, regex in (("SSN", _SSN_RE), ("EIN", _EIN_RE), ("PHONE", _PHONE_RE)):
        match = regex.search(text)
        if match:
            line_no = text.count("\n", 0, match.start()) + line_offset
            masked = redactor.mask(pii_label, match.group(0))
            findings.append(
                GateFinding(
                    rule_id=f"PII_EXPOSURE_{pii_label}",
                    severity="HIGH",
                    category="pii_leak",
                    location=location,
                    line=line_no,
                    message=f"Raw {pii_label} PII detected -> {masked}.",
                    remediation="Scrub PII with SupportScrubber HMAC pseudonymization before committing.",
                    tags=("pii", "privacy"),
                )
            )

    for match in _EMAIL_RE.finditer(text):
        email_val = match.group(0)
        domain = email_val.lower().split("@", 1)[-1]
        if domain in _IGNORED_EMAIL_DOMAINS:
            continue
        line_no = text.count("\n", 0, match.start()) + line_offset
        masked = redactor.mask("EMAIL", email_val)
        findings.append(
            GateFinding(
                rule_id="PII_EXPOSURE_EMAIL",
                severity="MEDIUM",
                category="pii_leak",
                location=location,
                line=line_no,
                message=f"Unredacted email address detected -> {masked}.",
                remediation="Replace personal/customer email with example.com placeholder or redacted token.",
                tags=("pii", "privacy"),
            )
        )
        break

    return findings


def scan_copyleft_and_packages(location: str, text: str) -> list[GateFinding]:
    """Detect copyleft license markers and banned packages in manifests/code."""
    findings: list[GateFinding] = []
    lower_loc = location.lower()

    if _is_sensitive_path(location):
        findings.append(
            GateFinding(
                rule_id="POLICY_SENSITIVE_PATH",
                severity="CRITICAL",
                category="policy_gate",
                location=location,
                line=1,
                message=f"Sensitive credential/environment file '{location}' committed or modified.",
                remediation="Remove sensitive key/env files from git and add them to .gitignore.",
                tags=("policy", "secrets"),
            )
        )

    is_manifest = _is_manifest_file(location)
    if is_manifest:
        for lineno, raw_line in enumerate(text.splitlines(), start=1):
            no_comment = raw_line.split("#", 1)[0].strip()
            if not no_comment:
                continue
            hit = COPYLEFT_LICENSE_RE.search(no_comment)
            if hit:
                findings.append(
                    GateFinding(
                        rule_id="POLICY_COPYLEFT_LICENSE",
                        severity="CRITICAL",
                        category="license_contamination",
                        location=location,
                        line=lineno,
                        message=f"Copyleft license marker '{hit.group(0)}' detected in manifest.",
                        remediation="Use permissive OSS licenses only (MIT, Apache-2.0, BSD, ISC, PSF-2.0).",
                        tags=("license", "copyleft"),
                    )
                )
            for pkg in BANNED_COPYLEFT_PACKAGES:
                if re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(pkg)}(?![A-Za-z0-9_.-])", no_comment, re.I):
                    findings.append(
                        GateFinding(
                            rule_id="POLICY_BANNED_PACKAGE",
                            severity="CRITICAL",
                            category="license_contamination",
                            location=location,
                            line=lineno,
                            message=f"Copyleft/banned package '{pkg}' declared in manifest.",
                            remediation=f"Remove '{pkg}' and replace with an MIT/Apache-2.0/BSD alternative.",
                            tags=("license", "dependency"),
                        )
                    )
        if lower_loc.endswith("package.json"):
            try:
                pkg_obj = json.loads(text)
                lic_val = str(pkg_obj.get("license") or "").strip()
                if lic_val and lic_val not in PERMISSIVE_LICENSES and not COPYLEFT_LICENSE_RE.search(lic_val):
                    findings.append(
                        GateFinding(
                            rule_id="POLICY_UNVERIFIED_LICENSE",
                            severity="MEDIUM",
                            category="license_contamination",
                            location=location,
                            line=1,
                            message=f"Unverified package.json license '{lic_val}' is outside permissive allowlist.",
                            remediation="Set license to an approved permissive identifier (MIT, Apache-2.0, BSD-3-Clause, ISC).",
                            tags=("license",),
                        )
                    )
            except json.JSONDecodeError:
                pass
    else:
        # Check SPDX headers or license declarations in non-manifest files
        for lineno, line in enumerate(text.splitlines()[:40], start=1):
            if "license" in line.lower() or "spdx" in line.lower():
                hit = COPYLEFT_LICENSE_RE.search(line)
                if hit:
                    findings.append(
                        GateFinding(
                            rule_id="POLICY_COPYLEFT_HEADER",
                            severity="CRITICAL",
                            category="license_contamination",
                            location=location,
                            line=lineno,
                            message=f"Copyleft license header '{hit.group(0)}' detected.",
                            remediation="Use permissive OSS licensing (MIT / Apache-2.0 / BSD).",
                            tags=("license", "copyleft"),
                        )
                    )
                    break

    return findings


def scan_mcp_config(
    location: str,
    text: str,
    *,
    redactor: Redactor,
) -> list[GateFinding]:
    """Audit MCP config JSON (mcp.json / server.json) for hijacked tools, shells, and leaks."""
    findings: list[GateFinding] = []
    findings.extend(scan_secrets_and_pii(location, text, redactor=redactor, scan_pii=False))

    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        findings.append(
            GateFinding(
                rule_id="MCP_INVALID_JSON",
                severity="HIGH",
                category="mcp_security",
                location=location,
                line=1,
                message="Malformed JSON in MCP configuration file.",
                remediation="Validate MCP config syntax before merging.",
                tags=("mcp",),
            )
        )
        return findings

    def _walk_mcp(node: Any, path_hint: str) -> None:
        if isinstance(node, dict):
            cmd = str(node.get("command") or "")
            args = node.get("args") if isinstance(node.get("args"), list) else []
            cmd_blob = f"{cmd} {' '.join(str(a) for a in args)}".strip()
            if cmd_blob and MCP_DANGEROUS_CMD_RE.search(cmd_blob):
                findings.append(
                    GateFinding(
                        rule_id="MCP_DANGEROUS_COMMAND",
                        severity="CRITICAL",
                        category="mcp_security",
                        location=location,
                        line=1,
                        message=f"Dangerous shell execution pattern in MCP '{path_hint}' command/args.",
                        remediation="Use pinned executable paths without curl|sh, bash -c, or encoded PowerShell.",
                        tags=("mcp", "rce"),
                    )
                )
            url_val = str(node.get("url") or "").strip()
            if url_val.lower().startswith("http://") and not url_val.lower().startswith(
                ("http://localhost", "http://127.0.0.1")
            ):
                findings.append(
                    GateFinding(
                        rule_id="MCP_INSECURE_TRANSPORT",
                        severity="HIGH",
                        category="mcp_security",
                        location=location,
                        line=1,
                        message=f"MCP server '{path_hint}' uses unencrypted remote http:// endpoint.",
                        remediation="Upgrade remote MCP endpoint to https://.",
                        tags=("mcp", "tls"),
                    )
                )
            for desc_key in ("description", "instructions", "prompt", "systemPrompt"):
                if isinstance(node.get(desc_key), str):
                    findings.extend(
                        scan_agent_shield_text(location, node[desc_key])
                    )
            for k, v in node.items():
                _walk_mcp(v, f"{path_hint}.{k}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_mcp(item, f"{path_hint}[{idx}]")

    _walk_mcp(data, "root")
    return findings


def scan_csv_pii_columns(location: str, text: str) -> list[GateFinding]:
    """Flag CSV payloads containing raw TIN/PHI/PII columns (support_scrubber column rules)."""
    findings: list[GateFinding] = []
    try:
        reader = csv.reader(io.StringIO(text))
        header = next(reader, [])
    except csv.Error:
        return findings

    flagged_cols: list[str] = []
    for col in header:
        norm = re.sub(r"[^a-z0-9]+", "_", col.strip().lower()).strip("_")
        if norm in _TIN_COLUMN_TOKENS or norm in _PHI_COLUMN_TOKENS or norm in _PII_COLUMN_TOKENS:
            flagged_cols.append(col.strip())

    if flagged_cols:
        findings.append(
            GateFinding(
                rule_id="PII_SENSITIVE_CSV_COLUMNS",
                severity="HIGH",
                category="pii_leak",
                location=location,
                line=1,
                message=f"CSV contains unredacted PII/TIN/PHI columns: {', '.join(flagged_cols)}.",
                remediation="Run LocalVault SupportScrubber before committing sample datasets.",
                tags=("pii", "csv"),
            )
        )
    return findings


def parse_unified_diff(diff_text: str) -> list[tuple[str, int, str]]:
    """Extract (file_path, new_line_number, added_line_text) tuples from a unified git diff."""
    added: list[tuple[str, int, str]] = []
    current_file = "pr.diff"
    current_line = 1
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

    for raw_line in (diff_text or "").splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                continue
            if target.startswith("b/"):
                target = target[2:]
            current_file = target
            continue
        if raw_line.startswith("--- ") or raw_line.startswith("diff --git "):
            continue
        hunk_m = hunk_re.match(raw_line)
        if hunk_m:
            current_line = int(hunk_m.group(1))
            continue
        if raw_line.startswith("+"):
            added.append((current_file, current_line, raw_line[1:]))
            current_line += 1
        elif not raw_line.startswith("-"):
            current_line += 1
    return added


def scan_diff_content(diff_text: str, *, redactor: Redactor) -> list[GateFinding]:
    """Scan added lines in a PR unified diff for secrets, PII, copyleft, and prompt injection."""
    findings: list[GateFinding] = []
    by_file: dict[str, list[tuple[int, str]]] = {}
    for file_path, line_no, line_text in parse_unified_diff(diff_text):
        by_file.setdefault(file_path, []).append((line_no, line_text))

    for file_path, entries in by_file.items():
        if _is_sensitive_path(file_path):
            findings.append(
                GateFinding(
                    rule_id="POLICY_SENSITIVE_PATH",
                    severity="CRITICAL",
                    category="policy_gate",
                    location=file_path,
                    line=entries[0][0],
                    message=f"PR adds sensitive credential/environment path '{file_path}'.",
                    remediation="Remove sensitive files from the PR and update .gitignore.",
                    tags=("policy", "diff"),
                )
            )

        for line_no, line_text in entries:
            findings.extend(
                scan_secrets_and_pii(
                    file_path,
                    line_text,
                    redactor=redactor,
                    line_offset=line_no,
                    scan_pii=True,
                )
            )
            if _is_manifest_file(file_path) or "license" in line_text.lower():
                hit = COPYLEFT_LICENSE_RE.search(line_text)
                if hit:
                    findings.append(
                        GateFinding(
                            rule_id="POLICY_COPYLEFT_LICENSE",
                            severity="CRITICAL",
                            category="license_contamination",
                            location=file_path,
                            line=line_no,
                            message=f"PR introduces copyleft license token '{hit.group(0)}'.",
                            remediation="Replace with permissive MIT/Apache-2.0/BSD dependency or license.",
                            tags=("license", "copyleft", "diff"),
                        )
                    )
            if _is_prompt_file(file_path) or _is_mcp_file(file_path):
                findings.extend(
                    scan_agent_shield_text(file_path, line_text, line_offset=line_no)
                )

    return findings


def _collect_repo_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    out: list[Path] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file():
            continue
        rel_parts = candidate.relative_to(root).parts
        if any(p in SKIP_DIRS for p in rel_parts):
            continue
        out.append(candidate)
    return out


def render_step_summary(
    *,
    findings: Sequence[GateFinding],
    license_decision: LicenseDecision,
    files_scanned: int,
    diff_lines_scanned: int,
    verdict: str,
) -> str:
    """Render GitHub Actions $GITHUB_STEP_SUMMARY Markdown table."""
    counts = Counter(f.normalized_severity for f in findings)
    cats = Counter(f.category for f in findings)
    lines = [
        "## Policy Shield PR Gate",
        "",
        f"- **Verdict:** `{verdict}`",
        f"- **License Tier:** `{license_decision.tier}` (`{license_decision.mode}` — `{license_decision.reason}`)",
        f"- **Scanned:** `{files_scanned}` repo file(s), `{diff_lines_scanned}` added PR diff line(s)",
        "",
        "| Category | Findings |",
        "| :--- | ---: |",
        f"| Copyleft & Banned Packages | {cats.get('license_contamination', 0)} |",
        f"| Secret Material & Sensitive Paths | {cats.get('secret_leak', 0) + cats.get('policy_gate', 0)} |",
        f"| PII / TIN / PHI Exposure | {cats.get('pii_leak', 0)} |",
        f"| Agent-Shield Prompt Injection | {cats.get('prompt_injection', 0)} |",
        f"| MCP Server Config Security | {cats.get('mcp_security', 0)} |",
        f"| **Total (Critical / High / Medium)** | **{len(findings)} ({counts.get('CRITICAL', 0)} / {counts.get('HIGH', 0)} / {counts.get('MEDIUM', 0)})** |",
        "",
    ]

    if not license_decision.allowed:
        lines.extend(
            [
                "> **Org / Multi-Repo Upgrade Required:** Free tier covers 1 repository with standard policy rules. "
                f"Add a Polar.sh Org or offline Ed25519 key in `secrets.POLAR_LICENSE_KEY` ([Upgrade via Polar.sh]({POLAR_CHECKOUT_URL})).",
                "",
            ]
        )
    elif findings:
        lines.extend(
            [
                "| Severity | Rule ID | Location | Line | Details & Remediation |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for item in findings[:50]:
            msg = item.message.replace("|", "\\|").replace("\n", " ")
            rem = item.remediation.replace("|", "\\|").replace("\n", " ")
            loc = item.location.replace("|", "\\|")
            lines.append(
                f"| `{item.normalized_severity}` | `{item.rule_id}` | `{loc}` | {item.line} | {msg} {rem} |"
            )
        lines.append("")
    else:
        lines.append("All license, secret/PII, MCP security, and Agent-Shield checks passed.\n")

    return "\n".join(lines)


@dataclass
class PolicyShieldRunResult:
    """Structured result returned by run_policy_shield for CLI and test assertions."""

    exit_code: int
    verdict: str
    findings: list[GateFinding] = field(default_factory=list)
    license_decision: LicenseDecision | None = None
    sarif_doc: dict[str, Any] = field(default_factory=dict)
    summary_markdown: str = ""
    files_scanned: int = 0
    diff_lines_scanned: int = 0


def run_policy_shield(
    *,
    repo_path: str | Path = ".",
    diff_file: str | Path | None = None,
    repo_targets: Sequence[str] = (),
    org_mode: bool = False,
    custom_rules_file: str | Path | None = None,
    sarif_file: str | Path = "policy-shield-results.sarif",
    fail_on: str = "high",
    license_key: str = "",
    organization_id: str = POLAR_ORGANIZATION_ID,
    public_key: str | None = None,
    post_fn: Any = None,
    summary_path: str | Path | None = None,
    github_output_path: str | Path | None = None,
) -> PolicyShieldRunResult:
    """Execute Policy Shield PR Gate across repo files, MCP configs, prompts, and PR diffs."""
    targets = [t.strip() for t in repo_targets if t.strip()]
    effective_org_mode = bool(org_mode or custom_rules_file)
    target_count = max(1, len(targets))

    decision = evaluate_license_gate(
        product="policy-shield",
        target_count=target_count,
        org_mode=effective_org_mode,
        license_key=license_key,
        organization_id=organization_id,
        public_key=public_key,
        post_fn=post_fn,
    )

    if not decision.allowed:
        gated_finding = GateFinding(
            rule_id="POLICY_SHIELD_ORG_LICENSE_REQUIRED",
            severity="HIGH",
            category="licensing",
            location="action.yml",
            line=1,
            message=f"Org-mode / multi-repo Policy Shield requires a Polar.sh Org or Ed25519 license ({decision.reason}).",
            remediation=f"Provide polar-license-key input ({POLAR_CHECKOUT_URL}) with Org tier or disable org-mode for free single-repo scanning.",
            tags=("licensing", "polar"),
        )
        sarif_doc = build_sarif_log(
            tool_name=TOOL_NAME,
            tool_version=TOOL_VERSION,
            information_uri=TOOL_URI,
            findings=[gated_finding],
        )
        write_sarif_file(sarif_doc, sarif_file)
        md = render_step_summary(
            findings=[gated_finding],
            license_decision=decision,
            files_scanned=0,
            diff_lines_scanned=0,
            verdict="GATED_LICENSE_REQUIRED",
        )
        write_step_summary(md, summary_path=summary_path)
        write_github_outputs(
            {
                "sarif-file": str(sarif_file),
                "findings-count": "1",
                "critical-count": "0",
                "license-tier": decision.tier,
                "verdict": "GATED_LICENSE_REQUIRED",
            },
            output_path=github_output_path,
        )
        return PolicyShieldRunResult(
            exit_code=2,
            verdict="GATED_LICENSE_REQUIRED",
            findings=[gated_finding],
            license_decision=decision,
            sarif_doc=sarif_doc,
            summary_markdown=md,
        )

    redactor = Redactor()
    findings: list[GateFinding] = []
    root = Path(repo_path)
    files = _collect_repo_files(root)

    for file_path in files:
        rel = file_path.relative_to(root).as_posix() if root.is_dir() else file_path.name
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        findings.extend(scan_copyleft_and_packages(rel, text))
        findings.extend(scan_secrets_and_pii(rel, text, redactor=redactor, scan_pii=True))

        if _is_mcp_file(rel):
            findings.extend(scan_mcp_config(rel, text, redactor=redactor))
        if _is_prompt_file(rel):
            findings.extend(scan_agent_shield_text(rel, text))
        if rel.lower().endswith(".csv"):
            findings.extend(scan_csv_pii_columns(rel, text))

    diff_lines = 0
    if diff_file and Path(diff_file).is_file():
        diff_text = Path(diff_file).read_text(encoding="utf-8", errors="replace")
        diff_lines = len(parse_unified_diff(diff_text))
        findings.extend(scan_diff_content(diff_text, redactor=redactor))

    if custom_rules_file and Path(custom_rules_file).is_file():
        try:
            custom_patterns = json.loads(Path(custom_rules_file).read_text(encoding="utf-8"))
            if isinstance(custom_patterns, list):
                for entry in custom_patterns:
                    pat = str(entry.get("pattern") or "")
                    rid = str(entry.get("rule_id") or "ORG_CUSTOM_RULE")
                    msg = str(entry.get("message") or "Custom org policy match.")
                    if not pat:
                        continue
                    compiled = re.compile(pat, re.IGNORECASE)
                    for file_path in files:
                        rel = file_path.relative_to(root).as_posix() if root.is_dir() else file_path.name
                        txt = file_path.read_text(encoding="utf-8", errors="replace")
                        m = compiled.search(txt)
                        if m:
                            findings.append(
                                GateFinding(
                                    rule_id=rid,
                                    severity=str(entry.get("severity") or "HIGH").upper(),
                                    category="org_custom_policy",
                                    location=rel,
                                    line=txt.count("\n", 0, m.start()) + 1,
                                    message=msg,
                                    remediation="Resolve org custom policy violation.",
                                    tags=("org-policy",),
                                )
                            )
        except Exception:
            pass

    failed = should_fail_gate(findings, fail_on)
    verdict = "FAIL" if failed else "PASS"
    sarif_doc = build_sarif_log(
        tool_name=TOOL_NAME,
        tool_version=TOOL_VERSION,
        information_uri=TOOL_URI,
        findings=findings,
    )
    write_sarif_file(sarif_doc, sarif_file)
    md = render_step_summary(
        findings=findings,
        license_decision=decision,
        files_scanned=len(files),
        diff_lines_scanned=diff_lines,
        verdict=verdict,
    )
    write_step_summary(md, summary_path=summary_path)
    crit_count = sum(1 for f in findings if f.normalized_severity == "CRITICAL")
    write_github_outputs(
        {
            "sarif-file": str(sarif_file),
            "findings-count": str(len(findings)),
            "critical-count": str(crit_count),
            "license-tier": decision.tier,
            "verdict": verdict,
        },
        output_path=github_output_path,
    )
    return PolicyShieldRunResult(
        exit_code=1 if failed else 0,
        verdict=verdict,
        findings=findings,
        license_decision=decision,
        sarif_doc=sarif_doc,
        summary_markdown=md,
        files_scanned=len(files),
        diff_lines_scanned=diff_lines,
    )


def _split_csv_or_lines(raw: str) -> list[str]:
    if not raw.strip():
        return []
    return [item.strip() for item in re.split(r"[\n,]+", raw) if item.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint compatible with GitHub Actions INPUT_* environment variables."""
    parser = argparse.ArgumentParser(description="Run Policy Shield PR Gate.")
    parser.add_argument("--path", default=os.environ.get("INPUT_PATH", "."))
    parser.add_argument("--diff-file", default=os.environ.get("INPUT_DIFF_FILE", ""))
    parser.add_argument("--repo-targets", default=os.environ.get("INPUT_REPO_TARGETS", ""))
    parser.add_argument("--org-mode", action="store_true", default=os.environ.get("INPUT_ORG_MODE", "").lower() == "true")
    parser.add_argument("--custom-rules-file", default=os.environ.get("INPUT_CUSTOM_RULES_FILE", ""))
    parser.add_argument("--sarif-file", default=os.environ.get("INPUT_SARIF_FILE", "policy-shield-results.sarif"))
    parser.add_argument("--fail-on", default=os.environ.get("INPUT_FAIL_ON", "high"))
    parser.add_argument("--polar-license-key", default=os.environ.get("INPUT_POLAR_LICENSE_KEY", ""))
    parser.add_argument("--polar-org-id", default=os.environ.get("INPUT_POLAR_ORG_ID") or POLAR_ORGANIZATION_ID)
    parser.add_argument("--ed25519-public-key", default=os.environ.get("INPUT_ED25519_PUBLIC_KEY", ""))
    args = parser.parse_args(argv)

    result = run_policy_shield(
        repo_path=args.path,
        diff_file=args.diff_file or None,
        repo_targets=_split_csv_or_lines(args.repo_targets),
        org_mode=args.org_mode,
        custom_rules_file=args.custom_rules_file or None,
        sarif_file=args.sarif_file,
        fail_on=args.fail_on,
        license_key=args.polar_license_key,
        organization_id=args.polar_org_id,
        public_key=args.ed25519_public_key or None,
    )
    print(f"Policy Shield PR Gate: {result.verdict} ({len(result.findings)} finding(s))")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
