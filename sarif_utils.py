# SPDX-License-Identifier: MIT
"""SARIF v2.1.0 builder and GitHub Actions summary/output helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any, Sequence


SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/"
    "sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"

SEVERITY_TO_SARIF_LEVEL: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

SEVERITY_TO_SCORE: dict[str, str] = {
    "CRITICAL": "9.0",
    "HIGH": "7.5",
    "MEDIUM": "5.0",
    "LOW": "2.5",
    "INFO": "1.0",
}


@dataclass(frozen=True)
class GateFinding:
    """Unified finding representation emitted to SARIF v2.1.0 and Markdown summaries."""

    rule_id: str
    severity: str
    category: str
    location: str
    line: int
    message: str
    remediation: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def normalized_severity(self) -> str:
        sev = self.severity.strip().upper()
        return sev if sev in SEVERITY_TO_SARIF_LEVEL else "MEDIUM"

    @property
    def sarif_level(self) -> str:
        return SEVERITY_TO_SARIF_LEVEL[self.normalized_severity]


def normalize_sarif_uri(location: str) -> str:
    """Normalize a file path or URL into a SARIF artifactLocation URI."""
    cleaned = (location or "repo").strip()
    if cleaned.startswith(("http://", "https://")):
        return cleaned
    posix = cleaned.replace("\\", "/")
    while posix.startswith("./"):
        posix = posix[2:]
    return posix.lstrip("/") or "repo"


def build_sarif_log(
    *,
    tool_name: str,
    tool_version: str,
    information_uri: str,
    findings: Sequence[GateFinding],
) -> dict[str, Any]:
    """Build a valid SARIF v2.1.0 document for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in findings:
        sev = item.normalized_severity
        if item.rule_id not in rules_map:
            rule_entry: dict[str, Any] = {
                "id": item.rule_id,
                "name": item.rule_id,
                "shortDescription": {"text": f"[{item.category}] {item.rule_id}"},
                "fullDescription": {"text": item.message},
                "defaultConfiguration": {"level": item.sarif_level},
                "properties": {
                    "tags": list(item.tags) if item.tags else [item.category],
                    "security-severity": SEVERITY_TO_SCORE[sev],
                },
            }
            if item.remediation:
                rule_entry["help"] = {"text": item.remediation}
            rules_map[item.rule_id] = rule_entry

        msg_text = item.message
        if item.remediation:
            msg_text = f"{item.message} Remediation: {item.remediation}"

        results.append(
            {
                "ruleId": item.rule_id,
                "level": item.sarif_level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": normalize_sarif_uri(item.location),
                            },
                            "region": {
                                "startLine": max(1, int(item.line)),
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": sev,
                    "category": item.category,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": information_uri,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_file(sarif_doc: dict[str, Any], output_path: str | Path) -> Path:
    """Write SARIF JSON with strict UTF-8 LF formatting."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(sarif_doc, indent=2) + "\n"
    target.write_bytes(content.encode("utf-8"))
    return target


def write_step_summary(markdown: str, *, summary_path: str | Path | None = None) -> Path | None:
    """Append Markdown summary to $GITHUB_STEP_SUMMARY (or explicit path) in UTF-8 LF."""
    raw_target = summary_path if summary_path is not None else os.environ.get("GITHUB_STEP_SUMMARY", "")
    if not str(raw_target).strip():
        return None
    target = Path(raw_target)
    target.parent.mkdir(parents=True, exist_ok=True)
    normalized = markdown.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    with target.open("ab") as fh:
        fh.write(normalized.encode("utf-8"))
    return target


def write_github_outputs(
    outputs: dict[str, str],
    *,
    output_path: str | Path | None = None,
) -> Path | None:
    """Append key=value lines to $GITHUB_OUTPUT (or explicit path) in UTF-8 LF."""
    raw_target = output_path if output_path is not None else os.environ.get("GITHUB_OUTPUT", "")
    if not str(raw_target).strip():
        return None
    target = Path(raw_target)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"{k}={str(v).replace(chr(10), ' ').replace(chr(13), ' ')}\n" for k, v in outputs.items()]
    with target.open("ab") as fh:
        fh.write("".join(lines).encode("utf-8"))
    return target


def should_fail_gate(findings: Sequence[GateFinding], fail_on: str) -> bool:
    """Determine if findings violate the configured fail-on severity threshold."""
    threshold = (fail_on or "high").strip().lower()
    if threshold == "none":
        return False
    ranks = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    min_rank = ranks.get(threshold, 3)
    return any(ranks.get(f.normalized_severity.lower(), 2) >= min_rank for f in findings)
