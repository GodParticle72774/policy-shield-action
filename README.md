# Policy Shield PR Gate

Zero-backend GitHub Action running directly on your PR runner (`$0` server cost) to block license contamination, leaked credentials/PII, malicious MCP configs, and indirect prompt injection before merge:

1. **Copyleft License & Banned Package Gate:** Scans manifests (`requirements*.txt`, `pyproject.toml`, `package.json`, SPDX headers) and PR diffs for copyleft licenses and sensitive keyfiles (`.env`, `.pem`, `.p12`, `.key`).
2. **Redacted Secret & PII/TIN/PHI Shield:** Catches private keys, GitHub/AWS/Stripe/Slack tokens, SSNs, EINs, unredacted emails/phones, and sensitive CSV columns — masking all findings with session-salted HMAC-SHA256 tokens so raw secrets never appear in logs or SARIF.
3. **Agent-Shield Prompt-Injection Scanner:** Inspects `AGENTS.md`, `SKILL.md`, `CLAUDE.md`, prompt templates, and PR diffs with Unicode NFKC normalization, `Cf`/`Cc` invisible control-char detection, role-spoofing, and forced tool-call detection.
4. **MCP Config Security (`mcp.json` / `server.json`):** Flags unencrypted remote `http://` servers, dangerous shell command patterns (`curl|sh`, `bash -c`, encoded PowerShell), and injected tool descriptions.
5. **SARIF v2.1.0 + `$GITHUB_STEP_SUMMARY`:** Native GitHub Code Scanning alerts and PR summary tables.

## Quick Start (Free Single-Repo Tier)

```yaml
name: Policy Shield Gate
on: [pull_request]

jobs:
  policy-shield:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: GodParticle72774/policy-shield-action@v1
        with:
          path: "."
          sarif-file: "policy-shield-results.sarif"
          fail-on: "high"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "policy-shield-results.sarif"
```

## Pricing & Polar.sh Self-Serve Org Gating

- **Free Single-Repo Tier (`$0`):** Unlimited PR scans for a single repository with built-in policy, secret/PII, MCP, and Agent-Shield rules.
- **Org Tier (`$49/mo`) via Polar.sh Self-Serve:** Unlocks `org-mode: true`, custom JSON policy rules (`custom-rules-file`), and multi-repo matrices (`repo-targets` > 1), validated via Polar.sh (`POST https://api.polar.sh/v1/customer-portal/license-keys/validate` with default `organization_id: f4121c09-d927-4b20-a0cb-bf35d3f4c895`) or offline signed `ZSS1` Ed25519 keys.
- **Upgrade Checkout:** [ShopGuard CI Team ($29/mo)](https://buy.polar.sh/polar_cl_2DyySWmQvYiNVvV6o360T5vN4phk43H6Ui6wY2ZWVCa) | [ShopGuard CI Org ($49/mo)](https://buy.polar.sh/polar_cl_bvDmKzeX4StvPgnLHBBUElquVmM2W5SbQUVIQ0XWbAi)

## License

MIT License. Permissive dependencies only (`cryptography`, `requests`).
