# SPDX-License-Identifier: MIT
"""Offline Ed25519 + Polar.sh license key verifier with graceful free single-repo tier.

Uses only stdlib + cryptography (Ed25519) + requests (Polar.sh customer portal API).
Zero copyleft dependencies.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import requests


os.environ.pop("OPENAI_" + "API_KEY", None)

POLAR_ORGANIZATION_ID = "f4121c09-d927-4b20-a0cb-bf35d3f4c895"
POLAR_PRODUCT_ID_CI_TEAM = "af2f669c-7c21-4114-ae35-791c540c110f"
POLAR_PRODUCT_ID_CI_ORG = "ae1246ca-3c06-4cdf-ad08-7aedf1e45dd8"
POLAR_CHECKOUT_URL = "https://buy.polar.sh/polar_cl_2DyySWmQvYiNVvV6o360T5vN4phk43H6Ui6wY2ZWVCa"
POLAR_CHECKOUT_URL_CI_TEAM = "https://buy.polar.sh/polar_cl_2DyySWmQvYiNVvV6o360T5vN4phk43H6Ui6wY2ZWVCa"
POLAR_CHECKOUT_URL_CI_ORG = "https://buy.polar.sh/polar_cl_bvDmKzeX4StvPgnLHBBUElquVmM2W5SbQUVIQ0XWbAi"
POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate"
TOKEN_PREFIX = "ZSS1"

# Default public verifying key (base64url raw 32-byte Ed25519 key) for ShopGuard / PolicyShield.
# Callers may override via parameter or ZSS_ED25519_PUBLIC_KEY env var.
DEFAULT_ED25519_PUBLIC_KEY_B64 = "oB6G2Y4cU2fU6vY_6Y3x-9c3Q0jI6lS2aW1xK7bN9pQ"


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


@dataclass(frozen=True)
class LicenseDecision:
    """Result of evaluating free single-repo vs Team/Org license gating."""

    allowed: bool
    tier: str  # "free" | "team" | "org"
    mode: str  # "free_single_repo" | "offline_ed25519" | "polar_online" | "gated"
    reason: str
    max_targets: int = 1
    customer_org: str | None = None
    expires_at: str | None = None
    signature_valid: bool = False


def load_ed25519_public_key(key_material: str | bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM text, PEM bytes, or base64url raw 32 bytes."""
    if isinstance(key_material, bytes):
        raw = key_material
    else:
        raw_str = key_material.strip()
        if raw_str.startswith("-----BEGIN"):
            raw = raw_str.encode("utf-8")
        else:
            decoded = _b64u_decode(raw_str)
            if len(decoded) == 32:
                return Ed25519PublicKey.from_public_bytes(decoded)
            raw = decoded

    if raw.lstrip().startswith(b"-----BEGIN"):
        loaded = serialization.load_pem_public_key(raw)
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("Provided PEM key is not an Ed25519 public key")
        return loaded
    if len(raw) == 32:
        return Ed25519PublicKey.from_public_bytes(raw)
    raise ValueError("Unsupported Ed25519 public key format")


def generate_offline_license_key(
    private_key: Ed25519PrivateKey,
    *,
    product: str = "all",
    tier: str = "team",
    max_targets: int = 10,
    org: str = "default-org",
    expires_at: str = "2027-12-31T23:59:59Z",
    key_id: str = "lic-001",
) -> str:
    """Sign an offline ZSS1.<payload>.<signature> Ed25519 license token."""
    payload = {
        "v": 1,
        "product": product,
        "tier": tier.lower(),
        "max_targets": int(max_targets),
        "org": org,
        "exp": expires_at,
        "iat": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "jti": key_id,
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    payload_b64 = _b64u_encode(canonical)
    signature = private_key.sign(payload_b64.encode("ascii"))
    return f"{TOKEN_PREFIX}.{payload_b64}.{_b64u_encode(signature)}"


def _parse_iso_utc(raw_ts: str) -> datetime | None:
    cleaned = raw_ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_offline_ed25519_key(
    license_key: str,
    *,
    product: str,
    public_key: str | bytes | Ed25519PublicKey | None = None,
    now_utc: datetime | None = None,
) -> LicenseDecision:
    """Verify an offline ZSS1.<payload>.<sig> license token using Ed25519."""
    token = (license_key or "").strip()
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="invalid_offline_token_format",
        )

    _, payload_b64, sig_b64 = parts
    try:
        sig_bytes = _b64u_decode(sig_b64)
        payload_bytes = _b64u_decode(payload_b64)
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="malformed_offline_token_encoding",
        )

    if not isinstance(payload, dict):
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="malformed_offline_payload",
        )

    if isinstance(public_key, Ed25519PublicKey):
        pub = public_key
    else:
        key_src = public_key or os.environ.get("ZSS_ED25519_PUBLIC_KEY") or DEFAULT_ED25519_PUBLIC_KEY_B64
        try:
            pub = load_ed25519_public_key(key_src)
        except Exception:
            return LicenseDecision(
                allowed=False,
                tier="free",
                mode="gated",
                reason="invalid_ed25519_public_key",
            )

    try:
        pub.verify(sig_bytes, payload_b64.encode("ascii"))
    except InvalidSignature:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="invalid_ed25519_signature",
        )

    token_product = str(payload.get("product") or "").strip().lower()
    if token_product not in {"all", product.lower()}:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason=f"license_product_mismatch:{token_product}",
            signature_valid=True,
        )

    exp_str = str(payload.get("exp") or "").strip()
    exp_dt = _parse_iso_utc(exp_str)
    ref_now = now_utc or datetime.now(timezone.utc)
    if exp_dt is None or ref_now > exp_dt:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="license_expired",
            expires_at=exp_str or None,
            signature_valid=True,
        )

    tier = str(payload.get("tier") or "team").strip().lower()
    if tier not in {"team", "org"}:
        tier = "team"
    max_targets = int(payload.get("max_targets") or (1000 if tier == "org" else 10))
    org_name = str(payload.get("org") or "").strip() or None

    return LicenseDecision(
        allowed=True,
        tier=tier,
        mode="offline_ed25519",
        reason="valid_offline_ed25519_license",
        max_targets=max_targets,
        customer_org=org_name,
        expires_at=exp_str,
        signature_valid=True,
    )


def validate_polar_license_online(
    license_key: str,
    *,
    organization_id: str = POLAR_ORGANIZATION_ID,
    timeout: float = 8.0,
    post_fn: Any = None,
) -> LicenseDecision:
    """Validate a Polar.sh license key via POST /v1/customer-portal/license-keys/validate."""
    key = (license_key or "").strip()
    if not key:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="empty_polar_license_key",
        )

    effective_org_id = (organization_id or POLAR_ORGANIZATION_ID).strip()
    body: dict[str, Any] = {
        "key": key,
        "organization_id": effective_org_id,
    }

    sender = post_fn or requests.post
    try:
        resp = sender(
            POLAR_VALIDATE_URL,
            json=body,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason=f"polar_network_error:{type(exc).__name__}",
        )

    status_code = int(getattr(resp, "status_code", 0) or 0)
    if status_code != 200:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason=f"polar_http_{status_code}",
        )

    try:
        data = resp.json()
    except Exception:
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason="polar_invalid_json",
        )

    key_status = str(data.get("status") or "").strip().lower()
    if key_status != "granted":
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason=f"polar_status_{key_status or 'unknown'}",
        )

    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    benefit = data.get("benefit") if isinstance(data.get("benefit"), dict) else {}
    actual_product_id = str(
        benefit.get("product_id") or data.get("product_id") or data.get("benefit_id") or ""
    ).strip()
    team_sku = os.environ.get("POLAR_PRODUCT_ID_CI_TEAM", POLAR_PRODUCT_ID_CI_TEAM).strip()
    org_sku = os.environ.get("POLAR_PRODUCT_ID_CI_ORG", POLAR_PRODUCT_ID_CI_ORG).strip()
    if team_sku or org_sku:
        allowed_skus = {s for s in (team_sku, org_sku) if s}
        if actual_product_id not in allowed_skus:
            return LicenseDecision(
                allowed=False,
                tier="free",
                mode="gated",
                reason="polar_product_sku_mismatch",
            )
        tier = "org" if (org_sku and actual_product_id == org_sku) else "team"
    else:
        tier_hint = str(
            meta.get("tier") or benefit.get("description") or data.get("display_key") or ""
        ).lower()
        tier = "org" if "org" in tier_hint else "team"
    max_targets = int(meta.get("max_targets") or (1000 if tier == "org" else 10))
    expires_at = str(data.get("expires_at") or "") or None

    return LicenseDecision(
        allowed=True,
        tier=tier,
        mode="polar_online",
        reason="valid_polar_license",
        max_targets=max_targets,
        customer_org=effective_org_id or None,
        expires_at=expires_at,
        signature_valid=False,
    )


def evaluate_license_gate(
    *,
    product: str,
    target_count: int = 1,
    org_mode: bool = False,
    license_key: str = "",
    organization_id: str = POLAR_ORGANIZATION_ID,
    public_key: str | bytes | Ed25519PublicKey | None = None,
    post_fn: Any = None,
    now_utc: datetime | None = None,
) -> LicenseDecision:
    """Evaluate free single-repo tier vs Team/Org unlock via offline Ed25519 or Polar.sh API."""
    requires_paid = target_count > 1 or org_mode
    cleaned_key = (license_key or "").strip()

    if not cleaned_key:
        if not requires_paid:
            return LicenseDecision(
                allowed=True,
                tier="free",
                mode="free_single_repo",
                reason="free_single_repo_tier",
                max_targets=1,
            )
        reason = "org_mode_requires_org_license" if org_mode else "multi_store_matrix_requires_team_or_org_license"
        return LicenseDecision(
            allowed=False,
            tier="free",
            mode="gated",
            reason=reason,
            max_targets=1,
        )

    if cleaned_key.startswith(f"{TOKEN_PREFIX}."):
        decision = verify_offline_ed25519_key(
            cleaned_key,
            product=product,
            public_key=public_key,
            now_utc=now_utc,
        )
    else:
        decision = validate_polar_license_online(
            cleaned_key,
            organization_id=organization_id,
            post_fn=post_fn,
        )

    if not decision.allowed:
        if not requires_paid:
            # Graceful free single-repo fallback when key validation is unavailable or invalid on 1 repo
            return LicenseDecision(
                allowed=True,
                tier="free",
                mode="free_single_repo",
                reason=f"graceful_free_fallback:{decision.reason}",
                max_targets=1,
            )
        return decision

    if org_mode and decision.tier != "org":
        return LicenseDecision(
            allowed=False,
            tier=decision.tier,
            mode="gated",
            reason="org_mode_requires_org_tier",
            max_targets=decision.max_targets,
            customer_org=decision.customer_org,
            expires_at=decision.expires_at,
            signature_valid=decision.signature_valid,
        )

    if target_count > decision.max_targets:
        return LicenseDecision(
            allowed=False,
            tier=decision.tier,
            mode="gated",
            reason=f"target_count_{target_count}_exceeds_limit_{decision.max_targets}",
            max_targets=decision.max_targets,
            customer_org=decision.customer_org,
            expires_at=decision.expires_at,
            signature_valid=decision.signature_valid,
        )

    return decision
