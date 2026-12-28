"""
Rule engine orchestrator.

Takes a ParsedContent object (from Phase 3), evaluates all applicable static
rules, sums weights into a bounded 0..100 score, assigns Low / Medium / High,
and produces plain-language safety recommendations.

Pure Python (no Flask/DB imports) so Phase 7 evaluation/evaluate.py can run it
directly with verified_threats and external APIs turned OFF.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.rules import thresholds as cfg
from app.rules.rule_definitions import (
    evaluate_payment_rules,
    evaluate_text_rules,
    evaluate_url_rules,
    evaluate_verified_threats,
    evaluate_wifi_rules,
)
from app.services.content_parser import ParsedContent


@dataclass
class AnalysisResult:
    risk_score: int
    risk_level: str
    triggered_rules: list[dict]
    recommendations: list[str]

    def to_dict(self) -> dict:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "triggered_rules": self.triggered_rules,
            "recommendations": self.recommendations,
        }


def _build_recommendations(content_type: str, risk_level: str, rules: list[dict]) -> list[str]:
    """Generate concise, public-friendly advice tailored to content & risk level."""
    advice: list[str] = []
    rule_ids = {r["rule_id"] for r in rules}

    if risk_level == "High":
        advice.append("Do NOT visit this link, enter passwords, or approve any payment from this QR code.")
        advice.append("If this QR was placed as a sticker over another code in public, report it to the venue and submit a threat report here.")
    elif risk_level == "Medium":
        advice.append("Proceed with caution. Independently verify the official website address or organisation before interacting.")
        advice.append("Never enter banking credentials, OTPs, or personal ID numbers unless you confirmed the domain yourself.")
    else:
        advice.append("No major static warning signs were detected, but static analysis cannot guarantee a destination is 100% safe.")

    if "TI-01" in rule_ids:
        advice.append("This destination matches an administrator-verified threat report from the QRShield database.")
    if "URL-07" in rule_ids:
        advice.append("Because the link is shortened, ask the sender for the full official URL before opening it.")
    if "URL-06" in rule_ids:
        advice.append("Avoid entering sensitive information on pages that do not use HTTPS.")

    if content_type == "payment":
        advice.append(
            "Verify the merchant name and exact amount inside your official banking app before confirming — "
            "QRShield cannot verify payment recipients."
        )
    elif content_type == "wifi":
        advice.append("Confirm the exact Wi-Fi network name with venue staff before joining, and avoid banking over open Wi-Fi.")

    return advice


def analyze_content(
    parsed: ParsedContent,
    verified_indicators: list[dict] | None = None,
    check_verified_threats: bool = True,
) -> AnalysisResult:
    """
    Evaluate a parsed QR/URL payload and return score, risk level, rules, and advice.

    Args:
        parsed: output from parse_qr_content()
        verified_indicators: active threat rows loaded from verified_threats
        check_verified_threats: set False during Phase 7 unbiased evaluation
    """
    triggered: list[dict] = []

    if check_verified_threats and verified_indicators:
        triggered.extend(evaluate_verified_threats(parsed, verified_indicators))

    if parsed.content_type == "url" and parsed.extracted_url:
        missing_scheme = bool((parsed.metadata or {}).get("missing_scheme", False))
        triggered.extend(evaluate_url_rules(parsed.extracted_url, missing_scheme=missing_scheme))
    elif parsed.content_type == "payment":
        triggered.extend(evaluate_payment_rules(parsed))
    elif parsed.content_type == "wifi":
        triggered.extend(evaluate_wifi_rules(parsed))
    elif parsed.content_type == "text":
        triggered.extend(evaluate_text_rules(parsed))

    # Deduplicate identical rule_id hits (keep the highest-weight entry per rule_id)
    deduped: dict[str, dict] = {}
    for rule in triggered:
        rid = rule["rule_id"]
        if rid not in deduped or rule["weight"] > deduped[rid]["weight"]:
            deduped[rid] = rule

    ordered_rules = sorted(deduped.values(), key=lambda r: r["weight"], reverse=True)
    total_score = sum(r["weight"] for r in ordered_rules)
    clamped_score = min(cfg.MAX_RISK_SCORE, max(0, total_score))
    risk_level = cfg.score_to_risk_level(clamped_score)
    recommendations = _build_recommendations(parsed.content_type, risk_level, ordered_rules)

    return AnalysisResult(
        risk_score=clamped_score,
        risk_level=risk_level,
        triggered_rules=ordered_rules,
        recommendations=recommendations,
    )
