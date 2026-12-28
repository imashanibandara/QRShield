"""
Analysis service bridging ParsedContent, the verified_threats table,
and the pure static rule engine.
"""

from __future__ import annotations

from app.models.verified_threat import VerifiedThreat
from app.rules.engine import AnalysisResult, analyze_content
from app.services.content_parser import ParsedContent


def load_active_verified_indicators() -> list[dict]:
    """Load active admin-approved threat indicators for TI-01 matching."""
    rows = VerifiedThreat.query.filter_by(is_active=True).all()
    return [
        {
            "indicator_type": row.indicator_type,
            "normalized_indicator": row.normalized_indicator,
            "severity": row.severity,
            "description": row.description,
        }
        for row in rows
    ]


def run_static_analysis(
    parsed: ParsedContent,
    check_verified_threats: bool = True,
) -> AnalysisResult:
    """Run static rule analysis with optional verified_threats lookup."""
    indicators = load_active_verified_indicators() if check_verified_threats else []
    return analyze_content(
        parsed,
        verified_indicators=indicators,
        check_verified_threats=check_verified_threats,
    )
