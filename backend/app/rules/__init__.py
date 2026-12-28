"""Static phishing / quishing rule engine and thresholds."""

from app.rules.engine import AnalysisResult, analyze_content
from app.rules.thresholds import RISK_HIGH_MIN, RISK_MEDIUM_MIN, score_to_risk_level

__all__ = [
    "AnalysisResult",
    "RISK_HIGH_MIN",
    "RISK_MEDIUM_MIN",
    "analyze_content",
    "score_to_risk_level",
]
