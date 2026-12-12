"""
Explainable risk scoring engine (Phase 3).

Public API
----------
RiskScorer
    The main scorer — initialise once, call ``score_ioc`` / ``score_email``.
ScoreFactor
    One factor's contribution to a score.
IocScore / EmailScore
    Aggregated result with breakdown.
RiskRules / load_rules / save_rules / reset_rules
    The user's points per finding and the Low / Medium / High limits.
"""
from .mail_score import email_flag_inputs, score_emails, score_stored_email
from .risk_score import EmailScore, IocScore, RiskScorer, ScoreFactor
from .rules import FINDINGS, RiskRules, RulesError, load_rules, reset_rules, save_rules

__all__ = [
    "FINDINGS",
    "EmailScore",
    "IocScore",
    "RiskRules",
    "RiskScorer",
    "RulesError",
    "ScoreFactor",
    "email_flag_inputs",
    "load_rules",
    "reset_rules",
    "save_rules",
    "score_emails",
    "score_stored_email",
]
