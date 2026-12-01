"""
evaluation
==========
IOC extraction benchmark: precision and recall of the indicators MailIntel extracts,
measured on 14 hand-written mails whose indicators are all listed.
"""
from __future__ import annotations

from .dataset import EvaluationSample, load_ioc_benchmark
from .ioc_evaluator import IocEvaluationResult, evaluate_ioc_extraction

__all__ = ["EvaluationSample", "IocEvaluationResult", "evaluate_ioc_extraction", "load_ioc_benchmark"]
