"""
tests/test_evaluation.py
The IOC extraction benchmark (evaluation/) and the `mailintel evaluate` command.
"""
from __future__ import annotations

import json
from pathlib import Path

from evaluation import evaluate_ioc_extraction, load_ioc_benchmark
from evaluation.run_evaluation import run_pipeline


def test_benchmark_has_14_written_mails_with_expected_iocs():
    samples = load_ioc_benchmark()
    assert len(samples) == 14
    assert all(s.source == "hand_written" and s.raw_eml and s.expected_iocs for s in samples)


def test_ioc_extraction_metrics():
    res = evaluate_ioc_extraction(load_ioc_benchmark())
    assert set(res.categories) == {"ipv4", "domain", "url", "email"}
    overall = res.overall_metrics
    assert overall.true_positives > 0
    assert 0.9 <= overall.precision <= 1.0 and 0.9 <= overall.recall <= 1.0     # 94.1 % / 92.8 %
    assert res.categories["url"].f1_score == 1.0


def test_pipeline_writes_csv_json_and_chart(tmp_path: Path):
    out = run_pipeline(output_dir=tmp_path, generate_plots=True)
    assert {p.name for p in out["files"].values()} == {
        "ioc_metrics.csv", "results_summary.json", "ioc_extraction_performance.png"}
    summary = json.loads((tmp_path / "results_summary.json").read_text(encoding="utf-8"))
    assert "overall" in summary["ioc_extraction"]["categories"]
    assert (tmp_path / "ioc_metrics.csv").read_text(encoding="utf-8").startswith("IOC_Category")
