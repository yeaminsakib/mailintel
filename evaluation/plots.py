"""
evaluation/plots.py
===================
Bar chart of IOC extraction precision, recall and F1 per indicator type (300 DPI PNG).
"""
from __future__ import annotations

import logging
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # Headless backend
import matplotlib.pyplot as plt
import numpy as np

from .ioc_evaluator import IocEvaluationResult

logger = logging.getLogger(__name__)

# Set clean scientific publication style
plt.rcParams.update({
    "font.sans-serif": ["DejaVu Sans", "Helvetica", "Arial"],
    "font.family": "sans-serif",
    "figure.autolayout": True,
    "axes.edgecolor": "#94a3b8",
    "axes.linewidth": 0.8,
    "grid.color": "#e2e8f0",
    "grid.linestyle": "--",
    "grid.linewidth": 0.5,
})


def plot_ioc_metrics(ioc_res: IocEvaluationResult, output_dir: Path) -> Path:
    """Plot grouped bar chart of IOC extraction Precision, Recall, and F1."""
    fig, ax = plt.subplots(figsize=(9, 5), dpi=300)

    cat_names = ["IPv4", "Domain", "URL", "Email", "Overall"]
    cat_keys = ["ipv4", "domain", "url", "email", "overall"]

    precisions = []
    recalls = []
    f1s = []

    cat_map = ioc_res.categories
    overall = ioc_res.overall_metrics

    for k in cat_keys:
        m = cat_map[k] if k != "overall" else overall
        precisions.append(m.precision * 100.0)
        recalls.append(m.recall * 100.0)
        f1s.append(m.f1_score * 100.0)

    x = np.arange(len(cat_names))
    width = 0.25

    rects1 = ax.bar(x - width, precisions, width, label="Precision", color="#3b82f6")
    rects2 = ax.bar(x, recalls, width, label="Recall", color="#10b981")
    rects3 = ax.bar(x + width, f1s, width, label="F1-Score", color="#8b5cf6")

    ax.set_ylabel("Percentage (%)", fontsize=10)
    ax.set_title("IOC Extraction Performance by Indicator Type", fontsize=12, fontweight="bold", pad=10)
    ax.set_xticks(x)
    ax.set_xticklabels(cat_names, fontsize=10)
    ax.set_ylim(0, 115)
    ax.grid(True, axis="y")
    ax.legend(loc="upper right", frameon=True, fontsize=9)

    # Attach value labels on bars
    for rects in [rects1, rects2, rects3]:
        for rect in rects:
            height = rect.get_height()
            ax.annotate(
                f"{height:.1f}%",
                xy=(rect.get_x() + rect.get_width() / 2, height),
                xytext=(0, 3),
                textcoords="offset points",
                ha="center",
                va="bottom",
                fontsize=7.5,
            )

    out_file = output_dir / "ioc_extraction_performance.png"
    plt.savefig(out_file, bbox_inches="tight")
    plt.close()
    return out_file
